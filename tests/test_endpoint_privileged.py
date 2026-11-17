"""Endpoints carry the tools the privileged simulations need, limited to the lab user."""
import re
from pathlib import Path

ENDPOINTS = Path(__file__).resolve().parents[1] / "lab" / "endpoints"
SUDOERS = ENDPOINTS / "sudoers-labuser"
# Exact command lines, so labuser cannot pass other arguments (for example useradd -o -u 0).
ALLOWED = {
    "/bin/bash -c id",
    "/usr/sbin/useradd -m -s /bin/bash vigil_intruder",
    "/usr/sbin/userdel -r vigil_intruder",
    "/usr/bin/truncate -s 0 /var/log/vigil-sim-target.log",
}


def test_both_endpoints_install_sudo_and_cron() -> None:
    web = (ENDPOINTS / "web01" / "Dockerfile").read_text(encoding="utf-8")
    db = (ENDPOINTS / "db01" / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"\bsudo\b", web) and re.search(r"\bcron\b", web)
    assert re.search(r"\bsudo\b", db) and re.search(r"\bcronie\b", db)


def test_sudoers_grants_only_the_simulation_commands_to_labuser() -> None:
    lines = [line for line in SUDOERS.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
    assert len(lines) == 1
    user, rest = lines[0].split(None, 1)
    assert user == "labuser"
    assert "NOPASSWD:" in rest and "ALL" not in rest.split("NOPASSWD:", 1)[1]
    commands = {" ".join(c.split()) for c in rest.split("NOPASSWD:", 1)[1].split(",")}
    assert commands == ALLOWED


def test_sudoers_file_is_installed_read_only_for_root() -> None:
    for name in ("web01", "db01"):
        text = (ENDPOINTS / name / "Dockerfile").read_text(encoding="utf-8")
        assert "sudoers-labuser /etc/sudoers.d/labuser" in text
        assert "chmod 0440 /etc/sudoers.d/labuser" in text
        assert "visudo -cf /etc/sudoers.d/labuser" in text


def test_entrypoint_starts_cron_and_monitors_ssh_keys_once() -> None:
    text = (ENDPOINTS / "entrypoint.sh").read_text(encoding="utf-8")
    assert re.search(r"command -v cron .*\bcron\b", text) and "crond" in text
    assert 'realtime="yes"' in text and "/home/labuser/.ssh" in text
    assert "vigil-fim-ssh" in text  # marker keeps the append idempotent on the persistent config volume


def test_cron_facility_reaches_the_agent() -> None:
    # Regression: crontab REPLACE lines went to /var/log/syslog or /var/log/cron, which the agent did not read.
    text = (ENDPOINTS / "entrypoint.sh").read_text(encoding="utf-8")
    assert "cron.* /var/log/vigil-cron.log" in text
    assert "<location>/var/log/vigil-cron.log</location>" in text
    assert "vigil-cron-log" in text


def test_cron_log_is_writable_by_ubuntu_rsyslog() -> None:
    # Regression: Ubuntu rsyslog runs as the syslog user and left the root-owned cron log empty.
    text = (ENDPOINTS / "entrypoint.sh").read_text(encoding="utf-8")
    assert re.search(r"id syslog .*\n\s+chown syslog /var/log/vigil-cron.log", text)


def test_entrypoint_appends_agent_config_atomically() -> None:
    # A kill during a plain heredoc append could leave the marker without closing tags.
    text = (ENDPOINTS / "entrypoint.sh").read_text(encoding="utf-8")
    assert "append_ossec_block" in text and "mv " in text
    assert text.count("cat >> /var/ossec/etc/ossec.conf") == 1  # only the pre-existing localfile block
