"""Cowrie honeypot: launcher, compose hardening, probe status, isolation and password redaction."""
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import simulate.common as sim_common
import simulate.honeypot_probe as probe
from tests.test_lab_stack import load_compose

_spec = importlib.util.spec_from_file_location("cowrie_launch", ROOT / "lab" / "cowrie" / "launch.py")
launch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(launch)

_evidence_spec = importlib.util.spec_from_file_location("cowrie_evidence", ROOT / "lab" / "cowrie" / "record_evidence.py")
evidence = importlib.util.module_from_spec(_evidence_spec)
_evidence_spec.loader.exec_module(evidence)

COWRIE_IP = "172.30.0.90"
NGINX_IP = "172.30.0.71"
REDACTED = "[REDACTED]"


# Launcher ---------------------------------------------------------------------------------------

def test_userdb_accepts_exactly_the_configured_account(tmp_path: Path) -> None:
    path = launch.write_userdb(tmp_path / "etc", "svcfakeuser", "Fake.Pass*word1")
    assert path.read_text(encoding="ascii") == "svcfakeuser:x:Fake.Pass*word1\n"
    assert oct(path.stat().st_mode & 0o777) == "0o600"


@pytest.mark.parametrize("username,password", [
    ("", "pw"), ("user", ""), ("us:er", "pw"), ("user", "p:w"), ("/re/", "pw"), ("user", "/.*/"),
    ("user", "!pw"), ("user", "*"), ("user", "a\nroot:x:*"),
])
def test_userdb_refuses_values_cowrie_would_read_as_rules(tmp_path: Path, username: str, password: str) -> None:
    with pytest.raises(ValueError):
        launch.write_userdb(tmp_path, username, password)
    assert not (tmp_path / "userdb.txt").exists()


def test_state_folders_exist_before_cowrie_starts(tmp_path: Path) -> None:
    launch.make_state_dirs(tmp_path / "var" / "lib" / "cowrie")
    assert sorted(p.name for p in (tmp_path / "var" / "lib" / "cowrie").iterdir()) == ["downloads", "tty"]
    launch.make_state_dirs(tmp_path / "var" / "lib" / "cowrie")  # idempotent across restarts


def test_download_allowlist_takes_only_lab_addresses() -> None:
    assert launch.parse_allowlist(f" {NGINX_IP} ,") == frozenset({NGINX_IP})
    assert launch.parse_allowlist("") == frozenset()
    for bad in ("8.8.8.8", "172.30.1.70", "172.31.0.1", "10.0.0.1", "vigil-nginx"):
        with pytest.raises(ValueError):
            launch.parse_allowlist(bad)


def test_allowlist_opens_only_the_named_address_and_keeps_every_other_block() -> None:
    calls: list[str] = []

    def cowrie_blocklist(ip: object) -> bool:
        calls.append(str(ip))
        return ipaddress.ip_address(str(ip)).is_private

    is_blocked = launch.allow_addresses(cowrie_blocklist, frozenset({NGINX_IP}))
    assert is_blocked(ipaddress.ip_address(NGINX_IP)) is False
    assert calls == []  # the named address never reaches the original check
    for other in ("172.30.0.20", "172.30.0.72", "172.17.0.1", "127.0.0.1", "169.254.169.254"):
        assert is_blocked(ipaddress.ip_address(other)) is True
    assert is_blocked(ipaddress.ip_address("93.184.216.34")) is False  # Cowrie's own rule, unchanged


def test_rotation_renames_and_keeps_a_fixed_number(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    for run in range(6):
        log.write_text(f'{{"run":{run}}}\n', encoding="utf-8")
        assert launch.rotate(log, keep=4) is True
        assert log.is_file() and log.stat().st_size == 0  # the healthcheck needs the file at once
    kept = sorted(p.name for p in tmp_path.iterdir())
    assert kept == ["cowrie.json", "cowrie.json.1", "cowrie.json.2", "cowrie.json.3", "cowrie.json.4"]
    assert (tmp_path / "cowrie.json.1").read_text(encoding="utf-8") == '{"run":5}\n'
    assert (tmp_path / "cowrie.json.4").read_text(encoding="utf-8") == '{"run":2}\n'
    assert launch.rotate(log, keep=4) is False  # an empty file is left alone


def test_rotation_keeps_the_old_inode_for_a_reader_and_reopens_the_writer(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    output = SimpleNamespace(outfile=log.open("a", encoding="utf-8"))  # Cowrie keeps it open in append mode
    output.outfile.write("before\n")
    output.outfile.flush()
    inode = log.stat().st_ino
    with log.open(encoding="utf-8") as reader:  # the manager's logcollector holds the file the same way
        assert launch.rotate(log, keep=2, reopen=lambda: launch.reopen_outputs(log, [output])) is True
        output.outfile.write("after\n")
        output.outfile.flush()
        assert reader.read() == "before\n"  # nothing written before the rotation is lost to the reader
    assert (tmp_path / "cowrie.json.1").stat().st_ino == inode
    assert (tmp_path / "cowrie.json.1").read_text(encoding="utf-8") == "before\n"
    assert log.read_text(encoding="utf-8") == "after\n"


def test_reopen_closes_the_old_file(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    old = log.open("a", encoding="utf-8")
    output = SimpleNamespace(outfile=old)
    launch.reopen_outputs(log, [output])
    assert old.closed and not output.outfile.closed and output.outfile.name == str(log)
    output.outfile.close()


def test_signal_forces_a_rotation_below_the_size_limit(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    log.write_text("one line\n", encoding="utf-8")
    wake = threading.Event()
    thread = threading.Thread(target=launch.rotation_loop, args=(log, 10_000, 2, wake, 0.05), daemon=True)
    thread.start()
    wake.set()
    for _ in range(100):
        if (tmp_path / "cowrie.json.1").exists():
            break
        threading.Event().wait(0.05)
    assert (tmp_path / "cowrie.json.1").read_text(encoding="utf-8") == "one line\n"


# Compose ----------------------------------------------------------------------------------------

def test_cowrie_service_is_pinned_internal_hardened_and_limited() -> None:
    config = load_compose()
    cowrie = config["services"]["cowrie"]
    assert re.fullmatch(r"cowrie/cowrie:3\.1\.12@sha256:[0-9a-f]{64}", cowrie["image"])
    assert set(cowrie["networks"]) == {"vigil-lab"}
    assert cowrie["networks"]["vigil-lab"]["ipv4_address"] == COWRIE_IP
    assert not cowrie.get("ports")
    assert cowrie["cap_drop"] == ["ALL"] and not cowrie.get("cap_add")
    assert "no-new-privileges:true" in cowrie["security_opt"]
    assert cowrie["read_only"] is True
    limits = cowrie["deploy"]["resources"]["limits"]
    assert float(limits["cpus"]) <= 0.5 and limits["memory"] and limits["pids"]
    environment = cowrie["environment"]
    assert environment["COWRIE_DOWNLOAD_ALLOW"] == NGINX_IP
    assert int(environment["COWRIE_HONEYPOT_DOWNLOAD_LIMIT_SIZE"]) <= 1_048_576
    assert int(environment["COWRIE_LOG_MAX_BYTES"]) > 0 and int(environment["COWRIE_LOG_KEEP"]) > 0
    assert environment["COWRIE_SSH_FORWARDING"] == "false"
    healthcheck = " ".join(cowrie["healthcheck"]["test"])
    # Port 2222 in LISTEN state, read from /proc so the check itself is not logged as an SSH session.
    assert "/proc/net/tcp" in healthcheck and ":08AE" in healthcheck and "cowrie.json" in healthcheck
    assert "create_connection" not in healthcheck and "socket" not in healthcheck
    assert config["networks"]["vigil-lab"]["internal"] is True


def test_cowrie_credentials_come_only_from_the_environment() -> None:
    compose = (ROOT / "lab" / "compose.yml").read_text(encoding="utf-8")
    assert "COWRIE_LAB_USERNAME: ${COWRIE_LAB_USERNAME:?" in compose
    assert "COWRIE_LAB_PASSWORD: ${COWRIE_LAB_PASSWORD:?" in compose
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "COWRIE_LAB_PASSWORD=replace-with-" in example and "COWRIE_LAB_USERNAME=replace-with-" in example
    assert "COWRIE_LAB_PASSWORD" in (ROOT / "scripts" / "init-env.ps1").read_text(encoding="utf-8")


def test_honeypot_address_is_used_by_no_other_service() -> None:
    services = load_compose()["services"]
    owners = [name for name, service in services.items()
              for network in (service.get("networks") or {}).values()
              if isinstance(network, dict) and network.get("ipv4_address") == COWRIE_IP]
    assert owners == ["cowrie"]


def test_cowrie_logs_reach_the_manager_read_only_and_state_stays_in_memory() -> None:
    services = load_compose()["services"]
    manager_mount = next(m for m in services["manager"]["volumes"] if m.get("source") == "cowrie-logs")
    assert manager_mount["target"] == "/var/log/cowrie" and manager_mount["read_only"] is True
    cowrie_mounts = {m["target"]: m for m in services["cowrie"]["volumes"]}
    assert cowrie_mounts["/cowrie/cowrie-git/var/log/cowrie"]["source"] == "cowrie-logs"
    assert cowrie_mounts["/opt/vigil/launch.py"]["read_only"] is True
    tmpfs = " ".join(services["cowrie"]["tmpfs"])
    assert "/cowrie/cowrie-git/var:" in tmpfs and "size=" in tmpfs


def test_nginx_serves_only_the_one_probe_file_from_a_read_only_mount() -> None:
    conf = (ROOT / "web-lab" / "nginx.conf").read_text(encoding="utf-8")
    assert "location = /lab-files/honeypot-probe.txt" in conf
    assert "alias /usr/share/nginx/lab-files/honeypot-probe.txt;" in conf
    nginx = load_compose()["services"]["nginx"]
    mount = next(m for m in nginx["volumes"] if m["target"] == "/usr/share/nginx/lab-files")
    assert mount["read_only"] is True
    served = ROOT / "lab" / "cowrie" / "lab-files" / "honeypot-probe.txt"
    assert served.read_text(encoding="utf-8").startswith("Vigil SOC Lab honeypot probe file.")
    assert probe.LAB_FILE_URL == f"http://{NGINX_IP}/lab-files/honeypot-probe.txt"


# Probe ------------------------------------------------------------------------------------------

class FakeChannel:
    def __init__(self, wget_reply: str) -> None:
        self.sent: list[str] = []
        self.pending = ["svcfakeuser@srv-backup01:~$ "]
        self.wget_reply = wget_reply

    def send(self, text: str) -> None:
        self.sent.append(text)
        reply = self.wget_reply if text.startswith("wget ") else "output\nsvcfakeuser@srv-backup01:~$ "
        self.pending.append(reply)

    def recv_ready(self) -> bool:
        return bool(self.pending)

    def recv(self, size: int) -> bytes:
        return self.pending.pop(0).encode()


def _fake_paramiko(password: str, channel: FakeChannel, attempts: list[str]) -> SimpleNamespace:
    class AuthenticationException(Exception):
        pass

    class Client:
        def set_missing_host_key_policy(self, policy: object) -> None:
            pass

        def connect(self, **kwargs: object) -> None:
            attempts.append(str(kwargs["password"]))
            if kwargs["password"] != password:
                raise AuthenticationException()

        def invoke_shell(self) -> FakeChannel:
            return channel

        def close(self) -> None:
            pass

    return SimpleNamespace(SSHClient=Client, AutoAddPolicy=object, AuthenticationException=AuthenticationException,
                           SSHException=type("SSHException", (Exception,), {}))


@pytest.fixture
def honeypot_env(monkeypatch: pytest.MonkeyPatch) -> None:
    values = {"COWRIE_LAB_USERNAME": "svcfakeuser", "COWRIE_LAB_PASSWORD": "lab-only-fake"}
    monkeypatch.setattr(sim_common, "read_env_value", lambda key, default="": values.get(key, default))


@pytest.mark.parametrize("reply,status", [
    ("‘honeypot-probe.txt’ saved [128/128]\nsvcfakeuser@srv-backup01:~$ ", "PASS"),
    ("wget: unable to resolve host address\nsvcfakeuser@srv-backup01:~$ ", "FAIL"),
])
def test_probe_passes_only_when_the_download_was_saved(monkeypatch, honeypot_env, reply: str, status: str) -> None:
    channel, attempts = FakeChannel(reply), []
    monkeypatch.setattr(sim_common, "paramiko", _fake_paramiko("lab-only-fake", channel, attempts))
    result = probe.run(timeout=0.5)
    assert result.status == status
    assert attempts == [f"probe-wrong-{i}" for i in range(5)] + ["lab-only-fake"]
    assert [s.strip() for s in channel.sent] == [*probe.COMMANDS, f"wget {probe.LAB_FILE_URL}", "exit"]
    assert "lab-only-fake" not in result.message


def test_probe_fails_when_a_wrong_password_is_accepted(monkeypatch, honeypot_env) -> None:
    channel, attempts = FakeChannel(""), []
    monkeypatch.setattr(sim_common, "paramiko", _fake_paramiko("probe-wrong-0", channel, attempts))
    result = probe.run(timeout=0.2)
    assert result.status == "FAIL" and "wrong password attempt 0" in result.message


def test_probe_fails_without_the_honeypot_account(monkeypatch) -> None:
    monkeypatch.setattr(sim_common, "read_env_value", lambda key, default="": "")
    assert probe.run().status == "FAIL"


def test_probe_fails_without_paramiko(monkeypatch, honeypot_env) -> None:
    monkeypatch.setattr(sim_common, "paramiko", None)
    assert probe.run().message == "paramiko is not installed"


# Live lab (skipped when the honeypot is not running, as in CI) --------------------------------

def _cowrie_container() -> str:
    try:
        result = subprocess.run(["docker", "ps", "-q", "--filter", "label=com.docker.compose.service=cowrie",
                                 "--filter", "label=com.docker.compose.project=vigil-soc-lab"],
                                capture_output=True, text=True, check=False, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.strip().splitlines()[0] if result.returncode == 0 and result.stdout.strip() else ""


CONNECT = ("import socket,sys\n"
           "try:\n socket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close(); print('open')\n"
           "except OSError as e: print(type(e).__name__)\n")


@pytest.mark.parametrize("host,port", [("1.1.1.1", 443), ("8.8.8.8", 53), ("172.31.0.1", 9200),
                                       ("172.30.1.70", 3000), ("172.17.0.1", 22)])
def test_live_cowrie_cannot_reach_hosts_outside_the_lab_subnet(host: str, port: int) -> None:
    container = _cowrie_container()
    if not container:
        pytest.skip("the lab honeypot is not running")
    result = subprocess.run(["docker", "exec", container, "/cowrie/cowrie-env/bin/python3", "-c", CONNECT,
                             host, str(port)], capture_output=True, text=True, check=False, timeout=30)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() != "open", f"{host}:{port} is reachable from the honeypot"


def test_live_cowrie_reaches_the_lab_nginx_control() -> None:
    container = _cowrie_container()
    if not container:
        pytest.skip("the lab honeypot is not running")
    result = subprocess.run(["docker", "exec", container, "/cowrie/cowrie-env/bin/python3", "-c", CONNECT,
                             NGINX_IP, "80"], capture_output=True, text=True, check=False, timeout=30)
    assert result.stdout.strip() == "open"


# Redaction --------------------------------------------------------------------------------------

def _tracked_files() -> list[Path]:
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return [ROOT / name for name in listed.decode().split("\0") if name and (ROOT / name).is_file()]


def _env_secret_values() -> dict[str, str]:
    env = ROOT / ".env"
    values: dict[str, str] = {}
    for line in env.read_text(encoding="utf-8").splitlines() if env.is_file() else []:
        key, sep, value = line.partition("=")
        value = value.strip().strip("\"'")
        # The honeypot username is generated per lab like a password; a recorded login would leak it too.
        lab_credential = key.strip() == "COWRIE_LAB_USERNAME"
        if sep and (lab_credential or re.search(r"(PASSWORD|TOKEN|SECRET)$", key.strip())) and len(value) >= 8:
            values[key.strip()] = value
    return values


def find_leaks(paths: list[Path], secrets: dict[str, str]) -> list[str]:
    """Name every file that contains one of the secret values (the value itself is never returned)."""
    leaks = []
    for path in paths:
        data = path.read_bytes()
        leaks += [f"{path.name}: {key}" for key, value in secrets.items() if value.encode() in data]
    return leaks


def test_env_scan_covers_the_honeypot_username(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    (tmp_path / ".env").write_text("COWRIE_LAB_USERNAME=svcabcdefghijklm\nLAB_NAME=vigil-soc-lab\n",
                                   encoding="utf-8")
    assert _env_secret_values() == {"COWRIE_LAB_USERNAME": "svcabcdefghijklm"}


def test_no_env_password_appears_in_any_committed_file() -> None:
    secrets = _env_secret_values()
    if not secrets:
        pytest.skip("no local .env with passwords (as in CI)")
    assert not find_leaks(_tracked_files(), secrets)


def _committed_cowrie_events() -> list[tuple[str, dict[str, object]]]:
    events = []
    for path in _tracked_files():
        if path.suffix not in {".json", ".jsonl", ".log", ".txt", ".md", ".py"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for raw in re.findall(r'\{\\?"session\\?":.*?\\?"eventid\\?":\\?"cowrie\.login\.[a-z]+\\?".*?\}', text):
            raw = raw.replace('\\"', '"')
            try:
                events.append((str(path.relative_to(ROOT)), json.loads(raw)))
            except json.JSONDecodeError:
                continue
    return events


def test_committed_cowrie_login_events_carry_no_password() -> None:
    events = _committed_cowrie_events()
    assert events, "expected recorded Cowrie login events in the samples"
    unredacted = [(path, field) for path, event in events for field in ("password", "username")
                  if event.get(field) != REDACTED]
    assert not unredacted, unredacted
    assert all("[REDACTED]/[REDACTED]" in str(event.get("message", "")) for _, event in events)


def test_recorded_events_lose_the_login_fields_their_message_copy_and_any_lab_credential() -> None:
    event = {"session": "abc", "eventid": "cowrie.login.failed", "username": "svcfakeuser",
             "password": "probe-wrong-0", "message": "login attempt [svcfakeuser/probe-wrong-0] failed",
             "input": "echo svcfakeuser Fake.Pass*word1"}
    clean = evidence.redact(event, ["svcfakeuser", "Fake.Pass*word1"])
    assert clean == {"session": "abc", "eventid": "cowrie.login.failed", "username": REDACTED, "password": REDACTED,
                     "message": "login attempt [[REDACTED]/[REDACTED]] failed",
                     "input": "echo [REDACTED] [REDACTED]"}


def test_redaction_scan_finds_a_planted_value_and_ignores_clean_files(tmp_path: Path) -> None:
    planted, clean = tmp_path / "leak.txt", tmp_path / "clean.txt"
    planted.write_text("prefix Fake.Planted.Value9 suffix", encoding="utf-8")
    clean.write_text('{"password":"[REDACTED]"}', encoding="utf-8")
    assert find_leaks([planted, clean], {"COWRIE_LAB_PASSWORD": "Fake.Planted.Value9"}) == [
        "leak.txt: COWRIE_LAB_PASSWORD"]
