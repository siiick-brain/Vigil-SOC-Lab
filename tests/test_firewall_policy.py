"""The lab firewall matches its ufw policy, and live probes behave as the policy says."""
import os
import random
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.lab_docker import NETSHOOT

ENTRYPOINT = (ROOT / "lab" / "firewall" / "entrypoint.sh").read_text(encoding="utf-8")
UFW_POLICY = ROOT / "network-lab" / "firewall" / "ufw-policy.txt"
FIREWALL = "vigil-soc-lab-firewall-1"
PROBE_IP = "172.30.0.52"


def _policy() -> list[str]:
    return [line.strip() for line in UFW_POLICY.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]


def test_ufw_policy_matches_the_iptables_rules() -> None:
    policy = _policy()
    assert "default deny incoming" in policy and "-P INPUT DROP" in ENTRYPOINT
    assert "default allow outgoing" in policy and "-P OUTPUT ACCEPT" in ENTRYPOINT
    assert "default deny routed" in policy and "-P FORWARD DROP" in ENTRYPOINT
    assert "limit 22/tcp" in policy
    # ufw limit: drop a source that opens 6 or more connections within 30 seconds.
    assert re.search(r"--dport 22 .*--update --seconds 30 --hitcount 6", ENTRYPOINT.replace("\\\n", " "))
    assert "logging on" in policy and 'nflog-prefix "action=DROP"' in ENTRYPOINT


def test_ssh_is_rate_limited_not_only_its_log() -> None:
    lines = [line for line in ENTRYPOINT.replace("\\\n", " ").splitlines() if "--dport 22" in line]
    set_at = next(i for i, line in enumerate(lines) if "--name ssh --set" in line)
    drop_at = next(i for i, line in enumerate(lines) if "--update" in line and "--hitcount 6" in line and line.rstrip().endswith("-j DROP"))
    accept_at = next(i for i, line in enumerate(lines) if line.rstrip().endswith("-j ACCEPT"))
    # Regression: the limit applied only to the log rule and every SSH connection was accepted.
    assert set_at < drop_at < accept_at
    over_limit_log = next(line for line in lines if "--hitcount 6" in line and "NFLOG" in line)
    assert "-m limit" in over_limit_log  # a flood must not write one log line per attempt


def _lab_running() -> bool:
    if not shutil.which("docker"):
        return False
    probe = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", FIREWALL], capture_output=True, text=True, check=False)
    return probe.stdout.strip() == "true"


live = pytest.mark.skipif(not _lab_running(), reason="lab firewall container is not running")


def _nc(port: int) -> str:
    out = subprocess.run(
        ["docker", "run", "--rm", "--network", "vigil-soc-lab", "--ip", PROBE_IP, NETSHOOT,
         "sh", "-c", f"nc -zv -w 3 172.30.0.30 {port} 2>&1; true"],
        capture_output=True, text=True, timeout=60, check=False)
    return out.stdout + out.stderr


@live
def test_live_rules_match_the_policy() -> None:
    rules = subprocess.run(["docker", "exec", FIREWALL, "iptables", "-S"], capture_output=True, text=True, check=False).stdout
    assert "-P INPUT DROP" in rules and "-P FORWARD DROP" in rules
    assert re.search(r"--hitcount 6 .*-j DROP", rules) and 'action=DROP' in rules


@live
def test_allowed_port_reaches_the_host_and_blocked_port_is_dropped() -> None:
    assert "refused" in _nc(22).lower()  # passed the firewall; nothing listens, so the kernel answers RST
    assert "timed out" in _nc(23).lower()  # dropped by the default policy, no answer at all


@live
def test_seventh_rapid_ssh_connection_is_dropped() -> None:
    script = "for i in 1 2 3 4 5 6 7; do nc -zv -w 2 172.30.0.30 22 2>&1; done; true"
    # A fresh source address each run, so recent stamps from an earlier run cannot skew the count.
    source = f"172.30.0.{random.randint(100, 119)}"  # clear of the fixed lab addresses (nginx is .71)
    out = subprocess.run(["docker", "run", "--rm", "--network", "vigil-soc-lab", "--ip", source, NETSHOOT,
                          "sh", "-c", script], capture_output=True, text=True, timeout=120, check=False)
    lines = [line.lower() for line in (out.stdout + out.stderr).splitlines() if "172.30.0.30" in line]
    assert sum("refused" in line for line in lines) == 5
    assert "timed out" in lines[-1]


@live
def test_wazuh_indexes_the_blocked_probe() -> None:
    from tools.fetch_latest_alert import newest

    password = os.environ.get("INDEXER_PASSWORD") or next(
        (line.split("=", 1)[1].strip() for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines()
         if line.startswith("INDEXER_PASSWORD=")), "")
    if not password:
        pytest.skip("INDEXER_PASSWORD is not available")
    before = newest(password, "100109", PROBE_IP)
    _nc(23)
    for _ in range(12):
        time.sleep(10)
        hit = newest(password, "100109", PROBE_IP)
        if hit and (before is None or hit["_id"] != before["_id"]):
            assert hit["_source"]["data"]["srcip"] == PROBE_IP
            return
    pytest.fail("no new firewall drop alert from the probe within 120 seconds")
