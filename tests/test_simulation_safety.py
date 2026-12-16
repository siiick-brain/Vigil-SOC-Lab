import ipaddress
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import simulate.authorized_keys_change as sim_auth_keys
import simulate.common as sim_common
import simulate.cron_modification as sim_cron
import simulate.honeypot_probe as sim_honeypot
import simulate.log_truncation as sim_log_trunc
import simulate.port_scan as sim_scan
import simulate.ssh_brute_force as sim_brute_force
import simulate.ssh_success_after_failure as sim_ssh_success
import simulate.sudo_shell as sim_sudo
import simulate.user_creation as sim_useradd

EXTERNAL_TARGETS = (
    "8.8.8.8",
    "1.1.1.1",
    "93.184.216.34",
    "192.168.1.1",
    "10.0.0.1",
    "172.16.0.1",
    "127.0.0.1",
    "0.0.0.0",
    "255.255.255.255",
    "google.com",
    "example.com",
)

VALID_LAB_TARGETS = (
    "172.30.0.20",
    "172.30.0.21",
    "172.30.0.30",
)


@pytest.mark.parametrize("target", EXTERNAL_TARGETS)
def test_target_guard_refuses_external_and_non_lab_targets(target: str) -> None:
    with pytest.raises(ValueError, match="outside the lab subnet"):
        sim_common.validate_lab_target(target)


@pytest.mark.parametrize("target", VALID_LAB_TARGETS)
def test_target_guard_accepts_valid_lab_targets(target: str) -> None:
    validated = sim_common.validate_lab_target(target)
    assert validated == target
    assert ipaddress.ip_address(validated) in ipaddress.ip_network("172.30.0.0/24")


def test_target_guard_resolves_lab_hostname() -> None:
    with patch("socket.gethostbyname", return_value="172.30.0.20"):
        assert sim_common.validate_lab_target("web01") == "172.30.0.20"

    with patch("socket.gethostbyname", return_value="93.184.216.34"):
        with pytest.raises(ValueError, match="outside the lab subnet"):
            sim_common.validate_lab_target("external-host.local")


@pytest.mark.parametrize(
    "module",
    [
        sim_brute_force,
        sim_ssh_success,
        sim_sudo,
        sim_useradd,
        sim_cron,
        sim_log_trunc,
        sim_auth_keys,
        sim_scan,
        sim_honeypot,
    ],
)
def test_simulation_modules_refuse_external_targets(module) -> None:
    with pytest.raises(ValueError, match="outside the lab subnet"):
        module.run(target="8.8.8.8")


def test_markers_formatted_correctly(capsys) -> None:
    sim_common.marker_start("test_scenario")
    sim_common.marker_end("test_scenario", "PASS")
    out = capsys.readouterr().out
    assert "START test_scenario\n" in out
    assert "END test_scenario PASS\n" in out


@pytest.mark.parametrize("target", EXTERNAL_TARGETS)
def test_honeypot_probe_refuses_every_non_lab_target_before_connecting(target: str, capsys) -> None:
    with patch.object(sim_honeypot.common, "paramiko") as paramiko:
        with pytest.raises(ValueError, match="outside the lab subnet"):
            sim_honeypot.run(target=target)
    paramiko.SSHClient.assert_not_called()
    assert "START" not in capsys.readouterr().out


@pytest.mark.parametrize("url", [
    "http://8.8.8.8/lab-files/honeypot-probe.txt",
    "http://example.com/lab-files/honeypot-probe.txt",
    "https://172.30.0.71/lab-files/honeypot-probe.txt",
    "http://172.30.0.71:8080/lab-files/honeypot-probe.txt",
    "http://172.30.0.71/lab-files/other.sh",
    "http://172.30.0.20/lab-files/honeypot-probe.txt",
    "http://u@172.30.0.71/lab-files/honeypot-probe.txt",
])
def test_honeypot_probe_refuses_every_download_but_the_lab_file(url: str) -> None:
    with patch.object(sim_honeypot.common, "paramiko") as paramiko:
        with pytest.raises(ValueError, match="Refusing"):
            sim_honeypot.run(download_url=url)
    paramiko.SSHClient.assert_not_called()
