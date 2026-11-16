"""The pcap capture script stays inside the lab network and uses pinned images."""
import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
spec = importlib.util.spec_from_file_location("capture_pcaps", ROOT / "network-lab" / "capture_pcaps.py")
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)  # type: ignore[union-attr]


def test_images_are_pinned_by_digest() -> None:
    for image in (capture.NETSHOOT, capture.COREDNS, capture.NMAP):
        assert re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", image), image


def test_every_address_is_inside_the_lab_subnet() -> None:
    for address in (capture.SERVER_IP, capture.DNS_IP, capture.CLIENT_IP, capture.WEB01_IP, capture.FIREWALL_IP):
        assert capture.validate_lab_target(address) == address


def test_capture_refuses_a_target_outside_the_lab() -> None:
    with pytest.raises(ValueError, match="outside the lab subnet"):
        capture.check_targets(["172.30.0.50", "8.8.8.8"])


def test_dns_server_has_no_upstream_forwarder() -> None:
    assert "forward" not in capture.COREFILE
    assert "vigil.test" in capture.COREFILE


def test_unknown_scenario_is_refused_before_any_container_starts(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(capture, "docker", lambda *a, **k: calls.append(a))
    with pytest.raises(SystemExit, match="unknown scenario"):
        capture.main(["no-such-scenario"])
    assert calls == []


def test_six_teaching_scenarios_plus_one_detection_capture() -> None:
    # One DNS capture holds both the A answer and the NXDOMAIN answer.
    assert capture.TEACHING == [
        "tcp-handshake", "tcp-retransmission", "dns", "tls13-handshake", "ssh-failures", "port-scan",
    ]
    # The detection capture feeds the Zeek rules: an NXDOMAIN burst and an unexpected TLS server name.
    assert list(capture.SCENARIOS) == capture.TEACHING + ["detections"]
    assert capture.UNEXPECTED_SNI.endswith(".example")
