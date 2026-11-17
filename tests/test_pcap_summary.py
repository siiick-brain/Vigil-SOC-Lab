"""tools/pcap_summary.py on the six committed lab pcaps."""
import ipaddress
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.pcap_summary import summarize  # noqa: E402

PCAPS = ROOT / "network-lab" / "pcaps"
LAB = ipaddress.ip_network("172.30.0.0/24")
NAMES = ["tcp-handshake", "tcp-retransmission", "dns", "tls13-handshake", "ssh-failures", "port-scan"]


@pytest.mark.parametrize("name", NAMES)
def test_pcaps_are_small_and_lab_only(name: str) -> None:
    path = PCAPS / f"{name}.pcap"
    assert path.stat().st_size < 200_000
    summary = summarize(path)
    assert summary["packets"] > 0
    assert all(ipaddress.ip_address(a) in LAB for a in summary["addresses"])


def test_handshake_and_teardown() -> None:
    s = summarize(PCAPS / "tcp-handshake.pcap")
    assert (s["tcp"]["syn"], s["tcp"]["syn_ack"], s["tcp"]["fin"], s["tcp"]["rst"]) == (1, 1, 2, 0)


def test_retransmissions_are_detected() -> None:
    assert summarize(PCAPS / "tcp-retransmission.pcap")["tcp"]["retransmitted_segments"] >= 2


def test_dns_answer_and_nxdomain() -> None:
    s = summarize(PCAPS / "dns.pcap")
    assert s["dns"]["queries"] == 2
    assert sorted(s["dns"]["rcodes"]) == [0, 3]
    assert "web01.vigil.test" in s["dns"]["names"] and "nonexistent.vigil.test" in s["dns"]["names"]


def test_tls13_handshake() -> None:
    s = summarize(PCAPS / "tls13-handshake.pcap")
    assert s["tls"] == {"client_hello": 1, "server_hello": 1, "tls13": True}


def test_ssh_failure_pattern_opens_one_connection_per_attempt() -> None:
    s = summarize(PCAPS / "ssh-failures.pcap")
    assert s["tcp"]["syn_by_port"].get(22) == 3


def test_port_scan_touches_many_ports() -> None:
    s = summarize(PCAPS / "port-scan.pcap")
    assert len(s["tcp"]["syn_by_port"]) == 8


def test_cut_off_tls_record_is_skipped_not_fatal() -> None:
    from tools.pcap_summary import _tls

    tls = {"client_hello": 0, "server_hello": 0, "tls13": False}
    # Handshake record that declares 200 bytes of Server Hello but carries only 6.
    _tls(bytes([22, 3, 3, 0, 200, 2, 0, 0, 196, 3, 3]), tls)
    assert tls == {"client_hello": 0, "server_hello": 0, "tls13": False}


def test_malformed_server_hello_is_counted_but_not_fatal() -> None:
    from tools.pcap_summary import _tls

    tls = {"client_hello": 0, "server_hello": 0, "tls13": False}
    # The record is complete (6 bytes as declared) but far too short to be a real Server Hello.
    _tls(bytes([22, 3, 3, 0, 6, 2, 0, 0, 2, 3, 3]), tls)
    assert tls == {"client_hello": 0, "server_hello": 1, "tls13": False}


def test_ethernet_padding_is_not_counted_as_tcp_data() -> None:
    import struct as st

    from tools import pcap_summary
    from tools.pcap_summary import summarize as _summarize  # noqa: F401

    # A 54-byte ACK padded to the 60-byte Ethernet minimum must not look like 6 bytes of data.
    eth = b"\x00" * 12 + b"\x08\x00"
    ip = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 172, 30, 0, 51, 172, 30, 0, 50])
    tcp = st.pack(">HHIIBBHHH", 40000, 9000, 1, 1, 0x50, 0x10, 1000, 0, 0)
    frame = eth + ip + tcp + b"\x00" * 6
    header = st.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    record = st.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
    s = pcap_summary.summarize_bytes(header + record + record)
    assert s["tcp"]["retransmitted_segments"] == 0


def test_summary_rejects_a_non_pcap(tmp_path: Path) -> None:
    bad = tmp_path / "x.pcap"
    bad.write_bytes(b"not a pcap file at all")
    with pytest.raises(ValueError, match="pcap"):
        summarize(bad)
