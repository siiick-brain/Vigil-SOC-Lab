"""Zeek logs of the committed pcaps agree with tshark, and carry the detection evidence."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.zeek_summary import compare, conn_counts, read_log  # noqa: E402

ZEEK = ROOT / "artifacts" / "zeek"
PCAPS = sorted(p.stem for p in (ROOT / "network-lab" / "pcaps").glob("*.pcap"))


def test_every_pcap_has_zeek_output() -> None:
    assert len(PCAPS) == 7
    for name in PCAPS:
        assert (ZEEK / name / "conn.log").is_file(), name


@pytest.mark.parametrize("name", PCAPS)
def test_zeek_connection_counts_match_tshark(name: str) -> None:
    tshark = json.loads((ZEEK / "tshark-conversations.json").read_text(encoding="utf-8"))[name]
    assert conn_counts(ZEEK / name / "conn.log") == tshark


def test_compare_reports_every_pcap_as_matching() -> None:
    result = compare(ZEEK)
    assert set(result) == set(PCAPS) and all(r["match"] for r in result.values())


def test_compare_flags_a_mismatch(tmp_path: Path) -> None:
    (tmp_path / "x").mkdir()
    (tmp_path / "x" / "conn.log").write_text('{"proto":"tcp"}\n', encoding="utf-8")
    (tmp_path / "tshark-conversations.json").write_text('{"x": {"tcp": 2, "udp": 0}}', encoding="utf-8")
    assert compare(tmp_path)["x"]["match"] is False


def test_detection_capture_has_nxdomain_burst_and_unexpected_server_name() -> None:
    dns = read_log(ZEEK / "detections" / "dns.log")
    assert sum(r.get("rcode_name") == "NXDOMAIN" for r in dns) == 12
    ssl = read_log(ZEEK / "detections" / "ssl.log")
    assert [r.get("server_name") for r in ssl] == ["updates.unexpected.example"]


def test_read_log_ignores_blank_lines(tmp_path: Path) -> None:
    log = tmp_path / "a.log"
    log.write_text('{"a":1}\n\n{"a":2}\n', encoding="utf-8")
    assert read_log(log) == [{"a": 1}, {"a": 2}]


def test_missing_conn_log_is_a_mismatch(tmp_path: Path) -> None:
    (tmp_path / "tshark-conversations.json").write_text('{"gone": {"tcp": 0, "udp": 0}}', encoding="utf-8")
    assert compare(tmp_path)["gone"]["match"] is False


def test_port_scan_count_matches_the_syn_packets_in_the_pcap() -> None:
    # Ground truth independent of both tools' conversation logic: one connection per SYN.
    from tools.pcap_summary import summarize

    syns = summarize(ROOT / "network-lab" / "pcaps" / "port-scan.pcap")["tcp"]["syn"]
    assert conn_counts(ZEEK / "port-scan" / "conn.log")["tcp"] == syns == 15
