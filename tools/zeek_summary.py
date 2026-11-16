"""Cross-check Zeek connection counts against tshark conversation counts.

    python tools/zeek_summary.py [artifacts/zeek]

Reads artifacts/zeek/<pcap>/conn.log (Zeek JSON) and artifacts/zeek/tshark-conversations.json,
both written by network-lab/run_zeek.py. Exits 1 when any pcap disagrees.
"""
import json
import sys
from pathlib import Path
from typing import Any


def read_log(path: Path) -> list[dict[str, Any]]:
    """Zeek JSON logs hold one object per line."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def conn_counts(conn_log: Path) -> dict[str, int]:
    records = read_log(conn_log) if conn_log.is_file() else []
    return {proto: sum(r.get("proto") == proto for r in records) for proto in ("tcp", "udp")}


def compare(zeek_dir: Path) -> dict[str, dict[str, Any]]:
    tshark = json.loads((zeek_dir / "tshark-conversations.json").read_text(encoding="utf-8"))
    result = {}
    for name, expected in sorted(tshark.items()):
        log = zeek_dir / name / "conn.log"
        zeek = conn_counts(log)
        # A missing log is a failed Zeek run, not a pcap with zero connections.
        result[name] = {"zeek": zeek, "tshark": expected, "match": log.is_file() and zeek == expected}
    return result


def main(argv: list[str]) -> int:
    zeek_dir = Path(argv[0]) if argv else Path(__file__).resolve().parents[1] / "artifacts" / "zeek"
    result = compare(zeek_dir)
    for name, row in result.items():
        print(f"{name:20} zeek {row['zeek']}  tshark {row['tshark']}  {'match' if row['match'] else 'MISMATCH'}")
    return 0 if all(r["match"] for r in result.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
