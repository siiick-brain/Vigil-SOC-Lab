"""Fetch the newest lab alert for one rule and source address (used by scripts/live-demo.ps1).

Run with --newest-id before a simulation to remember the current newest alert, then with
--not-id and --out afterwards. Comparing alert ids avoids trusting the host clock.
"""
import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from tools.indexer_client import search_alerts

INDEXER_URL = "https://127.0.0.1:9200"


def newest(password: str, rule_id: str, srcip: str) -> dict[str, Any] | None:
    query = {
        "size": 1,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": [{"term": {"rule.id": rule_id}}, {"term": {"data.srcip": srcip}}]}},
    }
    hits = search_alerts(INDEXER_URL, password, query)["hits"]["hits"]
    return hits[0] if hits else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rule", required=True)
    parser.add_argument("--srcip", required=True)
    parser.add_argument("--newest-id", action="store_true", help="print the id of the newest matching alert")
    parser.add_argument("--not-id", default="", help="fail unless the newest alert has a different id")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    password = os.environ.get("INDEXER_PASSWORD", "")
    if not password:
        parser.error("INDEXER_PASSWORD is not set")
    hit = newest(password, args.rule, args.srcip)
    if args.newest_id:
        print(hit["_id"] if hit else "none")
        return 0
    if hit is None or hit["_id"] == args.not_id:
        print("no new alert since the simulation started", file=sys.stderr)
        return 3
    if args.out is None:
        parser.error("--out is required")
    args.out.write_text(json.dumps(hit["_source"]), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
