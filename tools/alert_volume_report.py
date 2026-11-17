import argparse
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

if __package__:
    from .indexer_client import (
        DEFAULT_INDEXER_URL,
        read_indexer_password,
        search_alerts,
    )
else:  # run as a script from tools/
    from indexer_client import (  # type: ignore[import-not-found,no-redef]
        DEFAULT_INDEXER_URL,
        read_indexer_password,
        search_alerts,
    )


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "artifacts" / "alert-volume.json"


def _validate_window(start_time: str, end_time: str) -> None:
    try:
        start = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
        end = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("Time bounds must be ISO 8601 timestamps") from None
    if start.tzinfo is None or end.tzinfo is None or start >= end:
        raise ValueError("Time bounds must be ordered timezone-aware timestamps")


def query_alerts(
    base_url: str,
    password: str,
    start_time: str,
    end_time: str,
) -> dict[str, Any]:
    _validate_window(start_time, end_time)
    query = {
        "size": 0,
        "query": {
            "range": {
                "timestamp": {
                    "gte": start_time,
                    "lte": end_time,
                }
            }
        },
        "aggs": {
            "by_rule": {
                "terms": {
                    "field": "rule.id",
                    "size": 1000,
                }
            }
        },
    }
    result = search_alerts(base_url, password, query)

    total = result.get("hits", {}).get("total", 0)
    if isinstance(total, dict):
        total = total.get("value", 0)
    buckets = result.get("aggregations", {}).get("by_rule", {}).get("buckets", [])
    counts = {
        str(bucket["key"]): int(bucket["doc_count"])
        for bucket in buckets
    }
    return {
        "window_start": start_time,
        "window_end": end_time,
        "total_alerts": int(total),
        "by_rule": counts,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Count Wazuh alerts by rule for a fixed lookback window."
    )
    parser.add_argument("--minutes", type=int, default=60)
    parser.add_argument("--start", type=str, default=None)
    parser.add_argument("--end", type=str, default=None)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    if args.start and args.end:
        start_time = args.start
        end_time = args.end
    else:
        if args.minutes < 1:
            parser.error("--minutes must be at least 1")
        end = datetime.now(UTC)
        start = end - timedelta(minutes=args.minutes)
        start_time = start.isoformat(timespec="seconds").replace("+00:00", "Z")
        end_time = end.isoformat(timespec="seconds").replace("+00:00", "Z")
    password = read_indexer_password(ROOT / ".env")
    report = query_alerts(
        DEFAULT_INDEXER_URL,
        password,
        start_time,
        end_time,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Window: {start_time} to {end_time}")
    print(f"Total alerts: {report['total_alerts']}")
    for rule_id, count in sorted(report["by_rule"].items()):
        print(f"Rule {rule_id}: {count}")
    print(f"Saved report to {args.output}")


if __name__ == "__main__":
    main()
