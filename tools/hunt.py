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
DEFINITIONS_PATH = ROOT / "hunts" / "hypotheses.json"
DEFAULT_OUTPUT = ROOT / "artifacts" / "hunts"


def load_hunts(path: Path = DEFINITIONS_PATH) -> list[dict[str, Any]]:
    definitions = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(definitions, list):
        raise ValueError("Hunt definitions must be a JSON list")
    required = {
        "id",
        "hypothesis",
        "data",
        "query",
        "expected_benign_pattern",
        "attack",
    }
    for definition in definitions:
        if not isinstance(definition, dict) or not required <= definition.keys():
            raise ValueError("A hunt definition is missing a required field")
    return definitions


def _validate_window(start_time: str, end_time: str) -> None:
    try:
        start = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
        end = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("Hunt time bounds must be ISO 8601 timestamps") from None
    if start.tzinfo is None or end.tzinfo is None or start >= end:
        raise ValueError("Hunt time bounds must be ordered and timezone-aware")


REDACTED = "[REDACTED]"


def _sanitize_hit(hit: dict[str, Any]) -> dict[str, Any]:
    source = hit.get("_source") or {}
    rule = source.get("rule") or {}
    agent = source.get("agent") or {}
    data = source.get("data") or {}
    return {
        "timestamp": source.get("timestamp"),
        "rule_id": rule.get("id"),
        "level": rule.get("level"),
        "description": rule.get("description"),
        "agent": agent.get("name"),
        # Cowrie JSON names the source src_ip. Its username and password are never copied: in the lab the
        # username is the generated honeypot account from .env, which no committed file may hold.
        "source_address": data.get("srcip") or data.get("src_ip"),
        "user": REDACTED if "username" in data and "dstuser" not in data else data.get("dstuser"),
    }


def run_hunts(
    start_time: str,
    end_time: str,
    password: str,
    output_dir: Path,
    indexer_url: str = DEFAULT_INDEXER_URL,
    only: set[str] | None = None,
) -> list[dict[str, Any]]:
    _validate_window(start_time, end_time)
    definitions = load_hunts()
    if only:
        unknown = only - {d["id"] for d in definitions}
        if unknown:
            raise ValueError(f"Unknown hunt id: {', '.join(sorted(unknown))}")
        definitions = [d for d in definitions if d["id"] in only]
    output_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []

    for definition in definitions:
        query = {
            "size": 100,
            "sort": [{"timestamp": {"order": "asc"}}],
            "query": {
                "bool": {
                    "filter": [
                        {
                            "range": {
                                "timestamp": {
                                    "gte": start_time,
                                    "lte": end_time,
                                }
                            }
                        },
                        definition["query"],
                    ]
                }
            },
        }
        response = search_alerts(indexer_url, password, query)
        hits = response.get("hits", {})
        total = hits.get("total", 0)
        if isinstance(total, dict):
            total = total.get("value", 0)
        events = [_sanitize_hit(hit) for hit in hits.get("hits", [])]
        finding = (
            "No matching alerts were indexed in this window."
            if int(total) == 0
            else f"{int(total)} matching alert(s) require analyst review."
        )
        report = {
            "hunt_id": definition["id"],
            "hypothesis": definition["hypothesis"],
            "data": definition["data"],
            "expected_benign_pattern": definition["expected_benign_pattern"],
            "attack": definition["attack"],
            "window_start": start_time,
            "window_end": end_time,
            "result_count": int(total),
            "finding": finding,
            "events": events,
        }
        output_path = output_dir / f"{definition['id']}.json"
        output_path.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"{definition['id']}: {int(total)} matching alert(s)")
        results.append(report)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run read-only hypothesis-driven hunts against the local indexer."
    )
    parser.add_argument("--minutes", type=int, default=60)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--hunt", action="append", default=None, metavar="ID",
                        help="run only this hunt id (repeatable); default: every hunt")
    args = parser.parse_args()
    if args.minutes < 1:
        parser.error("--minutes must be at least 1")

    end = datetime.now(UTC)
    start = end - timedelta(minutes=args.minutes)
    start_time = start.isoformat(timespec="seconds").replace("+00:00", "Z")
    end_time = end.isoformat(timespec="seconds").replace("+00:00", "Z")
    password = read_indexer_password(ROOT / ".env")
    run_hunts(start_time, end_time, password, args.output_dir, only=set(args.hunt) if args.hunt else None)


if __name__ == "__main__":
    main()
