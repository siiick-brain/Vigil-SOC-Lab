import argparse
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


@dataclass
class TimelineEvent:
    timestamp: str
    agent: str
    rule_id: str
    description: str
    level: int
    source_ip: str = ""
    actor: str = ""
    command: str = ""


def parse_alerts(
    alerts: list[dict[str, Any]],
    start_time: str | None = None,
    end_time: str | None = None,
) -> list[TimelineEvent]:
    start_dt = datetime.fromisoformat(start_time.replace("Z", "+00:00")) if start_time else None
    end_dt = datetime.fromisoformat(end_time.replace("Z", "+00:00")) if end_time else None

    events: list[TimelineEvent] = []
    for alert in alerts:
        ts_str = alert.get("timestamp", "")
        if not ts_str:
            continue
        try:
            ev_dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except ValueError:
            continue

        if start_dt and ev_dt < start_dt:
            continue
        if end_dt and ev_dt > end_dt:
            continue

        agent_info = alert.get("agent", {})
        agent_name = agent_info.get("name", "unknown") if isinstance(agent_info, dict) else str(agent_info)

        rule_info = alert.get("rule", {})
        rule_id = str(rule_info.get("id", "")) if isinstance(rule_info, dict) else ""
        desc = str(rule_info.get("description", "")) if isinstance(rule_info, dict) else ""
        level = int(rule_info.get("level", 0)) if isinstance(rule_info, dict) else 0

        data = alert.get("data", {})
        srcip = data.get("srcip", "")
        actor = data.get("dstuser", "") or data.get("srcuser", "") or data.get("user", "")
        cmd_text = data.get("command", "")

        events.append(
            TimelineEvent(
                timestamp=ts_str,
                agent=agent_name,
                rule_id=rule_id,
                description=desc,
                level=level,
                source_ip=srcip,
                actor=actor,
                command=cmd_text
            )
        )

    events.sort(key=lambda e: e.timestamp)
    return events


def render_markdown_timeline(events: list[TimelineEvent]) -> str:
    lines = [
        "# Incident investigation timeline",
        "",
        "## Chronological alert sequence",
        "",
        "| Timestamp | Agent | Rule ID | Level | Source IP | Actor | Description |",
        "|---|---|---|---|---|---|---|",
    ]

    for ev in events:
        lines.append(
            f"| {ev.timestamp} | {ev.agent} | {ev.rule_id} | {ev.level} | "
            f"{ev.source_ip or '-'} | {ev.actor or '-'} | {ev.description} |"
        )

    lines.extend(
        [
            "",
            "## Incident event sequence diagram",
            "",
            "```mermaid",
            "flowchart TD",
        ]
    )

    if not events:
        lines.append("    empty[\"No events in the selected window\"]")
    else:
        for idx, ev in enumerate(events):
            label = f"{ev.timestamp} [{ev.agent}] Rule {ev.rule_id}: {ev.description}"
            # Sanitize double quotes for Mermaid node label
            safe_label = label.replace('"', "'")
            node_id = f"step_{idx}"
            lines.append(f'    {node_id}["{safe_label}"]')
            if idx > 0:
                lines.append(f"    step_{idx - 1} --> step_{idx}")

    lines.extend(["```", ""])
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Construct an investigation timeline from Wazuh alerts."
    )
    parser.add_argument("--input", type=Path, required=True, help="Alerts JSON file")
    parser.add_argument("--output", type=Path, required=True, help="Output Markdown timeline")
    parser.add_argument("--start", type=str, help="Start timestamp ISO-8601")
    parser.add_argument("--end", type=str, help="End timestamp ISO-8601")

    args = parser.parse_args(argv)

    raw_data = json.loads(args.input.read_text(encoding="utf-8"))
    if isinstance(raw_data, dict):
        alerts = raw_data.get("hits", {}).get("hits", [])
        if alerts and "_source" in alerts[0]:
            alerts = [h["_source"] for h in alerts]
        elif not alerts and "events" in raw_data:
            alerts = raw_data["events"]
    elif isinstance(raw_data, list):
        alerts = raw_data
    else:
        alerts = []

    events = parse_alerts(alerts, start_time=args.start, end_time=args.end)
    report_md = render_markdown_timeline(events)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report_md, encoding="utf-8")
    print(f"Generated timeline with {len(events)} events to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
