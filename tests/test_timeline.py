import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import tools.build_timeline as timeline_builder


def test_build_timeline_from_alert_records() -> None:
    alerts = [
        {
            "timestamp": "2026-11-01T17:30:01Z",
            "agent": {"name": "web01"},
            "rule": {"id": "100100", "description": "SSH brute force in progress", "level": 10},
            "data": {"srcip": "172.30.0.80", "dstuser": "vigiltest"},
        },
        {
            "timestamp": "2026-11-01T17:32:03Z",
            "agent": {"name": "web01"},
            "rule": {"id": "100101", "description": "SSH login succeeds after failures", "level": 12},
            "data": {"srcip": "172.30.0.80", "dstuser": "vigiltest"},
        },
        {
            "timestamp": "2026-11-01T17:35:00Z",
            "agent": {"name": "web01"},
            "rule": {"id": "100103", "description": "Sudo used to start a shell", "level": 10},
            "data": {"srcuser": "vigiltest", "command": "/bin/bash"},
        },
    ]

    events = timeline_builder.parse_alerts(alerts)
    assert len(events) == 3
    assert events[0].rule_id == "100100"
    assert events[1].level == 12
    assert events[2].actor == "vigiltest"

    md_text = timeline_builder.render_markdown_timeline(events)
    assert "# Incident investigation timeline" in md_text
    assert "```mermaid" in md_text
    assert "SSH brute force" in md_text


def test_build_timeline_filters_by_time_window() -> None:
    alerts = [
        {
            "timestamp": "2026-11-01T10:00:00Z",
            "agent": {"name": "web01"},
            "rule": {"id": "100100", "description": "Alert 1", "level": 5},
        },
        {
            "timestamp": "2026-11-01T12:00:00Z",
            "agent": {"name": "web01"},
            "rule": {"id": "100101", "description": "Alert 2", "level": 10},
        },
        {
            "timestamp": "2026-11-01T14:00:00Z",
            "agent": {"name": "web01"},
            "rule": {"id": "100102", "description": "Alert 3", "level": 8},
        },
    ]

    events = timeline_builder.parse_alerts(
        alerts,
        start_time="2026-11-01T11:00:00Z",
        end_time="2026-11-01T13:00:00Z",
    )
    assert len(events) == 1
    assert events[0].rule_id == "100101"


def test_build_timeline_cli(tmp_path: Path) -> None:
    input_file = tmp_path / "alerts.json"
    output_file = tmp_path / "timeline.md"

    sample_alerts = [
        {
            "timestamp": "2026-11-01T17:30:00Z",
            "agent": {"name": "web01"},
            "rule": {"id": "100100", "description": "Sample alert", "level": 8},
        }
    ]
    input_file.write_text(json.dumps(sample_alerts), encoding="utf-8")

    rc = timeline_builder.main(
        [
            "--input",
            str(input_file),
            "--output",
            str(output_file),
        ]
    )
    assert rc == 0
    assert output_file.is_file()
    assert "Sample alert" in output_file.read_text(encoding="utf-8")
