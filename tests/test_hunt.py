import json
import subprocess
import sys
from pathlib import Path

import tools.hunt as hunt


ROOT = Path(__file__).resolve().parents[1]
REQUIRED_FIELDS = {
    "id",
    "hypothesis",
    "data",
    "query",
    "expected_benign_pattern",
    "attack",
}


def test_six_hunts_have_hypotheses_queries_and_expected_patterns() -> None:
    definitions = json.loads(
        (ROOT / "hunts" / "hypotheses.json").read_text(encoding="utf-8")
    )

    assert len(definitions) == 6
    for definition in definitions:
        assert REQUIRED_FIELDS <= definition.keys()
        assert definition["hypothesis"]
        assert definition["data"]
        assert definition["query"]
        assert definition["expected_benign_pattern"]
        assert definition["attack"]


def test_hunt_script_help_runs_from_repository_root() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "hunt.py"), "--help"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0
    assert "read-only hypothesis-driven hunts" in result.stdout


def test_hunt_runner_saves_sanitized_results_and_uses_window(
    tmp_path: Path,
    monkeypatch,
) -> None:
    calls = []

    def fake_search(indexer_url, password, query):
        calls.append(query)
        return {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_source": {
                            "timestamp": "2026-11-01T20:00:00Z",
                            "rule": {
                                "id": "100100",
                                "level": 10,
                                "description": "Repeated SSH failures.",
                            },
                            "agent": {"name": "web01"},
                            "data": {"srcip": "172.30.0.20", "dstuser": "labuser"},
                            "full_log": "not retained",
                        }
                    }
                ],
            }
        }

    monkeypatch.setattr(hunt, "search_alerts", fake_search)
    results = hunt.run_hunts(
        "2026-11-01T20:00:00Z",
        "2026-11-01T20:05:00Z",
        "fake-indexer-password",
        tmp_path,
    )

    assert len(results) == 6
    assert len(calls) == 6
    assert all(
        query["query"]["bool"]["filter"][0]["range"]["timestamp"] == {
            "gte": "2026-11-01T20:00:00Z",
            "lte": "2026-11-01T20:05:00Z",
        }
        for query in calls
    )
    saved = json.loads((tmp_path / "ssh-auth-failures.json").read_text())
    assert saved["events"][0]["agent"] == "web01"
    assert "full_log" not in saved["events"][0]
