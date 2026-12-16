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


def test_seven_hunts_have_hypotheses_queries_and_expected_patterns() -> None:
    definitions = json.loads(
        (ROOT / "hunts" / "hypotheses.json").read_text(encoding="utf-8")
    )

    assert len(definitions) == 7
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

    assert len(results) == 7
    assert len(calls) == 7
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


def test_hunt_runner_can_run_one_hunt_and_reads_cowrie_fields_without_the_credentials(tmp_path: Path, monkeypatch) -> None:
    def fake_search(indexer_url, password, query):
        return {"hits": {"total": {"value": 1}, "hits": [{"_source": {
            "timestamp": "2026-12-16T16:00:00Z", "rule": {"id": "100126", "level": 12, "description": "login"},
            "agent": {"name": "wazuh.manager"},
            "data": {"src_ip": "172.30.0.58", "username": "svcfakeuser", "password": "lab-only-fake"}}}]}}

    monkeypatch.setattr(hunt, "search_alerts", fake_search)
    results = hunt.run_hunts("2026-12-16T15:00:00Z", "2026-12-16T17:00:00Z", "fake", tmp_path,
                             only={"honeypot-interaction"})
    assert [r["hunt_id"] for r in results] == ["honeypot-interaction"]
    assert [p.name for p in tmp_path.iterdir()] == ["honeypot-interaction.json"]
    event = results[0]["events"][0]
    assert (event["source_address"], event["user"]) == ("172.30.0.58", "[REDACTED]")
    saved = (tmp_path / "honeypot-interaction.json").read_text(encoding="utf-8")
    assert "lab-only-fake" not in saved and "svcfakeuser" not in saved


def test_hunt_runner_refuses_an_unknown_hunt_id(tmp_path: Path) -> None:
    import pytest

    with pytest.raises(ValueError, match="Unknown hunt id"):
        hunt.run_hunts("2026-12-16T15:00:00Z", "2026-12-16T17:00:00Z", "fake", tmp_path, only={"nope"})
