"""tools/fetch_latest_alert.py picks only an alert raised after the simulation started."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import tools.fetch_latest_alert as fetch  # noqa: E402


def _fake_search(hits):
    def search(url, password, query):
        search.query = query
        return {"hits": {"hits": hits}}
    return search


def test_newest_query_filters_rule_and_source(monkeypatch) -> None:
    search = _fake_search([{"_id": "a1", "_source": {"rule": {"id": "100100"}}}])
    monkeypatch.setattr(fetch, "search_alerts", search)
    hit = fetch.newest("pw", "100100", "172.30.0.6")
    assert hit["_id"] == "a1"
    filters = json.dumps(search.query)
    assert '"rule.id": "100100"' in filters and '"data.srcip": "172.30.0.6"' in filters
    assert search.query["sort"] == [{"timestamp": {"order": "desc"}}]


def test_cli_refuses_the_alert_that_existed_before_the_run(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setattr(fetch, "search_alerts", _fake_search([{"_id": "old", "_source": {}}]))
    monkeypatch.setenv("INDEXER_PASSWORD", "pw")
    out = tmp_path / "a.json"
    assert fetch.main(["--rule", "100100", "--srcip", "172.30.0.6", "--not-id", "old", "--out", str(out)]) == 3
    assert not out.exists()


def test_cli_writes_a_new_alert_and_prints_ids(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setattr(fetch, "search_alerts", _fake_search([{"_id": "new", "_source": {"rule": {"id": "100100"}}}]))
    monkeypatch.setenv("INDEXER_PASSWORD", "pw")
    out = tmp_path / "a.json"
    assert fetch.main(["--rule", "100100", "--srcip", "172.30.0.6", "--not-id", "old", "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["rule"]["id"] == "100100"
    assert fetch.main(["--rule", "100100", "--srcip", "172.30.0.6", "--newest-id"]) == 0
    assert capsys.readouterr().out.strip().endswith("new")


def test_cli_without_password_fails(monkeypatch) -> None:
    monkeypatch.delenv("INDEXER_PASSWORD", raising=False)
    with pytest.raises(SystemExit):
        fetch.main(["--rule", "100100", "--srcip", "172.30.0.6", "--newest-id"])
