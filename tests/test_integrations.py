import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import wazuh.integrations.custom_jira as jira_integration
import wazuh.integrations.custom_slack as slack_integration
import wazuh.integrations.router as integration_router


SAMPLE_ALERT = {
    "timestamp": "2026-11-02T10:00:00Z",
    "rule": {
        "id": "100101",
        "level": 12,
        "description": "SSH login succeeds after failures from the same source address",
        "mitre": {"id": ["T1110", "T1078"]},
    },
    "agent": {"id": "001", "name": "web01", "ip": "172.30.0.20"},
    "data": {
        "srcip": "172.30.0.82",
        "dstuser": "vigiltest",
    },
}


@pytest.fixture(autouse=True)
def isolated_cap_state(monkeypatch, tmp_path):
    # Keep the per-hour cap state out of the shared temp directory between runs.
    monkeypatch.setenv("VIGIL_JIRA_CAP_STATE", str(tmp_path / "cap-state.json"))


def test_slack_payload_formats_block_kit() -> None:
    payload = slack_integration.build_slack_blocks(SAMPLE_ALERT)

    assert "blocks" in payload
    blocks = payload["blocks"]
    assert len(blocks) >= 3

    # Header block
    assert blocks[0]["type"] == "header"
    assert "Rule 100101" in blocks[0]["text"]["text"]

    # Fields block contains agent, rule level, source IP and MITRE tags
    field_text = json.dumps(blocks[1])
    assert "web01" in field_text
    assert "172.30.0.82" in field_text
    assert "T1110" in field_text
    assert "T1078" in field_text

    # Links in context or actions
    footer_text = json.dumps(blocks[-1])
    assert "Dashboard" in footer_text
    assert "Playbook" in footer_text


def test_slack_refuses_real_mode_without_webhook(monkeypatch) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "real")
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

    with pytest.raises(ValueError, match="SLACK_WEBHOOK_URL"):
        slack_integration.send_alert(SAMPLE_ALERT)


def test_slack_mock_mode_succeeds(monkeypatch) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "mock")
    res = slack_integration.send_alert(SAMPLE_ALERT)
    assert res["status"] == "mock_delivered"


def test_jira_deduplication_hash() -> None:
    h1 = jira_integration.compute_dedupe_hash(SAMPLE_ALERT)
    h2 = jira_integration.compute_dedupe_hash(SAMPLE_ALERT)
    assert h1 == h2
    assert h1.startswith("vigil-") and len(h1) == len("vigil-") + 16
    assert " " not in h1 and "172" not in h1  # a hash, not the raw source address
    other = json.loads(json.dumps(SAMPLE_ALERT))
    other["data"]["srcip"] = "172.30.0.83"
    assert jira_integration.compute_dedupe_hash(other) != h1


def test_jira_creates_ticket_when_not_found(monkeypatch) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "mock")
    mock_client = MagicMock()
    mock_client.search_issues.return_value = []
    mock_client.create_issue.return_value = {"key": "SEC-101"}

    res = jira_integration.route_to_jira(SAMPLE_ALERT, client=mock_client)
    assert res["action"] == "created"
    assert res["key"] == "SEC-101"
    mock_client.create_issue.assert_called_once()


def test_jira_comments_on_repeat_ticket(monkeypatch) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "mock")
    mock_client = MagicMock()
    mock_client.search_issues.return_value = [{"key": "SEC-101", "comments": []}]
    mock_client.add_comment.return_value = {"id": "201"}

    res = jira_integration.route_to_jira(SAMPLE_ALERT, client=mock_client)
    assert res["action"] == "commented"
    assert res["key"] == "SEC-101"
    mock_client.add_comment.assert_called_once()
    mock_client.create_issue.assert_not_called()


def test_jira_enforces_hourly_action_cap_from_local_state(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "mock")
    state = tmp_path / "cap.json"
    hour = datetime(2026, 11, 2, 10, 5, tzinfo=timezone.utc)
    mock_client = MagicMock()
    mock_client.search_issues.return_value = [{"key": "SEC-101"}]
    mock_client.add_comment.return_value = {"id": "1"}

    for _ in range(3):
        res = jira_integration.route_to_jira(
            SAMPLE_ALERT, client=mock_client, hourly_cap=3, state_path=state, now=hour)
        assert res["action"] == "commented"
    res = jira_integration.route_to_jira(
        SAMPLE_ALERT, client=mock_client, hourly_cap=3, state_path=state, now=hour)
    assert res["action"] == "rate_capped" and res["cap"] == 3
    assert mock_client.add_comment.call_count == 3

    next_hour = datetime(2026, 11, 2, 11, 0, tzinfo=timezone.utc)
    res = jira_integration.route_to_jira(
        SAMPLE_ALERT, client=mock_client, hourly_cap=3, state_path=state, now=next_hour)
    assert res["action"] == "commented"


def test_jira_does_not_read_fields_jira_never_returns() -> None:
    source = (ROOT / "wazuh" / "integrations" / "custom_jira.py").read_text(encoding="utf-8")
    assert "recent_comment_count" not in source


def test_jira_errors_are_reported_without_raising(monkeypatch, tmp_path) -> None:
    from urllib.error import HTTPError

    monkeypatch.setenv("INTEGRATION_MODE", "mock")
    mock_client = MagicMock()
    mock_client.search_issues.side_effect = HTTPError("https://jira.example/x", 401, "Unauthorized", {}, None)
    res = jira_integration.route_to_jira(SAMPLE_ALERT, client=mock_client, state_path=tmp_path / "c.json")
    assert res["action"] == "error"
    assert "401" in res["error"]
    mock_client.create_issue.assert_not_called()


def test_jira_refuses_real_mode_without_credentials(monkeypatch) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "real")
    monkeypatch.delenv("JIRA_URL", raising=False)

    with pytest.raises(ValueError, match="JIRA_URL"):
        jira_integration.route_to_jira(SAMPLE_ALERT)


def test_router_dispatches_to_slack_and_jira(monkeypatch) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "mock")
    results = integration_router.route_alert(SAMPLE_ALERT)
    assert "slack" in results
    assert "jira" in results
    assert results["slack"]["status"] == "mock_delivered"


def test_router_refuses_real_mode_before_any_delivery(monkeypatch) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "real")
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.example.invalid/fake")
    for name in ("JIRA_URL", "JIRA_USER", "JIRA_API_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    sent = MagicMock()
    monkeypatch.setattr(integration_router, "send_alert", sent)

    with pytest.raises(ValueError) as err:
        integration_router.route_alert(SAMPLE_ALERT)
    for name in ("JIRA_URL", "JIRA_USER", "JIRA_API_TOKEN"):
        assert name in str(err.value)
    sent.assert_not_called()


def test_router_cli_exits_nonzero_naming_missing_variable(monkeypatch, capsys, tmp_path) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "real")
    for name in ("SLACK_WEBHOOK_URL", "JIRA_URL", "JIRA_USER", "JIRA_API_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    alert_file = tmp_path / "a.json"
    alert_file.write_text(json.dumps(SAMPLE_ALERT), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["router", str(alert_file)])
    assert integration_router.main() == 2
    assert "SLACK_WEBHOOK_URL" in capsys.readouterr().err


def test_jira_search_uses_current_jql_endpoint(monkeypatch) -> None:
    # Jira Cloud removed POST /rest/api/3/search (HTTP 410). The replacement is /search/jql.
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b'{"issues": [{"id": "1", "key": "SEC-1"}]}'

    def fake_urlopen(req, timeout):
        captured["url"] = req.full_url
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return FakeResponse()

    monkeypatch.setattr(jira_integration, "urlopen", fake_urlopen)
    client = jira_integration.JiraClient("https://jira.example.invalid", "u", "fake-token", "SEC")
    issues = client.search_issues('labels = "vigil-x"')
    assert captured["url"] == "https://jira.example.invalid/rest/api/3/search/jql"
    assert captured["body"]["jql"] == 'labels = "vigil-x"'
    assert "summary" in captured["body"]["fields"]
    assert issues[0]["key"] == "SEC-1"


@pytest.mark.parametrize("content", ["[]", '{"count": "x", "hour": "h"}', "not json", '{"hour": 5}'])
def test_jira_cap_treats_malformed_state_as_empty(monkeypatch, tmp_path, content) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "mock")
    state = tmp_path / "bad.json"
    state.write_text(content, encoding="utf-8")
    mock_client = MagicMock()
    mock_client.search_issues.return_value = []
    mock_client.create_issue.return_value = {"key": "SEC-9"}
    res = jira_integration.route_to_jira(SAMPLE_ALERT, client=mock_client, state_path=state)
    assert res["action"] == "created"


def test_jira_skips_comment_when_issue_key_missing(monkeypatch) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", "mock")
    mock_client = MagicMock()
    mock_client.search_issues.return_value = [{"id": "1"}]
    res = jira_integration.route_to_jira(SAMPLE_ALERT, client=mock_client)
    assert res["action"] == "error"
    mock_client.add_comment.assert_not_called()


def test_router_treats_padded_real_mode_as_real(monkeypatch) -> None:
    monkeypatch.setenv("INTEGRATION_MODE", " Real ")
    for name in ("SLACK_WEBHOOK_URL", "JIRA_URL", "JIRA_USER", "JIRA_API_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ValueError, match="SLACK_WEBHOOK_URL"):
        integration_router.route_alert(SAMPLE_ALERT)
