"""tools/e2e.py without the lab. The mock receives what the real router sends, polling finds only a
newer alert and a scenario fails with a reason at each step that can go wrong."""
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from tools import e2e

ALERT = {"rule": {"id": "100100", "level": 10, "description": "Repeated SSH authentication failures"},
         "agent": {"name": "web01"}, "data": {"srcip": "172.30.0.58"}, "timestamp": "2026-11-17T10:00:00.000+0000"}
SCENARIO = e2e.Scenario("ssh_brute_force", ("--attempts", "8"), "100100", "web01")


@pytest.fixture
def mock() -> Any:
    recorder = e2e.MockRecorder()
    server, url = e2e.start_mock(recorder)
    yield recorder, url
    server.shutdown()


def test_real_router_reaches_the_slack_and_jira_mocks(mock: Any, tmp_path: Path) -> None:
    recorder, url = mock
    result = e2e.route(ALERT, url, tmp_path)
    assert result["slack"]["status"] == "delivered"
    assert result["jira"]["action"] == "created" and result["jira"]["key"] == "SEC-1"
    assert len(recorder.slack) == 1 and "100100" in json.dumps(recorder.slack[0])
    assert recorder.issues[0]["key"] == "SEC-1" and "vigil-soc-lab" in recorder.issues[0]["labels"]


def test_a_repeat_alert_comments_on_the_existing_ticket(mock: Any, tmp_path: Path) -> None:
    recorder, url = mock
    e2e.route(ALERT, url, tmp_path)
    second = e2e.route(ALERT, url, tmp_path)
    assert len(recorder.issues) == 1 and len(recorder.comments) == 1
    assert second["jira"]["action"] != "created"


def test_mock_rejects_unknown_paths() -> None:
    assert e2e.MockRecorder().handle("/rest/api/2/issue", {})[0] == 404


def _search_returning(*ids: str | None) -> Any:
    responses = iter(ids)

    def search(query: dict[str, Any]) -> dict[str, Any]:
        hit = next(responses)
        return {"hits": {"hits": [] if hit is None else [{"_id": hit, "_source": ALERT}]}}
    return search


def test_polling_returns_only_an_alert_newer_than_the_one_seen_before() -> None:
    naps: list[float] = []
    hit = e2e.wait_for_new_alert(_search_returning("old", "old", "new"), "100100", "web01", "old",
                                 timeout=60, sleep=naps.append)
    assert hit is not None and hit["_id"] == "new" and naps == [5.0, 5.0]


def test_polling_gives_up_after_the_timeout() -> None:
    naps: list[float] = []
    search = _search_returning(*(["old"] * 10))
    assert e2e.wait_for_new_alert(search, "100100", "web01", "old", timeout=10, sleep=naps.append) is None
    assert sum(naps) == 10


def test_query_filters_on_rule_and_agent() -> None:
    seen: list[dict[str, Any]] = []
    e2e.newest_alert(lambda q: seen.append(q) or {"hits": {"hits": []}}, "100104", "web01")
    assert {"term": {"rule.id": "100104"}} in seen[0]["query"]["bool"]["filter"]
    assert {"term": {"agent.name": "web01"}} in seen[0]["query"]["bool"]["filter"]


def test_simulation_runs_on_the_lab_network_from_the_fixed_address() -> None:
    with patch.object(e2e.subprocess, "run") as run:
        run.return_value.returncode = 0
        assert e2e.run_simulation(SCENARIO) == 0
    command = run.call_args.args[0]
    assert command[:7] == ["docker", "run", "--rm", "--network", "vigil-soc-lab", "--ip", e2e.SIMULATOR_IP]
    assert command[-3:] == ["simulate.ssh_brute_force", "--attempts", "8"]


def test_scenario_passes_only_when_alert_slack_and_jira_all_arrive(mock: Any, tmp_path: Path) -> None:
    recorder, url = mock
    with patch.object(e2e, "run_simulation", return_value=0):
        outcome = e2e.run_scenario(SCENARIO, _search_returning("old", "new"), recorder, url, tmp_path, timeout=10)
    assert outcome.passed and outcome.alert_id == "new" and outcome.slack_received and outcome.jira_key == "SEC-1"


@pytest.mark.parametrize(("sim_exit", "searches", "reason"), [
    (1, ["old"], "simulation did not pass"),
    (0, ["old", "old", "old"], "no new rule 100100 alert within 5 seconds"),
])
def test_scenario_failure_says_why(mock: Any, tmp_path: Path, sim_exit: int, searches: list[str], reason: str) -> None:
    recorder, url = mock
    with patch.object(e2e, "run_simulation", return_value=sim_exit), patch.object(e2e.time, "sleep"):
        outcome = e2e.run_scenario(SCENARIO, _search_returning(*searches), recorder, url, tmp_path, timeout=5)
    assert not outcome.passed and outcome.error == reason


def test_report_lists_every_scenario_and_the_failure_reason() -> None:
    good = e2e.Outcome("sudo_shell", "100103", simulation_exit=0, alert_id="a1", alert_time="t1",
                       slack_received=True, jira_key="SEC-1", passed=True)
    bad = e2e.Outcome("port_scan", "100110", 0, error="no new rule 100110 alert within 120 seconds")
    report = e2e.render_report([good, bad], "2026-11-17T10:00:00Z")
    assert "Result: 1 of 2 scenarios passed." in report
    assert "| `sudo_shell` | 100103 | 0 | a1 | t1 | received | SEC-1 | Pass |" in report
    assert "Fail: no new rule 100110 alert within 120 seconds" in report


def test_network_rules_must_come_from_the_simulator_after_the_start() -> None:
    seen: list[dict[str, Any]] = []
    e2e.newest_alert(lambda q: seen.append(q) or {"hits": {"hits": []}}, "100110", "wazuh.manager",
                     srcip=e2e.SIMULATOR_IP, since="2026-11-17T00:00:00.000+0000")
    filters = seen[0]["query"]["bool"]["filter"]
    assert {"term": {"data.srcip": e2e.SIMULATOR_IP}} in filters
    assert {"range": {"timestamp": {"gte": "2026-11-17T00:00:00.000+0000"}}} in filters
    assert {s.rule for s in e2e.SCENARIOS if s.from_simulator} == {"100100", "100101", "100110", "100130"}


def test_honeypot_alerts_are_matched_on_the_cowrie_source_field() -> None:
    # Cowrie JSON decodes the client address as data.src_ip, not data.srcip.
    scenario = next(s for s in e2e.SCENARIOS if s.module == "honeypot_probe")
    assert (scenario.rule, scenario.agent, scenario.srcip_field) == ("100130", "wazuh.manager", "data.src_ip")
    seen: list[dict[str, Any]] = []
    e2e.newest_alert(lambda q: seen.append(q) or {"hits": {"hits": []}}, scenario.rule, scenario.agent,
                     srcip=e2e.SIMULATOR_IP, srcip_field=scenario.srcip_field)
    filters = seen[0]["query"]["bool"]["filter"]
    assert {"term": {"data.src_ip": e2e.SIMULATOR_IP}} in filters
    assert not any("data.srcip" in f.get("term", {}) for f in filters)


def test_honeypot_scenario_accepts_either_correlated_rule_and_reports_the_one_that_fired(
    mock: Any, tmp_path: Path
) -> None:
    # 100131 is the same chain as 100130 when the manager matches the download before the command.
    scenario = next(s for s in e2e.SCENARIOS if s.module == "honeypot_probe")
    assert scenario.rules == ("100130", "100131")
    seen: list[dict[str, Any]] = []
    e2e.newest_alert(lambda q: seen.append(q) or {"hits": {"hits": []}}, scenario.rules, scenario.agent)
    assert {"terms": {"rule.id": ["100130", "100131"]}} in seen[0]["query"]["bool"]["filter"]

    recorder, url = mock
    mirror = {**ALERT, "rule": {**ALERT["rule"], "id": "100131"}, "agent": {"name": "wazuh.manager"}}
    responses = iter(["old", "new"])

    def search(query: dict[str, Any]) -> dict[str, Any]:
        return {"hits": {"hits": [{"_id": next(responses), "_source": mirror}]}}

    with patch.object(e2e, "run_simulation", return_value=0):
        outcome = e2e.run_scenario(scenario, search, recorder, url, tmp_path, timeout=10)
    assert outcome.passed and outcome.rule == "100131"


def test_scenario_queries_use_the_source_and_start_time(mock: Any, tmp_path: Path) -> None:
    recorder, url = mock
    queries: list[dict[str, Any]] = []
    search = _search_returning("old", "new")

    def recording(query: dict[str, Any]) -> dict[str, Any]:
        queries.append(query)
        return search(query)

    with patch.object(e2e, "run_simulation", return_value=0):
        outcome = e2e.run_scenario(e2e.SCENARIOS[0], recording, recorder, url, tmp_path, timeout=10)
    assert outcome.passed and outcome.started
    after = queries[1]["query"]["bool"]["filter"]
    assert {"term": {"data.srcip": e2e.SIMULATOR_IP}} in after
    assert {"range": {"timestamp": {"gte": outcome.started}}} in after


class _BrokenRecorder(e2e.MockRecorder):
    """A mock that drops or duplicates Slack messages, or forgets Jira issues."""

    def __init__(self, slack_copies: int, keep_issues: bool) -> None:
        super().__init__()
        self.slack_copies, self.keep_issues = slack_copies, keep_issues

    def handle(self, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any] | str]:
        status, reply = super().handle(path, body)
        if path == "/slack":
            self.slack.pop()
            self.slack.extend([body] * self.slack_copies)
        if path == "/rest/api/3/issue" and not self.keep_issues:
            self.issues.clear()
        return status, reply


@pytest.mark.parametrize(("copies", "keep", "reason"), [
    (0, True, "the Slack mock did not receive the alert"),
    (2, True, "the Slack mock did not receive the alert"),
    (1, False, "the Jira mock has no ticket for the alert"),
])
def test_scenario_fails_when_slack_or_jira_did_not_get_exactly_the_alert(tmp_path: Path, copies: int, keep: bool,
                                                                          reason: str) -> None:
    recorder = _BrokenRecorder(copies, keep)
    server, url = e2e.start_mock(recorder)
    try:
        with patch.object(e2e, "run_simulation", return_value=0):
            outcome = e2e.run_scenario(SCENARIO, _search_returning("old", "new"), recorder, url, tmp_path, timeout=10)
    finally:
        server.shutdown()
    assert not outcome.passed and outcome.error is not None and outcome.error.startswith(reason)


def test_report_keeps_the_table_intact_when_an_error_has_a_pipe_or_newline() -> None:
    bad = e2e.Outcome("port_scan", "100110", error="router exited 2: a | b\nc")
    row = next(line for line in e2e.render_report([bad], "t").splitlines() if line.startswith("| `port_scan`"))
    assert row.count("|") == 9 and "\n" not in row
