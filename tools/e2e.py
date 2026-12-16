"""End-to-end run on the local lab: simulation, indexed alert, Slack message and Jira ticket.

    python -m tools.e2e            # usually through scripts/e2e.ps1

For each scenario the newest matching alert id is read first. The simulation then runs in the
simulator image on the internal lab network while the indexer is polled until a newer alert for the
expected rule appears. That alert goes through wazuh/integrations/router.py in real mode, pointed at
a local mock of the Slack webhook and the Jira REST API. The mock records what arrived. Results go to
docs/e2e-results.md and artifacts/e2e/results.json. Nothing leaves the host.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from tools.indexer_client import DEFAULT_INDEXER_URL, read_indexer_password, search_alerts
from tools.lab_docker import LAB_NETWORK, simulator_args

ROOT = Path(__file__).resolve().parents[1]
SIMULATOR = "vigil-lab/simulator:0.1.0"
SIMULATOR_IP = "172.30.0.58"  # fixed, so network rules see one source; outside every fixed lab address
JIRA_PROJECT = "SEC"


@dataclass(frozen=True)
class Scenario:
    module: str
    args: tuple[str, ...]
    rule: str
    agent: str
    from_simulator: bool = False  # the alert's source address field must be SIMULATOR_IP
    srcip_field: str = "data.srcip"  # decoded field holding the source address (Cowrie JSON: data.src_ip)
    also: tuple[str, ...] = ()  # other rule ids that prove the same chain; the one that fired is reported

    @property
    def rules(self) -> tuple[str, ...]:
        return (self.rule, *self.also)


SCENARIOS = (
    Scenario("ssh_brute_force", ("--attempts", "8"), "100100", "web01", True),
    Scenario("ssh_success_after_failure", (), "100101", "web01", True),
    Scenario("sudo_shell", (), "100103", "web01"),
    Scenario("user_creation", (), "100104", "web01"),
    Scenario("cron_modification", (), "100106", "web01"),
    Scenario("log_truncation", (), "100107", "web01"),
    Scenario("authorized_keys_change", (), "100108", "web01"),
    Scenario("port_scan", ("--fallback-only",), "100110", "wazuh.manager", True),
    # The manager reads the honeypot log itself, so the alert's agent is the manager. 100131 is the same
    # chain when the manager matches the download before the command (see wazuh/rules/vigil_rules.xml).
    Scenario("honeypot_probe", (), "100130", "wazuh.manager", True, "data.src_ip", ("100131",)),
)


@dataclass
class Outcome:
    scenario: str
    rule: str
    started: str | None = None
    simulation_exit: int | None = None
    alert_id: str | None = None
    alert_time: str | None = None
    slack_received: bool = False
    jira_key: str | None = None
    error: str | None = None
    passed: bool = False


@dataclass
class MockRecorder:
    """In-memory Slack webhook and Jira REST API. Records every request it receives."""

    slack: list[dict[str, Any]] = field(default_factory=list)
    issues: list[dict[str, Any]] = field(default_factory=list)
    comments: list[dict[str, Any]] = field(default_factory=list)

    def handle(self, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any] | str]:
        if path == "/slack":
            self.slack.append(body)
            return 200, "ok"
        if path == "/rest/api/3/search/jql":
            jql = str(body.get("jql", ""))
            found = [i for i in self.issues if any(label in jql for label in i["labels"])]
            return 200, {"issues": [{"key": i["key"]} for i in found]}
        if path == "/rest/api/3/issue":
            fields = body.get("fields", {})
            issue = {"key": f"{JIRA_PROJECT}-{len(self.issues) + 1}", "summary": fields.get("summary", ""),
                     "labels": list(fields.get("labels", []))}
            self.issues.append(issue)
            return 201, {"key": issue["key"]}
        if path.startswith("/rest/api/3/issue/") and path.endswith("/comment"):
            self.comments.append({"issue": path.split("/")[5], "body": body})
            return 201, {"id": str(len(self.comments))}
        return 404, {"error": f"unexpected path {path}"}


def start_mock(recorder: MockRecorder) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 (http.server naming)
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            status, reply = recorder.handle(self.path, body)
            data = reply.encode() if isinstance(reply, str) else json.dumps(reply).encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain" if isinstance(reply, str) else "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def newest_alert(search: Callable[[dict[str, Any]], dict[str, Any]], rule: str | tuple[str, ...], agent: str,
                 srcip: str | None = None, since: str | None = None,
                 srcip_field: str = "data.srcip") -> dict[str, Any] | None:
    rule_filter: dict[str, Any] = (
        {"term": {"rule.id": rule}} if isinstance(rule, str) else {"terms": {"rule.id": list(rule)}}
    )
    filters: list[dict[str, Any]] = [rule_filter, {"term": {"agent.name": agent}}]
    if srcip:
        filters.append({"term": {srcip_field: srcip}})
    if since:
        filters.append({"range": {"timestamp": {"gte": since}}})
    query = {"size": 1, "sort": [{"timestamp": {"order": "desc"}}], "query": {"bool": {"filter": filters}}}
    hits: list[dict[str, Any]] = search(query)["hits"]["hits"]
    return hits[0] if hits else None


def wait_for_new_alert(search: Callable[[dict[str, Any]], dict[str, Any]], rule: str | tuple[str, ...], agent: str,
                       before_id: str | None, timeout: float, interval: float = 5.0,
                       sleep: Callable[[float], None] = time.sleep, srcip: str | None = None,
                       since: str | None = None, srcip_field: str = "data.srcip") -> dict[str, Any] | None:
    """Poll until the newest matching alert has an id other than before_id."""
    waited = 0.0
    while True:
        hit = newest_alert(search, rule, agent, srcip, since, srcip_field)
        if hit is not None and hit["_id"] != before_id:
            return hit
        if waited >= timeout:
            return None
        sleep(interval)
        waited += interval


def run_simulation(scenario: Scenario) -> int:
    mounts, env = simulator_args()  # repository without .env; the SSH password passed by name
    command = ["docker", "run", "--rm", "--network", LAB_NETWORK, "--ip", SIMULATOR_IP, *mounts,
               SIMULATOR, f"simulate.{scenario.module}", *scenario.args]
    return subprocess.run(command, capture_output=True, text=True, env=env, check=False).returncode


def route(alert: dict[str, Any], mock_url: str, state_dir: Path) -> dict[str, Any]:
    """Send one alert through the router in real mode against the mock. Credentials are lab-only fakes."""
    env = dict(os.environ, INTEGRATION_MODE="real", SLACK_WEBHOOK_URL=f"{mock_url}/slack", JIRA_URL=mock_url,
               JIRA_USER="e2e@lab.example", JIRA_API_TOKEN="lab-only-fake", JIRA_PROJECT_KEY=JIRA_PROJECT,
               VIGIL_JIRA_CAP_STATE=str(state_dir / "jira-cap.json"), PYTHONPATH=str(ROOT))
    alert_file = state_dir / "alert.json"
    alert_file.write_text(json.dumps(alert), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(ROOT / "wazuh" / "integrations" / "router.py"), str(alert_file)],
                          capture_output=True, text=True, env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"router exited {proc.returncode}: {proc.stderr.strip()[-300:]}")
    result: dict[str, Any] = json.loads(proc.stdout)
    return result


def run_scenario(scenario: Scenario, search: Callable[[dict[str, Any]], dict[str, Any]], recorder: MockRecorder,
                 mock_url: str, state_dir: Path, timeout: float) -> Outcome:
    outcome = Outcome(scenario=scenario.module, rule=scenario.rule)
    srcip = SIMULATOR_IP if scenario.from_simulator else None
    try:
        before = newest_alert(search, scenario.rules, scenario.agent, srcip, srcip_field=scenario.srcip_field)
        # 30 s margin for clock skew between the host and the lab containers.
        outcome.started = (datetime.now(UTC) - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
        outcome.simulation_exit = run_simulation(scenario)
        if outcome.simulation_exit != 0:
            raise RuntimeError("simulation did not pass")
        hit = wait_for_new_alert(search, scenario.rules, scenario.agent, before["_id"] if before else None, timeout,
                                 srcip=srcip, since=outcome.started, srcip_field=scenario.srcip_field)
        if hit is None:
            raise RuntimeError(f"no new rule {' or '.join(scenario.rules)} alert within {int(timeout)} seconds")
        outcome.alert_id, outcome.alert_time = hit["_id"], hit["_source"].get("timestamp")
        outcome.rule = str(hit["_source"].get("rule", {}).get("id", scenario.rule))
        slack_before = len(recorder.slack)
        result = route(hit["_source"], mock_url, state_dir)
        new_messages = recorder.slack[slack_before:]
        text = json.dumps(new_messages[0]) if len(new_messages) == 1 else ""
        outcome.slack_received = outcome.rule in text and scenario.agent in text
        outcome.jira_key = result.get("jira", {}).get("key")
        if not outcome.slack_received:
            raise RuntimeError("the Slack mock did not receive the alert")
        if not outcome.jira_key or not any(i["key"] == outcome.jira_key for i in recorder.issues):
            raise RuntimeError(f"the Jira mock has no ticket for the alert (router said {result.get('jira')})")
        outcome.passed = True
    except Exception as err:  # one failing scenario must not hide the others
        outcome.error = str(err)
    return outcome


def render_report(outcomes: list[Outcome], started: str) -> str:
    passed = sum(o.passed for o in outcomes)
    lines = [
        "# End-to-end results", "",
        f"Generated by `scripts/e2e.ps1` on {started} against the local lab. Each simulation ran in the",
        "simulator image on the internal lab network; the alert was read from the local indexer and sent",
        "through `wazuh/integrations/router.py` in real mode to a local mock of the Slack webhook and the",
        "Jira REST API. The real Slack and Jira are not contacted (see `docs/live-verification.md`).", "",
        f"Result: {passed} of {len(outcomes)} scenarios passed.", "",
        "| Scenario | Rule | Simulation exit | Alert id | Alert time | Slack mock | Jira mock | Result |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for o in outcomes:
        error = str(o.error).replace("|", "/").replace("\n", " ")
        result = "Pass" if o.passed else f"Fail: {error}"
        lines.append(f"| `{o.scenario}` | {o.rule} | {o.simulation_exit} | {o.alert_id or '-'} | {o.alert_time or '-'} "
                     f"| {'received' if o.slack_received else 'not received'} | {o.jira_key or '-'} | {result} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    timeout = float(os.environ.get("VIGIL_E2E_TIMEOUT", "120"))
    password = read_indexer_password(ROOT / ".env")

    def search(query: dict[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = search_alerts(DEFAULT_INDEXER_URL, password, query)
        return result

    started = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    recorder = MockRecorder()
    server, mock_url = start_mock(recorder)
    try:
        with tempfile.TemporaryDirectory() as state:
            outcomes = []
            for scenario in SCENARIOS:
                outcome = run_scenario(scenario, search, recorder, mock_url, Path(state), timeout)
                print(f"{scenario.module}: {'Pass' if outcome.passed else 'Fail: ' + str(outcome.error)}", flush=True)
                outcomes.append(outcome)
    finally:
        server.shutdown()
    (ROOT / "docs" / "e2e-results.md").write_text(render_report(outcomes, started), encoding="utf-8")
    out = ROOT / "artifacts" / "e2e"
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps({"started": started, "outcomes": [asdict(o) for o in outcomes],
                                                  "slack_messages": len(recorder.slack), "jira_issues": recorder.issues,
                                                  "jira_comments": len(recorder.comments)}, indent=1), encoding="utf-8")
    return 0 if all(o.passed for o in outcomes) else 1


if __name__ == "__main__":
    sys.exit(main())
