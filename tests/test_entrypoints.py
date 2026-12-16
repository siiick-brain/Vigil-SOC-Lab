"""Command-line entry points: simulations report PASS only on real success, refuse outside targets,
and the committed Navigator layer matches what the generator produces from the rules today."""
import importlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from simulate import common, run_all

ROOT = Path(__file__).resolve().parents[1]
SSH_SCENARIOS = ["sudo_shell", "user_creation", "cron_modification", "log_truncation", "authorized_keys_change"]


@pytest.mark.parametrize("name", SSH_SCENARIOS)
@pytest.mark.parametrize(("ssh_ok", "exit_code", "status"), [(True, 0, "PASS"), (False, 1, "FAIL")])
def test_ssh_scenario_main_passes_only_when_the_command_succeeded(
    name: str, ssh_ok: bool, exit_code: int, status: str, capsys: pytest.CaptureFixture[str]
) -> None:
    module = importlib.import_module(f"simulate.{name}")
    with (
        patch.object(sys, "argv", [name, "--target", common.DEFAULT_WEB01_IP]),
        patch.object(common, "lab_password", return_value="lab-only-fake"),
        patch.object(common, "run_ssh_command", return_value=(ssh_ok, "exit status 0" if ssh_ok else "exit status 1")),
    ):
        assert module.main() == exit_code
    assert f"END {module.SCENARIO} {status}" in capsys.readouterr().out


@pytest.mark.parametrize("name", SSH_SCENARIOS)
def test_ssh_scenario_main_refuses_a_target_outside_the_lab(name: str) -> None:
    module = importlib.import_module(f"simulate.{name}")
    with (
        patch.object(sys, "argv", [name, "--target", "192.0.2.10"]),
        patch.object(common, "run_ssh_command") as ssh,
        pytest.raises(ValueError, match="outside the lab subnet"),
    ):
        module.main()
    ssh.assert_not_called()


def test_run_ssh_command_fails_closed_without_paramiko_or_password() -> None:
    with patch.object(common, "paramiko", None):
        assert common.run_ssh_command("172.30.0.20", 22, "labuser", "x", "id") == (False, "paramiko is not installed")
    if common.paramiko is not None:
        assert common.run_ssh_command("172.30.0.20", 22, "labuser", "", "id") == (
            False, "endpoint password is not set in .env")


def test_run_live_fails_when_any_scenario_fails_or_raises() -> None:
    names = ["ssh_brute_force", "ssh_success_after_failure", "sudo_shell", "user_creation",
             "cron_modification", "log_truncation", "authorized_keys_change", "port_scan", "honeypot_probe"]
    modules = [importlib.import_module(f"simulate.{n}") for n in names]
    passing = SimpleNamespace(status="PASS")

    for module in modules:
        patch.object(module, "run", return_value=passing).start()
    try:
        assert run_all.run_live() == 0
        patch.object(modules[2], "run", return_value=SimpleNamespace(status="FAIL")).start()
        assert run_all.run_live() == 1
        patch.object(modules[2], "run", return_value=passing).start()
        patch.object(modules[3], "run", side_effect=RuntimeError("ssh down")).start()
        assert run_all.run_live() == 1
    finally:
        patch.stopall()


def test_run_all_main_dispatches_on_live_flag() -> None:
    with patch.object(run_all, "run_live", return_value=0) as live, patch.object(run_all, "run_replay", return_value=0) as replay:
        assert run_all.main(["--live"]) == 0
        assert run_all.main([]) == 0
    live.assert_called_once()
    replay.assert_called_once()


def test_committed_navigator_layer_matches_the_rules(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from tools import make_navigator_layer

    out = tmp_path / "layer.json"
    with patch.object(sys, "argv", ["make_navigator_layer", "--output", str(out)]):
        make_navigator_layer.main()
    committed = json.loads((ROOT / "artifacts" / "vigil-attack-layer.json").read_text(encoding="utf-8"))
    assert json.loads(out.read_text(encoding="utf-8")) == committed
    assert "Wrote Navigator layer" in capsys.readouterr().out


def test_eml_analyzer_main_needs_a_path_and_reads_a_directory(capsys: pytest.CaptureFixture[str]) -> None:
    from tools import eml_analyzer

    with patch.object(sys, "argv", ["eml_analyzer"]):
        assert eml_analyzer.main() == 1
    assert "Usage" in capsys.readouterr().err
    with patch.object(sys, "argv", ["eml_analyzer", str(ROOT / "phishing-sim" / "emails")]):
        assert eml_analyzer.main() == 0
    reports = json.loads(capsys.readouterr().out)
    assert len(reports) == len(list((ROOT / "phishing-sim" / "emails").glob("*.eml"))) >= 3


def test_hunt_main_rejects_an_empty_window_and_queries_the_requested_minutes(tmp_path: Path) -> None:
    from tools import hunt

    with patch.object(sys, "argv", ["hunt", "--minutes", "0"]), pytest.raises(SystemExit):
        hunt.main()
    with (
        patch.object(sys, "argv", ["hunt", "--minutes", "30", "--output-dir", str(tmp_path)]),
        patch.object(hunt, "read_indexer_password", return_value="lab-only-fake"),
        patch.object(hunt, "run_hunts", return_value=[]) as run_hunts,
    ):
        hunt.main()
    start, end, password, out = run_hunts.call_args.args
    from datetime import datetime

    span = datetime.fromisoformat(end.replace("Z", "+00:00")) - datetime.fromisoformat(start.replace("Z", "+00:00"))
    assert span.total_seconds() == 30 * 60 and out == tmp_path and password == "lab-only-fake"


ALERT = {"rule": {"id": "100100", "level": 10, "description": "Repeated SSH failures"},
         "agent": {"name": "web01"}, "data": {"srcip": "172.30.0.6"}}
FAKE_WEBHOOK = "https://webhook.invalid/lab-only-fake"


def test_slack_real_mode_requires_a_webhook(monkeypatch: pytest.MonkeyPatch) -> None:
    from wazuh.integrations import custom_slack

    monkeypatch.setenv("INTEGRATION_MODE", "real")
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    with pytest.raises(ValueError, match="SLACK_WEBHOOK_URL is required"):
        custom_slack.send_alert(ALERT)


def test_slack_real_mode_delivers_and_hides_the_webhook_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    from urllib.error import URLError

    from wazuh.integrations import custom_slack

    monkeypatch.setenv("INTEGRATION_MODE", "real")
    monkeypatch.setenv("SLACK_WEBHOOK_URL", FAKE_WEBHOOK)
    response = SimpleNamespace(read=lambda: b"ok", __enter__=None)
    context = patch.object(custom_slack, "urlopen")
    with context as urlopen:
        urlopen.return_value.__enter__.return_value = response
        assert custom_slack.send_alert(ALERT) == {"status": "delivered", "response": "ok"}
        request = urlopen.call_args.args[0]
        assert request.full_url == FAKE_WEBHOOK and request.get_method() == "POST"
        urlopen.side_effect = URLError(f"cannot reach {FAKE_WEBHOOK}")  # a reason that quotes the URL
        with pytest.raises(RuntimeError, match="Slack delivery failed") as err:
            custom_slack.send_alert(ALERT)
    assert FAKE_WEBHOOK not in str(err.value)


def test_slack_main_reads_an_alert_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    from wazuh.integrations import custom_slack

    monkeypatch.setenv("INTEGRATION_MODE", "mock")
    alert_file = tmp_path / "alert.json"
    alert_file.write_text(json.dumps(ALERT), encoding="utf-8")
    with patch.object(sys, "argv", ["custom_slack", str(alert_file)]):
        assert custom_slack.main() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "mock_delivered"


@pytest.mark.parametrize(("configured", "expected"), [("", "Task"), ("Incident", "Incident")])
def test_jira_issue_type_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch, configured: str,
                                                    expected: str) -> None:
    from wazuh.integrations import custom_jira

    monkeypatch.setenv("JIRA_ISSUE_TYPE", configured)
    client = custom_jira.JiraClient("https://jira.invalid", "lab@lab.example", "lab-only-fake", "SEC")
    with patch.object(custom_jira, "urlopen") as urlopen:
        urlopen.return_value.__enter__.return_value.read.return_value = b'{"key": "SEC-1"}'
        client.create_issue("summary", "description", ["vigil-soc-lab"])
    sent = json.loads(urlopen.call_args.args[0].data)
    assert sent["fields"]["issuetype"] == {"name": expected}
