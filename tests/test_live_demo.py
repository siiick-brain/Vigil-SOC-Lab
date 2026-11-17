"""scripts/live-demo.ps1 writes Verified only after a routed alert really succeeded."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "live-demo.ps1"
pytestmark = pytest.mark.skipif(not shutil.which("powershell.exe"), reason="needs Windows PowerShell")
FAKE_TOKEN = "fake-jira-token-not-real-123"
FAKE_HOOK = "https://hooks.slack.com/services/TFAKE/BFAKE/notarealwebhook"
CREDS = (
    f"SLACK_WEBHOOK_URL={FAKE_HOOK}\n"
    "JIRA_URL=https://example.atlassian.net\n"
    "JIRA_USER=demo@example.invalid\n"
    f"JIRA_API_TOKEN={FAKE_TOKEN}\n"
)
ALERT = {"rule": {"id": "100100", "level": 10, "description": "x"}, "agent": {"name": "web01"}, "data": {"srcip": "172.30.0.6"}}


def _run(tmp_path: Path, env_text: str, router_output: dict | None = None, router_exit: int = 0,
         extra: list[str] | None = None, use_alert: bool = True, real_router: bool = False):
    env = tmp_path / ".env"
    env.write_text(env_text, encoding="utf-8")
    out = tmp_path / "live-verification.md"
    alert = tmp_path / "alert.json"
    alert.write_text(json.dumps(ALERT), encoding="utf-8")
    router = tmp_path / "fake_router.py"
    router.write_text(
        "import json, os, sys\n"
        "assert os.environ['INTEGRATION_MODE'] == 'real'\n"
        f"print(json.dumps({json.dumps(router_output or {})}))\n"
        f"sys.exit({router_exit})\n",
        encoding="utf-8",
    )
    args = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT),
            "-EnvPath", str(env), "-OutputPath", str(out)]
    if use_alert:
        args += ["-AlertPath", str(alert)]
    if not real_router:
        args += ["-RouterScript", str(router)]
    proc = subprocess.run(args + (extra or []), capture_output=True, text=True, cwd=ROOT, timeout=180, check=False)
    return proc, out.read_text(encoding="utf-8-sig") if out.exists() else ""


def test_missing_credentials_write_not_verified(tmp_path: Path) -> None:
    proc, doc = _run(tmp_path, "INDEXER_PASSWORD=x\n")
    assert proc.returncode == 0, proc.stderr
    assert "Status: Not verified" in doc and "Date: " in doc
    assert "SLACK_WEBHOOK_URL" in doc  # names what is missing, never values


def test_router_failure_is_not_reported_as_verified(tmp_path: Path) -> None:
    proc, doc = _run(tmp_path, CREDS, {"slack": {"status": "delivered"}, "jira": {"action": "error", "error": "HTTP 401"}})
    assert "Status: Failed" in doc and "Verified" not in doc.replace("Not verified", "")
    assert proc.returncode != 0


def test_router_crash_is_not_reported_as_verified(tmp_path: Path) -> None:
    proc, doc = _run(tmp_path, CREDS, {}, router_exit=2)
    assert "Status: Failed" in doc
    assert proc.returncode != 0


def test_success_writes_verified_with_results(tmp_path: Path) -> None:
    proc, doc = _run(tmp_path, CREDS, {"slack": {"status": "delivered"}, "jira": {"action": "created", "key": "SEC-7"}})
    assert proc.returncode == 0, proc.stderr
    assert "Status: Verified" in doc and "SEC-7" in doc and "Rule: 100100" in doc


@pytest.mark.parametrize("outcome", [{"slack": {"status": "delivered"}, "jira": {"action": "created", "key": "SEC-7"}}, {}])
def test_secrets_never_appear_in_output_or_report(tmp_path: Path, outcome: dict) -> None:
    proc, doc = _run(tmp_path, CREDS, outcome)
    for secret in (FAKE_TOKEN, FAKE_HOOK, "TFAKE"):
        assert secret not in proc.stdout and secret not in proc.stderr and secret not in doc


def test_default_path_runs_simulation_then_fetches_a_new_alert(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    docker = tmp_path / "fake_docker.py"
    docker.write_text(
        "import sys\n"
        f"open({str(calls)!r}, 'a').write('docker ' + ' '.join(sys.argv[1:]) + '\\n')\n",
        encoding="utf-8")
    fetch = tmp_path / "fake_fetch.py"
    fetch.write_text(
        "import json, sys\n"
        f"open({str(calls)!r}, 'a').write('fetch ' + ' '.join(sys.argv[1:]) + '\\n')\n"
        "if '--newest-id' in sys.argv:\n"
        "    print('old-id')\n"
        "    sys.exit(0)\n"
        f"open(sys.argv[sys.argv.index('--out') + 1], 'w').write(json.dumps({json.dumps(ALERT)}))\n",
        encoding="utf-8")
    proc, doc = _run(tmp_path, CREDS, {"slack": {"status": "delivered"}, "jira": {"action": "created", "key": "SEC-9"}},
                     use_alert=False, extra=["-DockerScript", str(docker), "-FetchScript", str(fetch), "-WaitSeconds", "0"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    log = calls.read_text(encoding="utf-8")
    assert "simulate.ssh_brute_force" in log and "--not-id old-id" in log
    assert "Status: Verified" in doc


def test_missing_docker_cli_fails_instead_of_reusing_an_old_exit_code(tmp_path: Path) -> None:
    # Regression: a missing docker left $LASTEXITCODE at an earlier 0, so the simulation counted as passed.
    fetch = tmp_path / "fake_fetch.py"
    fetch.write_text("import sys\nprint('old-id')\n", encoding="utf-8")
    proc, doc = _run(tmp_path, CREDS, {"slack": {"status": "delivered"}, "jira": {"action": "created"}}, use_alert=False,
                     extra=["-DockerExe", "vigil-no-such-docker", "-FetchScript", str(fetch), "-WaitSeconds", "0"])
    assert "Status: Failed" in doc and "docker" in doc
    assert proc.returncode != 0


def test_crash_never_leaves_an_earlier_verified_report(tmp_path: Path) -> None:
    out = tmp_path / "live-verification.md"
    out.write_text("- Status: Verified\n", encoding="utf-8")
    bad_alert = tmp_path / "bad.json"
    bad_alert.write_text("{not json", encoding="utf-8")
    proc, doc = _run(tmp_path, CREDS, {}, extra=["-AlertPath", str(bad_alert)], use_alert=False)
    assert "Status: Verified" not in doc and "Status: Failed" in doc
    assert proc.returncode != 0


def test_real_router_failure_against_closed_local_port_leaks_nothing(tmp_path: Path) -> None:
    # Port 9 on localhost is closed: the real router fails without contacting any outside host.
    secret_env = ("SLACK_WEBHOOK_URL=http://127.0.0.1:9/TFAKE/secretpath\n"
                  "JIRA_URL=http://127.0.0.1:9\n"
                  "JIRA_USER=demo@example.invalid\n"
                  f"JIRA_API_TOKEN={FAKE_TOKEN}\n")
    proc, doc = _run(tmp_path, secret_env, real_router=True)
    assert "Status: Failed" in doc
    for secret in (FAKE_TOKEN, "secretpath", "TFAKE"):
        assert secret not in proc.stdout and secret not in proc.stderr and secret not in doc


def test_report_has_no_byte_order_mark(tmp_path: Path) -> None:
    _run(tmp_path, "INDEXER_PASSWORD=x\n")
    assert not (tmp_path / "live-verification.md").read_bytes().startswith(b"\xef\xbb\xbf")
