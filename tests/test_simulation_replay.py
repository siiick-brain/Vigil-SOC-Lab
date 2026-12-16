from types import SimpleNamespace

import simulate.run_all as run_all

EXPECTED_CASES = (
    "ssh_brute_force",
    "ssh_success_after_failures",
    "sudo_shell",
    "new_user",
    "cron_modification",
    "log_truncation",
    "authorized_keys_change",
    "port_scan",
    "honeypot_probe",
)


def test_run_all_replays_only_named_local_rule_samples(
    monkeypatch, capsys
) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(run_all.subprocess, "run", fake_run)

    assert run_all.main() == 0

    output = capsys.readouterr().out
    for case in EXPECTED_CASES:
        assert f"START {case}" in output
        assert f"END {case} PASS" in output
    assert len(calls) == len(EXPECTED_CASES)
    assert all(call[1]["cwd"] == run_all.ROOT for call in calls)
    assert all(call[0][1:3] == ["-m", "pytest"] for call in calls)
    assert all("tests/test_rules.py::" in call[0][-1] for call in calls)


def test_run_all_reports_failed_rule_sample(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        run_all.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=1),
    )

    assert run_all.main() == 1
    output = capsys.readouterr().out
    assert "END ssh_brute_force FAIL" in output
