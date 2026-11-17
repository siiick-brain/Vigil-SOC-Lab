"""The skills gate: a crashing check is a Fail, only Fail changes the strict exit code, rows stay visible."""
from pathlib import Path
from unittest.mock import patch

from tools import verify_skills as gate


def _boom() -> tuple[str, str, str]:
    raise RuntimeError("indexer unreachable")


def test_a_crashing_check_is_a_fail_with_its_reason() -> None:
    results = gate.run_checks([("Crashes", _boom), ("Fine", lambda: (gate.PASS, "ok", "x"))])
    assert [r.status for r in results] == [gate.FAIL, gate.PASS]
    assert "RuntimeError: indexer unreachable" in results[0].detail


def test_report_keeps_not_verified_rows_and_counts_each_status() -> None:
    results = [gate.Result(1, "A", gate.PASS, "ok", "e"), gate.Result(2, "B", gate.NOT_VERIFIED, "lab down", "e"),
               gate.Result(3, "C", gate.FAIL, "broken | pipe", "e")]
    report = gate.render(results, "now")
    assert "1 Pass, 1 Fail, 1 Not verified." in report
    assert "| 2 | B | Not verified | lab down | e |" in report


def _main_with(statuses: list[str], argv: list[str], tmp_path: Path) -> int:
    results = [gate.Result(i, f"S{i}", s, "d", "e") for i, s in enumerate(statuses, start=1)]
    with patch.object(gate, "run_checks", return_value=results), patch.object(gate, "ROOT", tmp_path):
        (tmp_path / "artifacts").mkdir(exist_ok=True)
        (tmp_path / "docs").mkdir(exist_ok=True)
        return gate.main(argv)


def test_strict_exit_code_changes_only_on_fail(tmp_path: Path) -> None:
    assert _main_with([gate.PASS, gate.NOT_VERIFIED], ["--strict"], tmp_path) == 0
    assert _main_with([gate.PASS, gate.FAIL], ["--strict"], tmp_path) == 1
    assert _main_with([gate.FAIL], [], tmp_path) == 0  # without --strict the gate only reports
    assert (tmp_path / "artifacts" / "skills-report.md").is_file()
    assert (tmp_path / "docs" / "skills-evidence.md").is_file()


def test_there_are_23_checks_in_the_brief_order() -> None:
    assert len(gate.CHECKS) == 23
    assert gate.CHECKS[0][0] == "Wazuh SIEM" and gate.CHECKS[-1][0] == "Images"


def test_file_based_checks_pass_on_this_repository() -> None:
    # These read committed files and artifacts only, so they must pass here and in CI.
    for check in (gate.tuning, gate.attack_mapping, gate.hunting, gate.policies, gate.awareness, gate.wireguard,
                  gate.network_basics, gate.zeek_falco_web):
        status, detail, evidence = check()
        assert status == gate.PASS, (check.__name__, detail)
        assert evidence


def test_wireshark_is_not_verified_until_the_manual_shots_exist(tmp_path: Path) -> None:
    images = tmp_path / "docs" / "images"
    images.mkdir(parents=True)
    for name in ("tshark-tcp", "tshark-dns", "tshark-tls"):
        (images / f"{name}.png").write_bytes(b"png")
    with patch.object(gate, "ROOT", tmp_path):
        assert gate.wireshark()[0] == gate.NOT_VERIFIED
        for name in ("wireshark-tcp-handshake", "wireshark-dns", "wireshark-tls-clienthello"):
            (images / f"{name}.png").write_bytes(b"png")
        assert gate.wireshark()[0] == gate.PASS
        (images / "tshark-dns.png").unlink()
        assert gate.wireshark()[0] == gate.FAIL


def test_tuning_fails_when_the_doc_and_the_artifacts_disagree(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "artifacts").mkdir()
    (tmp_path / "docs" / "tuning.md").write_text(
        "- Before tuning: 9 alerts per window\n- After tuning: 0 alerts\n", encoding="utf-8")
    for name, total in (("tuning-blocked.json", 5), ("tuning-after.json", 0)):
        (tmp_path / "artifacts" / name).write_text(f'{{"total_alerts": {total}}}', encoding="utf-8")
    with patch.object(gate, "ROOT", tmp_path):
        assert gate.tuning()[0] == gate.FAIL


def test_live_checks_say_not_verified_when_the_lab_is_down() -> None:
    with patch.object(gate, "lab_up", return_value=False):
        assert gate.wazuh_siem()[0] == gate.NOT_VERIFIED
        assert gate.ingestion()[0] == gate.NOT_VERIFIED


def test_test_backed_checks_report_pass_or_not_verified_without_the_lab() -> None:
    with patch.object(gate, "lab_up", return_value=False):
        results = {check.__name__: check() for check in (
            gate.incident_response, gate.routing, gate.risk, gate.auth_logs, gate.lab_safety, gate.agent_evidence,
            gate.detection_engineering, gate.phishing, gate.firewall)}
    for name in ("incident_response", "routing", "risk", "auth_logs", "lab_safety"):
        assert results[name][0] == gate.PASS, (name, results[name][1])
    # private/ is ignored by git: present on the owner's machine, absent in a clone or CI.
    expected = gate.PASS if (gate.ROOT / "private").is_dir() else gate.NOT_VERIFIED
    assert results["agent_evidence"][0] == expected
    for name in ("detection_engineering", "phishing", "firewall"):  # live parts need the lab
        assert results[name][0] == gate.NOT_VERIFIED, (name, results[name][1])


def test_routing_follows_the_live_status(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    live = tmp_path / "docs" / "live-verification.md"
    with patch.object(gate, "ROOT", tmp_path), patch.object(gate, "pytest", return_value=(True, "20 passed")):
        for written, expected in (("Verified", gate.PASS), ("Not verified", gate.NOT_VERIFIED), ("Failed", gate.FAIL)):
            live.write_text(f"""# Live

- Date: 2026-11-17
- Status: {written}
""", encoding="utf-8")
            assert gate.routing()[0] == expected, written


def test_a_skipped_test_never_counts_as_a_pass(tmp_path: Path) -> None:
    (tmp_path / "test_skip.py").write_text('''import pytest


def test_ok():
    pass


@pytest.mark.skip
def test_skipped():
    pass
''', encoding="utf-8")
    ok, summary = gate.pytest(str(tmp_path / "test_skip.py"))
    assert not ok and "skipped" in summary


def test_hygiene_flags_a_tracked_hidden_tool_folder() -> None:
    tracked = " ".join(["README.md", ".github/workflows/ci.yml", ".toolcache/settings.json"])
    real_run = gate.run

    def fake_run(*args: str, timeout: int = 1800) -> object:
        if args[:2] == ("git", "ls-files") and len(args) == 2:
            return type("P", (), {"stdout": tracked, "returncode": 0})()
        return real_run(*args, timeout=timeout)

    with patch.object(gate, "run", side_effect=fake_run):
        status, detail, _ = gate.hygiene()
    assert status == gate.FAIL and ".toolcache/settings.json" in detail
