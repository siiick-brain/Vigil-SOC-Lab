"""Falco rules are self-contained, mapped to ATT&CK, and the recorded live run caught all three."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = (ROOT / "falco" / "vigil_falco_rules.yaml").read_text(encoding="utf-8")
DEFAULT_MACROS = ("spawned_process", "shell_procs", "open_write", "open_read", " container ")


def test_rules_do_not_depend_on_default_macros() -> None:
    # Falco alerts only on the first matching rule, so these rules load alone, without falco_rules.yaml.
    conditions = re.findall(r"^\s+condition: (.+)$", RULES, re.MULTILINE)
    assert len(conditions) == 3
    for condition in conditions:
        for macro in (m.strip() for m in DEFAULT_MACROS):
            # A macro is a standalone identifier; field names such as evt.is_open_write do not count.
            assert not re.search(rf"(?<![\w.]){macro}(?![\w.])", condition), (macro, condition)


def test_each_rule_carries_an_attack_id() -> None:
    tags = re.findall(r"^\s+tags: \[(.+)\]$", RULES, re.MULTILINE)
    ids = {t.strip() for line in tags for t in line.split(",") if re.fullmatch(r"\s*T\d{4}(\.\d{3})?\s*", t)}
    assert ids == {"T1059.004", "T1543", "T1003.008"}


def test_recorded_run_caught_all_three_behaviours_from_the_lab_container() -> None:
    run = json.loads((ROOT / "artifacts" / "falco" / "web01-events.json").read_text(encoding="utf-8"))
    web01 = [e for e in run["events"] if e["output_fields"]["container.id"] == run["container_id"]]
    rules = {e["rule"] for e in web01}
    assert rules >= {"Vigil shell spawned in a container", "Vigil write below etc", "Vigil read of etc shadow"}
    # Other lab containers contribute only healthcheck shells (known noise, see docs/falco.md).
    others = [e for e in run["events"] if e not in web01]
    assert all(e["rule"] == "Vigil shell spawned in a container" for e in others)
    shadow = [e for e in web01 if e["rule"] == "Vigil read of etc shadow"]
    assert any(e["output_fields"]["proc.cmdline"].startswith("head") for e in shadow)


def test_validation_output_is_recorded() -> None:
    text = (ROOT / "artifacts" / "falco" / "validate.txt").read_text(encoding="utf-8")
    assert "vigil_falco_rules.yaml: Ok" in text


def test_only_lab_container_events_are_kept() -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location("run_falco", ROOT / "falco" / "run_falco.py")
    run_falco = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(run_falco)  # type: ignore[union-attr]
    events = [
        {"rule": "Vigil read of etc shadow", "output_fields": {"container.id": "1afc12b04bdc"}},
        {"rule": "Vigil read of etc shadow", "output_fields": {"container.id": "0123456789ab"}},  # another project
        {"rule": "Vigil write below etc", "output_fields": {"container.id": "host"}},
    ]
    assert run_falco.lab_only(events, {"1afc12b04bdc"}) == events[:1]


def test_rule_samples_come_from_the_recorded_artifact() -> None:
    run = json.loads((ROOT / "artifacts" / "falco" / "web01-events.json").read_text(encoding="utf-8"))
    samples = json.loads((ROOT / "tests" / "rule_samples.json").read_text(encoding="utf-8"))
    for s in (x for x in samples if x["name"].startswith("falco_")):
        assert json.loads(s["positive"]["events"][0]) in run["events"], s["name"]


def test_falco_runs_without_network_and_creates_the_manager_log_directory() -> None:
    source = (ROOT / "falco" / "run_falco.py").read_text(encoding="utf-8")
    assert '"--network", "none"' in source
    assert "mkdir -p" in source


def test_shadow_rule_ignores_legitimate_authentication_readers() -> None:
    rule = RULES.split("- rule: Vigil read of etc shadow", 1)[1]
    for name in ("unix_chkpwd", "sshd", "cron", "sudo", "login"):
        assert name in rule
