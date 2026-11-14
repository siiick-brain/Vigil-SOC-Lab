import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_navigator_layer_contains_all_custom_rule_techniques(
    tmp_path: Path,
) -> None:
    output = tmp_path / "navigator-layer.json"
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "make_navigator_layer.py"),
            "--output",
            str(output),
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    layer = json.loads(output.read_text(encoding="utf-8"))
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"]
    assert layer["techniques"]

    rules_root = ET.parse(ROOT / "wazuh" / "rules" / "vigil_rules.xml").getroot()
    expected: dict[str, set[str]] = {}
    for rule in rules_root.findall("rule"):
        rule_id = rule.attrib["id"]
        for technique in rule.findall("./mitre/id"):
            expected.setdefault(technique.text or "", set()).add(rule_id)

    actual: dict[str, set[str]] = {}
    for technique in layer["techniques"]:
        rule_metadata = next(
            item
            for item in technique["metadata"]
            if item["name"] == "Wazuh rule IDs"
        )
        actual[technique["techniqueID"]] = set(rule_metadata["value"].split(","))

    assert actual == expected


def test_attack_coverage_matrix_lists_each_rule_and_sample() -> None:
    matrix = (ROOT / "docs" / "attack-coverage.md").read_text(
        encoding="utf-8"
    )
    rules_root = ET.parse(ROOT / "wazuh" / "rules" / "vigil_rules.xml").getroot()
    rule_ids = {rule.attrib["id"] for rule in rules_root.findall("rule")}
    sample_cases = json.loads(
        (ROOT / "tests" / "rule_samples.json").read_text(encoding="utf-8")
    )

    assert "lab scope only" in " ".join(matrix.lower().split())
    assert "| Status |" in matrix
    assert "| Pass |" in matrix
    assert all(f"`{rule_id}`" in matrix for rule_id in rule_ids)
    assert all(f"`{sample['name']}`" in matrix for sample in sample_cases)
