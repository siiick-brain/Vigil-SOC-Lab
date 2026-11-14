import argparse
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RULES_PATH = ROOT / "wazuh" / "rules" / "vigil_rules.xml"
DEFAULT_OUTPUT = ROOT / "artifacts" / "vigil-attack-layer.json"


@dataclass
class TechniqueEntry:
    score: int
    rule_ids: set[str] = field(default_factory=set)
    descriptions: set[str] = field(default_factory=set)


def build_layer(rules_path: Path) -> dict[str, object]:
    root = ET.parse(rules_path).getroot()
    techniques: dict[str, TechniqueEntry] = {}

    for rule in root.findall("rule"):
        rule_id = rule.attrib["id"]
        level = int(rule.attrib["level"])
        description = rule.findtext("description", "").strip()
        for item in rule.findall("./mitre/id"):
            technique_id = (item.text or "").strip()
            if not technique_id:
                raise ValueError(f"Rule {rule_id} has an empty ATT&CK technique ID")
            entry = techniques.setdefault(
                technique_id,
                TechniqueEntry(score=level),
            )
            entry.score = max(entry.score, level)
            entry.rule_ids.add(rule_id)
            if description:
                entry.descriptions.add(description)

    layer_techniques: list[dict[str, object]] = []
    for technique_id, entry in sorted(techniques.items()):
        layer_techniques.append(
            {
                "techniqueID": technique_id,
                "score": entry.score,
                "enabled": True,
                "comment": "Coverage is lab scope only.",
                "metadata": [
                    {
                        "name": "Wazuh rule IDs",
                        "value": ",".join(sorted(entry.rule_ids)),
                    },
                    {
                        "name": "Detection descriptions",
                        "value": " | ".join(sorted(entry.descriptions)),
                    },
                ],
            }
        )

    return {
        "name": "Vigil SOC Lab ATT&CK coverage",
        "versions": {"attack": "17", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Coverage is limited to detections tested in this lab.",
        "filters": {"platforms": ["Linux"]},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": layer_techniques,
        "gradient": {
            "colors": ["#ff6666", "#ffe766", "#8ec843"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a Navigator layer from the custom Wazuh rules."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Path for the Navigator layer JSON.",
    )
    args = parser.parse_args()
    layer = build_layer(RULES_PATH)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(layer, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote Navigator layer to {args.output}")


if __name__ == "__main__":
    main()
