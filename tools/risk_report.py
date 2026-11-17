import argparse
import csv
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CSV = ROOT / "risk" / "register.csv"
DEFAULT_MD = ROOT / "risk" / "report.md"


def score_to_rating(score: int) -> str:
    if score >= 15:
        return "High"
    if score >= 7:
        return "Medium"
    return "Low"


def load_risk_register(csv_path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with csv_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            inh_l = int(r["Inherent_Likelihood"])
            inh_i = int(r["Inherent_Impact"])
            inh_score = inh_l * inh_i
            inh_rating = score_to_rating(inh_score)

            res_l = int(r["Residual_Likelihood"])
            res_i = int(r["Residual_Impact"])
            res_score = res_l * res_i
            res_rating = score_to_rating(res_score)

            entry = dict(r)
            entry["Inherent_Likelihood"] = inh_l
            entry["Inherent_Impact"] = inh_i
            entry["Inherent_Score"] = inh_score
            entry["Inherent_Rating"] = inh_rating
            entry["Residual_Likelihood"] = res_l
            entry["Residual_Impact"] = res_i
            entry["Residual_Score"] = res_score
            entry["Residual_Rating"] = res_rating
            rows.append(entry)
    return rows


def build_heatmap(
    entries: list[dict[str, Any]],
    likelihood_key: str = "Residual_Likelihood",
    impact_key: str = "Residual_Impact",
) -> dict[int, dict[int, list[str]]]:
    matrix: dict[int, dict[int, list[str]]] = {
        likelihood: {i: [] for i in range(1, 6)} for likelihood in range(1, 6)
    }
    for e in entries:
        likelihood = int(e[likelihood_key])
        i = int(e[impact_key])
        if 1 <= likelihood <= 5 and 1 <= i <= 5:
            matrix[likelihood][i].append(e["Risk_ID"])
    return matrix


def render_heatmap_table(matrix: dict[int, dict[int, list[str]]]) -> list[str]:
    lines = [
        "| Likelihood \\ Impact | 1 (Insignificant) | 2 (Minor) | 3 (Moderate) | 4 (Major) | 5 (Catastrophic) |",
        "|---|---|---|---|---|---|",
    ]
    for likelihood in range(5, 0, -1):
        row = [f"**{likelihood}**"]
        for i in range(1, 6):
            items = matrix[likelihood][i]
            cell = ", ".join(items) if items else "-"
            row.append(cell)
        lines.append("| " + " | ".join(row) + " |")
    return lines


def render_markdown(entries: list[dict[str, Any]]) -> str:
    res_matrix = build_heatmap(entries, "Residual_Likelihood", "Residual_Impact")
    inh_matrix = build_heatmap(entries, "Inherent_Likelihood", "Inherent_Impact")

    high_inh = sum(1 for e in entries if e["Inherent_Rating"] == "High")
    med_inh = sum(1 for e in entries if e["Inherent_Rating"] == "Medium")
    low_inh = sum(1 for e in entries if e["Inherent_Rating"] == "Low")

    high_res = sum(1 for e in entries if e["Residual_Rating"] == "High")
    med_res = sum(1 for e in entries if e["Residual_Rating"] == "Medium")
    low_res = sum(1 for e in entries if e["Residual_Rating"] == "Low")

    lines = [
        "# Risk register and assessment report",
        "",
        "## Executive summary",
        "",
        f"- Total identified threat scenarios: {len(entries)}",
        f"- Inherent risk distribution: High={high_inh}, Medium={med_inh}, Low={low_inh}",
        f"- Residual risk distribution after controls: High={high_res}, Medium={med_res}, Low={low_res}",
        "",
        "## Risk register",
        "",
        "| ID | Asset | Threat scenario | ATT&CK | Inherent rating | Controls | Residual rating | Owner |",
        "|---|---|---|---|---|---|---|---|",
    ]

    for e in entries:
        lines.append(
            f"| {e['Risk_ID']} | {e['Asset']} | {e['Threat_Scenario']} | {e['ATTACK_ID']} | "
            f"{e['Inherent_Rating']} ({e['Inherent_Score']}) | {e['Control_Description']} | "
            f"{e['Residual_Rating']} ({e['Residual_Score']}) | {e['Owner']} |"
        )

    lines.extend(
        [
            "",
            "## Risk heatmap (residual risk)",
            "",
        ]
    )
    lines.extend(render_heatmap_table(res_matrix))

    lines.extend(
        [
            "",
            "## Risk heatmap (inherent risk)",
            "",
        ]
    )
    lines.extend(render_heatmap_table(inh_matrix))
    lines.append("")

    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate risk register markdown and heatmaps from CSV."
    )
    parser.add_argument("--input", type=Path, default=DEFAULT_CSV, help="Risk register CSV")
    parser.add_argument("--output", type=Path, default=DEFAULT_MD, help="Output Markdown report")
    args = parser.parse_args(argv)

    entries = load_risk_register(args.input)
    report_md = render_markdown(entries)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report_md, encoding="utf-8")
    print(f"Generated risk report with {len(entries)} entries to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
