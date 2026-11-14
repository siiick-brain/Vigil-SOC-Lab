import csv
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import tools.risk_report as risk_reporter


def test_parse_risk_register(tmp_path: Path) -> None:
    csv_file = tmp_path / "register.csv"
    csv_content = (
        "Risk_ID,Asset,Threat_Scenario,ATTACK_ID,Inherent_Likelihood,Inherent_Impact,"
        "Treatment_Strategy,Control_Description,Residual_Likelihood,Residual_Impact,Owner,Review_Cadence\n"
        "RSK-01,web01,SSH Brute Force,T1110.001,4,4,Mitigate,Wazuh Rule 100100 + iptables rate limit,2,2,SecOps,Quarterly\n"
        "RSK-02,db01,Privilege Escalation,T1548.003,3,5,Mitigate,Wazuh Rule 100103 + sudoers hardening,1,3,SecOps,Quarterly\n"
    )
    csv_file.write_text(csv_content, encoding="utf-8")

    entries = risk_reporter.load_risk_register(csv_file)
    assert len(entries) == 2

    e1 = entries[0]
    assert e1["Risk_ID"] == "RSK-01"
    assert e1["Inherent_Score"] == 16
    assert e1["Inherent_Rating"] == "High"
    assert e1["Residual_Score"] == 4
    assert e1["Residual_Rating"] == "Low"


def test_generate_heatmap_matrix() -> None:
    entries = [
        {"Inherent_Likelihood": 4, "Inherent_Impact": 4, "Risk_ID": "RSK-01"},
        {"Inherent_Likelihood": 2, "Inherent_Impact": 2, "Risk_ID": "RSK-02"},
    ]
    matrix = risk_reporter.build_heatmap(entries, likelihood_key="Inherent_Likelihood", impact_key="Inherent_Impact")
    assert matrix[4][4] == ["RSK-01"]
    assert matrix[2][2] == ["RSK-02"]


def test_render_markdown_report_contains_table_and_heatmap(tmp_path: Path) -> None:
    csv_file = tmp_path / "register.csv"
    csv_content = (
        "Risk_ID,Asset,Threat_Scenario,ATTACK_ID,Inherent_Likelihood,Inherent_Impact,"
        "Treatment_Strategy,Control_Description,Residual_Likelihood,Residual_Impact,Owner,Review_Cadence\n"
        "RSK-01,web01,SSH Brute Force,T1110.001,4,4,Mitigate,Rule 100100,2,2,SecOps,Quarterly\n"
    )
    csv_file.write_text(csv_content, encoding="utf-8")
    entries = risk_reporter.load_risk_register(csv_file)

    report_md = risk_reporter.render_markdown(entries)
    assert "# Risk register and assessment report" in report_md
    assert "RSK-01" in report_md
    assert "Risk heatmap" in report_md
    assert "Residual rating" in report_md


def test_risk_report_cli(tmp_path: Path) -> None:
    csv_file = tmp_path / "register.csv"
    csv_content = (
        "Risk_ID,Asset,Threat_Scenario,ATTACK_ID,Inherent_Likelihood,Inherent_Impact,"
        "Treatment_Strategy,Control_Description,Residual_Likelihood,Residual_Impact,Owner,Review_Cadence\n"
        "RSK-01,web01,SSH Brute Force,T1110.001,4,4,Mitigate,Rule 100100,2,2,SecOps,Quarterly\n"
    )
    csv_file.write_text(csv_content, encoding="utf-8")
    out_md = tmp_path / "risk-report.md"

    rc = risk_reporter.main(["--input", str(csv_file), "--output", str(out_md)])
    assert rc == 0
    assert out_md.is_file()
    assert "RSK-01" in out_md.read_text(encoding="utf-8")
