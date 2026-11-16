"""docs/references.md lists every pinned image, docs/zero-trust.md cites real files, IR templates keep their order."""
import ast
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REFERENCES = (ROOT / "docs" / "references.md").read_text(encoding="utf-8")
ZERO_TRUST = (ROOT / "docs" / "zero-trust.md").read_text(encoding="utf-8")
TRACKED = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
PINNED = re.compile(r"([a-z0-9][a-z0-9./_-]*):([A-Za-z0-9._-]+)@sha256:[0-9a-f]{64}")
# Every licence cell must name one of these (SPDX ids or the wording used for terms that have none).
KNOWN_LICENCES = ("GPL-2.0", "LGPL-2.1", "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "MPL-2.0",
                  "Blue Oak", "Nmap Public Source License", "ATT&CK terms of use", "under their own licences",
                  "No licence published", "Documentation, read only")


def pinned_images() -> set[tuple[str, str]]:
    images = set()
    for name in TRACKED:
        path = ROOT / name
        if path.suffix in {".yml", ".yaml", ".py", ".ps1", ".sh"} or path.name == "Dockerfile":
            images.update(PINNED.findall(path.read_text(encoding="utf-8", errors="ignore")))
    return images


def table_rows(text: str) -> list[list[str]]:
    rows = [line for line in text.splitlines() if line.startswith("| ") and not line.startswith("| ---")]
    return [[cell.strip() for cell in row.strip().strip("|").split("|")] for row in rows]


def test_every_pinned_image_is_listed_by_name_and_tag_on_one_row() -> None:
    images = pinned_images()
    assert len(images) >= 15
    lines = REFERENCES.splitlines()
    missing = [f"{name}:{tag}" for name, tag in images
               if not any(f"`{name}" in line and tag in line for line in lines)]
    assert not missing, missing


def test_every_reference_row_names_a_known_licence() -> None:
    data = [row for row in table_rows(REFERENCES) if row[0] not in ("Source", "Image")]
    assert len(data) >= 25
    for row in data:
        assert any(licence in row[2] for licence in KNOWN_LICENCES), row


@pytest.mark.parametrize("repo", ["Azr43lKn1ght/DFIR-LABS", "ChiefGyk3D/Clouds-Against-Humanity",
                                  "labex-labs/kali-free-tutorials", "labex-labs/linux-free-tutorials"])
def test_reference_repositories_are_listed(repo: str) -> None:
    assert f"https://github.com/{repo}" in REFERENCES


def test_zero_trust_evidence_paths_and_test_names_exist() -> None:
    prefixes = ("lab", "tools", "tests", "web-lab", "network-lab", "wazuh", "falco", "scripts", "artifacts", "docs",
                ".env.example", ".gitleaksignore")
    cited = {c for c in re.findall(r"`([^`\s]+)`", ZERO_TRUST) if c.startswith(prefixes)}
    assert len(cited) >= 15
    for citation in cited:
        path, _, test_name = citation.partition("::")
        assert (ROOT / path.rstrip("/")).exists(), citation
        if test_name:
            tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
            assert test_name in {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}, citation


def test_zero_trust_rows_have_a_status_and_partial_or_gap_rows_say_why() -> None:
    rows = table_rows(ZERO_TRUST)[1:]
    assert len(rows) >= 10
    for row in rows:
        status = row[-1]
        assert status.startswith(("In place", "Partial", "Gap")), row
        if status.startswith("Partial"):
            assert ":" in status, row


@pytest.mark.parametrize("name, order", [
    ("incident-report-template.md", ["Severity", "Description", "Evidence", "Analyst", "Findings", "Escalation and contacts"]),
    ("investigation-timeline-template.md", ["Severity", "Scope", "Evidence", "Analyst", "Timeline", "Open questions", "Handover"]),
])
def test_ir_templates_follow_the_dfir_labs_section_order(name: str, order: list[str]) -> None:
    text = (ROOT / "ir" / "templates" / name).read_text(encoding="utf-8")
    assert re.findall(r"^## (.+)$", text, flags=re.MULTILINE) == order
    assert "DFIR-LABS" in text and "<" not in text  # angle brackets render as HTML and hide placeholders


def test_timeline_template_columns_match_the_timeline_tool() -> None:
    from tools.build_timeline import render_markdown_timeline

    tool_header = render_markdown_timeline([]).split("| Timestamp")[1].split("\n")[0]
    template = (ROOT / "ir" / "templates" / "investigation-timeline-template.md").read_text(encoding="utf-8")
    assert "| Timestamp" + tool_header.rstrip() + " Phase | Note |" in template
