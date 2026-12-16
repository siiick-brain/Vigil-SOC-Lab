"""README and docs index stay in step with the repository and the recorded evidence."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
INDEX = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
COVERAGE = (ROOT / "docs" / "attack-coverage.md").read_text(encoding="utf-8")


def test_every_docs_page_is_in_the_index() -> None:
    pages = {p.relative_to(ROOT / "docs").as_posix() for p in (ROOT / "docs").rglob("*.md")} - {"README.md"}
    linked = set(re.findall(r"\]\(([^)#]+\.md)\)", INDEX))
    assert pages - linked == set()


def test_readme_evidence_paths_exist() -> None:
    cited = set(re.findall(r"`((?:artifacts|scripts|docs|tools|lab|wazuh)/[^`\s]*)`", README))
    cited |= set(re.findall(r"\]\(((?:docs|LICENSE)[^)#]*)\)", README))
    assert len(cited) >= 10
    missing = [c for c in cited if not (ROOT / c.rstrip("/")).exists()]
    assert not missing, missing


def test_readme_rule_counts_match_the_coverage_matrix() -> None:
    statuses = [row.split("|")[6].strip() for row in COVERAGE.splitlines() if re.match(r"^\| T\d", row)]
    live = sum(s.startswith("Yes") for s in statuses)
    logtest = sum(s.startswith("Logtest only") for s in statuses)
    not_verified = sum(s.startswith("Not verified") for s in statuses)
    assert (len(statuses), live, logtest, not_verified) == (32, 25, 3, 4)
    assert f"{live} raised alerts in the live lab, {logtest} are checked only" in README
    assert f"{not_verified} are not verified" in README


def test_readme_e2e_row_matches_the_latest_results() -> None:
    results = (ROOT / "docs" / "e2e-results.md").read_text(encoding="utf-8")
    passed, total = re.search(r"Result: (\d+) of (\d+) scenarios passed", results).groups()
    assert f"{passed} of {total} scenarios passed" in README
