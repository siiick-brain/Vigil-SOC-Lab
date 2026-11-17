"""Repository standard: required files, licence holder, owners, changelog and README section order."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("path", [
    "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "CHANGELOG.md", "THIRD_PARTY_NOTICES.md",
    ".github/ISSUE_TEMPLATE/bug_report.yml", ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/PULL_REQUEST_TEMPLATE.md", ".github/CODEOWNERS", ".editorconfig", ".gitattributes",
    "docs/repo-metadata.md",
])
def test_required_file_exists_and_is_not_empty(path: str) -> None:
    assert (ROOT / path).read_text(encoding="utf-8").strip()


def test_licence_is_mit_for_the_owner_in_2026() -> None:
    licence = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert licence.startswith("MIT License") and "Copyright (c) 2026 siiick-brain" in licence


def test_codeowners_names_only_the_owner() -> None:
    owners = set(re.findall(r"@[\w-]+", (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")))
    assert owners == {"@siiick-brain"}


def test_changelog_follows_keep_a_changelog_with_0_1_0() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "keepachangelog.com" in changelog and re.search(r"^## \[0\.1\.0\] - \d{4}-\d{2}-\d{2}$", changelog, re.M)


def test_readme_sections_follow_the_standard_order() -> None:
    order = ["## Problem", "## Architecture", "## Quick start", "## Results from real runs",
             "## Verified and not verified", "## Security controls and limits", "## Project layout",
             "## Roadmap", "## Licence"]
    positions = [README.index(heading) for heading in order]
    assert positions == sorted(positions)
    assert README.index("docs/media/explainer.gif") < README.index("## Problem")
    problem = README.split("## Problem", 1)[1].split("##", 1)[0]
    assert len(re.findall(r"[.!?](\s|$)", problem.strip())) <= 4  # four sentences or fewer
    assert "```mermaid" in README.split("## Architecture", 1)[1].split("## Quick start", 1)[0]


def test_quick_start_is_three_commands() -> None:
    quick = README.split("## Quick start", 1)[1].split("## Results", 1)[0]
    block = quick.split("```powershell", 1)[1].split("```", 1)[0]
    assert len([line for line in block.splitlines() if line.strip()]) == 3


def test_repo_metadata_has_a_one_line_description_and_topics() -> None:
    meta = (ROOT / "docs" / "repo-metadata.md").read_text(encoding="utf-8")
    description = meta.split("Description (one line):", 1)[1].split("Topics:", 1)[0].strip()
    assert description and "\n" not in description and len(description) <= 350
    topics = re.findall(r"`([a-z0-9-]+)`", meta.split("Topics:", 1)[1])
    assert 5 <= len(topics) <= 20


def test_notices_name_the_seclists_commit_the_fetch_script_pins() -> None:
    script = (ROOT / "scripts" / "fetch_wordlist.py").read_text(encoding="utf-8")
    pinned = re.search(r'SECLISTS_COMMIT = "([0-9a-f]{40})"', script)
    notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert pinned and pinned.group(1) in notices
    assert set(re.findall(r"[0-9a-f]{40}", notices)) == {pinned.group(1)}


def test_readme_shows_no_badge_for_a_workflow_that_has_not_run() -> None:
    # Badges only for workflows that ran; none has run before the first push.
    assert not re.search(r"(?i)badge\.svg|shields\.io|/badge/", README)
