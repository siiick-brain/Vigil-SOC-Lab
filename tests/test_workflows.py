"""CI workflow rules: actions pinned by full SHA, read-only token, no commits, every required check present;
the link and authorship checks catch a planted failure."""
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def _steps() -> list[dict]:
    jobs = yaml.safe_load(CI)["jobs"]
    return [step for job in jobs.values() for step in job["steps"]]


def test_every_action_is_pinned_to_a_full_commit_sha() -> None:
    assert WORKFLOWS
    for workflow in WORKFLOWS:
        for ref in re.findall(r"uses:\s*(\S+)", workflow.read_text(encoding="utf-8")):
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), (workflow.name, ref)


def test_token_is_read_only_and_no_step_commits_or_pushes() -> None:
    assert yaml.safe_load(CI)["permissions"] == {"contents": "read"}
    for step in _steps():
        script = step.get("run", "")
        assert not re.search(r"\bgit\s+(commit|push|tag)\b", script), script
    assert all(step.get("with", {}).get("persist-credentials") is False
               for step in _steps() if step.get("uses", "").startswith("actions/checkout@"))


@pytest.mark.parametrize("check", [
    "ruff check", "mypy", "coverage report", "yamllint", "xmllint", "ci-rule-tests.sh", "shellcheck",
    "trivy config", "gitleaks git", "marp-cli", "check_links.py", "check-style.ps1", "check-authorship.sh",
])
def test_ci_runs_every_required_check(check: str) -> None:
    assert any(check in step.get("run", "") for step in _steps()), check


def test_downloaded_binaries_are_checksum_verified() -> None:
    for tool in ("trivy", "gitleaks"):
        block = next(step["run"] for step in _steps() if f"{tool}.tar.gz" in step.get("run", ""))
        assert re.search(r"[0-9a-f]{64}  " + tool + r"\.tar\.gz\" \| sha256sum -c -", block), tool


def test_link_checker_flags_a_broken_relative_link(tmp_path: Path) -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    import check_links

    good = tmp_path / "exists.md"
    good.write_text("ok\n", encoding="utf-8")
    page = tmp_path / "page.md"
    page.write_text("[ok](exists.md) [web](https://example.com) [gone](missing.md)\n"
                    "```\n[ignored](also-missing.md)\n```\n", encoding="utf-8")
    original = check_links.ROOT
    check_links.ROOT = tmp_path
    try:
        assert check_links.broken_links(page) == ["page.md:1: missing.md"]
    finally:
        check_links.ROOT = original


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh (Git Bash on Windows)")
def test_authorship_check_rejects_a_foreign_author_and_a_co_author_trailer(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / ".github").mkdir()
    (repo / "scripts" / "check-authorship.sh").write_bytes((ROOT / "scripts" / "check-authorship.sh").read_bytes())
    (repo / ".github" / "allowed-author").write_text("owner@lab.example\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "-c", "user.name=Owner", "-c", "user.email=owner@lab.example", "-c", "core.hooksPath=/dev/null",
         "commit", "-q", "-m", "feat: allowed commit")
    check = ["sh", "scripts/check-authorship.sh"]
    assert subprocess.run(check, cwd=repo, capture_output=True, text=True, check=False).returncode == 0

    _git(repo, "-c", "user.name=Other", "-c", "user.email=other@lab.example", "-c", "core.hooksPath=/dev/null",
         "commit", "-q", "--allow-empty", "-m", "feat: other author\n\nCo-authored-by: Bot <bot@lab.example>")
    result = subprocess.run(check, cwd=repo, capture_output=True, text=True, check=False)
    assert result.returncode == 1
    assert "author is not the allowed author" in result.stdout and "trailer" in result.stdout
