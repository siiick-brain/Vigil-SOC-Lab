import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "check-style.ps1"

# PowerShell 7 (pwsh) on Linux runners, Windows PowerShell or pwsh on Windows.
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell.exe") or "powershell.exe"
pytestmark = pytest.mark.skipif(not (shutil.which("pwsh") or shutil.which("powershell.exe")),
                                reason="needs PowerShell")

def test_style_checker_enforces_prose_rules_and_skips_fenced_code() -> None:
    with tempfile.TemporaryDirectory() as directory:
        sample_dir = Path(directory)
        (sample_dir / "violations.md").write_text(
            "Prose \u2014 and \u2013 is not allowed.\nUse a, b and, c.\n",
            encoding="utf-8",
        )
        (sample_dir / "warning.md").write_text(
            "Use a, b, and c.\n```text\n\u2014 and, a, b, and c\n```\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            [
                POWERSHELL,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(CHECKER),
                "-Path",
                directory,
            ],
            check=False,
            capture_output=True,
            text=True,
        )

    assert result.returncode != 0
    assert result.stdout.count("FAIL:") == 3
    assert "WARN:" in result.stdout
    assert "warning.md:2" not in result.stdout


def test_style_checker_skips_folders_that_git_ignores() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        (root / ".gitignore").write_text("tool-output/\n.venv/\n", encoding="utf-8")
        for generated in ("tool-output", ".venv"):
            (root / generated).mkdir()
            (root / generated / "report.md").write_text("Generated — text\n", encoding="utf-8")
        (root / "doc.md").write_text("Clean prose.\n", encoding="utf-8")
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-File", str(CHECKER), "-Path", directory],
            check=False, capture_output=True, text=True,
        )

    assert result.returncode == 0, result.stdout
    assert "FAIL:" not in result.stdout


def test_and_comma_rule_ignores_words_that_end_in_and() -> None:
    # Words that end in the letters a-n-d before a comma are not the banned list pattern.
    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / "notes.md").write_text("Run the command, then expand, then check the band.\n", encoding="utf-8")
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-File", str(CHECKER), "-Path", directory],
            check=False, capture_output=True, text=True,
        )

    assert result.returncode == 0, result.stdout
