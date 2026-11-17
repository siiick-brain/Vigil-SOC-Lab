"""The repository's own quality gates: ruff clean, mypy strict on tools, coverage floor, pinned dev tools."""
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", *args], cwd=ROOT, capture_output=True, text=True, check=False)


def test_ruff_reports_nothing() -> None:
    result = _run("ruff", "check", ".")
    assert result.returncode == 0, result.stdout[-3000:]


def test_mypy_strict_passes_on_tools() -> None:
    assert CONFIG["tool"]["mypy"]["strict"] is True and CONFIG["tool"]["mypy"]["files"] == ["tools"]
    result = _run("mypy")
    assert result.returncode == 0, result.stdout[-3000:]


def test_coverage_floor_is_85_percent_on_library_code() -> None:
    coverage = CONFIG["tool"]["coverage"]
    assert coverage["report"]["fail_under"] >= 85
    assert {"tools", "wazuh", "simulate"} <= set(coverage["run"]["source"])


def test_dev_requirements_are_pinned_exactly() -> None:
    lines = [line for line in (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()
             if line.strip() and not line.startswith("#")]
    assert lines and all(re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9][0-9A-Za-z.]*", line) for line in lines), lines
    names = {line.split("==")[0].lower() for line in lines}
    assert {"pytest", "hypothesis", "pyyaml", "coverage", "ruff", "mypy"} <= names
