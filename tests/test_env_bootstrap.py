import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / "scripts" / "init-env.ps1"
REQUIRED_KEYS = {
    "INDEXER_PASSWORD",
    "WAZUH_ADMIN_PASSWORD",
    "WAZUH_API_PASSWORD",
    "DASHBOARD_SERVICE_PASSWORD",
    "AGENT_ENROLLMENT_PASSWORD",
    "WEB01_SSH_PASSWORD",
    "DB01_SSH_PASSWORD",
    "COWRIE_LAB_USERNAME",
    "COWRIE_LAB_PASSWORD",
}

# PowerShell 7 (pwsh) on Linux runners, Windows PowerShell or pwsh on Windows.
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell.exe") or "powershell.exe"
pytestmark = pytest.mark.skipif(not (shutil.which("pwsh") or shutil.which("powershell.exe")),
                                reason="needs PowerShell")

def test_env_bootstrap_creates_unique_passwords_without_printing_them() -> None:
    with tempfile.TemporaryDirectory() as directory:
        env_file = Path(directory) / ".env"
        result = subprocess.run(
            [
                POWERSHELL,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(BOOTSTRAP),
                "-EnvironmentPath",
                str(env_file),
            ],
            check=False,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        assert env_file.is_file()
        lines = env_file.read_text(encoding="utf-8").splitlines()
        values = {
            line.split("=", 1)[0]: line.split("=", 1)[1]
            for line in lines
        }
        assert all(value not in result.stdout + result.stderr for value in values.values())

    assert values.keys() == REQUIRED_KEYS
    passwords = list(values.values())
    assert len(set(passwords)) == len(REQUIRED_KEYS)
    assert all(len(password) >= 16 for password in passwords)


def test_env_bootstrap_does_not_overwrite_existing_credentials() -> None:
    with tempfile.TemporaryDirectory() as directory:
        env_file = Path(directory) / ".env"
        env_file.write_text("KEEP=existing\n", encoding="utf-8")
        result = subprocess.run(
            [
                POWERSHELL,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(BOOTSTRAP),
                "-EnvironmentPath",
                str(env_file),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        contents = env_file.read_text(encoding="utf-8")

    assert result.returncode != 0
    assert "KEEP=existing" in contents


def test_env_bootstrap_defaults_to_the_repository_root() -> None:
    with tempfile.TemporaryDirectory() as directory:
        temporary_root = Path(directory)
        scripts_dir = temporary_root / "scripts"
        scripts_dir.mkdir()
        script_copy = scripts_dir / "init-env.ps1"
        shutil.copyfile(BOOTSTRAP, script_copy)
        result = subprocess.run(
            [
                POWERSHELL,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script_copy),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        env_file = temporary_root / ".env"

        assert result.returncode == 0, result.stderr
        assert env_file.is_file()
        assert all(
            len(line.partition("=")[2]) >= 16
            for line in env_file.read_text(encoding="utf-8").splitlines()
        )
