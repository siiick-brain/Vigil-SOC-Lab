"""Screenshot tooling: text is never altered, sensitive output is refused, the index is honest and the
image check fails on a missing link."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import images_index  # noqa: E402
import terminal_shot  # noqa: E402

POWERSHELL = shutil.which("pwsh") or shutil.which("powershell.exe")


@pytest.mark.parametrize(("text", "found"), [
    ("trainee@examplecorp.example and security@examplecorp.example.", []),
    ("owner@gmail.com", ["email address"]),
    ("token ghp_" + "a" * 30, ["GitHub token"]),
    ("export API_TOKEN=abcd1234", ["password assignment"]),
    ("connected to LAB-PC-07 as admin", ["this computer's hostname"]),
])
def test_privacy_check(text: str, found: list[str]) -> None:
    assert terminal_shot.privacy_problems(text, hostname="lab-pc-07") == found


def test_lines_keep_every_character_of_the_output() -> None:
    long_line = "x" * 300 + " tail"
    lines = terminal_shot.compose_lines(["tool", "--flag"], f"first\n{long_line}\n", "warning: odd\n", 2, "T")
    body = [text for colour, text in lines if colour == "out"]
    assert "".join(body[1:]) == long_line  # wrapped for width, nothing dropped or changed
    assert lines[0] == ("command", "$ tool --flag")
    assert ("err", "warning: odd") in lines
    assert lines[-2:] == [("meta", "exit code 2"), ("meta", "captured T UTC")]


def test_sensitive_output_writes_no_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terminal_shot, "OUT", tmp_path)
    code = terminal_shot.main(["leak", "--", sys.executable, "-c", "print('reach me at owner@gmail.com')"])
    assert code == 3 and not list(tmp_path.iterdir())


def test_a_clean_capture_writes_the_png_and_the_raw_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terminal_shot, "OUT", tmp_path)
    assert terminal_shot.main(["hello", "--", sys.executable, "-c", "print('hello lab')"]) == 0
    assert (tmp_path / "hello.png").stat().st_size < terminal_shot.MAX_BYTES
    assert "hello lab" in (tmp_path / "hello.txt").read_text(encoding="utf-8")


def test_index_marks_images_present_or_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(images_index, "IMAGES", tmp_path)
    (tmp_path / "wazuh-agents.png").write_bytes(b"\x89PNG")
    text = images_index.render()
    assert "| [wazuh-agents.png](wazuh-agents.png) | Present |" in text
    assert "| slack-alert.png | Missing |" in text


@pytest.mark.skipif(POWERSHELL is None, reason="needs PowerShell")
def test_image_check_fails_on_a_missing_link(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts" / "check-readme-images.ps1", tmp_path / "scripts")
    (tmp_path / "page.md").write_text("![gone](docs/images/gone.png)\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    result = subprocess.run([POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                             str(tmp_path / "scripts" / "check-readme-images.ps1")],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 1 and "missing image: page.md links docs/images/gone.png" in result.stdout


def test_home_path_account_name_and_more_tokens_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terminal_shot.getpass, "getuser", lambda: "labowner")
    home = str(Path.home())
    assert "the home folder path" in terminal_shot.privacy_problems(f"saved to {home}", hostname="pc")
    assert "the account name" in terminal_shot.privacy_problems("logged in as LabOwner today", hostname="pc")
    jwt = "eyJ" + "a" * 12 + ".eyJ" + "b" * 12 + ".sig"
    for text, name in [(jwt, "JSON web token"), ("Authorization: Basic " + "Q" * 24, "basic auth header"),
                       ("-----BEGIN OPENSSH PRIVATE KEY-----", "private key"), ("ATATT" + "x" * 30, "Atlassian token")]:
        assert name in terminal_shot.privacy_problems(text, hostname="pc"), name


def test_a_failing_command_keeps_the_existing_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terminal_shot, "OUT", tmp_path)
    (tmp_path / "lab.png").write_bytes(b"old image")
    assert terminal_shot.main(["lab", "--", sys.executable, "-c", "import sys; sys.exit(1)"]) == 5
    assert (tmp_path / "lab.png").read_bytes() == b"old image"
    assert terminal_shot.main(["lab", "--allow-fail", "--", sys.executable, "-c", "import sys; sys.exit(1)"]) == 0
    assert (tmp_path / "lab.png").read_bytes() != b"old image"


def test_text_file_holds_the_raw_unwrapped_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terminal_shot, "OUT", tmp_path)
    assert terminal_shot.main(["wide", "--", sys.executable, "-c", "print('y' * 300)"]) == 0
    assert "y" * 300 in (tmp_path / "wide.txt").read_text(encoding="utf-8").splitlines()
