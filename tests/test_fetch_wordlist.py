import sys
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import scripts.fetch_wordlist as fetch_wordlist


def test_fetch_wordlist_saves_passwords_to_cache(tmp_path: Path) -> None:
    target = tmp_path / "passwords.txt"
    sample_content = b"123456\npassword\nadmin\nwelcome\n"

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self):
            return sample_content

    blob = fetch_wordlist.git_blob_sha1(sample_content)
    with patch("scripts.fetch_wordlist.urlopen", return_value=FakeResponse()):
        path = fetch_wordlist.fetch_wordlist(output_path=target, expected_blob_sha1=blob)

    assert path == target
    assert target.is_file()
    lines = target.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    assert lines[0] == "123456"


def test_fetch_wordlist_reuses_existing_cache(tmp_path: Path) -> None:
    target = tmp_path / "passwords.txt"
    target.write_text("existingpassword1\nexistingpassword2\n", encoding="utf-8")

    with patch("scripts.fetch_wordlist.urlopen") as mock_url:
        path = fetch_wordlist.fetch_wordlist(output_path=target)
        mock_url.assert_not_called()

    assert path == target
    assert "existingpassword1" in target.read_text(encoding="utf-8")


def test_fetch_wordlist_uses_fallback_when_offline(tmp_path: Path) -> None:
    target = tmp_path / "passwords.txt"

    with patch("scripts.fetch_wordlist.urlopen", side_effect=URLError("Network unreachable")):
        path = fetch_wordlist.fetch_wordlist(output_path=target)

    assert path == target
    assert target.is_file()
    lines = target.read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 10
    assert "password" in lines


def test_fetch_wordlist_cli(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "cli_passwords.txt"
    monkeypatch.setattr(
        sys,
        "argv",
        ["fetch_wordlist.py", "--output", str(target)],
    )
    with patch("scripts.fetch_wordlist.urlopen", side_effect=URLError("offline")):
        rc = fetch_wordlist.main()

    assert rc == 0
    assert target.is_file()


def test_pinned_source_is_a_full_commit_and_known_blob() -> None:
    assert len(fetch_wordlist.SECLISTS_COMMIT) == 40
    assert fetch_wordlist.SECLISTS_COMMIT in fetch_wordlist.SECLISTS_URL
    assert len(fetch_wordlist.SECLISTS_BLOB_SHA1) == 40


def test_git_blob_hash_matches_git() -> None:
    # git hash-object of a file containing "hello" and a newline
    assert fetch_wordlist.git_blob_sha1(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"


def test_download_with_wrong_content_is_rejected(tmp_path: Path) -> None:
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self):
            return b"tampered\n"

    target = tmp_path / "passwords.txt"
    with patch("scripts.fetch_wordlist.urlopen", return_value=FakeResponse()):
        fetch_wordlist.fetch_wordlist(output_path=target)
    assert "tampered" not in target.read_text(encoding="utf-8")
    assert target.read_text(encoding="utf-8") == fetch_wordlist.FALLBACK_PASSWORDS
