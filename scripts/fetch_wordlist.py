import argparse
import hashlib
import sys
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CACHE_DIR = ROOT / "simulate" / ".cache"
DEFAULT_OUTPUT_PATH = DEFAULT_CACHE_DIR / "passwords.txt"

# SecLists (MIT) commit from 2026-09-08 and the git blob of the file at that commit,
# both checked with the GitHub API on 2026-11-15.
SECLISTS_COMMIT = "913b327317496d062bcc7cace524aaad8a693be2"
SECLISTS_URL = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/"
    f"{SECLISTS_COMMIT}/Passwords/Common-Credentials/xato-net-10-million-passwords-100.txt"
)
SECLISTS_BLOB_SHA1 = "d1cf0cf0bd0f09a35fb1dfc16c4695d3f5bb4335"

FALLBACK_PASSWORDS = (
    "123456\n"
    "password\n"
    "12345678\n"
    "qwerty\n"
    "123456789\n"
    "12345\n"
    "1234\n"
    "111111\n"
    "1234567\n"
    "dragon\n"
    "123123\n"
    "baseball\n"
    "iloveyou\n"
    "monkey\n"
    "letmein\n"
    "welcome\n"
    "shadow\n"
    "master\n"
    "666666\n"
    "trustno1\n"
)


def git_blob_sha1(data: bytes) -> str:
    """The hash git uses for a file, so a download can be compared with the pinned commit."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def fetch_wordlist(
    output_path: Path = DEFAULT_OUTPUT_PATH,
    url: str = SECLISTS_URL,
    force: bool = False,
    expected_blob_sha1: str = SECLISTS_BLOB_SHA1,
) -> Path:
    if output_path.is_file() and not force:
        content = output_path.read_text(encoding="utf-8").strip()
        if content:
            return output_path

    output_path.parent.mkdir(parents=True, exist_ok=True)
    request = Request(
        url,
        headers={"User-Agent": "Vigil-SOC-Lab-Fetcher/1.0"},
    )
    try:
        with urlopen(request, timeout=10) as response:
            raw = response.read()
        if git_blob_sha1(raw) != expected_blob_sha1:
            print("SecLists download did not match the pinned file. Using pinned fallback list.")
            payload = FALLBACK_PASSWORDS
        else:
            payload = raw.decode("utf-8")
    except (URLError, TimeoutError, OSError) as error:
        print(f"SecLists download failed: {error}. Using pinned fallback list.")
        payload = FALLBACK_PASSWORDS

    output_path.write_text(payload, encoding="utf-8")
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Download a small pinned password sample from SecLists."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Path where the password file is written",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force redownload even when the cached file exists",
    )
    args = parser.parse_args()
    fetch_wordlist(output_path=args.output, force=args.force)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
