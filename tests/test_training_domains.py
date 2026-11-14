"""Training content must not name domains that can belong to someone.

RFC 2606 and RFC 6761 reserve .example, .test, .invalid and .localhost. A made-up
.com or .net name can be registered (examplecorp.com resolved on 2026-11-14).
"""
import io
import re
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESERVED_TLDS = {"example", "test", "invalid", "localhost", "local"}
RESERVED_NAMES = ("example.com", "example.net", "example.org")
CONTENT = [
    ROOT / "phishing-sim",
    ROOT / "awareness",
    ROOT / "policies",
    ROOT / "docs" / "phishing-sim.md",
    ROOT / "tests" / "test_phishing_send.py",
    ROOT / "tests" / "test_eml_analyzer.py",
]
SUFFIXES = {".md", ".eml", ".html", ".py", ".txt"}
# Domain names in addresses, URLs and hosts. Only a word character or hyphen may precede,
# so hosts after "://", "//", "@" or "/" are matched.
DOMAIN = re.compile(r"(?<![\w-])(?:[a-z0-9-]+\.)+([a-z]{2,})(?![\w-])", re.IGNORECASE)
# File extensions that are not top-level domains. Real TLDs such as .py, .md, .sh and .zip
# are exempt only when the match is the name of a file in this repository.
NOT_TLDS = {"eml", "html", "txt", "json", "csv", "pdf", "png", "exe", "docx", "xml", "ps1", "yml", "yaml", "lnk", "js", "cjs", "pyc"}
REPO_FILENAMES = {p.name.lower() for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts}


def _files() -> list[Path]:
    out: list[Path] = []
    for item in CONTENT:
        if item.is_file():
            out.append(item)
        else:
            out.extend(p for p in item.rglob("*") if p.suffix in SUFFIXES and "__pycache__" not in p.parts)
    return out


def _text(path: Path) -> str:
    raw = path.read_text(encoding="utf-8", errors="ignore")
    if path.suffix != ".py":
        return raw
    # In Python only string literals can carry a domain; attribute access is not one.
    tokens = tokenize.generate_tokens(io.StringIO(raw).readline)
    # Dotted import paths such as "send_training.smtplib.SMTP" are skipped: hostnames cannot hold "_".
    import_path = re.compile(r"""^[rbuf]*['"][\w.]*_[\w.]*['"]$""", re.IGNORECASE)
    return "\n".join(t.string for t in tokens
                     if t.type == tokenize.STRING
                     and not (import_path.match(t.string) and "://" not in t.string and "@" not in t.string))


def test_training_content_uses_only_reserved_domains() -> None:
    offenders = []
    for path in _files():
        for match in DOMAIN.finditer(_text(path)):
            name, tld = match.group(0).lower(), match.group(1).lower()
            if tld in NOT_TLDS or tld in RESERVED_TLDS or name in REPO_FILENAMES:
                continue
            if any(name == r or name.endswith("." + r) for r in RESERVED_NAMES):
                continue
            offenders.append(f"{path.relative_to(ROOT)}: {match.group(0)}")
    assert not offenders, "non-reserved domains:\n" + "\n".join(sorted(set(offenders)))


def test_domain_pattern_sees_hosts_inside_urls() -> None:
    sample = 'href="https://evil.com/x" http://a.evil.com <a href=//evil.com> user@evil.com evil.zip'
    found = {m.group(0).lower() for m in DOMAIN.finditer(sample)}
    assert {"evil.com", "a.evil.com", "evil.zip"} <= found
