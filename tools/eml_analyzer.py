"""Parse .eml files and report phishing indicators.

Checks:
- SPF, DKIM, DMARC pass/fail from Authentication-Results header
- Received chain: count hops and extract originating IP
- Reply-To vs From domain mismatch
- Defanged URLs extracted from body
- Attachment hashes (SHA-256 of Content-Transfer-Encoding data)

Usage:
    python tools/eml_analyzer.py path/to/email.eml [path/to/another.eml ...]
    python tools/eml_analyzer.py phishing-sim/emails/

Outputs a JSON report to stdout.
"""

import email
import email.policy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

# Patterns
_AUTH_RESULT_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE
)
_IP_RE = re.compile(
    r"\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]"
)
_URL_RE = re.compile(
    r"https?://[^\s\"<>]+", re.IGNORECASE
)


def _defang(url: str) -> str:
    """Replace dots and slashes so the URL cannot be accidentally activated."""
    return url.replace(".", "[.]").replace("://", "[://]")


def parse_auth_results(msg: email.message.Message) -> dict[str, Any]:
    """Extract SPF, DKIM and DMARC verdicts from Authentication-Results headers."""
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}
    for header_value in msg.get_all("Authentication-Results") or []:
        for match in _AUTH_RESULT_RE.finditer(header_value):
            key = match.group(1).lower()
            verdict = match.group(2).lower()
            results[key] = verdict
    return results


def parse_received_chain(msg: email.message.Message) -> list[str]:
    """Extract originating IPs from Received headers, oldest first."""
    received_headers = msg.get_all("Received") or []
    ips = []
    for header in reversed(received_headers):
        matches = _IP_RE.findall(header)
        ips.extend(matches)
    return ips


def parse_reply_to_mismatch(msg: email.message.Message) -> bool:
    """Return True if Reply-To domain differs from From domain."""
    from_header = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    if not reply_to:
        return False

    def extract_domain(header_value: str) -> str:
        match = re.search(r"@([\w.\-]+)", header_value)
        return match.group(1).lower() if match else ""

    from_domain = extract_domain(from_header)
    reply_domain = extract_domain(reply_to)
    return bool(from_domain and reply_domain and from_domain != reply_domain)


def parse_urls(msg: email.message.Message) -> list[str]:
    """Return defanged URLs found in text parts of the message."""
    urls = []
    for part in msg.walk():
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        try:
            body = part.get_payload(decode=True)
            if not isinstance(body, bytes):
                continue
            text = body.decode("utf-8", errors="replace")
        except Exception:
            continue
        for url in _URL_RE.findall(text):
            urls.append(_defang(url))
    return urls


def parse_attachment_hashes(msg: email.message.Message) -> list[dict[str, Any]]:
    """Return SHA-256 hashes of attachment payloads."""
    hashes = []
    for part in msg.walk():
        disposition = part.get_content_disposition()
        if disposition not in ("attachment", "inline"):
            continue
        filename = part.get_filename() or "unnamed"
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            continue
        sha256 = hashlib.sha256(payload).hexdigest()
        hashes.append({"filename": filename, "sha256": sha256, "size_bytes": len(payload)})
    return hashes


def analyze_eml(path: Path) -> dict[str, Any]:
    """Parse one .eml file and return a report dict."""
    raw = path.read_bytes()
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)

    auth = parse_auth_results(msg)
    received_ips = parse_received_chain(msg)
    reply_mismatch = parse_reply_to_mismatch(msg)
    urls = parse_urls(msg)
    attachments = parse_attachment_hashes(msg)

    indicators = []
    if auth.get("spf") in ("fail", "softfail", "none"):
        indicators.append(f"SPF result: {auth['spf']}")
    if auth.get("dkim") in ("fail", "none"):
        indicators.append(f"DKIM result: {auth['dkim']}")
    if auth.get("dmarc") in ("fail", "none"):
        indicators.append(f"DMARC result: {auth['dmarc']}")
    if reply_mismatch:
        indicators.append("Reply-To domain differs from From domain")
    if urls:
        indicators.append(f"{len(urls)} URL(s) found in body")
    if attachments:
        indicators.append(f"{len(attachments)} attachment(s)")

    return {
        "file": path.name,
        "subject": msg.get("Subject", ""),
        "from": msg.get("From", ""),
        "reply_to": msg.get("Reply-To", ""),
        "authentication": auth,
        "received_ips": received_ips,
        "reply_to_mismatch": reply_mismatch,
        "urls_defanged": urls,
        "attachments": attachments,
        "indicators": indicators,
    }


def analyze_paths(paths: list[Path]) -> list[dict[str, Any]]:
    """Analyze a list of .eml file paths and return reports."""
    reports = []
    for path in paths:
        if path.is_dir():
            for eml in sorted(path.glob("*.eml")):
                reports.append(analyze_eml(eml))
        elif path.suffix == ".eml":
            reports.append(analyze_eml(path))
    return reports


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: eml_analyzer.py <file.eml|directory> [...]", file=sys.stderr)
        return 1
    paths = [Path(arg) for arg in sys.argv[1:]]
    reports = analyze_paths(paths)
    print(json.dumps(reports, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
