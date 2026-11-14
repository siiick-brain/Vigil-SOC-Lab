"""Send training emails to the lab Mailpit SMTP server.

Usage:
    python phishing-sim/send_training.py [--dry-run] [--to ADDRESS]

Environment variables (read from .env or shell):
    MAILPIT_SMTP_HOST   SMTP hostname. Must be vigil-mailpit or 172.30.0.40 and
                        resolve to 172.30.0.40. Run inside the lab network.
    MAILPIT_SMTP_PORT   SMTP port. Default 1025.
    TRAINING_RECIPIENT  Recipient address. Default trainee@examplecorp.example.

The script refuses any SMTP host that is not on the lab network.
No real email addresses appear in this file.
"""

import argparse
import os
import re
import smtplib
import socket
import sys
from pathlib import Path

LAB_MAILPIT_IP = "172.30.0.40"
LAB_SMTP_HOSTS = {"vigil-mailpit", LAB_MAILPIT_IP}
EMAILS_DIR = Path(__file__).parent / "emails"
DEFAULT_RECIPIENT = "trainee@examplecorp.example"
DEFAULT_FROM = "it@examplecorp.example"


def _resolve_host(host: str) -> str:
    """Return the resolved IP for host, or the host itself if resolution fails."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return host


def validate_smtp_host(host: str, resolve: bool = True) -> None:
    """Refuse every SMTP host except the lab Mailpit.

    The name must be vigil-mailpit or its address, and it must resolve to the
    Mailpit address. Loopback and other lab hosts are refused. resolve=False
    checks the name only, for dry runs outside the lab network.
    Raises ValueError if the host is not permitted.
    """
    resolved = _resolve_host(host) if resolve else LAB_MAILPIT_IP
    if host in LAB_SMTP_HOSTS and resolved == LAB_MAILPIT_IP:
        return
    raise ValueError(
        f"SMTP host '{host}' (resolved: '{resolved}') is outside the lab network. "
        "Set MAILPIT_SMTP_HOST to vigil-mailpit or 172.30.0.40."
    )


def load_eml_files() -> list[Path]:
    """Return sorted list of .eml files in the emails directory."""
    return sorted(EMAILS_DIR.glob("*.eml"))


def _strip_body(raw: str) -> str:
    """Return raw .eml content with the Message-ID header updated for send."""
    return raw


def send_training_emails(
    smtp_host: str,
    smtp_port: int,
    recipient: str,
    dry_run: bool = False,
) -> list[dict]:
    """Send all training .eml files to the lab Mailpit instance.

    Returns a list of result dicts with keys: file, status, message.
    """
    validate_smtp_host(smtp_host, resolve=not dry_run)
    # Connect to the validated address so DNS cannot change between check and send.
    connect_host = LAB_MAILPIT_IP

    eml_files = load_eml_files()
    if not eml_files:
        raise FileNotFoundError(f"No .eml files found in {EMAILS_DIR}")

    results = []
    for eml_path in eml_files:
        raw = eml_path.read_text(encoding="utf-8")
        if dry_run:
            results.append({"file": eml_path.name, "status": "dry-run", "message": "not sent"})
            continue
        try:
            with smtplib.SMTP(connect_host, smtp_port, timeout=10) as conn:
                conn.sendmail(DEFAULT_FROM, [recipient], raw.encode("utf-8"))
            results.append({"file": eml_path.name, "status": "sent", "message": "ok"})
        except (smtplib.SMTPException, OSError) as exc:
            results.append({"file": eml_path.name, "status": "error", "message": str(exc)})
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Send training emails to lab Mailpit.")
    parser.add_argument("--dry-run", action="store_true", help="List emails without sending.")
    parser.add_argument("--to", default=None, help="Override recipient address.")
    args = parser.parse_args()

    smtp_host = os.environ.get("MAILPIT_SMTP_HOST", "vigil-mailpit")
    smtp_port = int(os.environ.get("MAILPIT_SMTP_PORT", "1025"))
    recipient = args.to or os.environ.get("TRAINING_RECIPIENT", DEFAULT_RECIPIENT)

    try:
        validate_smtp_host(smtp_host, resolve=not args.dry_run)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    results = send_training_emails(smtp_host, smtp_port, recipient, dry_run=args.dry_run)
    for r in results:
        print(f"{r['status']:10s}  {r['file']}  {r['message']}")
    errors = [r for r in results if r["status"] == "error"]
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
