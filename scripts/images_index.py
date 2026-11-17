"""Write docs/images/README.md: every expected image, Present or Missing, and the command that makes it.

    python scripts/images_index.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ROOT / "docs" / "images"
TERMINAL = "python scripts/terminal_shot.py (via scripts/capture-all.ps1)"
WEB = "python scripts/capture_web.py"
GROUPS: dict[str, tuple[str, list[str]]] = {
    "Web pages": (WEB, ["wazuh-overview", "wazuh-agents", "wazuh-security-events", "wazuh-mitre",
                        "wazuh-rule-alert-detail", "wazuh-discover-timeline", "wazuh-alerts-by-tactic",
                        "wazuh-web-attacks", "mailpit-inbox", "phishing-training-page", "zap-report-summary"]),
    "Terminal output": (TERMINAL, ["logtest-pass", "authlog-analysis", "timeline-output", "hunt-results",
                                   "alert-tuning-table", "eml-analysis", "wg-show", "iptables-rules", "tshark-tcp",
                                   "tshark-dns", "tshark-tls", "nmap-scan", "zeek-conn", "falco-alerts", "tests-green",
                                   "secret-scan", "skills-report"]),
    "Integrations (needs your Slack and Jira login)": (
        "python scripts/save_login.py, then python scripts/capture_integrations.py",
        ["slack-alert", "slack-resolved", "jira-ticket", "jira-done"]),
    "GitHub (after the repository is public)": ("python scripts/capture_github.py",
                                                ["ci-green", "readme-top", "contributors"]),
    "Wireshark (taken by hand)": ("Steps in docs/screenshots.md",
                                  ["wireshark-tcp-handshake", "wireshark-dns", "wireshark-tls-clienthello"]),
}


def render() -> str:
    lines = [
        "# Images", "",
        "Terminal images are rendered from captured command output without editing the text. The raw",
        "unwrapped capture sits next to each image as a `.txt` file. Web images are screenshots of the",
        "running lab taken by Playwright. No image is drawn, mocked or edited. `scripts/capture-all.ps1`",
        "makes all of them; `scripts/check-readme-images.ps1` fails when a document links a missing image.", "",
        "Privacy: OCR is not used (pytesseract is not installed). Instead the command output or the page",
        "text is checked before capture for real email addresses, this computer's hostname, the home folder",
        "path, the account name and token patterns. Nothing is written when one is found. Avatars and",
        "mail links are blurred with CSS on web pages.", "",
    ]
    for title, (command, names) in GROUPS.items():
        lines += [f"## {title}", "", f"Made by: {command}", "", "| Image | Status |", "| --- | --- |"]
        for name in names:
            present = (IMAGES / f"{name}.png").is_file()
            cell = f"[{name}.png]({name}.png)" if present else f"{name}.png"
            lines.append(f"| {cell} | {'Present' if present else 'Missing'} |")
        lines.append("")
    gif = ROOT / "docs" / "media" / "explainer.gif"
    lines += ["## Media", "", "Made by: HyperFrames (`docs/media/explainer/`), see the README.", "",
              "| Image | Status |", "| --- | --- |",
              f"| {'[explainer.gif](../media/explainer.gif)' if gif.is_file() else 'explainer.gif'} "
              f"(kept in `docs/media/`) | {'Present' if gif.is_file() else 'Missing'} |", ""]
    return "\n".join(lines)


def main() -> int:
    (IMAGES / "README.md").write_text(render(), encoding="utf-8")
    print("Wrote docs/images/README.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
