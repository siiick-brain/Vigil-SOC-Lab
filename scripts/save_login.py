"""Open a visible browser at Slack and Jira, wait while you log in, then save the session.

    python scripts/save_login.py

The session is written to private/auth/state.json, which git ignores. WARNING: that file is a
credential. Anyone with it can act as you in Slack and Jira until the session expires. Delete it when
the screenshots are done. The Jira site comes from JIRA_URL in .env; Slack opens at its login page.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "private" / "auth" / "state.json"
os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(ROOT / "simulate" / ".cache" / "ms-playwright"))


def env_value(key: str) -> str:
    env = ROOT / ".env"
    for line in env.read_text(encoding="utf-8").splitlines() if env.is_file() else []:
        name, sep, value = line.partition("=")
        if sep and name.strip() == key:
            return value.strip().strip("\"'")
    return ""


def main() -> int:
    from playwright.sync_api import sync_playwright

    jira = env_value("JIRA_URL")
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=False)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        context.new_page().goto("https://slack.com/signin")
        if jira:
            context.new_page().goto(jira)
        input("Log in to Slack and Jira in the opened browser, then press Enter here to save the session... ")
        context.storage_state(path=str(STATE))
        browser.close()
    print(f"Saved the session to {STATE.relative_to(ROOT).as_posix()}.")
    print("WARNING: this file is a credential. Delete it when the screenshots are done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
