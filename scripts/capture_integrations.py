"""Capture the Slack and Jira screenshots with the session saved by scripts/save_login.py.

    python scripts/capture_integrations.py

Needs private/auth/state.json plus the page addresses in .env:
VIGIL_SLACK_ALERT_URL and VIGIL_SLACK_RESOLVED_URL (message links), VIGIL_JIRA_TICKET_URL and
VIGIL_JIRA_DONE_URL (issue links). A missing piece makes the image Skipped with what to do.
Before each capture, CSS blurs email addresses, avatars, workspace names and the site address; after
it, the page text is checked as in scripts/capture_web.py and an image that fails is deleted.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(ROOT / "simulate" / ".cache" / "ms-playwright"))

from save_login import STATE, env_value  # noqa: E402
from terminal_shot import privacy_problems  # noqa: E402

OUT = ROOT / "docs" / "images"
IMAGES = {
    "slack-alert": "VIGIL_SLACK_ALERT_URL",
    "slack-resolved": "VIGIL_SLACK_RESOLVED_URL",
    "jira-ticket": "VIGIL_JIRA_TICKET_URL",
    "jira-done": "VIGIL_JIRA_DONE_URL",
}
BLUR_CSS = """
[class*="avatar"], [class*="Avatar"], img[src*="avatar"],
[class*="team_name"], [class*="workspace"], [data-qa*="team"], [data-testid*="site"],
a[href^="mailto:"], [class*="email"] { filter: blur(8px) !important; }
"""


def main() -> int:
    if not STATE.is_file():
        for name in IMAGES:
            print(f"Skipped {name}: no saved login; run python scripts/save_login.py and log in first")
        return 0
    targets = {name: env_value(key) for name, key in IMAGES.items()}
    from playwright.sync_api import sync_playwright

    failed = 0
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        context = browser.new_context(viewport={"width": 1440, "height": 900}, storage_state=str(STATE))
        for name, url in targets.items():
            if not url:
                print(f"Skipped {name}: set {IMAGES[name]} in .env to the page to capture")
                continue
            page = context.new_page()
            png, tmp = OUT / f"{name}.png", OUT / f".{name}.tmp.png"
            try:
                page.goto(url, wait_until="networkidle", timeout=90000)
                page.wait_for_timeout(5000)
                page.add_style_tag(content=BLUR_CSS)
                problems = privacy_problems(page.inner_text("body"))
                if problems:
                    raise RuntimeError(f"page shows {', '.join(problems)}")
                page.screenshot(path=str(tmp))
                if tmp.stat().st_size > 500 * 1024:  # shrink the palette; the content is not edited
                    from PIL import Image
                    Image.open(tmp).quantize(colors=128).save(tmp, optimize=True)
                if tmp.stat().st_size > 500 * 1024:
                    raise RuntimeError("image over 500 KB")
                tmp.replace(png)  # the old image is replaced only after a successful capture
                print(f"Captured {name} ({png.stat().st_size // 1024} KB)")
            except Exception as err:
                tmp.unlink(missing_ok=True)
                print(f"Failed {name}: {err}; the existing image is kept".splitlines()[0])
                failed += 1
            finally:
                page.close()
        browser.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
