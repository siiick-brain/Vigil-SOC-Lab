"""Capture GitHub pages without logging in, and only when the repository is public.

    python scripts/capture_github.py

`gh repo view` must report the visibility as PUBLIC; otherwise every image is Skipped.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(ROOT / "simulate" / ".cache" / "ms-playwright"))
OUT = ROOT / "docs" / "images"
sys.path.insert(0, str(ROOT / "scripts"))

from terminal_shot import privacy_problems  # noqa: E402

IMAGES = {"ci-green": "/actions", "readme-top": "", "contributors": "/graphs/contributors"}


def repository() -> tuple[str, str] | None:
    """(url, visibility) from gh, or None when there is no GitHub remote."""
    proc = subprocess.run(["gh", "repo", "view", "--json", "url,visibility"], cwd=ROOT, capture_output=True,
                          text=True, check=False)
    if proc.returncode != 0:
        return None
    data = json.loads(proc.stdout)
    return data["url"], data["visibility"]


def main() -> int:
    repo = repository()
    if repo is None or repo[1] != "PUBLIC":
        reason = "no GitHub remote yet" if repo is None else f"the repository is {repo[1].lower()}"
        for name in IMAGES:
            print(f"Skipped {name}: {reason}; capture after the repository is public")
        return 0
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()  # no login
        for name, path in IMAGES.items():
            png, tmp = OUT / f"{name}.png", OUT / f".{name}.tmp.png"
            response = page.goto(repo[0] + path, wait_until="networkidle", timeout=90000)
            if response is None or not response.ok:  # never capture a 404 or an error page
                print(f"Failed {name}: HTTP {response.status if response else 'no response'}; existing image kept")
                continue
            problems = privacy_problems(page.inner_text("body"))
            if problems:
                print(f"Failed {name}: page shows {', '.join(problems)}; existing image kept")
                continue
            page.screenshot(path=str(tmp))
            tmp.replace(png)
            print(f"Captured {name} ({png.stat().st_size // 1024} KB)")
        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
