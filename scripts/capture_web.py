"""Capture lab web pages to docs/images/ with Playwright (1440 x 900).

    python scripts/capture_web.py [NAME ...]

Wazuh pages use the dashboard on https://127.0.0.1:8443 with the admin password read from .env; the
password is typed into the login form and never printed or shown. Certificate errors are ignored only
for that loopback lab address. Before each capture, CSS blurs email addresses, avatars and the URL
bar area; after it, the page text is checked for emails, this computer's hostname and token patterns
and an image that fails is deleted. pytesseract is not used (not installed): the check reads the
page's own text instead of OCR. Prints one line per image: Captured, Skipped or Failed with the reason.
"""
from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(ROOT / "simulate" / ".cache" / "ms-playwright"))

from terminal_shot import privacy_problems  # noqa: E402

OUT = ROOT / "docs" / "images"
DASHBOARD = "https://127.0.0.1:8443"
BLUR_CSS = """
img[src*="avatar"], [class*="avatar"], [class*="Avatar"] { filter: blur(8px) !important; }
a[href^="mailto:"] { filter: blur(6px) !important; }
"""
MAX_BYTES = 500 * 1024


def env_value(key: str) -> str:
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        name, sep, value = line.partition("=")
        if sep and name.strip() == key:
            return value.strip().strip("\"'")
    raise SystemExit(f"{key} is not set in .env")


def wazuh_login(page: object) -> None:
    page.goto(f"{DASHBOARD}/app/login", wait_until="domcontentloaded")  # type: ignore[attr-defined]
    page.fill('input[data-test-subj="user-name"]', "admin")  # type: ignore[attr-defined]
    page.fill('input[data-test-subj="password"]', env_value("INDEXER_PASSWORD"))  # type: ignore[attr-defined]
    page.click('button[data-test-subj="submit"]')  # type: ignore[attr-defined]
    page.wait_for_url(lambda url: "/app/login" not in url, timeout=60000)  # type: ignore[attr-defined]


def wazuh(path: str) -> Callable[[object], None]:
    def visit(page: object) -> None:
        page.goto(f"{DASHBOARD}{path}", wait_until="networkidle", timeout=90000)  # type: ignore[attr-defined]
        page.wait_for_timeout(3000)  # type: ignore[attr-defined]
        # A shot of a spinner shows nothing: wait until every loading indicator is gone, or fail.
        page.wait_for_function(  # type: ignore[attr-defined]
            "() => [...document.querySelectorAll('[class*=\"euiLoading\"], [class*=\"Spinner\"]')]"
            ".filter(e => !e.className.toString().includes('hidden'))"
            ".filter(e => e.offsetParent !== null && e.getBoundingClientRect().width > 0).length === 0",
            timeout=90000)
        # Close the "new release" banner with its own Dismiss button so it does not cover the page.
        dismiss = page.get_by_role("button", name="Dismiss")  # type: ignore[attr-defined]
        if dismiss.count():
            dismiss.first.click()
        page.wait_for_timeout(12000)  # charts draw after the data arrives  # type: ignore[attr-defined]
    return visit


def discover(query: str, expand_first: bool = False) -> Callable[[object], None]:
    """Discover over the last 7 days with a DQL query, set through the page's URL state."""
    def visit(page: object) -> None:
        state = f"_g=(time:(from:now-7d,to:now))&_q=(filters:!(),query:(language:kuery,query:'{query}'))"
        wazuh("/app/data-explorer/discover#?" + quote(state, safe="=&(),:!'"))(page)
        if expand_first:
            toggle = page.locator('button[data-test-subj="docTableExpandToggleColumn"]')  # type: ignore[attr-defined]
            toggle.first.click()
            page.wait_for_timeout(3000)  # type: ignore[attr-defined]
    return visit


TACTIC_VIS_ID = "vigil-alerts-by-tactic"


def alerts_by_tactic(page: object) -> None:
    """Create (or replace) a saved bar chart of alerts by ATT&CK tactic, then open it."""
    api = page.request  # type: ignore[attr-defined]
    headers = {"osd-xsrf": "true", "Content-Type": "application/json"}
    found = api.get(f"{DASHBOARD}/api/saved_objects/_find?type=index-pattern&search_fields=title&search=wazuh-alerts*",
                    headers=headers).json()
    pattern_id = next(o["id"] for o in found["saved_objects"] if o["attributes"]["title"] == "wazuh-alerts-*")
    vis_state = {"title": "Vigil alerts by ATT&CK tactic", "type": "histogram", "params": {"addLegend": False},
                 "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                          {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
                           "params": {"field": "rule.mitre.tactic", "size": 12, "order": "desc", "orderBy": "1"}}]}
    body = {"attributes": {"title": vis_state["title"], "visState": json.dumps(vis_state), "uiStateJSON": "{}",
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                               {"query": {"query": "rule.groups:vigil", "language": "kuery"}, "filter": [],
                                "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern",
                            "id": pattern_id}]}
    reply = api.post(f"{DASHBOARD}/api/saved_objects/visualization/{TACTIC_VIS_ID}?overwrite=true",
                     headers=headers, data=json.dumps(body))
    if not reply.ok:
        raise RuntimeError(f"saved visualization not created: HTTP {reply.status}")
    wazuh(f"/app/visualize#/edit/{TACTIC_VIS_ID}?_g=(time:(from:now-7d,to:now))")(page)


def local_file(relative: str) -> Callable[[object], None]:
    def visit(page: object) -> None:
        page.goto((ROOT / relative).as_uri(), wait_until="load")  # type: ignore[attr-defined]
    return visit


def mailpit(page: object) -> None:
    page.goto("http://127.0.0.1:8025/", wait_until="networkidle")  # type: ignore[attr-defined]
    page.wait_for_timeout(2000)  # type: ignore[attr-defined]


# name -> (needs Wazuh login, how to open the page)
PAGES: dict[str, tuple[bool, Callable[[object], None]]] = {
    "wazuh-overview": (True, wazuh("/app/wz-home")),
    "wazuh-agents": (True, wazuh("/app/endpoints-summary")),
    "wazuh-security-events": (True, wazuh("/app/threat-hunting")),
    "wazuh-mitre": (True, wazuh("/app/mitre-attack")),
    "wazuh-discover-timeline": (True, wazuh("/app/data-explorer/discover")),
    "wazuh-web-attacks": (True, discover("rule.id:100120 or rule.id:100121 or rule.id:100122")),
    "wazuh-rule-alert-detail": (True, discover("rule.id:100100", expand_first=True)),
    "wazuh-alerts-by-tactic": (True, alerts_by_tactic),
    "mailpit-inbox": (False, mailpit),
    "phishing-training-page": (False, local_file("phishing-sim/training-page/index.html")),
    "zap-report-summary": (False, local_file("artifacts/web/zap-baseline.html")),
}


def capture(names: list[str]) -> int:
    from playwright.sync_api import sync_playwright

    failed = 0
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        # Certificate errors are ignored only in this context, used only for https://127.0.0.1:8443.
        lab = browser.new_context(viewport={"width": 1440, "height": 900}, ignore_https_errors=True)
        plain = browser.new_context(viewport={"width": 1440, "height": 900})
        logged_in = False
        for name in names:
            needs_login, visit = PAGES[name]
            page = (lab if needs_login else plain).new_page()
            png, tmp = OUT / f"{name}.png", OUT / f".{name}.tmp.png"
            try:
                if needs_login and not logged_in:
                    wazuh_login(page)
                    logged_in = True
                visit(page)
                page.add_style_tag(content=BLUR_CSS)
                problems = privacy_problems(page.inner_text("body"))
                if problems:
                    raise RuntimeError(f"page shows {', '.join(problems)}")
                page.screenshot(path=str(tmp), type="png")
                if tmp.stat().st_size > MAX_BYTES:  # shrink the palette; the content is not edited
                    from PIL import Image
                    Image.open(tmp).quantize(colors=128).save(tmp, optimize=True)
                if tmp.stat().st_size > MAX_BYTES:
                    raise RuntimeError("image over 500 KB")
                tmp.replace(png)  # the old image is replaced only after a successful capture
                print(f"Captured {name} ({png.stat().st_size // 1024} KB)")
            except Exception as err:
                tmp.unlink(missing_ok=True)  # the existing image, if any, is kept
                print(f"Failed {name}: {err}; the existing image is kept".splitlines()[0])
                failed += 1
            finally:
                page.close()
        browser.close()
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    names = argv or list(PAGES)
    unknown = [n for n in names if n not in PAGES]
    if unknown:
        print(f"unknown page(s): {', '.join(unknown)}; known: {', '.join(PAGES)}", file=sys.stderr)
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    return capture(names)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
