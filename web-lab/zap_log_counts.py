"""Count the nginx access log lines in each ZAP scan window and how many carry an attack marker.

    python web-lab/zap_log_counts.py > artifacts/web/zap-access-log-counts.json

Windows are the scan start and end times (UTC) printed by web-lab/zap_scan.py runs on 2026-11-16.
Markers are plain substrings, so this shows what the request lines contained, independent of any rule.
"""
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = {"baseline": ("10:37:42", "10:39:31"), "active": ("10:39:41", "10:51:19")}
DAY = "16/Nov/2026"
MARKERS = {
    "quote": ["'", "%27"],
    "angle_bracket": ["<", "%3c"],
    "dot_dot": ["..", "%2e%2e", ".%2e", "%2e."],
    "union_or_select": ["union", "select"],
}
STAMP = re.compile(r"\[(\d\d/\w{3}/\d{4}):(\d\d:\d\d:\d\d) ")


def log_lines() -> list[str]:
    compose = ["docker", "compose", "--env-file", ".env", "-f", str(ROOT / "lab" / "compose.yml")]
    nginx = subprocess.run([*compose, "ps", "-q", "nginx"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    return subprocess.run(["docker", "exec", nginx, "cat", "/var/log/nginx/lab/lab-access.log"],
                          capture_output=True, text=True, check=True).stdout.splitlines()


def count(lines: list[str]) -> dict:
    result = {}
    for scan, (start, end) in WINDOWS.items():
        window = []
        for line in lines:
            m = STAMP.search(line)
            if m and m.group(1) == DAY and start <= m.group(2) <= end:
                window.append(line.split('"')[1].lower() if '"' in line else "")
        result[scan] = {"window_utc": [start, end], "requests": len(window),
                        "lines_with": {k: sum(any(s in r for s in v) for r in window) for k, v in MARKERS.items()}}
    return result


if __name__ == "__main__":
    json.dump({"generated": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "scans": count(log_lines())},
              sys.stdout, indent=1)
    print()
