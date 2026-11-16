"""Replay the web attack requests against the lab nginx and record what it logged.

    python web-lab/replay_attacks.py            # send requests, write artifacts/web/attack-requests.log
    INDEXER_PASSWORD=... python web-lab/replay_attacks.py --counts   # also count alerts per rule

Requests come from a short-lived container on the internal lab network, so they never leave it.
The only accepted target is http://vigil-nginx.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))

from zap_scan import NETWORK, TARGET, check_target

NETSHOOT = "nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"
CLIENT_IP = "172.30.0.57"
LOG = "/var/log/nginx/lab/lab-access.log"
OUT = ROOT / "artifacts" / "web"
SEARCH = "/rest/products/search?q="
# Request paths exactly as sent (curl --path-as-is keeps the dots and encodings).
REQUESTS = [
    SEARCH + "qwert%27))%20UNION%20SELECT%20id,email,password,4,5,6,7,8,9%20FROM%20Users--",
    SEARCH + "apple'%20OR%20'a'='a",
    SEARCH + "1%20OR%201=1",
    SEARCH + "apple'))%20UNION/**/SELECT%201--",
    SEARCH + "apple'%20AND%20sleep(5)--",
    SEARCH + "%3Cscript%3Ealert(1)%3C/script%3E",
    SEARCH + "%3Cimg%20src=x%20onerror=alert(1)%3E",
    SEARCH + "%22%20onmouseover=%22alert(1)",
    "/ftp/..%2F..%2F..%2Fetc%2Fpasswd",
    "/ftp/.%2e/.%2e/etc/passwd",
    "/ftp/%252e%252e%252fetc%252fpasswd",
    SEARCH + "apple",
    SEARCH + "select%20apples%20from%20the%20orchard",
    SEARCH + "onion",
]


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True).stdout


def nginx_log() -> list[str]:
    container = docker("compose", "--env-file", ".env", "-f", str(ROOT / "lab" / "compose.yml"), "ps", "-q", "nginx").strip()
    if not container:
        raise RuntimeError("the lab nginx container is not running")
    return docker("exec", container, "cat", LOG).splitlines()


def replay() -> list[str]:
    check_target(TARGET)
    before = len(nginx_log())
    # One curl, no shell: each URL gets its own -o, and the requests go out in order.
    urls = [arg for path in REQUESTS for arg in ("-o", "/dev/null", check_target(TARGET) + path)]
    docker("run", "--rm", "--network", NETWORK, "--ip", CLIENT_IP, NETSHOOT, "curl", "-s", "--path-as-is", "-g", *urls)
    time.sleep(2)
    return [line for line in nginx_log()[before:] if line.startswith(CLIENT_IP + " ")]


def counts(password: str, since: str) -> dict:
    from tools.indexer_client import search_alerts

    query = {"size": 0, "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}},
                                                      {"term": {"data.srcip": CLIENT_IP}}]}},
             "aggs": {"r": {"terms": {"field": "rule.id", "size": 30}}}}
    result = search_alerts("https://127.0.0.1:9200", password, {**query, "size": 100})
    alerts = sorted((h["_source"]["data"].get("url", ""), h["_source"]["rule"]["id"]) for h in result["hits"]["hits"])
    return {"window_start": since, "query": query,
            "counts": {b["key"]: b["doc_count"] for b in result["aggregations"]["r"]["buckets"]},
            "alerts": [{"url": url, "rule": rule} for url, rule in alerts]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--counts", action="store_true", help="wait, then count alerts from the client address")
    args = parser.parse_args()
    since = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = replay()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "attack-requests.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{len(lines)} of {len(REQUESTS)} requests logged")
    if args.counts:
        from tools.indexer_client import read_indexer_password

        password = os.environ.get("INDEXER_PASSWORD") or read_indexer_password(ROOT / ".env")
        time.sleep(30)  # alerts reach the indexer through filebeat
        result = counts(password, since)
        (OUT / "attack-requests-indexer-counts.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
        print(result["counts"])
    return 0 if len(lines) == len(REQUESTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
