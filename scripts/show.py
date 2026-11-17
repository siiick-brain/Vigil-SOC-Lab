"""Print lab output for terminal screenshots, with short command lines and no host paths.

    python scripts/show.py authlog | timeline | wireguard | tshark NAME [FILTER] | nmap | zeek-conn | falco

Each view runs the real tool or reads a recorded artifact and prints its output unchanged.
Scratch files go to simulate/.cache/ (ignored by git).
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from simulate.common import validate_lab_target  # noqa: E402
from simulate.port_scan import PINNED_NMAP_IMAGE  # noqa: E402
from tools.lab_docker import LAB_NETWORK, NETSHOOT  # noqa: E402

CACHE = ROOT / "simulate" / ".cache"
FIREWALL_IP = "172.30.0.30"


def run(*args: str) -> None:
    proc = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=False)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    if proc.returncode:
        raise SystemExit(proc.returncode)


def authlog() -> None:
    run(sys.executable, "-m", "tools.make_fixtures", "--outdir", "simulate/.cache/fixtures")
    run(sys.executable, "-m", "tools.auth_log_analyzer", "--input", "simulate/.cache/fixtures/auth.log",
        "--output-md", "simulate/.cache/authlog.md")
    print((CACHE / "authlog.md").read_text(encoding="utf-8"))


def timeline() -> None:
    run(sys.executable, "-m", "tools.build_timeline", "--input", "artifacts/incidents/ex-2026-11-15-alerts.json",
        "--output", "simulate/.cache/timeline.md")
    print((CACHE / "timeline.md").read_text(encoding="utf-8"))


def tshark(name: str, display_filter: str = "") -> None:
    pcap = ROOT / "network-lab" / "pcaps" / f"{name}.pcap"
    if not pcap.is_file():
        raise SystemExit(f"no pcap named {name}")
    extra = ["-Y", display_filter] if display_filter else []
    run("docker", "run", "--rm", "--network", "none", "-v", f"{pcap.parent}:/pcaps:ro", NETSHOOT,
        "tshark", "-n", "-r", f"/pcaps/{name}.pcap", *extra)


def nmap() -> None:
    target = validate_lab_target(FIREWALL_IP)  # refuses anything outside the lab subnet
    run("docker", "run", "--rm", "--network", LAB_NETWORK, PINNED_NMAP_IMAGE, "-Pn", "-n", "-p", "21-25,80,443,8080",
        target)


def zeek_conn() -> None:
    fields = ["ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "conn_state", "history"]
    print("  ".join(fields))
    log = ROOT / "artifacts" / "zeek" / "tcp-handshake" / "conn.log"
    for line in log.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        print("  ".join(str(record.get(f, "-")) for f in fields))


def falco() -> None:
    data = json.loads((ROOT / "artifacts" / "falco" / "web01-events.json").read_text(encoding="utf-8"))
    print(f"trigger {data['trigger_utc']}  raw events {data['raw_event_count']}  kept {len(data['events'])}")
    for event in data["events"]:
        print(f"{event['time'][:19]}  {event['priority']:8} {event['rule']}")


def wireguard() -> None:
    run(sys.executable, "network-lab/wireguard/run_tunnel.py")
    print((ROOT / "artifacts" / "network" / "wireguard-run.txt").read_text(encoding="utf-8"))


def main(argv: list[str]) -> int:
    views = {"authlog": authlog, "timeline": timeline, "wireguard": wireguard, "nmap": nmap,
             "zeek-conn": zeek_conn, "falco": falco}
    if argv and argv[0] == "tshark" and len(argv) in (2, 3):
        tshark(*argv[1:])
    elif len(argv) == 1 and argv[0] in views:
        views[argv[0]]()
    else:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
