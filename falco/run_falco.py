"""Run Falco with the lab rules, trigger the three behaviours in web01 and forward lab events to Wazuh.

    python falco/run_falco.py

Falco needs a privileged container to load its eBPF probe. It runs without the Docker socket and
sees every container on the Docker host, so only events from the lab's own containers are kept.
They are saved to artifacts/falco/web01-events.json and appended to the manager file that its
localfile entry reads (/var/ossec/logs/falco/events.json).
"""
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FALCO = "falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e"
NAME, MANAGER, WEB01 = "vigil-falco", "vigil-soc-lab-manager-1", "vigil-soc-lab-web01-1"
OUT = ROOT / "artifacts" / "falco" / "web01-events.json"
FALCO_EVENTS = "/var/ossec/logs/falco/events.json"


def docker(*args: str, stdin: str | None = None) -> str:
    return subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True, check=True).stdout


def lab_container_ids() -> set[str]:
    ids = docker("ps", "-q", "--filter", "label=com.docker.compose.project=vigil-soc-lab").split()
    return {i[:12] for i in ids}


def lab_only(events: list[dict[str, Any]], ids: set[str]) -> list[dict[str, Any]]:
    return [e for e in events if e.get("output_fields", {}).get("container.id") in ids]


def main() -> int:
    ids = lab_container_ids()
    web01 = docker("inspect", WEB01, "--format", "{{.Id}}").strip()[:12]
    docker("rm", "-f", NAME) if NAME in docker("ps", "-a", "--format", "{{.Names}}") else None
    # No network: Falco reads kernel events and writes a local file; it needs nothing else.
    docker("run", "-d", "--name", NAME, "--privileged", "--network", "none", "-v", "/proc:/host/proc:ro",
           "-v", f"{ROOT / 'falco'}:/vigil:ro", FALCO, "falco", "-o", "engine.kind=modern_ebpf",
           "-r", "/vigil/vigil_falco_rules.yaml", "-o", "json_output=true", "-o", "file_output.enabled=true",
           "-o", "file_output.filename=/tmp/events.json", "-o", "stdout_output.enabled=false")
    try:
        time.sleep(25)  # probe load
        start = datetime.now(timezone.utc).isoformat(timespec="seconds")
        docker("exec", WEB01, "head", "-c", "1", "/etc/shadow")
        docker("exec", WEB01, "sh", "-c", "echo vigil > /etc/vigil-falco-test; rm -f /etc/vigil-falco-test")
        time.sleep(10)
        raw = docker("exec", NAME, "cat", "/tmp/events.json")
        logs = subprocess.run(["docker", "logs", NAME], capture_output=True, text=True).stderr.splitlines()
        startup = [line for line in logs if "modern" in line.lower() or "TOCTOU" in line]
    finally:
        docker("rm", "-f", NAME)
    events = lab_only([json.loads(line) for line in raw.splitlines() if line.strip()], ids)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"trigger_utc": start, "container_id": web01, "raw_event_count": len(raw.splitlines()),
                               "events": events}, indent=1) + "\n", encoding="utf-8")
    (OUT.parent / "falco-startup.log").write_text("\n".join(startup) + "\n", encoding="utf-8")
    lines = "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events)
    folder = FALCO_EVENTS.rsplit("/", 1)[0]
    docker("exec", "-i", MANAGER, "sh", "-c",
           f"mkdir -p {folder} && cat >> {FALCO_EVENTS} && chown -R wazuh:wazuh {folder}", stdin=lines)
    print(f"kept {len(events)} lab events of {len(raw.splitlines())}; forwarded to {FALCO_EVENTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
