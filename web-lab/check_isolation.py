"""Check that Juice Shop's network cannot reach the lab's core services.

    python web-lab/check_isolation.py > artifacts/web/isolation-check.txt

Addresses come from docker inspect at run time. Each target is probed twice: from vigil-soc-lab as a
control (it must answer, so the service is really listening there) and from vigil-soc-web (it must not).
"""
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NETSHOOT = "nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"
LAB, WEB = "vigil-soc-lab", "vigil-soc-web"
TARGETS = [("manager", 55000), ("indexer", 9200), ("web01", 22)]


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, check=False)


def lab_ip(service: str) -> str:
    compose = ["docker", "compose", "--env-file", ".env", "-f", str(ROOT / "lab" / "compose.yml")]
    cid = subprocess.run([*compose, "ps", "-q", service], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    networks = json.loads(run("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid).stdout)
    return next(n["IPAddress"] for name, n in networks.items() if name == LAB)


def probe(network: str, ip: str, port: int) -> int:
    return run("docker", "run", "--rm", "--network", network, NETSHOOT, "nc", "-z", "-w", "3", ip, str(port)).returncode


def main() -> int:
    print(f"Isolation check {datetime.now(UTC):%Y-%m-%dT%H:%M:%SZ} (nc -z, 3 s timeout, pinned netshoot)")
    ok = True
    for service, port in TARGETS:
        ip = lab_ip(service)
        control, isolated = probe(LAB, ip, port), probe(WEB, ip, port)
        ok &= control == 0 and isolated != 0
        print(f"{service} {ip}:{port}  from {LAB}: exit {control}  from {WEB}: exit {isolated}")
    juice = probe(WEB, "vigil-juice-shop", 3000)
    ok &= juice == 0
    print(f"juice-shop vigil-juice-shop:3000  from {WEB}: exit {juice}")
    print("RESULT:", "isolated" if ok else "NOT isolated or a control failed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
