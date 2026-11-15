import argparse
import errno
import socket
import subprocess
import sys
from pathlib import Path

from simulate.common import (
    DEFAULT_FIREWALL_IP,
    DEFAULT_WEB01_IP,
    SimulationResult,
    marker_end,
    marker_start,
    validate_lab_target,
)

SCENARIO = "port_scan"
DEFAULT_PORTS = (21, 22, 80, 443, 3306, 5432, 8080, 9200, 9999)
# nmap 7.98-r2 (published 2026-01-29), pinned by digest.
PINNED_NMAP_IMAGE = "instrumentisto/nmap:7.98-r2@sha256:96f6ed194519b62421a1a1c57809e65a7f94d2aa1c8c25676f247e5e148c0827"


def run_socket_scan(target_ip: str, ports: tuple[int, ...] = DEFAULT_PORTS) -> int:
    # connect_ex returns an errno instead of raising. Only these outcomes mean a SYN reached the
    # target: connected, refused, or no answer (a firewall drop). Unreachable networks do not count.
    reached = {0, errno.ECONNREFUSED, errno.EAGAIN, errno.EWOULDBLOCK, errno.ETIMEDOUT, errno.EINPROGRESS}
    probed = 0
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                if sock.connect_ex((target_ip, port)) in reached:
                    probed += 1
        except OSError:
            pass
    return probed


def run(
    target: str = DEFAULT_FIREWALL_IP,
    ports: tuple[int, ...] = DEFAULT_PORTS,
    use_container_nmap: bool = True,
) -> SimulationResult:
    valid_ip = validate_lab_target(target)
    marker_start(SCENARIO)

    probed_count = 0
    used_nmap = False

    if use_container_nmap:
        port_list = ",".join(str(p) for p in ports)
        try:
            cmd = [
                "docker",
                "run",
                "--rm",
                "--network",
                "vigil-soc-lab",
                PINNED_NMAP_IMAGE,
                "-sT",
                "-Pn",
                f"-p{port_list}",
                valid_ip,
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0 and f"Nmap scan report for {valid_ip}" in proc.stdout:
                used_nmap = True
                probed_count = len(ports)
        except (subprocess.SubprocessError, OSError):
            used_nmap = False

    if not used_nmap:
        probed_count = run_socket_scan(valid_ip, ports)

    # PASS only when every port was probed (nmap reported on the target, or each socket probe was sent).
    status = "PASS" if probed_count == len(ports) else "FAIL"
    marker_end(SCENARIO, status)
    return SimulationResult(
        scenario=SCENARIO,
        target=valid_ip,
        status=status,
        events_sent=probed_count,
        message=f"Port scan completed against {probed_count} ports (nmap={used_nmap})",
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Simulate port scan against an allowed lab host."
    )
    parser.add_argument("--target", default=DEFAULT_FIREWALL_IP)
    parser.add_argument(
        "--fallback-only",
        action="store_true",
        help="Use Python socket scanner directly without container nmap",
    )
    args = parser.parse_args()

    res = run(target=args.target, use_container_nmap=not args.fallback_only)
    return 0 if res.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
