import argparse
import socket
import sys
from pathlib import Path

try:
    import paramiko
except ImportError:
    paramiko = None

from simulate.common import (
    DEFAULT_WEB01_IP,
    SimulationResult,
    marker_end,
    marker_start,
    read_env_value,
    validate_lab_target,
)

SCENARIO = "ssh_success_after_failures"


def run(
    target: str = DEFAULT_WEB01_IP,
    port: int = 22,
    username: str = "vigiltest",
    failed_attempts: int = 3,
    valid_password: str = "",
) -> SimulationResult:
    valid_ip = validate_lab_target(target)
    marker_start(SCENARIO)

    if not valid_password:
        valid_password = read_env_value("WEB01_SSH_PASSWORD", "labpassword")

    attempts_made = 0
    if paramiko is not None:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        for idx in range(failed_attempts):
            try:
                client.connect(
                    hostname=valid_ip,
                    port=port,
                    username=username,
                    password=f"wrong_guess_{idx}",
                    timeout=2,
                    allow_agent=False,
                    look_for_keys=False,
                )
                client.close()
            except paramiko.AuthenticationException:
                attempts_made += 1
            except (paramiko.SSHException, OSError):
                attempts_made += 1
                break

        try:
            client.connect(
                hostname=valid_ip,
                port=port,
                username=username,
                password=valid_password,
                timeout=2,
                allow_agent=False,
                look_for_keys=False,
            )
            client.close()
            attempts_made += 1
        except (paramiko.AuthenticationException, paramiko.SSHException, OSError):
            attempts_made += 1
    else:
        for _ in range(failed_attempts + 1):
            try:
                with socket.create_connection((valid_ip, port), timeout=1.0) as sock:
                    sock.sendall(b"SSH-2.0-VigilSuccessProbe\r\n")
                    sock.recv(1024)
            except OSError:
                pass
            attempts_made += 1

    marker_end(SCENARIO, "PASS")
    return SimulationResult(
        scenario=SCENARIO,
        target=valid_ip,
        status="PASS",
        events_sent=attempts_made,
        message="Simulated authentication failures followed by login attempt",
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Simulate SSH brute force followed by a successful login."
    )
    parser.add_argument("--target", default=DEFAULT_WEB01_IP)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--username", default="vigiltest")
    parser.add_argument("--failures", type=int, default=3)
    args = parser.parse_args()

    res = run(
        target=args.target,
        port=args.port,
        username=args.username,
        failed_attempts=args.failures,
    )
    return 0 if res.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
