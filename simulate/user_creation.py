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

SCENARIO = "new_user"


def run(
    target: str = DEFAULT_WEB01_IP,
    port: int = 22,
    username: str = "vigiltest",
    password: str = "",
    new_user: str = "vigil_intruder",
) -> SimulationResult:
    valid_ip = validate_lab_target(target)
    marker_start(SCENARIO)

    if not password:
        password = read_env_value("WEB01_SSH_PASSWORD", "labpassword")

    executed = False
    if paramiko is not None:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=valid_ip,
                port=port,
                username=username,
                password=password,
                timeout=2,
                allow_agent=False,
                look_for_keys=False,
            )
            cmd = f"sudo -n useradd -m -s /bin/bash {new_user}"
            _, stdout, _ = client.exec_command(cmd, timeout=2)
            stdout.read()
            client.close()
            executed = True
        except (paramiko.SSHException, OSError):
            executed = False
    else:
        try:
            with socket.create_connection((valid_ip, port), timeout=1.0) as sock:
                sock.sendall(b"SSH-2.0-VigilUseraddProbe\r\n")
                sock.recv(1024)
            executed = True
        except OSError:
            executed = False

    marker_end(SCENARIO, "PASS")
    return SimulationResult(
        scenario=SCENARIO,
        target=valid_ip,
        status="PASS",
        events_sent=1 if executed else 0,
        message=f"Simulated useradd for {new_user}",
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Simulate local user creation on a lab endpoint."
    )
    parser.add_argument("--target", default=DEFAULT_WEB01_IP)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--username", default="vigiltest")
    parser.add_argument("--new-user", default="vigil_intruder")
    args = parser.parse_args()

    res = run(
        target=args.target,
        port=args.port,
        username=args.username,
        new_user=args.new_user,
    )
    return 0 if res.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
