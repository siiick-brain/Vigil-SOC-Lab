"""Append to authorized_keys on a lab endpoint (T1098.004).

Runs one command over SSH against a lab host that passes the target guard.
Reports PASS only when the command ran and exited with status 0.
"""
import argparse

from simulate import common
from simulate.common import DEFAULT_LAB_USER, DEFAULT_WEB01_IP, marker_start, validate_lab_target

SCENARIO = "authorized_keys_change"
COMMAND = "mkdir -p ~/.ssh && echo '# vigil test key' >> ~/.ssh/authorized_keys"


def run(
    target: str = DEFAULT_WEB01_IP,
    port: int = 22,
    username: str = DEFAULT_LAB_USER,
    password: str = "",
) -> common.SimulationResult:
    valid_ip = validate_lab_target(target)
    marker_start(SCENARIO)
    ok, detail = common.run_ssh_command(valid_ip, port, username, password or common.lab_password(), COMMAND)
    return common.finish(SCENARIO, valid_ip, ok, f"authorized_keys change: {detail}")


def main() -> int:
    parser = argparse.ArgumentParser(description='Append to authorized_keys on a lab endpoint (T1098.004).')
    parser.add_argument("--target", default=DEFAULT_WEB01_IP)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--username", default=DEFAULT_LAB_USER)
    args = parser.parse_args()
    res = run(target=args.target, port=args.port, username=args.username)
    return 0 if res.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
