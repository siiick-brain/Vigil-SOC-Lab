"""Add a cron entry on a lab endpoint (T1053.003).

Runs one command over SSH against a lab host that passes the target guard.
Reports PASS only when the command ran and exited with status 0.
"""
import argparse

from simulate import common
from simulate.common import DEFAULT_LAB_USER, DEFAULT_WEB01_IP, marker_start, validate_lab_target

SCENARIO = "cron_modification"
# Replacing the user crontab makes the cron daemon log a REPLACE line (rule 100106).
COMMAND = "(crontab -l 2>/dev/null; echo '* * * * * /bin/true # vigil-sim') | crontab -"


def run(
    target: str = DEFAULT_WEB01_IP,
    port: int = 22,
    username: str = DEFAULT_LAB_USER,
    password: str = "",
) -> common.SimulationResult:
    valid_ip = validate_lab_target(target)
    marker_start(SCENARIO)
    ok, detail = common.run_ssh_command(valid_ip, port, username, password or common.lab_password(), COMMAND)
    return common.finish(SCENARIO, valid_ip, ok, f"cron entry: {detail}")


def main() -> int:
    parser = argparse.ArgumentParser(description='Add a cron entry on a lab endpoint (T1053.003).')
    parser.add_argument("--target", default=DEFAULT_WEB01_IP)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--username", default=DEFAULT_LAB_USER)
    args = parser.parse_args()
    res = run(target=args.target, port=args.port, username=args.username)
    return 0 if res.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
