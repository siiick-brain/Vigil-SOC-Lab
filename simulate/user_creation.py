"""Create a local user on a lab endpoint (T1136.001).

Runs useradd through sudo over SSH against a lab host that passes the target guard.
Reports PASS only when the command exited with status 0.
"""
import argparse
import re

from simulate import common
from simulate.common import DEFAULT_LAB_USER, DEFAULT_WEB01_IP, marker_start, validate_lab_target

SCENARIO = "new_user"
# Remove a user left by an earlier run so the useradd event happens on every run.
COMMAND = "sudo -n userdel -r {new_user} >/dev/null 2>&1; sudo -n useradd -m -s /bin/bash {new_user}"


def run(
    target: str = DEFAULT_WEB01_IP,
    port: int = 22,
    username: str = DEFAULT_LAB_USER,
    password: str = "",
    new_user: str = "vigil_intruder",
) -> common.SimulationResult:
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", new_user):
        raise ValueError(f"Refusing unsafe user name: {new_user!r}")
    valid_ip = validate_lab_target(target)
    marker_start(SCENARIO)
    ok, detail = common.run_ssh_command(
        valid_ip, port, username, password or common.lab_password(), COMMAND.format(new_user=new_user))
    return common.finish(SCENARIO, valid_ip, ok, f"useradd {new_user}: {detail}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a local user on a lab endpoint (T1136.001).")
    parser.add_argument("--target", default=DEFAULT_WEB01_IP)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--username", default=DEFAULT_LAB_USER)
    args = parser.parse_args()
    # The endpoint sudoers entry allows only vigil_intruder, so the name is not a CLI option.
    res = run(target=args.target, port=args.port, username=args.username)
    return 0 if res.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
