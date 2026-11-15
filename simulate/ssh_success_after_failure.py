"""Failed SSH logins followed by a successful one from the same source (T1110, T1078).

Reports PASS only when every wrong password was rejected and the final login succeeded.
"""
import argparse

from simulate import common
from simulate.common import DEFAULT_LAB_USER, DEFAULT_WEB01_IP, marker_start, validate_lab_target

SCENARIO = "ssh_success_after_failures"


def _login(ip: str, port: int, username: str, password: str) -> str:
    client = common.paramiko.SSHClient()
    client.set_missing_host_key_policy(common.paramiko.AutoAddPolicy())
    try:
        client.connect(hostname=ip, port=port, username=username, password=password,
                       timeout=10, allow_agent=False, look_for_keys=False)
        return "accepted"
    except common.paramiko.AuthenticationException:
        return "rejected"
    except (common.paramiko.SSHException, OSError) as err:
        return type(err).__name__
    finally:
        client.close()


def run(
    target: str = DEFAULT_WEB01_IP,
    port: int = 22,
    username: str = DEFAULT_LAB_USER,
    failed_attempts: int = 3,
    valid_password: str = "",
) -> common.SimulationResult:
    valid_ip = validate_lab_target(target)
    marker_start(SCENARIO)
    valid_password = valid_password or common.lab_password()
    if common.paramiko is None:
        return common.finish(SCENARIO, valid_ip, False, "paramiko is not installed")
    if not valid_password:
        return common.finish(SCENARIO, valid_ip, False, "endpoint password is not set in .env")
    for idx in range(failed_attempts):
        outcome = _login(valid_ip, port, username, f"wrong_guess_{idx}")
        if outcome != "rejected":
            return common.finish(SCENARIO, valid_ip, False, f"wrong password attempt {idx}: {outcome}")
    final = _login(valid_ip, port, username, valid_password)
    return common.finish(SCENARIO, valid_ip, final == "accepted",
                         f"{failed_attempts} rejected logins then final login {final}", events=failed_attempts + 1)


def main() -> int:
    parser = argparse.ArgumentParser(description="Failed SSH logins then a successful one on a lab endpoint.")
    parser.add_argument("--target", default=DEFAULT_WEB01_IP)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--username", default=DEFAULT_LAB_USER)
    parser.add_argument("--failed-attempts", type=int, default=3)
    args = parser.parse_args()
    res = run(target=args.target, port=args.port, username=args.username, failed_attempts=args.failed_attempts)
    return 0 if res.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
