"""SSH password guessing against a lab endpoint (T1110.001).

Uses the cached SecLists list from scripts/fetch_wordlist.py. Reports PASS only when
every attempt reached sshd and was rejected, so the endpoint logged each failure.
"""
import argparse
from pathlib import Path

from scripts.fetch_wordlist import DEFAULT_OUTPUT_PATH, fetch_wordlist
from simulate import common
from simulate.common import DEFAULT_LAB_USER, DEFAULT_WEB01_IP, marker_start, validate_lab_target

SCENARIO = "ssh_brute_force"


def _passwords(wordlist_path: Path | None, attempts: int) -> list[str]:
    if wordlist_path is None:
        wordlist_path = DEFAULT_OUTPUT_PATH
        if not wordlist_path.is_file():
            wordlist_path = fetch_wordlist(output_path=wordlist_path)
    words: list[str] = []
    if wordlist_path.is_file():
        words = [p.strip() for p in wordlist_path.read_text(encoding="utf-8").splitlines() if p.strip()]
    return (words or [f"invalid_pass_{i}" for i in range(attempts)])[:attempts]


def run(
    target: str = DEFAULT_WEB01_IP,
    port: int = 22,
    username: str = DEFAULT_LAB_USER,
    attempts: int = 6,
    wordlist_path: Path | None = None,
) -> common.SimulationResult:
    valid_ip = validate_lab_target(target)
    marker_start(SCENARIO)
    passwords = _passwords(wordlist_path, attempts)
    if common.paramiko is None:
        return common.finish(SCENARIO, valid_ip, False, "paramiko is not installed")
    failures = 0
    for pwd in passwords:
        client = common.paramiko.SSHClient()
        client.set_missing_host_key_policy(common.paramiko.AutoAddPolicy())
        try:
            client.connect(hostname=valid_ip, port=port, username=username, password=pwd,
                           timeout=10, allow_agent=False, look_for_keys=False)
        except common.paramiko.AuthenticationException:
            failures += 1
        except (common.paramiko.SSHException, OSError) as err:
            return common.finish(SCENARIO, valid_ip, False, f"stopped after {failures} failures: {type(err).__name__}")
        else:
            return common.finish(SCENARIO, valid_ip, False,
                                 "a list password was accepted; change the endpoint password")
        finally:
            client.close()
    ok = failures == len(passwords) and failures > 0
    return common.finish(SCENARIO, valid_ip, ok, f"{failures} rejected SSH logins", events=failures)


def main() -> int:
    parser = argparse.ArgumentParser(description="SSH password guessing against a lab endpoint.")
    parser.add_argument("--target", default=DEFAULT_WEB01_IP)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--username", default=DEFAULT_LAB_USER)
    parser.add_argument("--attempts", type=int, default=6)
    args = parser.parse_args()
    res = run(target=args.target, port=args.port, username=args.username, attempts=args.attempts)
    return 0 if res.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
