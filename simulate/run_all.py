import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCENARIOS = (
    ("ssh_brute_force", "test_ssh_brute_force_positive_sample_matches_custom_rule"),
    (
        "ssh_success_after_failures",
        "test_ssh_success_after_failures_positive_sample_matches_custom_rule",
    ),
    ("sudo_shell", "test_sudo_shell_positive_sample_matches_custom_rule"),
    ("new_user", "test_new_user_positive_sample_matches_custom_rule"),
    ("cron_modification", "test_cron_modification_positive_sample_matches_custom_rule"),
    ("log_truncation", "test_log_truncation_positive_sample_matches_custom_rule"),
    (
        "authorized_keys_change",
        "test_authorized_keys_change_positive_sample_matches_custom_rule",
    ),
    ("port_scan", "test_port_scan_positive_sample_matches_correlated_rule"),
    ("honeypot_probe", "test_honeypot_transfer_command_then_download_matches_correlated_rule"),
)


def run_live() -> int:
    import simulate.authorized_keys_change as auth_keys
    import simulate.cron_modification as cron_mod
    import simulate.honeypot_probe as honeypot_probe
    import simulate.log_truncation as log_trunc
    import simulate.port_scan as port_scan
    import simulate.ssh_brute_force as brute_force
    import simulate.ssh_success_after_failure as ssh_success
    import simulate.sudo_shell as sudo_shell
    import simulate.user_creation as user_create

    modules = (
        ("ssh_brute_force", brute_force),
        ("ssh_success_after_failures", ssh_success),
        ("sudo_shell", sudo_shell),
        ("new_user", user_create),
        ("cron_modification", cron_mod),
        ("log_truncation", log_trunc),
        ("authorized_keys_change", auth_keys),
        ("port_scan", port_scan),
        ("honeypot_probe", honeypot_probe),
    )

    failed = False
    for _, mod in modules:
        try:
            res = mod.run()
            if res.status != "PASS":
                failed = True
        except Exception as err:
            print(f"Simulation error: {err}", file=sys.stderr)
            failed = True
    return int(failed)


def run_replay() -> int:
    print("Replaying fixed log samples through local Wazuh logtest; no endpoints contacted.")
    failed = False
    for scenario, test_name in SCENARIOS:
        print(f"START {scenario}", flush=True)
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                f"tests/test_rules.py::{test_name}",
            ],
            cwd=ROOT,
            check=False,
        )
        status = "PASS" if result.returncode == 0 else "FAIL"
        print(f"END {scenario} {status}", flush=True)
        failed = failed or result.returncode != 0
    return int(failed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run attack simulations against the lab in order."
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Run active simulations against lab endpoints instead of logtest replay",
    )
    if argv is None and len(sys.argv) > 1 and "pytest" in sys.argv[0]:
        args, _ = parser.parse_known_args([])
    else:
        args, _ = parser.parse_known_args(argv)

    if args.live:
        return run_live()
    return run_replay()


if __name__ == "__main__":
    raise SystemExit(main())
