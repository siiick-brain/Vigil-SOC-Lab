import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURES_DIR = ROOT / "tests" / "fixtures"


def generate_fixtures(
    auth_log_path: Path | None = None,
    secure_log_path: Path | None = None,
) -> tuple[Path, Path]:
    if auth_log_path is None:
        auth_log_path = DEFAULT_FIXTURES_DIR / "auth.log"
    if secure_log_path is None:
        secure_log_path = DEFAULT_FIXTURES_DIR / "secure"

    auth_log_path.parent.mkdir(parents=True, exist_ok=True)
    secure_log_path.parent.mkdir(parents=True, exist_ok=True)

    auth_lines = [
        # Normal baseline morning logins (Monday Nov 2, 2026)
        "Nov  2 09:00:15 web01 sshd[1001]: Accepted publickey for labuser from 172.30.0.20 port 41234 ssh2",
        "Nov  2 09:05:22 web01 sudo:  labuser : TTY=pts/0 ; PWD=/home/labuser ; USER=root ; COMMAND=/usr/bin/apt update",  # noqa: E501 (verbatim command or sample)
        "Nov  2 09:30:00 web01 sshd[1010]: Accepted password for analyst from 172.30.0.20 port 41236 ssh2",
        # Benign su session
        "Nov  2 10:15:40 web01 su: (to root) labuser on pts/0",
        # New local user addition
        "Nov  2 10:30:12 web01 useradd[1105]: new user: name=deployer, UID=1003, GID=1003, home=/home/deployer, shell=/bin/bash",  # noqa: E501 (verbatim command or sample)
        # SSH brute force attack (5 failures in rapid succession)
        "Nov  2 11:00:01 web01 sshd[1201]: Failed password for invalid user admin from 172.30.0.80 port 55101 ssh2",
        "Nov  2 11:00:03 web01 sshd[1202]: Failed password for invalid user root from 172.30.0.80 port 55102 ssh2",
        "Nov  2 11:00:05 web01 sshd[1203]: Failed password for invalid user test from 172.30.0.80 port 55103 ssh2",
        "Nov  2 11:00:07 web01 sshd[1204]: Failed password for vigiltest from 172.30.0.80 port 55104 ssh2",
        "Nov  2 11:00:09 web01 sshd[1205]: Failed password for vigiltest from 172.30.0.80 port 55105 ssh2",
        # SSH brute force followed by success
        "Nov  2 12:10:01 web01 sshd[1301]: Failed password for vigiltest from 172.30.0.82 port 56101 ssh2",
        "Nov  2 12:10:03 web01 sshd[1302]: Failed password for vigiltest from 172.30.0.82 port 56102 ssh2",
        "Nov  2 12:10:05 web01 sshd[1303]: Accepted password for vigiltest from 172.30.0.82 port 56103 ssh2",
        # Sudo to shell
        "Nov  2 12:11:00 web01 sudo:  vigiltest : TTY=pts/1 ; PWD=/home/vigiltest ; USER=root ; COMMAND=/bin/bash",
        # Off-hours login (Sunday Nov 1 at 03:15:00)
        "Nov  1 03:15:00 web01 sshd[1401]: Accepted password for labuser from 172.30.0.20 port 42100 ssh2",
        # New source address
        "Nov  2 15:45:00 web01 sshd[1501]: Accepted password for labuser from 172.30.0.99 port 43100 ssh2",
    ]

    secure_lines = [
        # RHEL / Rocky secure log format
        "Nov  2 09:00:10 db01 sshd[2001]: Accepted publickey for dba from 172.30.0.21 port 39101 ssh2",
        "Nov  2 09:12:00 db01 sudo:  dba : TTY=pts/0 ; PWD=/var/lib ; USER=root ; COMMAND=/usr/bin/systemctl status postgresql",  # noqa: E501 (verbatim command or sample)
        "Nov  2 11:15:01 db01 sshd[2101]: Failed password for invalid user guest from 172.30.0.80 port 57101 ssh2",
        "Nov  2 11:15:03 db01 sshd[2102]: Failed password for invalid user guest from 172.30.0.80 port 57102 ssh2",
        "Nov  2 11:15:05 db01 sshd[2103]: Failed password for invalid user guest from 172.30.0.80 port 57103 ssh2",
        "Nov  2 11:15:07 db01 sshd[2104]: Failed password for invalid user guest from 172.30.0.80 port 57104 ssh2",
        "Nov  2 11:15:09 db01 sshd[2105]: Failed password for invalid user guest from 172.30.0.80 port 57105 ssh2",
        "Nov  2 11:15:15 db01 sshd[2106]: Accepted password for dba from 172.30.0.80 port 57106 ssh2",
        "Nov  2 14:00:00 db01 useradd[2201]: new user: name=appsvc, UID=1004",
    ]

    auth_log_path.write_text("\n".join(auth_lines) + "\n", encoding="utf-8")
    secure_log_path.write_text("\n".join(secure_lines) + "\n", encoding="utf-8")
    return auth_log_path, secure_log_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate synthetic auth.log and secure fixtures for log analysis."
    )
    parser.add_argument("--outdir", type=Path, default=DEFAULT_FIXTURES_DIR)
    args = parser.parse_args()

    auth, sec = generate_fixtures(
        auth_log_path=args.outdir / "auth.log",
        secure_log_path=args.outdir / "secure",
    )
    print(f"Generated synthetic fixtures: {auth} and {sec}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
