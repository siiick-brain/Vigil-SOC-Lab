"""Start Cowrie for the lab: user database from the environment, one download address, bounded logs.

The pinned image is distroless (no shell), so compose runs this file with the image's own Python.
It prepares four things and then runs twistd in this process (see docs/adr/0005-cowrie-honeypot.md):

1. etc/userdb.txt from COWRIE_LAB_USERNAME and COWRIE_LAB_PASSWORD (.env). One fixed fake account
   logs in; every other user and password fails, so a probe run is reproducible.
2. Cowrie refuses downloads from every private address. COWRIE_DOWNLOAD_ALLOW names the lab
   addresses that wget and curl may still reach (only the lab nginx in compose). An address outside
   the lab subnet is refused at startup.
3. The state folders Cowrie writes downloads and tty logs to, on the empty state tmpfs.
4. cowrie.json is renamed to cowrie.json.1 and Cowrie's JSON output reopened on a new cowrie.json
   when the file passes COWRIE_LOG_MAX_BYTES or the process gets SIGUSR1. Both steps run on the
   Twisted reactor thread, the only thread that writes log lines, so no line falls between them.
   COWRIE_LOG_KEEP old files are kept; older ones are deleted.
"""
from __future__ import annotations

import ipaddress
import os
import signal
import sys
import threading
from collections.abc import Callable
from pathlib import Path

LAB_SUBNET = ipaddress.ip_network("172.30.0.0/24")
COWRIE_HOME = Path("/cowrie/cowrie-git")
TWISTD_ARGS = ["twistd", "-n", "--umask=0022", "--pidfile=", "--logger",
               "cowrie.python.logfile.stdoutLogger", "cowrie"]


def write_userdb(etc_dir: Path, username: str, password: str) -> Path:
    """Write a user database that accepts exactly one username and password."""
    for name, value in (("COWRIE_LAB_USERNAME", username), ("COWRIE_LAB_PASSWORD", password)):
        if not value:
            raise ValueError(f"{name} is not set")
        # userdb.txt is colon separated and Cowrie reads /.../ as a regular expression; refuse both.
        if ":" in value or value.startswith("/") or value.startswith("!") or "\n" in value or value == "*":
            raise ValueError(f"{name} contains a character the Cowrie user database cannot hold")
    etc_dir.mkdir(parents=True, exist_ok=True)
    path = etc_dir / "userdb.txt"
    path.write_text(f"{username}:x:{password}\n", encoding="ascii")
    path.chmod(0o600)
    return path


STATE_DIRS = ("downloads", "tty")


def make_state_dirs(state_dir: Path) -> None:
    """Create the state folders Cowrie expects. The state tmpfs starts empty, and without downloads/
    Cowrie's wget fails silently before it prints anything."""
    for name in STATE_DIRS:
        (state_dir / name).mkdir(parents=True, exist_ok=True)


def parse_allowlist(value: str) -> frozenset[str]:
    """Addresses the honeypot may download from. Each must be one address inside the lab subnet."""
    allowed = set()
    for item in filter(None, (part.strip() for part in value.split(","))):
        address = ipaddress.ip_address(item)
        if address not in LAB_SUBNET:
            raise ValueError(f"download address {item} is outside the lab subnet {LAB_SUBNET}")
        allowed.add(str(address))
    return frozenset(allowed)


def allow_addresses(original: Callable[[object], bool], allowed: frozenset[str]) -> Callable[[object], bool]:
    """Wrap Cowrie's blocklist check so that only the named addresses pass; everything else is unchanged."""
    def is_blocked(ip: object) -> bool:
        if str(ip) in allowed:
            return False
        return original(ip)
    return is_blocked


# Cowrie's jsonlog outputs, recorded as they start, so a rotation can reopen their file.
JSON_OUTPUTS: list[object] = []


def reopen_outputs(log_file: Path, outputs: list[object]) -> None:
    """Point every recorded plain jsonlog output at a new file at log_file, then close the old one."""
    for output in outputs:
        old = getattr(output, "outfile", None)
        output.outfile = log_file.open("a", encoding="utf-8")  # type: ignore[attr-defined]
        if old is not None:
            old.close()


def rotate(log_file: Path, keep: int, reopen: Callable[[], None] | None = None) -> bool:
    """Rename the log to .1 (shifting older files), then reopen the writer on a new, empty log.

    A renamed file keeps its inode, so a reader holding it open (Wazuh logcollector) can finish it
    before following the name to the new file. Returns False if there was nothing to do.
    """
    if not log_file.is_file() or log_file.stat().st_size == 0:
        return False
    for index in range(keep, 0, -1):
        older = log_file.with_name(f"{log_file.name}.{index}")
        if index == keep:
            older.unlink(missing_ok=True)
        elif older.exists():
            older.rename(log_file.with_name(f"{log_file.name}.{index + 1}"))
    log_file.rename(log_file.with_name(f"{log_file.name}.1"))
    if reopen is not None:
        reopen()
    log_file.touch()  # the healthcheck and the manager expect the file even before the next line
    return True


def rotation_loop(log_file: Path, max_bytes: int, keep: int, wake: threading.Event,
                  interval: float = 30.0, rotate_now: Callable[[], bool] | None = None) -> None:
    """Rotate when the file passes max_bytes (checked every interval) or when wake is set."""
    rotate_now = rotate_now or (lambda: rotate(log_file, keep))
    while True:
        forced = wake.wait(interval)
        wake.clear()
        try:
            size = log_file.stat().st_size if log_file.is_file() else 0
            if forced or size > max_bytes:
                if rotate_now():
                    print(f"vigil-launch: rotated {log_file.name} ({'signal' if forced else 'size'})", flush=True)
        except OSError as error:  # a failed rotation must not stop the honeypot
            print(f"vigil-launch: rotation failed: {type(error).__name__}", flush=True)


def main() -> None:
    write_userdb(COWRIE_HOME / "etc", os.environ.get("COWRIE_LAB_USERNAME", ""),
                 os.environ.get("COWRIE_LAB_PASSWORD", ""))
    allowed = parse_allowlist(os.environ.get("COWRIE_DOWNLOAD_ALLOW", ""))
    make_state_dirs(COWRIE_HOME / "var" / "lib" / "cowrie")

    import cowrie.core.network as network  # the image's Cowrie, imported after the checks above

    network._is_blocked = allow_addresses(network._is_blocked, allowed)  # noqa: SLF001

    import cowrie.output.jsonlog as jsonlog

    original_start = jsonlog.Output.start

    def recorded_start(output: object) -> None:
        original_start(output)
        JSON_OUTPUTS.append(output)

    jsonlog.Output.start = recorded_start

    log_file = COWRIE_HOME / "var" / "log" / "cowrie" / "cowrie.json"
    keep = int(os.environ.get("COWRIE_LOG_KEEP", "4"))

    def rotate_on_reactor() -> bool:
        from twisted.internet import reactor
        from twisted.internet.threads import blockingCallFromThread

        result: bool = blockingCallFromThread(reactor, rotate, log_file, keep,
                                              lambda: reopen_outputs(log_file, JSON_OUTPUTS))
        return result

    wake = threading.Event()
    signal.signal(signal.SIGUSR1, lambda *_: wake.set())
    threading.Thread(target=rotation_loop, daemon=True,
                     args=(log_file, int(os.environ.get("COWRIE_LOG_MAX_BYTES", "5242880")), keep, wake),
                     kwargs={"rotate_now": rotate_on_reactor}).start()
    print(f"vigil-launch: userdb written, download allowlist {sorted(allowed)}", flush=True)

    from twisted.scripts.twistd import run

    sys.argv = TWISTD_ARGS
    run()


if __name__ == "__main__":
    main()
