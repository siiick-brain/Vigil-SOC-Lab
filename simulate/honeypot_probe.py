"""Probe the Cowrie honeypot: failed logins, one success, a few commands, then one download.

Rules 100123 to 100131 (docs/honeypot.md). The probe talks only to the honeypot on the lab subnet
and asks it to fetch one harmless text file from the lab nginx; any other target or URL is refused.
It reports PASS only when every wrong password was rejected, the fake account logged in and
Cowrie's wget reported the file as saved.
"""
import argparse
import time
from urllib.parse import urlsplit

from simulate import common
from simulate.common import marker_start, validate_lab_target

SCENARIO = "honeypot_probe"
DEFAULT_COWRIE_IP = "172.30.0.90"
DEFAULT_COWRIE_PORT = 2222
LAB_FILE_URL = "http://172.30.0.71/lab-files/honeypot-probe.txt"
COMMANDS = ("uname -a", "id", "cat /etc/hostname")


def check_download_url(url: str) -> str:
    """Allow only the lab nginx file the honeypot is configured to reach."""
    parts = urlsplit(url)
    if url != LAB_FILE_URL or parts.scheme != "http" or parts.port is not None:
        raise ValueError(f"Refusing download URL '{url}': only {LAB_FILE_URL} is allowed")
    validate_lab_target(parts.hostname or "")
    return url


def _login(ip: str, port: int, username: str, password: str):  # type: ignore[no-untyped-def]
    """Return (outcome, client). The caller closes the client when outcome is 'accepted'."""
    client = common.paramiko.SSHClient()
    client.set_missing_host_key_policy(common.paramiko.AutoAddPolicy())
    try:
        client.connect(hostname=ip, port=port, username=username, password=password,
                       timeout=10, allow_agent=False, look_for_keys=False)
        return "accepted", client
    except common.paramiko.AuthenticationException:
        client.close()
        return "rejected", None
    except (common.paramiko.SSHException, OSError) as err:
        client.close()
        return type(err).__name__, None


def _read_until(channel, marker: str, timeout: float) -> str:  # type: ignore[no-untyped-def]
    """Read shell output until marker appears or timeout passes."""
    output = ""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and marker not in output:
        if channel.recv_ready():
            output += channel.recv(4096).decode("utf-8", "replace")
        else:
            time.sleep(0.2)
    return output


def run(
    target: str = DEFAULT_COWRIE_IP,
    port: int = DEFAULT_COWRIE_PORT,
    failed_attempts: int = 5,
    download_url: str = LAB_FILE_URL,
    timeout: float = 30.0,
) -> common.SimulationResult:
    valid_ip = validate_lab_target(target)
    url = check_download_url(download_url)
    marker_start(SCENARIO)
    username = common.read_env_value("COWRIE_LAB_USERNAME")
    password = common.read_env_value("COWRIE_LAB_PASSWORD")
    if common.paramiko is None:
        return common.finish(SCENARIO, valid_ip, False, "paramiko is not installed")
    if not username or not password:
        return common.finish(SCENARIO, valid_ip, False, "honeypot account is not set in .env")
    for idx in range(failed_attempts):
        outcome, _ = _login(valid_ip, port, username, f"probe-wrong-{idx}")
        if outcome != "rejected":
            return common.finish(SCENARIO, valid_ip, False, f"wrong password attempt {idx}: {outcome}")
    outcome, client = _login(valid_ip, port, username, password)
    if outcome != "accepted":
        return common.finish(SCENARIO, valid_ip, False, f"honeypot login {outcome}")
    try:
        channel = client.invoke_shell()
        _read_until(channel, "$", timeout)
        for command in COMMANDS:
            channel.send(f"{command}\n")
            _read_until(channel, "$", timeout)
        channel.send(f"wget {url}\n")
        saved = "saved" in _read_until(channel, "saved", timeout)
        channel.send("exit\n")
    except (common.paramiko.SSHException, OSError) as err:
        return common.finish(SCENARIO, valid_ip, False, f"shell failed: {type(err).__name__}")
    finally:
        client.close()
    events = failed_attempts + 1 + len(COMMANDS) + 1
    return common.finish(SCENARIO, valid_ip, saved,
                         f"{failed_attempts} rejected logins, login accepted, {len(COMMANDS)} commands, "
                         f"download {'saved' if saved else 'not saved'}", events=events)


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe the lab Cowrie honeypot (lab subnet only).")
    parser.add_argument("--target", default=DEFAULT_COWRIE_IP)
    parser.add_argument("--port", type=int, default=DEFAULT_COWRIE_PORT)
    parser.add_argument("--failed-attempts", type=int, default=5)
    parser.add_argument("--download-url", default=LAB_FILE_URL)
    args = parser.parse_args()
    res = run(target=args.target, port=args.port, failed_attempts=args.failed_attempts,
              download_url=args.download_url)
    print(res.message, flush=True)
    return 0 if res.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
