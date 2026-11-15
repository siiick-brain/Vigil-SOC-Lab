import ipaddress
import os
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LAB_SUBNET = os.environ.get("LAB_SUBNET", "172.30.0.0/24")
DEFAULT_WEB01_IP = "172.30.0.20"
DEFAULT_DB01_IP = "172.30.0.21"
DEFAULT_FIREWALL_IP = "172.30.0.30"


@dataclass
class SimulationResult:
    scenario: str
    target: str
    status: str
    events_sent: int = 0
    message: str = ""


def marker_start(scenario: str) -> None:
    print(f"START {scenario}", flush=True)


def marker_end(scenario: str, status: str = "PASS") -> None:
    print(f"END {scenario} {status}", flush=True)


def validate_lab_target(target: str, allowed_subnet: str = DEFAULT_LAB_SUBNET) -> str:
    try:
        network = ipaddress.ip_network(allowed_subnet, strict=False)
    except ValueError as error:
        raise ValueError(f"Invalid lab subnet configuration: {error}") from None

    try:
        ip = ipaddress.ip_address(target)
        resolved_ip = str(ip)
    except ValueError:
        try:
            resolved_ip = socket.gethostbyname(target)
            ip = ipaddress.ip_address(resolved_ip)
        except (socket.gaierror, ValueError):
            raise ValueError(
                f"Refusing target '{target}': target is outside the lab subnet {allowed_subnet}"
            ) from None

    if ip.is_loopback or ip.is_unspecified or ip.is_reserved or ip.is_multicast:
        raise ValueError(
            f"Refusing target '{target}' ({resolved_ip}): target is outside the lab subnet {allowed_subnet}"
        )

    if ip not in network:
        raise ValueError(
            f"Refusing target '{target}' ({resolved_ip}): target is outside the lab subnet {allowed_subnet}"
        )

    return resolved_ip


def read_env_value(key: str, default: str = "") -> str:
    env_file = ROOT / ".env"
    if env_file.is_file():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                if k.strip() == key:
                    return v.strip().strip('"').strip("'")
    return os.environ.get(key, default)


try:
    import paramiko
except ImportError:  # the simulations report FAIL instead of pretending
    paramiko = None

DEFAULT_LAB_USER = "labuser"


def lab_password(env_key: str = "WEB01_SSH_PASSWORD") -> str:
    """Endpoint SSH password from .env. Empty when unset; there is no built-in default."""
    return read_env_value(env_key, "")


def run_ssh_command(
    ip: str, port: int, username: str, password: str, command: str, timeout: float = 10.0
) -> tuple[bool, str]:
    """Run one command over SSH. Returns (True, ...) only when it exits with status 0."""
    if paramiko is None:
        return False, "paramiko is not installed"
    if not password:
        return False, "endpoint password is not set in .env"
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(hostname=ip, port=port, username=username, password=password,
                       timeout=timeout, allow_agent=False, look_for_keys=False)
        _, stdout, _ = client.exec_command(command, timeout=timeout)
        # exec_command's timeout covers reads only; wait for the exit status with a bound.
        if not stdout.channel.status_event.wait(timeout):
            return False, f"command did not finish within {timeout} seconds"
        code = stdout.channel.recv_exit_status()
        return code == 0, f"exit status {code}"
    except paramiko.AuthenticationException:
        return False, "authentication failed"
    except (paramiko.SSHException, OSError) as err:
        return False, type(err).__name__
    finally:
        client.close()


def finish(scenario: str, ip: str, ok: bool, message: str, events: int = 1) -> SimulationResult:
    status = "PASS" if ok else "FAIL"
    marker_end(scenario, status)
    return SimulationResult(scenario=scenario, target=ip, status=status,
                            events_sent=events if ok else 0, message=message)
