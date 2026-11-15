"""A simulation reports PASS only when it performed its action against a lab host."""
import importlib
import inspect
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import simulate.common as common  # noqa: E402

EXEC_MODULES = ["sudo_shell", "user_creation", "cron_modification", "log_truncation", "authorized_keys_change"]
ALL_SSH_MODULES = EXEC_MODULES + ["ssh_brute_force", "ssh_success_after_failure"]
TARGET = "172.30.0.20"


class AuthFailed(Exception):
    pass


class SSHError(Exception):
    pass


def fake_paramiko(exit_status: int = 0, connect_error: Exception | None = None, good_password: str = "right",
                  finishes: bool = True):
    """Minimal stand-in for paramiko that records commands."""
    log: dict[str, list] = {"commands": [], "passwords": []}

    class Event:
        def wait(self, timeout=None) -> bool:
            return finishes

    class Channel:
        status_event = Event()

        def recv_exit_status(self) -> int:
            if not finishes:
                raise AssertionError("would block forever")
            return exit_status

    class Stdout:
        channel = Channel()

        def read(self) -> bytes:
            return b""

    class Client:
        def set_missing_host_key_policy(self, _policy) -> None:
            pass

        def connect(self, hostname, port, username, password, **_kw) -> None:
            log["passwords"].append(password)
            if connect_error is not None:
                raise connect_error
            if password != good_password:
                raise AuthFailed("bad password")

        def exec_command(self, command, timeout=None):
            log["commands"].append(command)
            return None, Stdout(), None

        def close(self) -> None:
            pass

    module = SimpleNamespace(
        SSHClient=Client,
        AutoAddPolicy=lambda: None,
        AuthenticationException=AuthFailed,
        SSHException=SSHError,
    )
    return module, log


def _load(name: str):
    return importlib.import_module(f"simulate.{name}")


@pytest.mark.parametrize("name", ALL_SSH_MODULES)
def test_default_user_exists_on_endpoints(name: str) -> None:
    assert inspect.signature(_load(name).run).parameters["username"].default == "labuser"


@pytest.mark.parametrize("name", EXEC_MODULES)
def test_exec_simulation_fails_without_paramiko(name, monkeypatch, capsys) -> None:
    monkeypatch.setattr(common, "paramiko", None)
    res = _load(name).run(target=TARGET, password="right")
    assert res.status == "FAIL" and "paramiko" in res.message
    assert f"END {_load(name).SCENARIO} FAIL" in capsys.readouterr().out


@pytest.mark.parametrize("name", EXEC_MODULES)
def test_exec_simulation_passes_only_on_exit_zero(name, monkeypatch) -> None:
    module, log = fake_paramiko(exit_status=0)
    monkeypatch.setattr(common, "paramiko", module)
    assert _load(name).run(target=TARGET, password="right").status == "PASS"
    assert len(log["commands"]) == 1
    module, _ = fake_paramiko(exit_status=1)
    monkeypatch.setattr(common, "paramiko", module)
    assert _load(name).run(target=TARGET, password="right").status == "FAIL"


@pytest.mark.parametrize("name", EXEC_MODULES)
def test_exec_simulation_fails_without_a_password(name, monkeypatch) -> None:
    module, log = fake_paramiko()
    monkeypatch.setattr(common, "paramiko", module)
    monkeypatch.setattr(common, "read_env_value", lambda key, default="": default)
    res = _load(name).run(target=TARGET)
    assert res.status == "FAIL" and log["passwords"] == []


def test_log_truncation_command_does_not_mask_failure() -> None:
    assert "|| true" not in _load("log_truncation").COMMAND


def test_brute_force_fails_without_paramiko(monkeypatch, tmp_path) -> None:
    mod = _load("ssh_brute_force")
    monkeypatch.setattr(common, "paramiko", None)
    words = tmp_path / "w.txt"
    words.write_text("a\nb\n", encoding="utf-8")
    assert mod.run(target=TARGET, attempts=2, wordlist_path=words).status == "FAIL"


def test_brute_force_counts_only_authentication_failures(monkeypatch, tmp_path) -> None:
    mod = _load("ssh_brute_force")
    words = tmp_path / "w.txt"
    words.write_text("a\nb\nc\n", encoding="utf-8")
    module, _ = fake_paramiko()
    monkeypatch.setattr(common, "paramiko", module)
    res = mod.run(target=TARGET, attempts=3, wordlist_path=words)
    assert res.status == "PASS" and res.events_sent == 3
    module, _ = fake_paramiko(connect_error=OSError("refused"))
    monkeypatch.setattr(common, "paramiko", module)
    res = mod.run(target=TARGET, attempts=3, wordlist_path=words)
    assert res.status == "FAIL" and res.events_sent == 0


def test_success_after_failures_requires_the_final_login(monkeypatch) -> None:
    mod = _load("ssh_success_after_failure")
    module, log = fake_paramiko(good_password="right")
    monkeypatch.setattr(common, "paramiko", module)
    res = mod.run(target=TARGET, failed_attempts=3, valid_password="right")
    assert res.status == "PASS" and log["passwords"][-1] == "right" and len(log["passwords"]) == 4
    module, _ = fake_paramiko(good_password="other")
    monkeypatch.setattr(common, "paramiko", module)
    assert mod.run(target=TARGET, failed_attempts=3, valid_password="right").status == "FAIL"


def test_hung_remote_command_fails_instead_of_blocking(monkeypatch) -> None:
    module, _ = fake_paramiko(finishes=False)
    monkeypatch.setattr(common, "paramiko", module)
    res = _load("sudo_shell").run(target=TARGET, password="right")
    assert res.status == "FAIL" and "did not finish" in res.message


def test_port_scan_nmap_image_is_digest_pinned() -> None:
    import re
    assert re.fullmatch(r"instrumentisto/nmap:[\w.-]+@sha256:[0-9a-f]{64}", _load("port_scan").PINNED_NMAP_IMAGE)


def test_port_scan_passes_only_with_an_nmap_report_for_the_target(monkeypatch) -> None:
    mod = _load("port_scan")
    report = SimpleNamespace(returncode=0, stdout="Nmap scan report for 172.30.0.30\n22/tcp filtered ssh\n", stderr="")
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: report)
    res = mod.run(target="172.30.0.30")
    assert res.status == "PASS" and "nmap=True" in res.message


def test_port_scan_fails_when_no_probe_can_be_sent(monkeypatch) -> None:
    mod = _load("port_scan")
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="no docker"))

    class BrokenSocket:
        def __init__(self, *a, **k):
            raise OSError("network unreachable")

    monkeypatch.setattr(mod.socket, "socket", BrokenSocket)
    res = mod.run(target="172.30.0.30")
    assert res.status == "FAIL"


def test_port_scan_does_not_count_unreachable_network_as_a_probe(monkeypatch) -> None:
    mod = _load("port_scan")
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr=""))

    class UnreachableSocket:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def settimeout(self, t): pass
        def connect_ex(self, addr): return 101  # ENETUNREACH

    monkeypatch.setattr(mod.socket, "socket", UnreachableSocket)
    assert mod.run(target="172.30.0.30").status == "FAIL"
