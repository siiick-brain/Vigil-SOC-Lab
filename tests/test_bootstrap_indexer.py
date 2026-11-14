from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from tools.bootstrap_indexer import bootstrap_indexer
from tools.bootstrap_indexer import _run


def write_env(root: Path) -> None:
    (root / ".env").write_text(
        "INDEXER_PASSWORD=fake-indexer-password\n"
        "DASHBOARD_SERVICE_PASSWORD=fake-dashboard-service-password\n",
        encoding="utf-8",
    )


def test_indexer_bootstrap_initializes_security_and_rotates_default_users(
    tmp_path: Path,
) -> None:
    write_env(tmp_path)
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(command: list[str], **kwargs: object) -> CompletedProcess[str]:
        calls.append((command, kwargs))
        if "ps" in command:
            output = "indexer-container\n"
        elif any("--user" in argument for argument in command):
            output = "200"
        else:
            output = "503"
        return CompletedProcess(command, 0, stdout=output, stderr="")

    with patch("tools.bootstrap_indexer.subprocess.run", side_effect=fake_run):
        bootstrap_indexer(tmp_path)

    commands = [command for command, _ in calls]
    assert any("securityadmin.sh" in " ".join(command) for command in commands)
    password_command = next(
        command for command in commands if "wazuh-passwords-tool.sh" in " ".join(command)
    )
    assert "kibanaserver" in " ".join(password_command)
    assert "admin" in " ".join(password_command)
    assert "wazuh-passwords-tool.sh" in " ".join(password_command)
    assert " -v" in " ".join(password_command)
    assert "fake-indexer-password" not in " ".join(password_command)
    assert "fake-dashboard-service-password" not in " ".join(password_command)
    assert "/dev/shm/vigil-indexer-passwords." in " ".join(password_command)
    assert "trap cleanup EXIT" in " ".join(password_command)
    assert 'rm -f "$password_file"' in " ".join(password_command)
    assert 'ln -s "$config_dir" /etc/wazuh-indexer' in " ".join(password_command)
    assert "network.host: localhost" in " ".join(password_command)
    assert "tr -d '\\r'" in " ".join(password_command)
    assert "shim_dir=" in " ".join(password_command)
    assert (
        'if [ "$1" = "-q" ] && [ "$2" = "wazuh-indexer" ]; then exit 0; fi'
        in " ".join(password_command)
    )
    assert 'PATH="$shim_dir:$PATH"' in " ".join(password_command)
    command_text = "\n".join(" ".join(command) for command in commands)
    assert '--user "admin:$INDEXER_PASSWORD"' in command_text
    assert '--user "kibanaserver:$DASHBOARD_SERVICE_PASSWORD"' in command_text
    auth_command = next(
        command
        for command in commands
        if any('--user "admin:$INDEXER_PASSWORD"' in arg for arg in command)
    )
    assert auth_command.index("--env") < auth_command.index("indexer-container")
    assert any(
        "fake-indexer-password" in str(kwargs.get("env"))
        for _, kwargs in calls
    )


def test_indexer_bootstrap_skips_securityadmin_when_already_initialized(
    tmp_path: Path,
) -> None:
    write_env(tmp_path)
    commands: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: object) -> CompletedProcess[str]:
        commands.append(command)
        if "ps" in command:
            output = "indexer-container\n"
        elif any("--user" in argument for argument in command):
            output = "200"
        else:
            output = "401"
        return CompletedProcess(command, 0, stdout=output, stderr="")

    with patch("tools.bootstrap_indexer.subprocess.run", side_effect=fake_run):
        bootstrap_indexer(tmp_path)

    assert not any("securityadmin.sh" in " ".join(command) for command in commands)
    assert any("wazuh-passwords-tool.sh" in " ".join(command) for command in commands)


def test_indexer_bootstrap_rejects_missing_credentials(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("INDEXER_PASSWORD=\n", encoding="utf-8")

    with (
        patch("tools.bootstrap_indexer.subprocess.run") as run,
        pytest.raises(ValueError, match="required in .env"),
    ):
        bootstrap_indexer(tmp_path)

    run.assert_not_called()


def test_indexer_bootstrap_rejects_unexpected_readiness_status(
    tmp_path: Path,
) -> None:
    write_env(tmp_path)

    def fake_run(command: list[str], **kwargs: object) -> CompletedProcess[str]:
        output = "indexer-container\n" if "ps" in command else "500"
        return CompletedProcess(command, 0, stdout=output, stderr="")

    with (
        patch("tools.bootstrap_indexer.subprocess.run", side_effect=fake_run),
        pytest.raises(RuntimeError, match="unexpected HTTP status"),
    ):
        bootstrap_indexer(tmp_path)


def test_indexer_bootstrap_fails_when_configured_accounts_are_rejected(
    tmp_path: Path,
) -> None:
    write_env(tmp_path)

    def fake_run(command: list[str], **kwargs: object) -> CompletedProcess[str]:
        if "ps" in command:
            output = "indexer-container\n"
        elif "curl" in command:
            output = "401"
        else:
            output = ""
        return CompletedProcess(command, 0, stdout=output, stderr="")

    with (
        patch("tools.bootstrap_indexer.subprocess.run", side_effect=fake_run),
        pytest.raises(RuntimeError, match="admin authentication"),
    ):
        bootstrap_indexer(tmp_path)


def test_indexer_bootstrap_errors_redact_environment_secrets(
    tmp_path: Path,
) -> None:
    environment = {"INDEXER_PASSWORD": "fake-indexer-password"}
    failure = CompletedProcess(
        ["docker"], 1, stdout="", stderr="failure fake-indexer-password"
    )

    with (
        patch("tools.bootstrap_indexer.subprocess.run", return_value=failure),
        pytest.raises(RuntimeError) as error,
    ):
        _run(["docker"], tmp_path, environment)

    assert "fake-indexer-password" not in str(error.value)
    assert "[REDACTED]" in str(error.value)
