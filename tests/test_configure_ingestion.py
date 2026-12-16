from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from tools.configure_ingestion import (
    configure_manager_config,
    configure_running_manager,
)

DEFAULT_CONFIG = """<ossec_config>
  <global><alerts_log>yes</alerts_log></global>
</ossec_config>
<ossec_config>
  <localfile><location>/var/ossec/logs/active-responses.log</location></localfile>
</ossec_config>
"""


def test_manager_ingestion_config_adds_lab_syslog_and_json_inputs(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "ossec.conf"
    config_path.write_text(DEFAULT_CONFIG, encoding="utf-8")

    changed = configure_manager_config(config_path)
    content = config_path.read_text(encoding="utf-8")

    assert changed is True
    assert "<connection>syslog</connection>" in content
    assert "<port>514</port>" in content
    assert "<protocol>tcp</protocol>" in content
    assert "<allowed-ips>172.30.0.30</allowed-ips>" in content
    assert "<log_format>syslog</log_format>" in content
    assert "<location>/var/log/vigil/app.json</location>" in content


def test_manager_ingestion_config_enables_json_event_archives(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "ossec.conf"
    config_path.write_text(DEFAULT_CONFIG, encoding="utf-8")

    configure_manager_config(config_path)
    content = config_path.read_text(encoding="utf-8")

    assert content.count("<logall_json>yes</logall_json>") == 1
    assert "<logall_json>no</logall_json>" not in content


def test_manager_ingestion_config_is_idempotent(tmp_path: Path) -> None:
    config_path = tmp_path / "ossec.conf"
    config_path.write_text(DEFAULT_CONFIG, encoding="utf-8")

    assert configure_manager_config(config_path) is True
    assert configure_manager_config(config_path) is False
    assert config_path.read_text(encoding="utf-8").count("vigil-ingestion") == 1


def test_manager_ingestion_config_repairs_existing_app_log_format(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "ossec.conf"
    config_path.write_text(
        DEFAULT_CONFIG
        + """<!-- vigil-ingestion -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/vigil/app.json</location>
  </localfile>
</ossec_config>
""",
        encoding="utf-8",
    )

    configure_manager_config(config_path)
    content = config_path.read_text(encoding="utf-8")

    assert (
        "<localfile>\n"
        "    <log_format>syslog</log_format>\n"
        "    <location>/var/log/vigil/app.json</location>\n"
        "  </localfile>"
    ) in content


def test_manager_ingestion_config_enables_agent_enrollment_password(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "ossec.conf"
    config_path.write_text(
        DEFAULT_CONFIG
        + "<ossec_config><auth><use_password>no</use_password></auth></ossec_config>",
        encoding="utf-8",
    )

    configure_manager_config(config_path)
    content = config_path.read_text(encoding="utf-8")

    assert content.count("<use_password>yes</use_password>") == 1
    assert "<use_password>no</use_password>" not in content


def test_manager_ingestion_config_loads_custom_decoders_before_defaults(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "ossec.conf"
    config_path.write_text(
        DEFAULT_CONFIG
        + "<ossec_config><ruleset>\n"
        "  <decoder_dir>ruleset/decoders</decoder_dir>\n"
        "  <decoder_dir>etc/decoders</decoder_dir>\n"
        "</ruleset></ossec_config>\n",
        encoding="utf-8",
    )

    configure_manager_config(config_path)
    content = config_path.read_text(encoding="utf-8")

    assert content.index("<decoder_dir>etc/decoders</decoder_dir>") < content.index(
        "<decoder_dir>ruleset/decoders</decoder_dir>"
    )


def test_manager_ingestion_config_rejects_non_lab_firewall_address(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "ossec.conf"
    config_path.write_text(DEFAULT_CONFIG, encoding="utf-8")

    with pytest.raises(ValueError, match="lab subnet"):
        configure_manager_config(config_path, firewall_ip="192.0.2.1")

    assert config_path.read_text(encoding="utf-8") == DEFAULT_CONFIG


def test_running_manager_setup_uses_mounted_decoders_and_restarts_manager() -> None:
    root = Path(__file__).resolve().parents[1]
    commands: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: object) -> CompletedProcess[str]:
        commands.append(command)
        if command[-3:] == ["ps", "-q", "manager"]:
            output = "manager-container\n"
        elif command[-1] == "status":
            output = (
                "wazuh-modulesd is running\n"
                "wazuh-logcollector is running\n"
                "wazuh-remoted is running\n"
                "wazuh-analysisd is running\n"
                "wazuh-authd is running\n"
                "wazuh-apid is running\n"
            )
        else:
            output = ""
        return_code = 1 if command[-1] in {"restart", "status"} else 0
        return CompletedProcess(command, return_code, stdout=output, stderr="")

    with patch("tools.configure_ingestion.subprocess.run", side_effect=fake_run):
        configure_running_manager(root)

    copied_tools = [
        command
        for command in commands
        if command[1] == "cp" and command[2].endswith("configure_ingestion.py")
    ]
    copied_decoders = [
        command
        for command in commands
        if command[1] == "cp" and "/var/ossec/etc/decoders/" in command[3]
    ]
    assert len(copied_tools) == 1
    assert copied_decoders == []
    assert commands[-2][-2:] == ["/var/ossec/bin/wazuh-control", "restart"]
    assert commands[-1][-2:] == ["/var/ossec/bin/wazuh-control", "status"]


def test_running_manager_setup_requires_essential_daemons() -> None:
    root = Path(__file__).resolve().parents[1]

    def fake_run(command: list[str], **kwargs: object) -> CompletedProcess[str]:
        output = "manager-container\n" if command[-3:] == ["ps", "-q", "manager"] else ""
        status = 1 if command[-1] == "status" else 0
        return CompletedProcess(command, status, stdout=output, stderr="")

    with (
        patch("tools.configure_ingestion.subprocess.run", side_effect=fake_run),
        pytest.raises(RuntimeError, match="required daemons"),
    ):
        configure_running_manager(root)


def test_running_manager_setup_fails_if_manager_is_not_running() -> None:
    root = Path(__file__).resolve().parents[1]

    with (
        patch(
            "tools.configure_ingestion.subprocess.run",
            return_value=CompletedProcess([], 0, stdout="", stderr=""),
        ),
        pytest.raises(RuntimeError, match="manager container is not running"),
    ):
        configure_running_manager(root)


DEFAULT_API_YAML = """host: ['0.0.0.0', '::']
port: 55000

# Modify API's intervals (time in seconds)
# intervals:
#   request_timeout: 10

logs:
  level: "info"
"""


def test_api_timeout_is_set_over_the_commented_default(tmp_path: Path) -> None:
    # Logtest sessions load the rule set and can exceed the 10 second default on a busy lab host.
    from tools.configure_ingestion import configure_api_timeout

    api = tmp_path / "api.yaml"
    api.write_text(DEFAULT_API_YAML, encoding="utf-8")
    assert configure_api_timeout(api, 30) is True
    text = api.read_text(encoding="utf-8")
    assert "\nintervals:\n  request_timeout: 30\n" in text
    assert configure_api_timeout(api, 30) is False
    assert api.read_text(encoding="utf-8") == text


def test_api_timeout_updates_an_existing_value(tmp_path: Path) -> None:
    from tools.configure_ingestion import configure_api_timeout

    api = tmp_path / "api.yaml"
    api.write_text("intervals:\n  request_timeout: 10\n", encoding="utf-8")
    assert configure_api_timeout(api, 30) is True
    assert api.read_text(encoding="utf-8") == "intervals:\n  request_timeout: 30\n"


def test_running_manager_setup_applies_api_timeout_before_restart() -> None:
    root = Path(__file__).resolve().parents[1]
    commands: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: object) -> CompletedProcess[str]:
        commands.append(command)
        out = "manager-container\n" if command[-3:] == ["ps", "-q", "manager"] else ""
        if command[-1] == "status":
            out = "".join(f"wazuh-{d} is running\n" for d in ("modulesd", "logcollector", "remoted", "analysisd", "authd", "apid"))
        return CompletedProcess(command, 0, stdout=out, stderr="")

    with patch("tools.configure_ingestion.subprocess.run", side_effect=fake_run):
        configure_running_manager(root)
    api_steps = [i for i, c in enumerate(commands) if "--api-config" in c]
    restart = next(i for i, c in enumerate(commands) if c[-1] == "restart")
    assert len(api_steps) == 1 and api_steps[0] < restart
    assert "/var/ossec/api/configuration/api.yaml" in commands[api_steps[0]]


def test_api_timeout_is_added_inside_an_existing_intervals_block(tmp_path: Path) -> None:
    from tools.configure_ingestion import configure_api_timeout

    api = tmp_path / "api.yaml"
    api.write_bytes(b"intervals:\r\n  other_key: 5\r\nlogs:\r\n  level: info\r\n")
    assert configure_api_timeout(api, 30) is True
    text = api.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert text.count("intervals:") == 1
    assert "intervals:\n  request_timeout: 30\n  other_key: 5\n" in text


def test_api_timeout_handles_comments_and_existing_indent(tmp_path: Path) -> None:
    from tools.configure_ingestion import configure_api_timeout

    api = tmp_path / "api.yaml"
    api.write_text("intervals:\n    request_timeout: 10  # seconds\n", encoding="utf-8")
    assert configure_api_timeout(api, 30) is True
    assert api.read_text(encoding="utf-8") == "intervals:\n    request_timeout: 30\n"
    api.write_text("intervals:\n    other_key: 5\n", encoding="utf-8")
    configure_api_timeout(api, 30)
    assert api.read_text(encoding="utf-8") == "intervals:\n    request_timeout: 30\n    other_key: 5\n"


def test_falco_input_is_added_once_as_json(tmp_path: Path) -> None:
    from tools.configure_ingestion import configure_falco_input

    conf = tmp_path / "ossec.conf"
    conf.write_text("<ossec_config>\n</ossec_config>\n", encoding="utf-8")
    assert configure_falco_input(conf) is True
    text = conf.read_text(encoding="utf-8")
    assert "<log_format>json</log_format>" in text
    assert "<location>/var/ossec/logs/falco/events.json</location>" in text
    assert configure_falco_input(conf) is False
    assert conf.read_text(encoding="utf-8") == text


def test_nginx_access_log_input_is_added_once(tmp_path: Path) -> None:
    from tools.configure_ingestion import configure_falco_input, configure_nginx_input

    conf = tmp_path / "ossec.conf"
    conf.write_text("<ossec_config>\n</ossec_config>\n", encoding="utf-8")
    assert configure_nginx_input(conf) is True
    assert configure_falco_input(conf) is True  # both inputs coexist
    text = conf.read_text(encoding="utf-8")
    assert "<location>/var/log/nginx-lab/lab-access.log</location>" in text
    assert text.count("<!-- vigil-nginx -->") == 1
    assert configure_nginx_input(conf) is False


def test_cowrie_json_input_is_added_once_next_to_the_other_inputs(tmp_path: Path) -> None:
    from tools.configure_ingestion import configure_cowrie_input, configure_falco_input, configure_nginx_input

    conf = tmp_path / "ossec.conf"
    conf.write_text("<ossec_config>\n</ossec_config>\n", encoding="utf-8")
    assert configure_cowrie_input(conf) is True
    assert configure_falco_input(conf) is True
    assert configure_nginx_input(conf) is True
    text = conf.read_text(encoding="utf-8")
    block = text.split("<!-- vigil-cowrie -->", 1)[1].split("</ossec_config>", 1)[0]
    assert "<log_format>json</log_format>" in block
    assert "<location>/var/log/cowrie/cowrie.json</location>" in block
    assert text.count("<!-- vigil-cowrie -->") == 1
    assert configure_cowrie_input(conf) is False
    assert conf.read_text(encoding="utf-8") == text


def test_main_adds_the_cowrie_input(tmp_path: Path, monkeypatch) -> None:
    import sys

    from tools import configure_ingestion

    conf = tmp_path / "ossec.conf"
    conf.write_text("<ossec_config>\n  <global>\n  </global>\n</ossec_config>\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["configure_ingestion.py", "--config", str(conf)])
    configure_ingestion.main()
    assert "<location>/var/log/cowrie/cowrie.json</location>" in conf.read_text(encoding="utf-8")


def test_manager_mounts_the_cowrie_log_volume_read_only() -> None:
    compose = (Path(__file__).resolve().parents[1] / "lab" / "compose.yml").read_text(encoding="utf-8")
    assert "      - cowrie-logs:/var/log/cowrie:ro\n" in compose


def test_rule_matching_runs_on_one_thread_and_the_setting_is_written_once(tmp_path: Path) -> None:
    from tools.configure_ingestion import configure_rule_matching_threads

    options = tmp_path / "local_internal_options.conf"
    options.write_text("# local_internal_options.conf\nwazuh_modules.debug=0\n", encoding="utf-8")
    assert configure_rule_matching_threads(options) is True
    assert options.read_text(encoding="utf-8") == (
        "# local_internal_options.conf\nwazuh_modules.debug=0\nanalysisd.rule_matching_threads=1\n")
    assert configure_rule_matching_threads(options) is False


def test_rule_matching_threads_replaces_an_earlier_value(tmp_path: Path) -> None:
    from tools.configure_ingestion import configure_rule_matching_threads

    options = tmp_path / "local_internal_options.conf"
    options.write_text("analysisd.rule_matching_threads=0\nanalysisd.rule_matching_threads = 4\n", encoding="utf-8")
    assert configure_rule_matching_threads(options) is True
    assert options.read_text(encoding="utf-8") == "analysisd.rule_matching_threads=1\n"
    missing = tmp_path / "absent.conf"
    assert configure_rule_matching_threads(missing) is True
    assert missing.read_text(encoding="utf-8") == "analysisd.rule_matching_threads=1\n"


def test_main_sets_one_rule_matching_thread_next_to_the_config(tmp_path: Path, monkeypatch) -> None:
    import sys

    from tools import configure_ingestion

    conf = tmp_path / "ossec.conf"
    conf.write_text("<ossec_config>\n  <global>\n  </global>\n</ossec_config>\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["configure_ingestion.py", "--config", str(conf)])
    configure_ingestion.main()
    assert "analysisd.rule_matching_threads=1" in (tmp_path / "local_internal_options.conf").read_text(
        encoding="utf-8")
