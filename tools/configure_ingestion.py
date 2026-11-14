import argparse
import ipaddress
import re
import subprocess
from pathlib import Path


LAB_NETWORK = ipaddress.ip_network("172.30.0.0/24")
CONFIG_MARKER = "<!-- vigil-ingestion -->"


def configure_manager_config(config_path: Path, firewall_ip: str = "172.30.0.30") -> bool:
    address = ipaddress.ip_address(firewall_ip)
    if address not in LAB_NETWORK:
        raise ValueError("firewall_ip must belong to the lab subnet")

    original = config_path.read_text(encoding="utf-8")
    content = original
    if CONFIG_MARKER not in content:
        content, auth_count = re.subn(
            r"(<auth\b[^>]*>.*?<use_password>)(?:no|yes)(</use_password>.*?</auth>)",
            r"\g<1>yes\g<2>",
            content,
            count=1,
            flags=re.DOTALL,
        )
        auth_config = ""
        if not auth_count:
            auth_config = (
                "  <auth>\n"
                "    <use_password>yes</use_password>\n"
                "  </auth>\n"
            )

        addition = f"""{CONFIG_MARKER}
<ossec_config>
{auth_config}  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>tcp</protocol>
    <allowed-ips>{address}</allowed-ips>
  </remote>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/vigil/app.json</location>
  </localfile>
</ossec_config>
"""
        content = f"{content.rstrip()}\n\n{addition}"
    else:
        managed_start = content.index(CONFIG_MARKER)
        managed_end = content.find("</ossec_config>", managed_start)
        if managed_end == -1:
            raise ValueError("marked ingestion configuration is incomplete")

        managed_content = content[managed_start:managed_end]
        app_input = next(
            (
                match
                for match in re.finditer(
                    r"<localfile\b[^>]*>.*?</localfile>",
                    managed_content,
                    flags=re.DOTALL,
                )
                if re.search(
                    r"<location>\s*/var/log/vigil/app\.json\s*</location>",
                    match.group(),
                )
            ),
            None,
        )

        if app_input is None:
            raise ValueError(
                "marked ingestion configuration has no application log input"
            )

        app_block = app_input.group()
        updated_block, format_count = re.subn(
            r"(<log_format>)\s*[^<]*\s*(</log_format>)",
            r"\g<1>syslog\g<2>",
            app_block,
            count=1,
        )
        if not format_count:
            raise ValueError("application log input has no log format")

        block_start = managed_start + app_input.start()
        block_end = managed_start + app_input.end()
        content = content[:block_start] + updated_block + content[block_end:]

    global_match = re.search(
        r"(<global\b[^>]*>)(.*?)(</global>)",
        content,
        flags=re.DOTALL,
    )
    if global_match:
        global_body = global_match.group(2)
        if re.search(r"<logall_json>\s*(?:yes|no)\s*</logall_json>", global_body):
            global_body = re.sub(
                r"<logall_json>\s*(?:yes|no)\s*</logall_json>",
                "<logall_json>yes</logall_json>",
                global_body,
                count=1,
            )
        else:
            global_body = (
                f"{global_body.rstrip()}\n"
                "    <logall_json>yes</logall_json>\n"
                "  "
            )
        content = (
            content[: global_match.start(2)]
            + global_body
            + content[global_match.end(2) :]
        )
    else:
        content = (
            f"{content.rstrip()}\n"
            "<ossec_config>\n"
            "  <global>\n"
            "    <logall_json>yes</logall_json>\n"
            "  </global>\n"
            "</ossec_config>\n"
        )

    custom_decoder = re.search(
        r"(?m)^([ \t]*)<decoder_dir>etc/decoders</decoder_dir>[ \t]*\r?\n?",
        content,
    )
    indent = custom_decoder.group(1) if custom_decoder else "    "
    if custom_decoder:
        content = content[: custom_decoder.start()] + content[custom_decoder.end() :]

    default_decoder = re.search(
        r"(?m)^([ \t]*)<decoder_dir>ruleset/decoders</decoder_dir>",
        content,
    )
    if default_decoder:
        indent = default_decoder.group(1)
        insertion = f"{indent}<decoder_dir>etc/decoders</decoder_dir>\n"
        content = (
            content[: default_decoder.start()]
            + insertion
            + content[default_decoder.start() :]
        )

    if content == original:
        return False
    config_path.write_text(content, encoding="utf-8")
    return True


def configure_running_manager(root: Path) -> None:
    compose = [
        "docker",
        "compose",
        "--env-file",
        ".env",
        "--file",
        str(root / "lab" / "compose.yml"),
    ]
    result = subprocess.run(
        [*compose, "ps", "-q", "manager"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    container_id = result.stdout.strip()
    if not container_id:
        raise RuntimeError("The Wazuh manager container is not running")

    tool_path = Path(__file__).resolve()
    steps = [
        [
            "docker",
            "cp",
            str(tool_path),
            f"{container_id}:/tmp/configure_ingestion.py",
        ],
        [
            "docker",
            "exec",
            container_id,
            "python3",
            "/tmp/configure_ingestion.py",
            "--config",
            "/var/ossec/etc/ossec.conf",
            "--firewall-ip",
            "172.30.0.30",
        ],
    ]
    for command in steps:
        subprocess.run(
            command,
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        )

    restart_command = [
        "docker",
        "exec",
        container_id,
        "/var/ossec/bin/wazuh-control",
        "restart",
    ]
    subprocess.run(
        restart_command,
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    status_command = [
        "docker",
        "exec",
        container_id,
        "/var/ossec/bin/wazuh-control",
        "status",
    ]
    status = subprocess.run(
        status_command,
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    required_processes = (
        "wazuh-modulesd is running",
        "wazuh-logcollector is running",
        "wazuh-remoted is running",
        "wazuh-analysisd is running",
        "wazuh-authd is running",
        "wazuh-apid is running",
    )
    if not all(process in status.stdout for process in required_processes):
        raise RuntimeError("Manager restart did not restore all required daemons")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("/var/ossec/etc/ossec.conf"),
    )
    parser.add_argument("--firewall-ip", default="172.30.0.30")
    arguments = parser.parse_args()

    if arguments.apply:
        root = Path(__file__).resolve().parents[1]
        configure_running_manager(root)
        print("Ingestion configuration installed and manager restarted.")
        return

    changed = configure_manager_config(arguments.config, arguments.firewall_ip)
    status = "added" if changed else "already present"
    print(f"Manager ingestion configuration {status}.")


if __name__ == "__main__":
    main()
