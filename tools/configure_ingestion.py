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


FALCO_MARKER = "<!-- vigil-falco -->"
FALCO_EVENTS = "/var/ossec/logs/falco/events.json"
NGINX_MARKER = "<!-- vigil-nginx -->"
NGINX_ACCESS_LOG = "/var/log/nginx-lab/lab-access.log"
COWRIE_MARKER = "<!-- vigil-cowrie -->"
COWRIE_JSON_LOG = "/var/log/cowrie/cowrie.json"


def _add_localfile(config_path: Path, marker: str, log_format: str, location: str) -> bool:
    """Append one marked localfile block once. Returns True when the config changed."""
    content = config_path.read_text(encoding="utf-8")
    if marker in content:
        return False
    block = (f"{marker}\n<ossec_config>\n  <localfile>\n    <log_format>{log_format}</log_format>\n"
             f"    <location>{location}</location>\n  </localfile>\n</ossec_config>\n")
    config_path.write_text(f"{content.rstrip()}\n\n{block}", encoding="utf-8")
    return True


def configure_falco_input(config_path: Path) -> bool:
    """Read forwarded Falco alerts (JSON lines)."""
    return _add_localfile(config_path, FALCO_MARKER, "json", FALCO_EVENTS)


def configure_nginx_input(config_path: Path) -> bool:
    """Read the lab nginx access log (combined format, decoded by Wazuh's web access log decoder)."""
    return _add_localfile(config_path, NGINX_MARKER, "syslog", NGINX_ACCESS_LOG)


def configure_cowrie_input(config_path: Path) -> bool:
    """Read the Cowrie honeypot JSON log (one event per line) from the read-only cowrie-logs volume."""
    return _add_localfile(config_path, COWRIE_MARKER, "json", COWRIE_JSON_LOG)


RULE_THREADS_SETTING = "analysisd.rule_matching_threads"


def configure_rule_matching_threads(options_path: Path, threads: int = 1) -> bool:
    """Match rules on one analysisd thread so correlation sees events one after another.

    The default (0) starts one rule matching thread per CPU. Two events read in the same batch, such as
    a Cowrie wget command and its download 8 ms later, can then be matched at the same moment, and an
    if_matched_sid rule misses the other event (ADR 0005). The lab's event rate is small enough for one.
    Returns True when the file changed.
    """
    lines = options_path.read_text(encoding="utf-8").splitlines() if options_path.is_file() else []
    wanted = f"{RULE_THREADS_SETTING}={threads}"
    current = [i for i, line in enumerate(lines) if line.split("=", 1)[0].strip() == RULE_THREADS_SETTING]
    if [lines[i] for i in current] == [wanted]:
        return False
    lines = [line for i, line in enumerate(lines) if i not in current]
    lines.append(wanted)
    options_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return True


def configure_api_timeout(api_config: Path, seconds: int = 30) -> bool:
    """Set intervals.request_timeout in the manager API config. Returns True when the file changed.

    A logtest session loads the whole rule set and can exceed the 10 second default on a busy lab host.
    """
    raw = api_config.read_bytes().decode("utf-8")
    newline = "\r\n" if "\r\n" in raw else "\n"
    lines = raw.replace("\r\n", "\n").split("\n")
    wanted = f"  request_timeout: {seconds}"
    start = next((i for i, line in enumerate(lines) if line.rstrip() == "intervals:"), None)
    if start is None:
        while lines and lines[-1] == "":
            lines.pop()
        lines += ["", "intervals:", wanted, ""]
    else:
        end = start + 1
        while end < len(lines) and (lines[end].startswith((" ", "\t")) or lines[end].strip() == ""):
            end += 1
        children = [i for i in range(start + 1, end) if lines[i].strip()]
        indent = "  "
        if children:
            first = lines[children[0]]
            indent = first[: len(first) - len(first.lstrip())]
        wanted = f"{indent}request_timeout: {seconds}"
        timeout_line = re.compile(r"^\s+request_timeout:\s*(\d+)\s*(#.*)?$")
        current = next((i for i in children if timeout_line.match(lines[i])), None)
        if current is not None:
            if lines[current] == wanted:
                return False
            lines[current] = wanted
        else:
            lines.insert(start + 1, wanted)
    api_config.write_bytes(newline.join(lines).encode("utf-8"))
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
        [
            "docker",
            "exec",
            container_id,
            "python3",
            "/tmp/configure_ingestion.py",
            "--api-config",
            "/var/ossec/api/configuration/api.yaml",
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
    parser.add_argument("--api-config", type=Path, default=None)
    parser.add_argument("--api-timeout", type=int, default=30)
    arguments = parser.parse_args()

    if arguments.apply:
        root = Path(__file__).resolve().parents[1]
        configure_running_manager(root)
        print("Ingestion configuration installed and manager restarted.")
        return

    if arguments.api_config is not None:
        changed = configure_api_timeout(arguments.api_config, arguments.api_timeout)
        print(f"API request timeout {'set' if changed else 'already set'} to {arguments.api_timeout} seconds.")
        return

    changed = configure_manager_config(arguments.config, arguments.firewall_ip)
    changed = configure_falco_input(arguments.config) or changed
    changed = configure_nginx_input(arguments.config) or changed
    changed = configure_cowrie_input(arguments.config) or changed
    changed = configure_rule_matching_threads(arguments.config.parent / "local_internal_options.conf") or changed
    status = "added" if changed else "already present"
    print(f"Manager ingestion configuration {status}.")


if __name__ == "__main__":
    main()
