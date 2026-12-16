import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
from lab.app.app import build_event, build_periodic_event, write_event


def parse_wazuh_fragment(path: Path) -> ET.Element:
    """Wazuh reads decoder files as a sequence of top-level elements without a document root."""
    return ET.fromstring("<wazuh_file>" + path.read_text(encoding="utf-8") + "</wazuh_file>")


def test_decoder_files_have_only_top_level_decoder_elements() -> None:
    # Regression: a <decoders> wrapper made analysisd exit with error 1230 on 2026-11-06.
    for path in sorted((ROOT / "wazuh" / "decoders").glob("*.xml")):
        tags = {child.tag for child in parse_wazuh_fragment(path)}
        assert tags == {"decoder"}, f"{path.name} has top-level {tags}"


def load_compose() -> dict[str, object]:
    environment = os.environ.copy()
    environment.update(
        {
            "INDEXER_PASSWORD": "fake-indexer-password",
            "WAZUH_API_PASSWORD": "fake-api-password",
            "DASHBOARD_PASSWORD": "fake-dashboard-password",
            "DASHBOARD_SERVICE_PASSWORD": "fake-dashboard-service-password",
            "AGENT_ENROLLMENT_PASSWORD": "fake-enrollment-password",
            "WEB01_SSH_PASSWORD": "fake-web01-ssh-password",
            "DB01_SSH_PASSWORD": "fake-db01-ssh-password",
            "COWRIE_LAB_USERNAME": "svcfakeuser",
            "COWRIE_LAB_PASSWORD": "fake-cowrie-password",
        }
    )
    result = subprocess.run(
        [
            "docker",
            "compose",
            "--file",
            str(ROOT / "lab" / "compose.yml"),
            "config",
            "--format",
            "json",
        ],
        cwd=ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_app_logs_are_shared_read_only_with_the_manager() -> None:
    config = load_compose()
    services = config["services"]
    app_mount = next(
        mount
        for mount in services["app"]["volumes"]
        if mount["target"] == "/var/log/vigil"
    )
    manager_mount = next(
        mount
        for mount in services["manager"]["volumes"]
        if mount["target"] == "/var/log/vigil"
    )

    assert app_mount["source"] == manager_mount["source"] == "app-logs"
    assert app_mount.get("read_only", False) is False
    assert manager_mount["read_only"] is True
    assert services["app"]["healthcheck"]["test"]
    assert set(services["app"]["networks"]) == {"vigil-lab"}


def test_firewall_service_is_lab_only_and_not_published() -> None:
    config = load_compose()
    firewall = config["services"]["firewall"]

    assert firewall["image"] == "vigil-lab/firewall:0.1.0"
    assert Path(firewall["build"]["context"]).resolve() == (
        ROOT / "lab" / "firewall"
    ).resolve()
    assert firewall["networks"]["vigil-lab"]["ipv4_address"] == "172.30.0.30"
    assert set(firewall["networks"]) == {"vigil-lab"}
    assert firewall["cap_add"] == ["NET_ADMIN"]
    assert firewall.get("privileged", False) is False
    assert firewall.get("ports", []) == []


def test_firewall_ulogd_stack_uses_installed_packet_plugins() -> None:
    config = (ROOT / "lab" / "firewall" / "ulogd.conf").read_text(
        encoding="utf-8"
    )

    assert "plugin=\"/usr/lib/x86_64-linux-gnu/ulogd/ulogd_raw2packet_BASE.so\"" in config
    assert "stack=log1:NFLOG,base1:BASE,ifi1:IFINDEX" in config
    assert "MAC2STR" not in config


def test_firewall_starts_ulogd_and_rsyslog_together() -> None:
    entrypoint = (ROOT / "lab" / "firewall" / "entrypoint.sh").read_text(
        encoding="utf-8"
    )

    assert "/usr/sbin/ulogd -c /etc/ulogd.conf &" in entrypoint
    assert "exec /usr/sbin/rsyslogd -n" in entrypoint


def test_firewall_does_not_read_host_kernel_logs() -> None:
    dockerfile = (ROOT / "lab" / "firewall" / "Dockerfile").read_text(
        encoding="utf-8"
    )

    assert "sed -i '/module(load=\"imklog\"/d' /etc/rsyslog.conf" in dockerfile


def test_firewall_image_uses_pinned_base_and_required_services() -> None:
    dockerfile = (ROOT / "lab" / "firewall" / "Dockerfile").read_text(
        encoding="utf-8"
    )

    assert "FROM ubuntu:24.04@sha256:" in dockerfile
    assert "iptables procps rsyslog ulogd2" in dockerfile


def test_firewall_forwards_tagged_events_to_manager_over_tcp() -> None:
    config = (ROOT / "lab" / "firewall" / "rsyslog.conf").read_text(
        encoding="utf-8"
    )

    assert 'File="/var/log/vigil-firewall.log"' in config
    assert 'Tag="VIGIL-LAB-FW:"' in config
    assert 'if ($programname == "VIGIL-LAB-FW")' in config
    assert 'target="wazuh.manager"' in config
    assert 'port="514"' in config
    assert 'protocol="tcp"' in config


def test_firewall_applies_default_deny_and_rate_limited_packet_logging() -> None:
    entrypoint = (ROOT / "lab" / "firewall" / "entrypoint.sh").read_text(
        encoding="utf-8"
    )

    assert "iptables -P INPUT DROP" in entrypoint
    assert "iptables -P FORWARD DROP" in entrypoint
    assert (
        "iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        in entrypoint
    )
    assert "--limit 6/min --limit-burst 5" in entrypoint
    assert '--nflog-prefix "action=ALLOW"' in entrypoint
    assert '--nflog-prefix "action=DROP"' in entrypoint


def test_firewall_decoder_matches_ulogd_packet_event() -> None:
    decoder = ET.parse(ROOT / "wazuh" / "decoders" / "vigil_iptables.xml").getroot()
    pattern = decoder.findtext("regex")
    event = (
        "Nov  1 13:33:46 vigil-firewall action=DROP IN=eth0 OUT= "
        "MAC=02:42:ac:1e:00:20:08:00 SRC=172.30.0.20 DST=172.30.0.30 "
        "LEN=60 TOS=00 PREC=0x00 TTL=64 ID=47475 DF PROTO=TCP "
        "SPT=58494 DPT=9999 SEQ=4249092728 ACK=0 WINDOW=64240 SYN "
        "URGP=0 MARK=0x0"
    )

    match = re.fullmatch(pattern, event)

    assert match is not None
    assert match.groups() == (
        "DROP",
        "172.30.0.20",
        "172.30.0.30",
        "TCP",
        "58494",
        "9999",
    )


def test_manager_loads_decoders_and_ingestion_config_at_startup() -> None:
    manager = load_compose()["services"]["manager"]
    mounts = manager["volumes"]
    decoder_mount = next(
        mount for mount in mounts if mount["target"] == "/var/ossec/etc/decoders"
    )
    script_mount = next(
        mount
        for mount in mounts
        if mount["target"] == "/opt/vigil/configure_ingestion.py"
    )

    assert decoder_mount["read_only"] is True
    assert Path(decoder_mount["source"]).resolve() == (
        ROOT / "wazuh" / "decoders"
    ).resolve()
    assert script_mount["read_only"] is True
    assert "python3 /opt/vigil/configure_ingestion.py" in manager["entrypoint"][2]


def test_json_application_event_has_normalized_fields() -> None:
    event = build_event(
        source_ip="172.30.0.20",
        user="labuser",
        action="login",
        outcome="success",
        timestamp="2026-10-30T12:00:00Z",
    )

    assert event == {
        "timestamp": "2026-10-30T12:00:00Z",
        "srcip": "172.30.0.20",
        "user": "labuser",
        "action": "login",
        "outcome": "success",
    }
    assert json.loads(json.dumps(event)) == event


def test_periodic_app_activity_is_a_benign_healthcheck() -> None:
    event = build_periodic_event()

    assert event["action"] == "healthcheck"
    assert event["outcome"] == "success"
    assert event["srcip"] == "172.30.0.20"


def test_json_application_event_rejects_addresses_outside_lab() -> None:
    with pytest.raises(ValueError, match="lab subnet"):
        build_event(
            source_ip="192.0.2.1",
            user="labuser",
            action="login",
            outcome="success",
            timestamp="2026-10-30T12:00:00Z",
        )


def test_json_application_writes_one_json_event_per_line(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "app.json"
    write_event(
        {
            "timestamp": "2026-10-30T12:00:00Z",
            "srcip": "172.30.0.20",
            "user": "labuser",
            "action": "login",
            "outcome": "success",
        },
        target,
    )

    line = target.read_text(encoding="utf-8").strip()
    assert line.startswith("VIGIL-APP:")
    written = json.loads(line.removeprefix("VIGIL-APP:"))
    assert written["timestamp"] == "2026-10-30T12:00:00Z"
    assert written["srcip"] == "172.30.0.20"


def test_custom_decoders_define_json_and_firewall_sources() -> None:
    decoder_files = sorted((ROOT / "wazuh" / "decoders").glob("*.xml"))
    assert decoder_files
    decoders = [d for path in decoder_files for d in parse_wazuh_fragment(path).findall("decoder")]
    names = {decoder.attrib["name"]: decoder for decoder in decoders}

    assert "vigil-app-json" in names
    assert names["vigil-app-json"].findtext("prematch") == "^VIGIL-APP:"
    plugin_decoder = names["vigil-app-json"].find("plugin_decoder")
    assert plugin_decoder is not None
    assert plugin_decoder.text == "JSON_Decoder"
    assert plugin_decoder.attrib["offset"] == "after_prematch"
    assert "vigil-iptables" in names
    assert names["vigil-iptables"].findtext("program_name") == "VIGIL-LAB-FW"
    assert names["vigil-iptables"].findtext("order") == (
        "action,srcip,dstip,protocol,srcport,dstport"
    )


def test_normalization_document_maps_required_fields() -> None:
    document = (ROOT / "docs" / "normalization.md").read_text(encoding="utf-8")
    for field in ("source address", "user", "action", "outcome"):
        assert field in document.lower()
