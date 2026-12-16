import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILE = ROOT / "lab" / "compose.yml"
FAKE_ENV = {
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


def load_compose() -> dict[str, object]:
    environment = os.environ.copy()
    environment.update(FAKE_ENV)
    result = subprocess.run(
        [
            "docker",
            "compose",
            "--file",
            str(COMPOSE_FILE),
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


def test_lab_services_are_pinned_isolated_and_resource_limited() -> None:
    config = load_compose()
    services = config["services"]
    expected = {"manager", "indexer", "dashboard", "web01", "db01"}

    assert expected <= services.keys()
    assert services["manager"]["image"].startswith("wazuh/wazuh-manager:4.14.9@sha256:")
    assert services["indexer"]["image"].startswith("wazuh/wazuh-indexer:4.14.9@sha256:")
    assert services["dashboard"]["image"].startswith("wazuh/wazuh-dashboard:4.14.9@sha256:")

    network = config["networks"]["vigil-lab"]
    assert network["internal"] is True
    for service in services.values():
        assert service["healthcheck"]["test"]
        memory = service["deploy"]["resources"]["limits"]["memory"]
        if isinstance(memory, int):
            assert memory > 0
        else:
            assert int(str(memory).lower().rstrip("kmgt")) > 0


def test_host_access_network_is_no_nat_and_only_used_by_central_services() -> None:
    config = load_compose()
    network = config["networks"]["vigil-host-access"]
    services = config["services"]

    assert network["driver"] == "bridge"
    assert network["driver_opts"]["com.docker.network.bridge.enable_ip_masquerade"] == "false"
    assert not network.get("internal", False)
    assert all(
        "vigil-host-access" in services[name]["networks"]
        for name in ("manager", "indexer", "dashboard")
    )
    assert all(
        "vigil-host-access" not in services[name]["networks"]
        for name in ("web01", "db01", "app")
    )
    assert any(
        port["target"] == 5601
        and port["published"] == "8443"
        and port["host_ip"] == "127.0.0.1"
        for port in services["dashboard"]["ports"]
    )


def test_manager_seed_prevents_empty_multigroup_volume_startup_failure() -> None:
    manager = load_compose()["services"]["manager"]
    entrypoint = manager["entrypoint"]

    assert entrypoint[:2] == ["/bin/sh", "-c"]
    assert "/var/ossec/var/multigroups/.vigil-init" in entrypoint[2]
    assert "exec /init" in entrypoint[2]


def test_manager_mounts_custom_rules_read_only() -> None:
    manager = load_compose()["services"]["manager"]
    rules_mount = next(
        mount
        for mount in manager["volumes"]
        if mount["target"] == "/var/ossec/etc/rules"
    )

    assert str(rules_mount["source"]).replace("\\", "/").endswith("/wazuh/rules")
    assert rules_mount["read_only"] is True


def test_agent_enrollment_password_is_configured_on_manager_and_endpoints() -> None:
    services = load_compose()["services"]

    assert services["manager"]["environment"]["AGENT_ENROLLMENT_PASSWORD"]
    assert services["web01"]["environment"]["WAZUH_AGENT_PASSWORD"]
    assert services["db01"]["environment"]["WAZUH_AGENT_PASSWORD"]
    entrypoint = (ROOT / "lab" / "endpoints" / "entrypoint.sh").read_text(
        encoding="utf-8"
    )
    assert 'agent-auth -m "$WAZUH_MANAGER"' in entrypoint
    assert '-A "$WAZUH_AGENT_NAME" -P "$WAZUH_AGENT_PASSWORD"' in entrypoint


def test_agent_entrypoint_restricts_manager_to_lab_alias_and_replaces_template() -> None:
    entrypoint = (ROOT / "lab" / "endpoints" / "entrypoint.sh").read_text(
        encoding="utf-8"
    )

    assert 'case "$WAZUH_MANAGER" in' in entrypoint
    assert "wazuh.manager)" in entrypoint
    assert "sed -i 's/MANAGER_IP/wazuh.manager/g'" in entrypoint


def test_endpoint_starts_rsyslog_before_sshd_and_keeps_it_foregrounded() -> None:
    entrypoint = (ROOT / "lab" / "endpoints" / "entrypoint.sh").read_text(
        encoding="utf-8"
    )

    assert entrypoint.index("/usr/sbin/rsyslogd -n &") < entrypoint.index(
        "/usr/sbin/sshd"
    )
    assert 'wait "$rsyslog_pid"' in entrypoint


def test_endpoint_auth_logs_are_writable_and_use_local_syslog_sockets() -> None:
    entrypoint = (ROOT / "lab" / "endpoints" / "entrypoint.sh").read_text(
        encoding="utf-8"
    )

    assert 'chown syslog "$WAZUH_AUTH_LOG"' in entrypoint
    assert "sed -i '/module(load=\"imklog\"/d' /etc/rsyslog.conf" in entrypoint
    assert (
        "sed -i 's/SysSock.Use=\"off\"/SysSock.Use=\"on\"/' /etc/rsyslog.conf"
        in entrypoint
    )


def test_published_ports_bind_only_to_loopback() -> None:
    services = load_compose()["services"]
    for service in services.values():
        for port in service.get("ports", []):
            assert port["host_ip"] == "127.0.0.1"


def test_dashboard_api_url_uses_image_environment_not_unknown_yaml_key() -> None:
    config = load_compose()
    environment = config["services"]["dashboard"]["environment"]
    dashboard_config = (
        ROOT / "lab" / "config" / "wazuh_dashboard.yml"
    ).read_text(encoding="utf-8")

    assert environment["WAZUH_API_URL"] == "https://wazuh.manager"
    assert "wazuh.api.url:" not in dashboard_config


def test_dashboard_healthcheck_authenticates_status_request() -> None:
    dashboard = load_compose()["services"]["dashboard"]
    healthcheck = " ".join(dashboard["healthcheck"]["test"])

    assert '--user "admin:$$INDEXER_PASSWORD"' in healthcheck


def test_certificate_volumes_are_external_and_scoped_by_service() -> None:
    config = load_compose()
    volumes = config["volumes"]
    services = config["services"]
    expected_sources = {
        "indexer": "certs-indexer",
        "manager": "certs-manager",
        "dashboard": "certs-dashboard",
    }

    for service_name, volume_name in expected_sources.items():
        assert volumes[volume_name]["external"] is True
        mounts = services[service_name]["volumes"]
        assert any(mount["source"] == volume_name for mount in mounts)


def test_certificate_generator_sets_service_readable_permissions() -> None:
    generator = (ROOT / "scripts" / "certs" / "generate.sh").read_text(
        encoding="utf-8"
    )

    assert (
        "cp /indexer-certs/root-ca.pem /manager-certs/root-ca.pem" in generator
    )
    assert "chown 1000:1000 /indexer-certs/* /dashboard-certs/*" in generator
    assert "chmod 600" in generator


def test_manager_certificate_supports_filebeat_client_authentication() -> None:
    generator = (ROOT / "scripts" / "certs" / "generate.sh").read_text(
        encoding="utf-8"
    )

    assert (
        'if [ "$node" = "wazuh.indexer" ] || [ "$node" = "wazuh.manager" ]; then'
        in generator
    )
    assert "extended_key_usage=serverAuth,clientAuth" in generator


def test_certificate_generator_can_force_reissue_existing_certificates() -> None:
    generator = (ROOT / "scripts" / "certs" / "generate.sh").read_text(
        encoding="utf-8"
    )
    powershell = (ROOT / "scripts" / "generate-certs.ps1").read_text(
        encoding="utf-8"
    )

    assert 'FORCE_CERTIFICATE_REGENERATION:-0' in generator
    assert "[switch]$Force" in powershell
    assert "FORCE_CERTIFICATE_REGENERATION=$forceValue" in powershell


def test_indexer_certificate_paths_are_absolute_for_password_tool() -> None:
    config = (ROOT / "lab" / "config" / "wazuh_indexer.yml").read_text(
        encoding="utf-8"
    )

    assert "pemcert_filepath: /usr/share/wazuh-indexer/config/certs/" in config
    assert "pemkey_filepath: /usr/share/wazuh-indexer/config/certs/" in config
    assert "pemtrustedcas_filepath: /usr/share/wazuh-indexer/config/certs/" in config


def test_indexer_exposes_compatibility_version_for_filebeat() -> None:
    config = (ROOT / "lab" / "config" / "wazuh_indexer.yml").read_text(
        encoding="utf-8"
    )

    assert "compatibility.override_main_response_version: true" in config


def test_endpoint_images_include_ssh_rsyslog_and_pinned_agent() -> None:
    for endpoint in ("web01", "db01"):
        dockerfile = ROOT / "lab" / "endpoints" / endpoint / "Dockerfile"
        content = dockerfile.read_text(encoding="utf-8")
        assert "openssh-server" in content
        assert "rsyslog" in content
        assert "4.14.9" in content
        assert "latest" not in content.lower()


def test_rocky_endpoint_includes_process_tools_without_curl_conflict() -> None:
    dockerfile = (ROOT / "lab" / "endpoints" / "db01" / "Dockerfile").read_text(
        encoding="utf-8"
    )

    install = next(line for line in dockerfile.splitlines() if "dnf install --assumeyes" in line)
    packages = set(install.split("--assumeyes", 1)[1].split())
    assert {"ca-certificates", "openssh-server", "procps-ng", "rsyslog"} <= packages
    # curl conflicts with the curl-minimal package in the Rocky base image.
    assert "curl" not in packages


def test_sysctl_helper_sets_requested_value_and_warns_about_reset() -> None:
    helper = ROOT / "scripts" / "set-wsl-sysctl.ps1"
    content = helper.read_text(encoding="utf-8")
    assert "vm.max_map_count" in content
    assert "/sbin/sysctl" in content
    assert "262144" in content
    assert "restart" in content.lower()


def test_shell_scripts_use_linux_line_endings() -> None:
    scripts = [
        ROOT / "scripts" / "certs" / "generate.sh",
        ROOT / "lab" / "endpoints" / "entrypoint.sh",
        ROOT / "lab" / "firewall" / "entrypoint.sh",
    ]
    for script in scripts:
        assert b"\r\n" not in script.read_bytes()


def test_mailpit_healthcheck_works_without_external_network() -> None:
    # Regression: /api/v1/info queried api.github.com, which the isolated lab cannot reach.
    mailpit = load_compose()["services"]["mailpit"]  # type: ignore[index]
    assert "/livez" in " ".join(mailpit["healthcheck"]["test"])
    assert str(mailpit["environment"]["MP_DISABLE_VERSION_CHECK"]).lower() == "true"


def test_mailpit_ui_is_published_on_loopback_and_smtp_stays_internal() -> None:
    mailpit = load_compose()["services"]["mailpit"]  # type: ignore[index]
    assert "vigil-host-access" in mailpit["networks"]
    ports = mailpit["ports"]
    assert any(p["target"] == 8025 and p["published"] == "8025" and p["host_ip"] == "127.0.0.1" for p in ports)
    assert all(p["host_ip"] == "127.0.0.1" for p in ports)
    assert not any(p["target"] == 1025 for p in ports)
