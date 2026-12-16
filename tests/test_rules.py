import base64
import ipaddress
import json
import os
import ssl
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import pytest

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = json.loads((ROOT / "tests" / "rule_samples.json").read_text(encoding="utf-8"))
ALLOWED_API_HOSTS = {"localhost", "manager", "wazuh.manager"}
LAB_NETWORKS = (
    ipaddress.ip_network("172.30.0.0/24"),
    ipaddress.ip_network("172.31.0.0/24"),
)


def _read_api_password() -> str | None:
    password = os.environ.get("WAZUH_API_PASSWORD")
    if password:
        return password

    env_file = ROOT / ".env"
    if not env_file.is_file():
        return None

    for line in env_file.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip() == "WAZUH_API_PASSWORD":
            return value.strip().strip("\"'")
    return None


class WazuhLogtestClient:
    def __init__(self, base_url: str, username: str, password: str) -> None:
        parsed_url = urlsplit(base_url)
        hostname = (parsed_url.hostname or "").lower()
        address_is_lab_local = False
        try:
            address = ipaddress.ip_address(hostname)
            address_is_lab_local = address.is_loopback or any(
                address in network for network in LAB_NETWORKS
            )
        except ValueError:
            pass

        if (
            parsed_url.scheme != "https"
            or not parsed_url.port
            or not (
                hostname in ALLOWED_API_HOSTS
                or address_is_lab_local
            )
        ):
            raise ValueError("Wazuh API URL must use HTTPS on a local lab host")

        self.base_url = base_url.rstrip("/")
        self.context = ssl._create_unverified_context()
        credentials = f"{username}:{password}".encode()
        encoded_credentials = base64.b64encode(credentials).decode()
        self.basic_auth_header = f"Basic {encoded_credentials}"
        self._authenticate()

    def _authenticate(self) -> None:
        self.auth_token = ""
        response = self._request("/security/user/authenticate?raw=true", method="POST")
        self.auth_token = response.decode().strip()

    def _request(
        self,
        path: str,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
        retry: bool = True,
    ) -> bytes:
        request_headers = {
            "Authorization": (
                f"Bearer {self.auth_token}"
                if self.auth_token
                else self.basic_auth_header
            )
        }
        data = json.dumps(payload).encode() if payload is not None else None
        if payload is not None:
            request_headers["Content-Type"] = "application/json"
        request = Request(
            f"{self.base_url}{path}",
            data=data,
            method=method,
            headers=request_headers,
        )
        try:
            with urlopen(request, context=self.context, timeout=30) as response:
                return response.read()
        except HTTPError as error:
            # The API token lasts 15 minutes; a long rule run outlives it. Log in again once.
            if error.code == 401 and self.auth_token and retry:
                self._authenticate()
                return self._request(path, method, payload, retry=False)
            raise RuntimeError(
                f"Wazuh API returned HTTP {error.code} for {path}"
            ) from None
        except URLError:
            raise RuntimeError(
                f"Could not reach the local Wazuh API for {path}"
            ) from None

    def log_event(self, event: str, token: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "event": event,
            "location": "/var/log/auth.log",
            "log_format": "syslog",
        }
        if token:
            payload["token"] = token
        response = self._request(
            "/logtest",
            method="PUT",
            payload=payload,
        )
        return json.loads(response)["data"]

    def close_session(self, token: str) -> None:
        self._request(
            f"/logtest/sessions/{token}",
            method="DELETE",
        )


@pytest.fixture(scope="module")
def wazuh_logtest() -> WazuhLogtestClient:
    password = _read_api_password()
    if not password:
        if os.environ.get("VIGIL_REQUIRE_LOGTEST"):  # set by scripts/ci-rule-tests.sh: skipping would hide a broken job
            pytest.fail("VIGIL_REQUIRE_LOGTEST is set but no Wazuh API password is available")
        pytest.skip("Set WAZUH_API_PASSWORD or create the local ignored .env file")
    return WazuhLogtestClient(
        os.environ.get("WAZUH_API_URL", "https://127.0.0.1:55000"),
        os.environ.get("WAZUH_API_USERNAME", "wazuh-wui"),
        password,
    )


def _evaluate_events(
    client: WazuhLogtestClient, events: list[str]
) -> dict[str, Any]:
    token: str | None = None
    result: dict[str, Any] = {}
    try:
        for event in events:
            result = client.log_event(event, token)
            if "output" not in result:
                details = "; ".join(result.get("messages", []))
                raise RuntimeError(f"Wazuh rejected a logtest sample: {details}")
            token = result.get("token", token)
            if not token:
                raise RuntimeError("Wazuh logtest did not return a session token")
        return result["output"]
    finally:
        if token:
            client.close_session(token)


def _assert_expected_rule(output: dict[str, Any], sample: dict[str, Any]) -> None:
    rule = output.get("rule")
    if rule is None:
        assert sample["expected_rule_id"] is None
        assert sample["expected_level"] is None
        assert sample["expected_mitre_ids"] == []
        assert output.get("alert", False) is False
        return

    assert str(rule["id"]) == sample["expected_rule_id"]
    assert rule["level"] == sample["expected_level"]
    assert set(rule.get("mitre", {}).get("id", [])) == set(
        sample["expected_mitre_ids"]
    )


def test_ssh_brute_force_positive_sample_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[0]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_ssh_brute_force_benign_sample_stays_below_threshold(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[0]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_ssh_success_after_failures_positive_sample_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[1]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_ssh_success_without_failures_stays_benign(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[1]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_ssh_root_login_positive_sample_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[2]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_ssh_login_for_lab_user_stays_benign(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[2]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_sudo_shell_positive_sample_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[3]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_sudo_read_command_stays_benign(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[3]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_new_user_positive_sample_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[4]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_ssh_login_without_account_creation_stays_benign(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[4]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_sudo_group_membership_positive_sample_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[5]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_unprivileged_group_addition_stays_benign(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[5]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_cron_modification_positive_sample_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[6]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_cron_command_execution_stays_benign(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[6]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_log_truncation_positive_sample_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[7]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_normal_audit_event_stays_benign_for_log_truncation(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[7]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def _indexer_hits(query: dict[str, Any]) -> list[dict[str, Any]]:
    password = os.environ.get("INDEXER_PASSWORD", "")
    env_file = ROOT / ".env"
    if not password and env_file.is_file():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("INDEXER_PASSWORD="):
                password = line.split("=", 1)[1].strip()
    if not password:
        pytest.skip("Set INDEXER_PASSWORD or create the local ignored .env file")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # localhost lab certificate only
    request = Request(
        "https://127.0.0.1:9200/wazuh-alerts-*/_search?size=20",
        # Newest first, so older runs cannot push the latest matching alert out of the page.
        data=json.dumps({"query": query, "sort": [{"timestamp": {"order": "desc"}}]}).encode("utf-8"),
        headers={"Content-Type": "application/json",
                 "Authorization": "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()},
        method="POST",
    )
    try:
        with urlopen(request, context=context, timeout=20) as response:
            return [h["_source"] for h in json.loads(response.read())["hits"]["hits"]]
    except URLError as error:
        # Skip only when no lab is running (as in CI). Timeouts and other errors fail the test.
        if isinstance(error.reason, ConnectionRefusedError):
            pytest.skip("Lab indexer is not running")
        raise


def _fim_alerts(path: str) -> list[dict[str, Any]]:
    return _indexer_hits({"term": {"syscheck.path": path}})


def test_authorized_keys_change_raised_custom_rule_in_the_lab() -> None:
    # File integrity events cannot be replayed through logtest; this reads the recorded lab run.
    sample = SAMPLES[8]["positive"]
    rules = {(a["rule"]["id"], a["rule"]["level"]) for a in _fim_alerts(sample["syscheck_path"])}
    assert (sample["expected_rule_id"], sample["expected_level"]) in rules


def test_other_ssh_file_change_stays_benign_in_the_lab() -> None:
    sample = SAMPLES[8]["benign"]
    alerts = _fim_alerts(sample["syscheck_path"])
    assert alerts, "no file integrity alert recorded for the benign path"
    assert {a["rule"]["id"] for a in alerts} == {sample["expected_rule_id"]}


def test_root_login_after_many_failures_is_not_taken_by_builtin_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[2]["many_failures_positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_firewall_drop_positive_sample_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[9]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_firewall_allow_sample_stays_benign(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[9]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_port_scan_positive_sample_matches_correlated_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[10]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_firewall_drops_below_scan_threshold_stay_low_severity(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[10]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_application_authentication_failure_matches_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[11]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_non_login_application_event_stays_benign(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[11]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_application_success_after_failures_matches_correlated_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[12]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_application_success_for_new_user_does_not_correlate(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[12]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_application_login_success_matches_base_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[13]["positive"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


def test_application_healthcheck_stays_benign(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = SAMPLES[13]["benign"]
    output = _evaluate_events(wazuh_logtest, sample["events"])

    _assert_expected_rule(output, sample)


# Recorded on web01 during the 2026-11-15 simulation run (artifacts/simulations/run-20261114T235950Z.log).
LIVE_SUCCESS_AFTER_MANY_FAILURES = [
    '2026-11-14T23:59:58.423172+00:00 web01 sshd[7493]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:00.606462+00:00 web01 sshd[7493]: Failed password for labuser from 172.30.0.6 port 44992 ssh2',
    '2026-11-15T00:00:02.741081+00:00 web01 sshd[7493]: Connection closed by authenticating user labuser 172.30.0.6 port 44992 [preauth]',
    '2026-11-15T00:00:02.855201+00:00 web01 sshd[7495]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:04.259344+00:00 web01 sshd[7495]: Failed password for labuser from 172.30.0.6 port 44996 ssh2',
    '2026-11-15T00:00:05.000924+00:00 web01 sshd[7495]: Connection closed by authenticating user labuser 172.30.0.6 port 44996 [preauth]',
    '2026-11-15T00:00:05.079349+00:00 web01 sshd[7497]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:07.080155+00:00 web01 sshd[7497]: Failed password for labuser from 172.30.0.6 port 45008 ssh2',
    '2026-11-15T00:00:07.247103+00:00 web01 sshd[7497]: Connection closed by authenticating user labuser 172.30.0.6 port 45008 [preauth]',
    '2026-11-15T00:00:07.291558+00:00 web01 sshd[7499]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:09.709235+00:00 web01 sshd[7499]: Failed password for labuser from 172.30.0.6 port 45012 ssh2',
    '2026-11-15T00:00:11.657157+00:00 web01 sshd[7499]: Connection closed by authenticating user labuser 172.30.0.6 port 45012 [preauth]',
    '2026-11-15T00:00:11.782698+00:00 web01 sshd[7501]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:14.085135+00:00 web01 sshd[7501]: Failed password for labuser from 172.30.0.6 port 55026 ssh2',
    '2026-11-15T00:00:16.103832+00:00 web01 sshd[7501]: Connection closed by authenticating user labuser 172.30.0.6 port 55026 [preauth]',
    '2026-11-15T00:00:16.165692+00:00 web01 sshd[7503]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:18.152253+00:00 web01 sshd[7503]: Failed password for labuser from 172.30.0.6 port 55034 ssh2',
    '2026-11-15T00:00:18.343163+00:00 web01 sshd[7503]: Connection closed by authenticating user labuser 172.30.0.6 port 55034 [preauth]',
    '2026-11-15T00:00:18.430186+00:00 web01 sshd[7505]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:20.692517+00:00 web01 sshd[7505]: Failed password for labuser from 172.30.0.6 port 39688 ssh2',
    '2026-11-15T00:00:22.755633+00:00 web01 sshd[7505]: Connection closed by authenticating user labuser 172.30.0.6 port 39688 [preauth]',
    '2026-11-15T00:00:22.984283+00:00 web01 sshd[7534]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:25.129209+00:00 web01 sshd[7534]: Failed password for labuser from 172.30.0.6 port 39700 ssh2',
    '2026-11-15T00:00:27.199168+00:00 web01 sshd[7534]: Connection closed by authenticating user labuser 172.30.0.6 port 39700 [preauth]',
    '2026-11-15T00:00:35.077178+00:00 web01 sshd[7536]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:37.193980+00:00 web01 sshd[7536]: Failed password for labuser from 172.30.0.6 port 39796 ssh2',
    '2026-11-15T00:00:39.345270+00:00 web01 sshd[7536]: Connection closed by authenticating user labuser 172.30.0.6 port 39796 [preauth]',
    '2026-11-15T00:00:39.727469+00:00 web01 sshd[7538]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:41.538244+00:00 web01 sshd[7538]: Failed password for labuser from 172.30.0.6 port 37148 ssh2',
    '2026-11-15T00:00:41.664970+00:00 web01 sshd[7538]: Connection closed by authenticating user labuser 172.30.0.6 port 37148 [preauth]',
    '2026-11-15T00:00:41.900183+00:00 web01 sshd[7540]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.30.0.6  user=labuser',
    '2026-11-15T00:00:44.001046+00:00 web01 sshd[7540]: Failed password for labuser from 172.30.0.6 port 37156 ssh2',
    '2026-11-15T00:00:46.156436+00:00 web01 sshd[7540]: Connection closed by authenticating user labuser 172.30.0.6 port 37156 [preauth]',
    '2026-11-15T00:00:46.488229+00:00 web01 sshd[7542]: Accepted password for labuser from 172.30.0.6 port 37160 ssh2',
]


def test_success_after_many_failures_still_raises_custom_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    # Regression: with more than eight failures the built-in rule 40112 took the event and 100101 never fired.
    output = _evaluate_events(wazuh_logtest, LIVE_SUCCESS_AFTER_MANY_FAILURES)
    assert str(output["rule"]["id"]) == "100101"
    assert set(output["rule"]["mitre"]["id"]) == {"T1110", "T1078"}


ZEEK_SAMPLES = {s["name"]: s for s in SAMPLES if s["name"].startswith("zeek_")}


@pytest.mark.parametrize("case", ["positive", "benign"])
@pytest.mark.parametrize("name", ["zeek_nxdomain_burst", "zeek_unexpected_tls_server_name"])
def test_zeek_samples_match_expected_rule(wazuh_logtest: WazuhLogtestClient, name: str, case: str) -> None:
    sample = ZEEK_SAMPLES[name][case]
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


def test_tls_record_without_server_name_does_not_alert(wazuh_logtest: WazuhLogtestClient) -> None:
    sample = ZEEK_SAMPLES["zeek_unexpected_tls_server_name"]["benign_no_sni"]
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


FALCO_SAMPLES = ["falco_shell_in_container", "falco_write_below_etc", "falco_read_etc_shadow"]


@pytest.mark.parametrize("case", ["positive", "benign"])
@pytest.mark.parametrize("name", FALCO_SAMPLES)
def test_falco_samples_match_expected_rule(wazuh_logtest: WazuhLogtestClient, name: str, case: str) -> None:
    sample = next(s for s in SAMPLES if s["name"] == name)[case]
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


WEB_SAMPLES = ["web_sql_injection", "web_xss", "web_path_traversal"]


@pytest.mark.parametrize("case", ["positive", "benign"])
@pytest.mark.parametrize("name", WEB_SAMPLES)
def test_web_samples_match_expected_rule(wazuh_logtest: WazuhLogtestClient, name: str, case: str) -> None:
    sample = next(s for s in SAMPLES if s["name"] == name)[case]
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


WEB_REPLAY = json.loads((ROOT / "artifacts" / "web" / "attack-requests-indexer-counts.json").read_text(encoding="utf-8"))
WEB_REPLAY_LINES = (ROOT / "artifacts" / "web" / "attack-requests.log").read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize("line", WEB_REPLAY_LINES, ids=lambda line: line.split('"')[1][:60])
def test_every_replayed_web_request_matches_the_live_alert(wazuh_logtest: WazuhLogtestClient, line: str) -> None:
    # The rule logtest picks must be the rule the live manager raised (or no alert at all).
    url = line.split('"')[1].split(" ")[1]
    live = {a["rule"] for a in WEB_REPLAY["alerts"] if a["url"] == url}
    rule = _evaluate_events(wazuh_logtest, [line])["rule"]
    assert (rule["id"] in live) if live else int(rule["level"]) < 3, (url, rule["id"], live)


# Cowrie honeypot (rules 100123 to 100131). Samples recorded from the lab honeypot; see their source notes.
HONEYPOT_SAMPLES = [s["name"] for s in SAMPLES if s["name"].startswith("honeypot_")]


def _honeypot(name: str) -> dict[str, Any]:
    return next(s for s in SAMPLES if s["name"] == name)


@pytest.mark.parametrize("case", ["positive", "benign"])
@pytest.mark.parametrize("name", HONEYPOT_SAMPLES)
def test_honeypot_samples_match_expected_rule(wazuh_logtest: WazuhLogtestClient, name: str, case: str) -> None:
    sample = _honeypot(name)[case]
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


def test_honeypot_transfer_command_then_download_matches_correlated_rule(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    sample = _honeypot("honeypot_transfer_then_download")["positive"]
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


def test_honeypot_failed_logins_from_different_sources_do_not_correlate(wazuh_logtest: WazuhLogtestClient) -> None:
    sample = _honeypot("honeypot_login_burst")["benign_other_sources"]
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


def test_honeypot_failed_logins_under_the_threshold_do_not_correlate(wazuh_logtest: WazuhLogtestClient) -> None:
    sample = _honeypot("honeypot_login_burst")["benign"]
    assert len(sample["events"]) == 4
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


def test_honeypot_download_in_another_session_stays_uncorrelated(wazuh_logtest: WazuhLogtestClient) -> None:
    sample = _honeypot("honeypot_transfer_then_download")["benign"]
    command, download = (json.loads(e) for e in sample["events"])
    assert command["session"] != download["session"]
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


def test_honeypot_command_in_another_session_after_a_download_stays_uncorrelated(
    wazuh_logtest: WazuhLogtestClient,
) -> None:
    # The mirror rule 100131 (download matched before the command) keeps the same session boundary.
    sample = _honeypot("honeypot_download_matched_before_command")["benign"]
    download, command = (json.loads(e) for e in sample["events"])
    assert command["session"] != download["session"]
    _assert_expected_rule(_evaluate_events(wazuh_logtest, sample["events"]), sample)


def _evaluate_with_pause(client: WazuhLogtestClient, before: list[str], pause: float, after: list[str]) -> dict[str, Any]:
    """Wazuh correlates on the time it processes events, not their timestamps, so the window is real time."""
    import time

    token: str | None = None
    try:
        for index, event in enumerate([*before, *after]):
            if index == len(before):
                time.sleep(pause)
            result = client.log_event(event, token)
            token = result.get("token", token)
        return result["output"]
    finally:
        if token:
            client.close_session(token)


def test_honeypot_failed_logins_spread_past_the_timeframe_do_not_correlate(wazuh_logtest: WazuhLogtestClient) -> None:
    # Four failures, then a fifth after the 60 second timeframe of rule 100125.
    failed = _honeypot("honeypot_login_burst")["positive"]["events"]
    output = _evaluate_with_pause(wazuh_logtest, failed[:4], 62, failed[4:])
    assert str(output["rule"]["id"]) == "100124"


def test_honeypot_download_after_the_correlation_window_stays_uncorrelated(wazuh_logtest: WazuhLogtestClient) -> None:
    # The transfer command, then the download after the 120 second timeframe of rule 100130.
    command, download = _honeypot("honeypot_transfer_then_download")["positive"]["events"]
    output = _evaluate_with_pause(wazuh_logtest, [command], 122, [download])
    assert (str(output["rule"]["id"]), output["rule"]["level"]) == ("100129", 12)


def test_honeypot_command_after_the_mirror_window_stays_uncorrelated(wazuh_logtest: WazuhLogtestClient) -> None:
    # The download, then the transfer command after the 120 second timeframe of rule 100131.
    download, command = _honeypot("honeypot_download_matched_before_command")["positive"]["events"]
    output = _evaluate_with_pause(wazuh_logtest, [download], 122, [command])
    assert (str(output["rule"]["id"]), output["rule"]["level"]) == ("100128", 10)
