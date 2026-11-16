"""Juice Shop sits behind nginx on the lab network; only nginx is published, on loopback."""
import importlib.util
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
COMPOSE = yaml.safe_load((ROOT / "lab" / "compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
spec = importlib.util.spec_from_file_location("zap_scan", ROOT / "web-lab" / "zap_scan.py")
zap_scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(zap_scan)  # type: ignore[union-attr]
PINNED = re.compile(r"^[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}$")


def test_juice_shop_is_pinned_internal_and_unpublished() -> None:
    juice = SERVICES["juice-shop"]
    assert PINNED.match(juice["image"])
    assert set(juice["networks"]) == {"vigil-web"}
    assert "ports" not in juice
    assert juice["cap_drop"] == ["ALL"] and "no-new-privileges:true" in juice["security_opt"]


def test_only_nginx_shares_the_internal_web_network_with_juice_shop() -> None:
    # Juice Shop's SSRF and XXE challenges must not reach the manager, indexer or endpoints.
    assert COMPOSE["networks"]["vigil-web"].get("internal") is True
    on_web = {name for name, svc in SERVICES.items() if "vigil-web" in svc.get("networks", {})}
    assert on_web == {"juice-shop", "nginx"}


def test_nginx_is_pinned_and_published_only_on_loopback() -> None:
    nginx = SERVICES["nginx"]
    assert PINNED.match(nginx["image"])
    assert set(nginx["networks"]) == {"vigil-lab", "vigil-web", "vigil-host-access"}
    assert "no-new-privileges:true" in nginx["security_opt"] and nginx["cap_drop"] == ["ALL"]
    assert nginx["ports"] == ["127.0.0.1:8080:80"]
    assert any(v.startswith("nginx-logs:/var/log/nginx") for v in nginx["volumes"])


def test_manager_reads_the_nginx_access_log_read_only() -> None:
    assert "nginx-logs:/var/log/nginx-lab:ro" in SERVICES["manager"]["volumes"]


def test_zap_image_is_pinned_and_scan_targets_only_the_lab_nginx() -> None:
    assert PINNED.match(zap_scan.ZAP)
    assert zap_scan.check_target("http://vigil-nginx") == "http://vigil-nginx"
    for bad in ("http://example.com", "http://172.30.0.20", "https://vigil-nginx", "http://vigil-nginx.evil.test",
                "http://vigil-nginx@203.0.113.9", "http://127.0.0.1:8080"):
        with pytest.raises(ValueError, match="outside the lab"):
            zap_scan.check_target(bad)


def test_zap_runs_inside_the_internal_lab_network() -> None:
    assert zap_scan.NETWORK == "vigil-soc-lab"
    assert COMPOSE["networks"]["vigil-lab"].get("internal") is True


def test_web_rule_patterns_use_no_xml_entities() -> None:
    # Wazuh does not decode entities in rule files: "&lt;" stays literal and breaks "(?<!" lookbehinds.
    rules = (ROOT / "wazuh" / "rules" / "vigil_rules.xml").read_text(encoding="utf-8")
    patterns = re.findall(r"<url type=\"pcre2\">(.*?)</url>", rules)
    assert len(patterns) == 3 and not any("&" in p for p in patterns)


def test_replay_requests_go_only_to_the_lab_nginx() -> None:
    spec = importlib.util.spec_from_file_location("replay_attacks", ROOT / "web-lab" / "replay_attacks.py")
    replay = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(replay)  # type: ignore[union-attr]
    assert replay.TARGET == "http://vigil-nginx" and replay.NETWORK == "vigil-soc-lab"
    assert all(path.startswith("/") for path in replay.REQUESTS)
