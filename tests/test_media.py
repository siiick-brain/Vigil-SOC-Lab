"""The explainer: 30 to 45 seconds, GIF under 5 MB, labelled as an explainer and true to the repository."""
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MEDIA = ROOT / "docs" / "media"
SOURCE = (MEDIA / "explainer" / "index.html").read_text(encoding="utf-8")


def mp4_seconds(path: Path) -> float:
    """Duration from the movie header (mvhd) box; no ffprobe needed."""
    data = path.read_bytes()
    at = data.index(b"mvhd") - 4
    version = data[at + 8]
    if version == 1:
        timescale, duration = struct.unpack(">IQ", data[at + 28:at + 40])
    else:
        timescale, duration = struct.unpack(">II", data[at + 20:at + 28])
    return duration / timescale


def test_mp4_is_30_to_45_seconds() -> None:
    assert 30 <= mp4_seconds(MEDIA / "explainer.mp4") <= 45


def test_gif_is_under_5_mb() -> None:
    gif = MEDIA / "explainer.gif"
    assert gif.read_bytes()[:6] == b"GIF89a"
    assert gif.stat().st_size < 5 * 1024 * 1024


def test_composition_is_labelled_as_an_explainer_not_a_recording() -> None:
    assert SOURCE.count("not a recording") >= 2  # first and last scene
    root = re.search(r'data-composition-id="main"[^>]*data-duration="(\d+)"', SOURCE)
    assert root and 30 <= int(root.group(1)) <= 45


def test_facts_on_screen_match_the_repository() -> None:
    rules = (ROOT / "wazuh" / "rules" / "vigil_rules.xml").read_text(encoding="utf-8")
    assert '<rule id="100100" level="10" frequency="5" timeframe="120">' in rules
    assert "<id>T1110.001</id>" in rules.split('id="100101"')[0]
    assert "5 failures (rule 5760)" in SOURCE and "120 s" in SOURCE and "T1110.001" in SOURCE
    log = "Failed password for labuser from 172.30.0.6 port 44992 ssh2"
    assert log in SOURCE and log in (ROOT / "tests" / "test_rules.py").read_text(encoding="utf-8")
    results = (ROOT / "docs" / "e2e-results.md").read_text(encoding="utf-8")
    shown = re.search(r"(\d+) of (\d+) scenarios passed on (\d{4}-\d{2}-\d{2})", SOURCE)
    assert shown and f"Result: {shown.group(1)} of {shown.group(2)} scenarios passed." in results
    assert shown.group(3) in results


def _scene(scene_id: str) -> str:
    return SOURCE.split(f'id="{scene_id}"', 1)[1].split("</section>", 1)[0]


def test_label_is_in_the_first_and_last_scene() -> None:
    assert "not a recording of a running system" in _scene("s1")
    assert "not a recording" in _scene("s6")


def test_field_names_on_screen_are_real_alert_fields() -> None:
    import json

    alerts = json.loads((ROOT / "artifacts" / "incidents" / "ex-2026-11-15-alerts.json").read_text(encoding="utf-8"))
    hits = alerts if isinstance(alerts, list) else alerts.get("alerts") or alerts["hits"]["hits"]
    alert = next(h.get("_source", h) for h in hits if h.get("_source", h)["rule"]["id"] == "100100")
    shown = {"rule.id": alert["rule"]["id"], "rule.level": str(alert["rule"]["level"]),
             "agent.name": alert["agent"]["name"], "data.srcip": alert["data"]["srcip"],
             "data.dstuser": alert["data"]["dstuser"]}
    text = re.sub(r"<[^>]+>|&nbsp;", " ", _scene("s3") + _scene("s5"))
    for field, value in shown.items():
        assert re.search(rf"{re.escape(field)}\s+{re.escape(value)}\b", text), field
    assert not re.search(r"(?<![.\w])(user|level|agent)\s", text)  # only full field names


def test_router_claims_match_the_jira_code() -> None:
    jira = (ROOT / "wazuh" / "integrations" / "custom_jira.py").read_text(encoding="utf-8")
    assert "deduplicated, capped per hour" in _scene("s6")
    assert "compute_dedupe_hash" in jira and "hourly_cap" in jira
