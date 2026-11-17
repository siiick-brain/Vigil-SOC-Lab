import json
import sys
from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import tools.auth_log_analyzer as analyzer
import tools.make_fixtures as make_fixtures


def test_make_fixtures_generates_synthetic_auth_and_secure_logs(tmp_path: Path) -> None:
    auth_log = tmp_path / "auth.log"
    secure_log = tmp_path / "secure"

    make_fixtures.generate_fixtures(auth_log_path=auth_log, secure_log_path=secure_log)

    assert auth_log.is_file()
    assert secure_log.is_file()

    auth_text = auth_log.read_text(encoding="utf-8")
    secure_text = secure_log.read_text(encoding="utf-8")

    assert "sshd" in auth_text
    assert "sudo" in auth_text
    assert "useradd" in auth_text
    assert "sshd" in secure_text


def test_parse_sshd_failed_and_accepted_events() -> None:
    fail_line = (
        "Nov  2 10:15:01 web01 sshd[12345]: Failed password for invalid user "
        "attacker from 172.30.0.99 port 45210 ssh2"
    )
    event = analyzer.parse_line(fail_line, default_year=2026)
    assert event is not None
    assert event.event_type == "sshd_failed"
    assert event.user == "attacker"
    assert event.source_ip == "172.30.0.99"
    assert event.port == 45210

    ok_line = (
        "Nov  2 10:20:00 web01 sshd[12348]: Accepted password for "
        "labuser from 172.30.0.20 port 51234 ssh2"
    )
    event_ok = analyzer.parse_line(ok_line, default_year=2026)
    assert event_ok is not None
    assert event_ok.event_type == "sshd_accepted"
    assert event_ok.user == "labuser"
    assert event_ok.source_ip == "172.30.0.20"


def test_parse_sudo_and_useradd_events() -> None:
    sudo_line = (
        "Nov  2 11:00:00 web01 sudo:  labuser : TTY=pts/0 ; PWD=/home/labuser ; "
        "USER=root ; COMMAND=/bin/bash"
    )
    sudo_ev = analyzer.parse_line(sudo_line, default_year=2026)
    assert sudo_ev is not None
    assert sudo_ev.event_type == "sudo"
    assert sudo_ev.user == "labuser"
    assert sudo_ev.target_user == "root"
    assert sudo_ev.command == "/bin/bash"

    useradd_line = "Nov  2 11:05:00 web01 useradd[5432]: new user: name=baduser, UID=1002"
    user_ev = analyzer.parse_line(useradd_line, default_year=2026)
    assert user_ev is not None
    assert user_ev.event_type == "useradd"
    assert user_ev.user == "baduser"


def test_detector_finds_brute_force_and_success_after_failure(tmp_path: Path) -> None:
    log_file = tmp_path / "test_auth.log"
    log_file.write_text(
        "Nov  2 14:00:01 web01 sshd[100]: Failed password for testuser from 172.30.0.80 port 2222 ssh2\n"
        "Nov  2 14:00:02 web01 sshd[101]: Failed password for testuser from 172.30.0.80 port 2222 ssh2\n"
        "Nov  2 14:00:03 web01 sshd[102]: Failed password for testuser from 172.30.0.80 port 2222 ssh2\n"
        "Nov  2 14:00:04 web01 sshd[103]: Failed password for testuser from 172.30.0.80 port 2222 ssh2\n"
        "Nov  2 14:00:05 web01 sshd[104]: Failed password for testuser from 172.30.0.80 port 2222 ssh2\n"
        "Nov  2 14:00:06 web01 sshd[105]: Accepted password for testuser from 172.30.0.80 port 2222 ssh2\n",
        encoding="utf-8",
    )

    results = analyzer.analyze_log(
        log_file,
        brute_force_threshold=5,
        window_minutes=10,
        baseline_sources={"172.30.0.20"},
    )

    detections = results["detections"]
    assert len(detections["brute_force"]) == 1
    assert detections["brute_force"][0]["source_ip"] == "172.30.0.80"
    assert len(detections["success_after_failures"]) == 1
    assert detections["success_after_failures"][0]["source_ip"] == "172.30.0.80"
    assert "172.30.0.80" in detections["new_source_addresses"]


def test_detector_finds_off_hours_logins(tmp_path: Path) -> None:
    log_file = tmp_path / "off_hours.log"
    # Nov 1, 2026 was a Sunday; 03:00 is also outside 08:00-18:00
    log_file.write_text(
        "Nov  1 03:00:00 web01 sshd[200]: Accepted password for labuser from 172.30.0.20 port 2222 ssh2\n",
        encoding="utf-8",
    )

    results = analyzer.analyze_log(log_file, default_year=2026)
    detections = results["detections"]
    assert len(detections["off_hours_logins"]) == 1
    assert detections["off_hours_logins"][0]["user"] == "labuser"


def test_reports_written_to_json_and_markdown(tmp_path: Path) -> None:
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        "Nov  2 10:00:00 web01 sshd[100]: Accepted password for labuser from 172.30.0.20 port 22 ssh2\n",
        encoding="utf-8",
    )
    json_out = tmp_path / "report.json"
    md_out = tmp_path / "report.md"

    analyzer.main(
        [
            "--input",
            str(log_file),
            "--output-json",
            str(json_out),
            "--output-md",
            str(md_out),
            "--default-year",
            "2026",
        ]
    )

    assert json_out.is_file()
    assert md_out.is_file()

    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["summary"]["total_events"] == 1

    md_text = md_out.read_text(encoding="utf-8")
    assert "# Authentication log analysis report" in md_text
    assert "Total events" in md_text


@given(
    user=st.from_regex(r"^[a-z]{3,8}$", fullmatch=True),
    port=st.integers(min_value=1024, max_value=65535),
    ip_d=st.integers(min_value=1, max_value=254),
)
def test_hypothesis_sshd_parsing(user: str, port: int, ip_d: int) -> None:
    ip = f"172.30.0.{ip_d}"
    line = f"Nov  2 12:00:00 web01 sshd[999]: Failed password for {user} from {ip} port {port} ssh2"
    event = analyzer.parse_line(line, default_year=2026)
    assert event is not None
    assert event.user == user
    assert event.source_ip == ip
    assert event.port == port
