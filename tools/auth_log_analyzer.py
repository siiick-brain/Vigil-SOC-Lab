import argparse
import json
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, time
from pathlib import Path
from typing import Any

MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

RE_SSHD_FAILED = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed\s+password\s+(?:for\s+(?:invalid\s+user\s+)?)"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)

RE_SSHD_ACCEPTED = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+Accepted\s+(?:password|publickey)\s+for\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)

RE_SUDO = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sudo:\s+(?P<user>\S+)\s+:\s+TTY=\S+\s+;\s+PWD=\S+\s+;\s+"
    r"USER=(?P<target>\S+)\s+;\s+COMMAND=(?P<cmd>.*)$"
)

RE_SU = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+su:\s+\(to\s+(?P<target>\S+)\)\s+(?P<user>\S+)"
)

RE_USERADD = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+useradd\[\d+\]:\s+new\s+user:\s+name=(?P<user>[^,\s]+)"
)


@dataclass
class AuthEvent:
    timestamp: str
    hostname: str
    service: str
    event_type: str
    user: str = ""
    target_user: str = ""
    source_ip: str = ""
    port: int = 0
    command: str = ""
    raw: str = ""


def parse_timestamp(
    month_str: str,
    day_str: str,
    time_str: str,
    default_year: int = 2026,
) -> datetime:
    month = MONTHS.get(month_str, 1)
    day = int(day_str)
    hour, minute, second = (int(x) for x in time_str.split(":"))
    return datetime(
        default_year,
        month,
        day,
        hour,
        minute,
        second,
        tzinfo=UTC,
    )


def parse_line(line: str, default_year: int = 2026) -> AuthEvent | None:
    line = line.strip()
    if not line:
        return None

    match = RE_SSHD_FAILED.search(line)
    if match:
        dt = parse_timestamp(
            match.group("month"),
            match.group("day"),
            match.group("time"),
            default_year,
        )
        return AuthEvent(
            timestamp=dt.isoformat(),
            hostname=match.group("host"),
            service="sshd",
            event_type="sshd_failed",
            user=match.group("user"),
            source_ip=match.group("ip"),
            port=int(match.group("port")),
            raw=line,
        )

    match = RE_SSHD_ACCEPTED.search(line)
    if match:
        dt = parse_timestamp(
            match.group("month"),
            match.group("day"),
            match.group("time"),
            default_year,
        )
        return AuthEvent(
            timestamp=dt.isoformat(),
            hostname=match.group("host"),
            service="sshd",
            event_type="sshd_accepted",
            user=match.group("user"),
            source_ip=match.group("ip"),
            port=int(match.group("port")),
            raw=line,
        )

    match = RE_SUDO.search(line)
    if match:
        dt = parse_timestamp(
            match.group("month"),
            match.group("day"),
            match.group("time"),
            default_year,
        )
        return AuthEvent(
            timestamp=dt.isoformat(),
            hostname=match.group("host"),
            service="sudo",
            event_type="sudo",
            user=match.group("user"),
            target_user=match.group("target"),
            command=match.group("cmd").strip(),
            raw=line,
        )

    match = RE_SU.search(line)
    if match:
        dt = parse_timestamp(
            match.group("month"),
            match.group("day"),
            match.group("time"),
            default_year,
        )
        return AuthEvent(
            timestamp=dt.isoformat(),
            hostname=match.group("host"),
            service="su",
            event_type="su",
            user=match.group("user"),
            target_user=match.group("target"),
            raw=line,
        )

    match = RE_USERADD.search(line)
    if match:
        dt = parse_timestamp(
            match.group("month"),
            match.group("day"),
            match.group("time"),
            default_year,
        )
        return AuthEvent(
            timestamp=dt.isoformat(),
            hostname=match.group("host"),
            service="useradd",
            event_type="useradd",
            user=match.group("user"),
            raw=line,
        )

    return None


def is_off_hours(dt: datetime) -> bool:
    # Business hours: Monday to Friday (weekday 0 to 4), 08:00 to 18:00
    if dt.weekday() >= 5:
        return True
    current_time = dt.time()
    return current_time < time(8, 0) or current_time > time(18, 0)


def analyze_log(
    log_path: Path,
    brute_force_threshold: int = 5,
    window_minutes: int = 10,
    baseline_sources: set[str] | None = None,
    default_year: int = 2026,
) -> dict[str, Any]:
    if baseline_sources is None:
        baseline_sources = {"172.30.0.20", "172.30.0.21"}

    events: list[AuthEvent] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        ev = parse_line(line, default_year=default_year)
        if ev:
            events.append(ev)

    events.sort(key=lambda x: x.timestamp)

    failed_by_ip: dict[str, list[datetime]] = defaultdict(list)
    brute_force_detections: list[dict[str, Any]] = []
    success_after_failures_detections: list[dict[str, Any]] = []
    off_hours_detections: list[dict[str, Any]] = []
    new_sources: set[str] = set()

    recorded_brute_force_ips: set[str] = set()

    for ev in events:
        ev_dt = datetime.fromisoformat(ev.timestamp)

        if ev.source_ip:
            if ev.source_ip not in baseline_sources:
                new_sources.add(ev.source_ip)

        if ev.event_type == "sshd_failed":
            failed_by_ip[ev.source_ip].append(ev_dt)
            recent_fails = [
                t
                for t in failed_by_ip[ev.source_ip]
                if (ev_dt - t).total_seconds() <= window_minutes * 60
            ]
            failed_by_ip[ev.source_ip] = recent_fails
            if (
                len(recent_fails) >= brute_force_threshold
                and ev.source_ip not in recorded_brute_force_ips
            ):
                recorded_brute_force_ips.add(ev.source_ip)
                brute_force_detections.append(
                    {
                        "source_ip": ev.source_ip,
                        "failure_count": len(recent_fails),
                        "window_minutes": window_minutes,
                        "last_timestamp": ev.timestamp,
                    }
                )

        elif ev.event_type == "sshd_accepted":
            recent_fails = [
                t
                for t in failed_by_ip.get(ev.source_ip, [])
                if (ev_dt - t).total_seconds() <= window_minutes * 60
            ]
            if len(recent_fails) >= 2:
                success_after_failures_detections.append(
                    {
                        "source_ip": ev.source_ip,
                        "user": ev.user,
                        "prior_failures": len(recent_fails),
                        "timestamp": ev.timestamp,
                    }
                )
            if is_off_hours(ev_dt):
                off_hours_detections.append(
                    {
                        "source_ip": ev.source_ip,
                        "user": ev.user,
                        "timestamp": ev.timestamp,
                    }
                )

    counts_by_type: dict[str, int] = defaultdict(int)
    for ev in events:
        counts_by_type[ev.event_type] += 1

    return {
        "summary": {
            "total_events": len(events),
            "events_by_type": dict(counts_by_type),
            "unique_source_ips": sorted({e.source_ip for e in events if e.source_ip}),
            "unique_users": sorted({e.user for e in events if e.user}),
        },
        "detections": {
            "brute_force": brute_force_detections,
            "success_after_failures": success_after_failures_detections,
            "new_source_addresses": sorted(new_sources),
            "off_hours_logins": off_hours_detections,
        },
        "events": [asdict(e) for e in events],
    }


def render_markdown_report(analysis: dict[str, Any]) -> str:
    summary = analysis["summary"]
    detections = analysis["detections"]
    lines = [
        "# Authentication log analysis report",
        "",
        "## Event summary",
        "",
        f"- Total events parsed: {summary['total_events']}",
        f"- Unique source addresses: {len(summary['unique_source_ips'])}",
        f"- Unique users: {len(summary['unique_users'])}",
        "",
        "| Event type | Count |",
        "|---|---|",
    ]
    for ev_type, count in summary["events_by_type"].items():
        lines.append(f"| {ev_type} | {count} |")

    lines.extend(
        [
            "",
            "## Detections and findings",
            "",
            f"- Brute force incidents: {len(detections['brute_force'])}",
            f"- Success after failures: {len(detections['success_after_failures'])}",
            f"- New source addresses: {len(detections['new_source_addresses'])}",
            f"- Off-hours logins: {len(detections['off_hours_logins'])}",
            "",
        ]
    )

    if detections["brute_force"]:
        lines.extend(
            [
                "### Brute force detections",
                "",
                "| Source IP | Failures | Window (minutes) | Last timestamp |",
                "|---|---|---|---|",
            ]
        )
        for item in detections["brute_force"]:
            lines.append(
                f"| {item['source_ip']} | {item['failure_count']} | {item['window_minutes']} "
                f"| {item['last_timestamp']} |"
            )
        lines.append("")

    if detections["success_after_failures"]:
        lines.extend(
            [
                "### Success after failures",
                "",
                "| Source IP | User | Prior failures | Timestamp |",
                "|---|---|---|---|",
            ]
        )
        for item in detections["success_after_failures"]:
            lines.append(
                f"| {item['source_ip']} | {item['user']} | {item['prior_failures']} | {item['timestamp']} |"
            )
        lines.append("")

    if detections["off_hours_logins"]:
        lines.extend(
            [
                "### Off-hours logins",
                "",
                "| Source IP | User | Timestamp |",
                "|---|---|---|",
            ]
        )
        for item in detections["off_hours_logins"]:
            lines.append(f"| {item['source_ip']} | {item['user']} | {item['timestamp']} |")
        lines.append("")

    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Parse auth logs and detect brute force, off-hours and account anomalies."
    )
    parser.add_argument("--input", type=Path, required=True, help="Path to auth.log or secure")
    parser.add_argument("--output-json", type=Path, help="Path to output JSON summary")
    parser.add_argument("--output-md", type=Path, help="Path to output Markdown report")
    parser.add_argument("--threshold-failures", type=int, default=5)
    parser.add_argument("--window-minutes", type=int, default=10)
    parser.add_argument("--default-year", type=int, default=2026)

    args = parser.parse_args(argv)

    analysis = analyze_log(
        args.input,
        brute_force_threshold=args.threshold_failures,
        window_minutes=args.window_minutes,
        default_year=args.default_year,
    )

    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(analysis, indent=2), encoding="utf-8")

    if args.output_md:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        md_text = render_markdown_report(analysis)
        args.output_md.write_text(md_text, encoding="utf-8")

    print(f"Analysis completed: {analysis['summary']['total_events']} events analyzed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
