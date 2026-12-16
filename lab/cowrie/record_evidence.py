"""Record the honeypot evidence in artifacts/honeypot/ from the running lab.

    python lab/cowrie/record_evidence.py

Three probe runs from the simulator address, each followed by indexer reads:

1. baseline: one probe; the Cowrie events it caused (credentials redacted), the alerts per rule with
   their levels and how long each took from the probe start to being readable in the indexer;
2. rotation: SIGUSR1 to the Cowrie container while a probe is logging in, which makes the launcher
   rotate cowrie.json; the files before and after, the manager's logcollector lines and the alerts;
3. restart: docker restart of the Cowrie container, then one probe and its alerts.

It also writes isolation-check.txt: connections from inside the Cowrie container to hosts outside
the lab subnet, and to the lab nginx as a control. Nothing is published or sent outside the lab.
"""
import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.indexer_client import read_indexer_password, search_alerts  # noqa: E402
from tools.lab_docker import LAB_NETWORK, compose_container, docker, read_env, simulator_args  # noqa: E402

OUT = ROOT / "artifacts" / "honeypot"
INDEXER = "https://127.0.0.1:9200"
SIMULATOR = "vigil-lab/simulator:0.1.0"
SIMULATOR_IP = "172.30.0.58"
NGINX_IP = "172.30.0.71"
RULES = [str(r) for r in range(100123, 100132)]
CORRELATED = {"100130", "100131"}
LOG = "/var/log/cowrie/cowrie.json"  # the manager's read-only view of the cowrie-logs volume
REDACTED = "[REDACTED]"
OUTSIDE = (("1.1.1.1", 443), ("8.8.8.8", 53), ("172.31.0.1", 9200), ("172.30.1.70", 3000), ("172.17.0.1", 22))


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def redact(event: dict[str, Any], secrets: list[str]) -> dict[str, Any]:
    """Replace the login fields, their copies in the message and every lab credential with [REDACTED]."""
    clean = {k: (REDACTED if k in {"username", "password"} else v) for k, v in event.items()}
    if isinstance(clean.get("message"), str) and {"username", "password"} <= event.keys():
        clean["message"] = clean["message"].replace(f"[{event['username']}/{event['password']}]",
                                                    f"[{REDACTED}/{REDACTED}]")
    text = json.dumps(clean)
    for secret in secrets:
        text = text.replace(json.dumps(secret)[1:-1], REDACTED)
    result: dict[str, Any] = json.loads(text)
    return result


def cowrie_events(since: str) -> list[dict[str, Any]]:
    """Cowrie events from the simulator address at or after `since`, from every kept log file."""
    manager = compose_container("manager")
    names = docker("exec", manager, "sh", "-c", "ls /var/log/cowrie").split()
    events = []
    for name in sorted(n for n in names if n.startswith("cowrie.json")):
        for line in docker("exec", manager, "cat", f"/var/log/cowrie/{name}").splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("src_ip") == SIMULATOR_IP and event.get("timestamp", "") >= since:
                events.append(event)
    return sorted(events, key=lambda e: e["timestamp"])


def alerts(password: str, since: str) -> list[dict[str, Any]]:
    query = {"size": 200, "sort": [{"timestamp": {"order": "asc"}}],
             "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}},
                                           {"terms": {"rule.id": RULES}},
                                           {"term": {"data.src_ip": SIMULATOR_IP}}]}}}
    return [h["_source"] for h in search_alerts(INDEXER, password, query)["hits"]["hits"]]


def count_query(since: str) -> dict[str, Any]:
    return {"size": 0, "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}},
                                                     {"terms": {"rule.id": RULES}},
                                                     {"term": {"data.src_ip": SIMULATOR_IP}}]}},
            "aggs": {"r": {"terms": {"field": "rule.id", "size": 20}}}}


def counts(password: str, since: str) -> dict[str, int]:
    result = search_alerts(INDEXER, password, count_query(since))
    return {b["key"]: b["doc_count"] for b in result["aggregations"]["r"]["buckets"]}


def start_probe() -> subprocess.Popen[str]:
    mounts, env = simulator_args()
    command = ["docker", "run", "--rm", "--network", LAB_NETWORK, "--ip", SIMULATOR_IP, *mounts, SIMULATOR,
               "simulate.honeypot_probe"]
    return subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)


def watch(password: str, since: str, started: float, timeout: float = 180) -> dict[str, Any]:
    """Poll the indexer once a second until the download and the wget command have both alerted.

    The download is 100129, or 100130 when it correlated; the command is 100128, or 100131 when it did.
    """
    first_seen: dict[str, float] = {}
    found: list[dict[str, Any]] = []
    while time.monotonic() - started < timeout:
        found = alerts(password, since)
        for alert in found:
            first_seen.setdefault(alert["rule"]["id"], round(time.monotonic() - started, 1))
        if {"100129", "100130"} & first_seen.keys() and {"100128", "100131"} & first_seen.keys():
            break
        time.sleep(1)
    per_rule: dict[str, Any] = {}
    for alert in found:
        rule = per_rule.setdefault(alert["rule"]["id"], {"level": alert["rule"]["level"], "alerts": 0})
        rule["alerts"] += 1
        rule["seconds_from_probe_start_to_readable"] = first_seen[alert["rule"]["id"]]
        rule.setdefault("first_alert_timestamp", alert["timestamp"])
    return dict(sorted(per_rule.items()))


def run_probe(password: str, secrets: list[str], during: Any = None) -> dict[str, Any]:
    since = now()
    started = time.monotonic()
    probe = start_probe()
    side = during(since) if during else None
    output, _ = probe.communicate(timeout=180)
    for secret in secrets:
        output = output.replace(secret, REDACTED)
    rules = watch(password, since, started)
    return {"window_start": since, "probe_exit": probe.returncode, "probe_output": output.strip().splitlines(),
            "rules": rules, "correlated_rule": sorted(CORRELATED & rules.keys()), "side": side}


def force_rotation(since: str) -> dict[str, Any]:
    """Wait until this probe has logged two failed logins, then signal the launcher to rotate.

    The probe's successful session, its commands and the download all come after the rotation.
    """
    manager, cowrie = compose_container("manager"), compose_container("cowrie")
    failed = 0
    for _ in range(100):
        failed = 0
        for line in docker("exec", manager, "tail", "-n", "200", LOG).splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            failed += (event.get("eventid") == "cowrie.login.failed" and event.get("src_ip") == SIMULATOR_IP
                       and event.get("timestamp", "") >= since)
        if failed >= 2:
            break
        time.sleep(0.1)
    before = docker("exec", manager, "ls", "-l", "--time-style=+%H:%M:%S", "/var/log/cowrie").splitlines()
    signalled = now()
    docker("kill", "--signal", "USR1", cowrie)
    time.sleep(2)
    after = docker("exec", manager, "ls", "-l", "--time-style=+%H:%M:%S", "/var/log/cowrie").splitlines()
    return {"failed_logins_before_signal": failed, "signal_sent": signalled, "files_before": before[1:],
            "files_after": after[1:]}


def logcollector_lines(since: str) -> list[str]:
    log = docker("exec", compose_container("manager"), "cat", "/var/ossec/logs/ossec.log").splitlines()
    stamp = since[:19].replace("-", "/").replace("T", " ")
    return [line for line in log if line[:19] >= stamp and "cowrie" in line]


def restart_cowrie() -> dict[str, Any]:
    cowrie = compose_container("cowrie")
    started = time.monotonic()
    restarted = now()
    docker("restart", cowrie)
    status = ""
    while time.monotonic() - started < 180:
        status = docker("inspect", "--format", "{{.State.Health.Status}}", cowrie).strip()
        if status == "healthy":
            break
        time.sleep(2)
    return {"restarted_at": restarted, "health": status, "seconds_to_healthy": round(time.monotonic() - started, 1)}


def isolation() -> str:
    cowrie = compose_container("cowrie")
    code = ("import socket,sys\ntry:\n socket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close();"
            " print('open')\nexcept OSError as e: print(type(e).__name__)\n")
    lines = [f"Isolation check {now()} (TCP connect from inside the Cowrie container, 3 s timeout)"]
    ok = True
    for host, port in (*OUTSIDE, (NGINX_IP, 80)):
        result = docker("exec", cowrie, "/cowrie/cowrie-env/bin/python3", "-c", code, host, str(port)).strip()
        control = host == NGINX_IP
        ok &= (result == "open") if control else (result != "open")
        lines.append(f"{host}:{port}  {'control (must be open)' if control else 'outside the lab'}: {result}")
    lines.append(f"RESULT: {'isolated' if ok else 'NOT ISOLATED'}")
    return "\n".join(lines) + "\n"


def main() -> int:
    password = read_indexer_password(ROOT / ".env")
    secrets = [v for v in (read_env("COWRIE_LAB_USERNAME"), read_env("COWRIE_LAB_PASSWORD")) if v]
    if len(secrets) != 2:
        print("COWRIE_LAB_USERNAME and COWRIE_LAB_PASSWORD must be set in .env", file=sys.stderr)
        return 1
    OUT.mkdir(parents=True, exist_ok=True)

    baseline = run_probe(password, secrets)
    events = [redact(e, secrets) for e in cowrie_events(baseline["window_start"])]
    (OUT / "probe-events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    baseline["cowrie_events"] = len(events)
    baseline["indexer_counts"] = counts(password, baseline["window_start"])
    baseline["count_query"] = count_query(baseline["window_start"])

    rotation = run_probe(password, secrets, during=force_rotation)
    rotated = cowrie_events(rotation["window_start"])
    rotation["cowrie_events"] = len(rotated)
    rotation["cowrie_events_in_baseline"] = len(events)
    rotation["eventids"] = sorted({e["eventid"] for e in rotated})
    signal_at = rotation["side"]["signal_sent"]
    rotation["cowrie_events_after_signal"] = sum(e["timestamp"] > signal_at for e in rotated)
    rotation["indexer_counts"] = counts(password, rotation["window_start"])
    rotation["logcollector"] = logcollector_lines(rotation["window_start"])

    restart = restart_cowrie()
    after = run_probe(password, secrets)
    after["restart"] = restart
    after["indexer_counts"] = counts(password, after["window_start"])

    result = {"recorded": now(), "simulator_ip": SIMULATOR_IP, "baseline": baseline, "rotation": rotation,
              "restart": after}
    text = json.dumps(result, indent=1) + "\n"
    if any(secret in text for secret in secrets):
        print("refusing to write: a lab credential is in the result", file=sys.stderr)
        return 1
    (OUT / "evidence.json").write_text(text, encoding="utf-8")
    (OUT / "isolation-check.txt").write_text(isolation(), encoding="utf-8")
    for name in ("baseline", "rotation", "restart"):
        run = result[name]
        print(name, run["probe_exit"], run["correlated_rule"], run["indexer_counts"])
    passed = all(result[n]["probe_exit"] == 0 and result[n]["correlated_rule"] for n in ("baseline", "rotation",
                                                                                        "restart"))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
