"""Final skills gate: 23 checks, each Pass, Fail or Not verified with the reason and the evidence.

    python -m tools.verify_skills [--strict]      # usually through scripts/verify-skills.ps1

Writes artifacts/skills-report.md and docs/skills-evidence.md. Without --strict the exit code is 0;
with --strict only a Fail makes it 1, and Not verified rows stay visible. Checks that need the running
lab report Not verified with the cause when it is down.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from tools.indexer_client import DEFAULT_INDEXER_URL, read_indexer_password, search_alerts
from tools.lab_docker import compose_container, read_env

ROOT = Path(__file__).resolve().parents[1]
PASS, FAIL, NOT_VERIFIED = "Pass", "Fail", "Not verified"


@dataclass
class Result:
    number: int
    skill: str
    status: str
    detail: str
    evidence: str


def run(*args: str, timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, cwd=ROOT, capture_output=True, text=True, timeout=timeout, check=False, encoding="utf-8", errors="replace"
    )


def pytest(*paths: str, keyword: str = "", env: dict[str, str] | None = None) -> tuple[bool, str]:
    """Run tests; they count only when they passed and none was skipped (a skip proves nothing)."""
    args = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *paths]
    if keyword:
        args += ["-k", keyword]
    proc = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=1800, check=False,
                          encoding="utf-8", errors="replace", env={**os.environ, **(env or {})})
    summary = next((line for line in reversed(proc.stdout.splitlines()) if " in " in line), "no summary")
    return proc.returncode == 0 and "passed" in summary and "skipped" not in summary, summary.strip("= ")


def powershell() -> str:
    return shutil.which("pwsh") or shutil.which("powershell") or "powershell"


def lab_up() -> bool:
    try:
        compose_container("manager")
        return True
    except (RuntimeError, subprocess.CalledProcessError, FileNotFoundError):
        return False


def count_alerts(query: dict[str, object]) -> int:
    result = search_alerts(DEFAULT_INDEXER_URL, read_indexer_password(ROOT / ".env"), {"size": 0, "query": query})
    total = result["hits"]["total"]
    return int(total["value"] if isinstance(total, dict) else total)


def custom_rules() -> list[ET.Element]:
    return ET.parse(ROOT / "wazuh" / "rules" / "vigil_rules.xml").getroot().findall("rule")


# Each check returns (status, detail, evidence).
Check = Callable[[], tuple[str, str, str]]


def wazuh_siem() -> tuple[str, str, str]:
    if not lab_up():
        return NOT_VERIFIED, "the lab is not running", "docker compose ps"
    manager = compose_container("manager")
    password = read_env("WAZUH_API_PASSWORD")
    script = (
        "import base64,json,ssl,sys,urllib.request as u;c=ssl._create_unverified_context();"
        "a=base64.b64encode(('wazuh-wui:'+sys.stdin.read()).encode()).decode();"
        "t=json.load(u.urlopen(u.Request('https://127.0.0.1:55000/security/user/authenticate',method='POST',"
        "headers={'Authorization':'Basic '+a}),context=c))['data']['token'];"
        "r=json.load(u.urlopen(u.Request('https://127.0.0.1:55000/agents?status=active&q=id!=000',"
        "headers={'Authorization':'Bearer '+t}),context=c));print(r['data']['total_affected_items'])"
    )
    proc = subprocess.run(
        ["docker", "exec", "-i", manager, "/var/ossec/framework/python/bin/python3", "-c", script],
        input=password,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    agents = proc.stdout.strip()
    health = run(
        sys.executable,
        "-c",
        "from tools.indexer_client import *;from pathlib import Path;"
        "import json,ssl,base64,urllib.request as u;p=read_indexer_password(Path('.env'));"
        "c=ssl._create_unverified_context();a=base64.b64encode(('admin:'+p).encode()).decode();"
        "print(json.load(u.urlopen(u.Request('https://127.0.0.1:9200/_cluster/health',"
        "headers={'Authorization':'Basic '+a}),context=c))['status'])",
    )
    status = health.stdout.strip()
    ok = proc.returncode == 0 and agents == "2" and status in {"green", "yellow"}
    return (
        (PASS if ok else FAIL),
        f"API answered; active agents {agents or 'none'}; indexer {status or 'no answer'}",
        "manager API /agents, indexer /_cluster/health",
    )


def ingestion() -> tuple[str, str, str]:
    if not lab_up():
        return NOT_VERIFIED, "the lab is not running (logtest needs the manager)", "tests/test_rules.py"
    ok, summary = pytest(
        "tests/test_rules.py",
        keyword="ssh_brute_force or firewall_probe or application or zeek or falco or web_samples",
        env={"VIGIL_REQUIRE_LOGTEST": "1"},  # fail instead of skipping when the API cannot be used
    )
    return (
        (PASS if ok else FAIL),
        f"logtest on auth, iptables, JSON app, Zeek, Falco and nginx samples: {summary}",
        "tests/test_rules.py, tests/rule_samples.json",
    )


def detection_engineering() -> tuple[str, str, str]:
    samples = {s["name"]: s for s in json.loads((ROOT / "tests" / "rule_samples.json").read_text(encoding="utf-8"))}
    paired = [s for s in samples.values() if s.get("positive") and s.get("benign")]
    rules = custom_rules()
    analysisd = NOT_VERIFIED
    if lab_up():
        proc = subprocess.run(
            ["docker", "exec", compose_container("manager"), "/var/ossec/bin/wazuh-analysisd", "-t"],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        analysisd = PASS if proc.returncode == 0 else FAIL
    ok = len(rules) >= 12 and len(paired) >= 12
    status = FAIL if not ok or analysisd == FAIL else (PASS if analysisd == PASS else NOT_VERIFIED)
    return (
        status,
        f"{len(rules)} custom rules; {len(paired)} samples with positive and benign events; analysisd -t {analysisd}",
        "wazuh/rules/vigil_rules.xml, tests/rule_samples.json",
    )


def attack_mapping() -> tuple[str, str, str]:
    rules = custom_rules()
    unmapped = [r.get("id") for r in rules if not r.findall("mitre/id")]
    matrix = (ROOT / "docs" / "attack-coverage.md").read_text(encoding="utf-8")
    missing = [r.get("id") for r in rules if f"`{r.get('id')}`" not in matrix]
    layer = json.loads((ROOT / "artifacts" / "vigil-attack-layer.json").read_text(encoding="utf-8"))
    ok = not unmapped and not missing and bool(layer.get("techniques"))
    return (
        (PASS if ok else FAIL),
        f"{len(rules) - len(unmapped)}/{len(rules)} rules mapped; matrix missing "
        f"{missing or 'none'}; layer has {len(layer.get('techniques', []))} techniques",
        "docs/attack-coverage.md, artifacts/vigil-attack-layer.json",
    )


def tuning() -> tuple[str, str, str]:
    doc = (ROOT / "docs" / "tuning.md").read_text(encoding="utf-8")
    before = json.loads((ROOT / "artifacts" / "tuning-blocked.json").read_text(encoding="utf-8"))
    after = json.loads((ROOT / "artifacts" / "tuning-after.json").read_text(encoding="utf-8"))
    stated = re.search(r"Before tuning: (\d+) alerts .*\n- After tuning: (\d+) alerts", doc)

    def total(data: object) -> int:
        # The tuning artifacts record the indexer's total for the observation window.
        return int(data["total_alerts"]) if isinstance(data, dict) and "total_alerts" in data else -1

    ok = (
        bool(stated)
        and int(stated.group(1)) == total(before)
        and int(stated.group(2)) == total(after)
        and total(after) < total(before)
        if stated
        else False
    )
    detail = (
        f"doc says {stated.group(1)} to {stated.group(2)}; recorded counts {total(before)} to {total(after)}"
        if stated
        else "before and after counts not found in docs/tuning.md"
    )
    return (PASS if ok else FAIL), detail, "docs/tuning.md, artifacts/tuning-blocked.json, artifacts/tuning-after.json"


def hunting() -> tuple[str, str, str]:
    definitions = json.loads((ROOT / "hunts" / "hypotheses.json").read_text(encoding="utf-8"))
    ids = [h["id"] for h in (definitions if isinstance(definitions, list) else definitions.get("hunts", []))]
    results = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (ROOT / "artifacts" / "hunts").glob("*.json")}
    missing = [i for i in ids if i not in results]
    ok = len(ids) == 6 and not missing and all("result_count" in r for r in results.values())
    found = sum(r.get("result_count", 0) > 0 for r in results.values())
    return (
        (PASS if ok else FAIL),
        f"{len(ids)} hunts, recorded results for {len(ids) - len(missing)}; {found} found activity",
        "hunts/hypotheses.json, artifacts/hunts/",
    )


def incident_response() -> tuple[str, str, str]:
    playbooks = list((ROOT / "ir" / "playbooks").glob("*.md"))
    ok_tests, summary = pytest("tests/test_timeline.py")
    alerts = ROOT / "artifacts" / "incidents" / "ex-2026-11-15-alerts.json"
    rebuilt = run(
        sys.executable,
        "-m",
        "tools.build_timeline",
        "--input",
        str(alerts.relative_to(ROOT)),
        "--output",
        "simulate/.cache/gate-timeline.md",
    )
    same = rebuilt.returncode == 0 and (ROOT / "simulate/.cache/gate-timeline.md").read_text(encoding="utf-8") == (
        ROOT / "artifacts" / "incidents" / "ex-2026-11-15-timeline.md"
    ).read_text(encoding="utf-8")
    ok = (ROOT / "ir" / "protocol.md").is_file() and len(playbooks) >= 3 and ok_tests and same
    return (
        (PASS if ok else FAIL),
        f"protocol and {len(playbooks)} playbooks; timeline tests {summary}; "
        f"example timeline {'matches' if same else 'does not match'} a rebuild from the recorded alerts",
        "ir/, tests/test_timeline.py, artifacts/incidents/",
    )


def routing() -> tuple[str, str, str]:
    ok, summary = pytest("tests/test_integrations.py")
    live = (ROOT / "docs" / "live-verification.md").read_text(encoding="utf-8")
    dated = re.search(r"- Date: (\d{4}-\d{2}-\d{2})\n- Status: (\w[\w ]*)", live)
    # The live result decides the status: Verified is Pass, Not verified stays Not verified.
    live_status = {"Verified": PASS, "Not verified": NOT_VERIFIED}.get(dated.group(2).strip() if dated else "", FAIL)
    status = FAIL if not ok else live_status
    return (
        status,
        f"mock tests {summary}; live result {dated.group(2)} on {dated.group(1)}"
        if dated
        else f"mock tests {summary}; no dated live result",
        "tests/test_integrations.py, docs/live-verification.md",
    )


def risk() -> tuple[str, str, str]:
    ok, summary = pytest("tests/test_risk_report.py")
    return (
        (PASS if ok else FAIL),
        f"register validation and report tests: {summary}",
        "risk/, tests/test_risk_report.py",
    )


def policies() -> tuple[str, str, str]:
    files = [p for p in (ROOT / "policies").glob("*.md") if p.name != "README.md"]
    needed = ["## Purpose", "## Scope", "## Roles", "## Requirements", "## Exceptions", "## Enforcement"]
    weak = [
        p.name
        for p in files
        if not all(h in p.read_text(encoding="utf-8") for h in needed)
        or not re.search(r"(?i)version", p.read_text(encoding="utf-8"))
        or not re.search(r"(?i)review", p.read_text(encoding="utf-8"))
    ]
    ok = len(files) == 7 and not weak
    return (
        (PASS if ok else FAIL),
        f"{len(files)} policies; missing headings, version or review date: {weak or 'none'}",
        "policies/",
    )


def awareness() -> tuple[str, str, str]:
    quiz = (ROOT / "awareness" / "quiz.md").read_text(encoding="utf-8")
    asked, _, answered = quiz.partition("## Answers")
    numbered = r"(?m)^\*\*(\d+)\.\*\*"
    # Ten questions, each with an answer of the same number.
    questions = len(set(re.findall(numbered, asked)) & set(re.findall(numbered, answered)))
    pdf = ROOT / "artifacts" / "awareness" / "slides.pdf"
    ok = (
        (ROOT / "awareness" / "facilitator-guide.md").is_file()
        and pdf.is_file()
        and pdf.read_bytes()[:5] == b"%PDF-"
        and questions >= 10
    )
    return (
        (PASS if ok else FAIL),
        f"facilitator guide, slide PDF {'present' if pdf.is_file() else 'missing'}, quiz items found {questions}",
        "awareness/, artifacts/awareness/slides.pdf",
    )


def phishing() -> tuple[str, str, str]:
    page = (ROOT / "phishing-sim" / "training-page" / "index.html").read_text(encoding="utf-8").lower()
    no_inputs = not re.search(r"<(input|form|textarea|select)\b", page)
    ok_tests, summary = pytest("tests/test_phishing_send.py", "tests/test_eml_analyzer.py")
    inbox = "not checked"
    if lab_up():
        proc = run(
            "docker", "exec", compose_container("mailpit"), "wget", "-qO-", "http://127.0.0.1:8025/api/v1/messages"
        )
        inbox = str(json.loads(proc.stdout).get("total", 0)) if proc.returncode == 0 and proc.stdout else "no answer"
    mail_ok = inbox.isdigit() and int(inbox) > 0
    status = FAIL if not (no_inputs and ok_tests) else (PASS if mail_ok else NOT_VERIFIED)
    return (
        status,
        f"Mailpit messages {inbox}; training page input fields {'none' if no_inputs else 'found'}; "
        f"sender refusal and analyzer tests {summary}",
        "phishing-sim/, tests/test_phishing_send.py",
    )


def network_basics() -> tuple[str, str, str]:
    pcaps = sorted(p.stem for p in (ROOT / "network-lab" / "pcaps").glob("*.pcap"))
    ok_tests, summary = pytest("tests/test_pcap_summary.py")
    uncited = [
        d.name
        for d in (ROOT / "docs" / "network").glob("*.md")
        if d.stem in {"tcp-ip", "dns", "tls"}
        and not re.search(r"(?i)(frame|packet) \d+", d.read_text(encoding="utf-8"))
    ]
    ok = len(pcaps) >= 6 and ok_tests and not uncited
    return (
        (PASS if ok else FAIL),
        f"{len(pcaps)} pcaps; summary tests {summary}; write-ups without packet numbers: {uncited or 'none'}",
        "network-lab/pcaps/, docs/network/",
    )


def wireguard() -> tuple[str, str, str]:
    text = (ROOT / "artifacts" / "network" / "wireguard-run.txt").read_text(encoding="utf-8")
    handshake = re.search(r"latest handshake: (.+)", text)
    ping = "0% packet loss" in text
    ok = bool(handshake) and ping
    return (
        (PASS if ok else FAIL),
        f"recorded run: handshake {handshake.group(1) if handshake else 'missing'}; ping through the tunnel "
        f"{'0% loss' if ping else 'not recorded'}",
        "artifacts/network/wireguard-run.txt",
    )


def firewall() -> tuple[str, str, str]:
    ok_tests, summary = pytest("tests/test_firewall_policy.py")
    if not lab_up():
        return NOT_VERIFIED, f"policy tests {summary}; live checks need the lab", "tests/test_firewall_policy.py"
    seen = count_alerts(
        {"bool": {"filter": [{"term": {"rule.id": "100109"}}, {"range": {"timestamp": {"gte": "now-30d"}}}]}}
    )
    ok = ok_tests and "skipped" not in summary and seen > 0
    return (
        (PASS if ok else FAIL),
        f"listing, allowed and blocked ports: {summary}; firewall alerts in Wazuh (30 days) {seen}",
        "tests/test_firewall_policy.py, rule 100109 in the indexer",
    )


def wireshark() -> tuple[str, str, str]:
    images = ROOT / "docs" / "images"
    renders = [n for n in ("tshark-tcp", "tshark-dns", "tshark-tls") if (images / f"{n}.png").is_file()]
    manual = [
        n
        for n in ("wireshark-tcp-handshake", "wireshark-dns", "wireshark-tls-clienthello")
        if (images / f"{n}.png").is_file()
    ]
    if len(renders) < 3:
        return FAIL, f"tshark renders present: {renders}", "docs/images/"
    if len(manual) < 3:
        return (
            NOT_VERIFIED,
            f"tshark renders present (3); manual Wireshark shots {len(manual)} of 3, taken by the "
            "owner (steps in docs/screenshots.md)",
            "docs/images/, docs/screenshots.md",
        )
    return PASS, "tshark renders and the three Wireshark shots are present", "docs/images/"


def auth_logs() -> tuple[str, str, str]:
    ok, summary = pytest("tests/test_auth_log_analyzer.py")
    return (PASS if ok else FAIL), f"analyzer tests on synthetic fixtures: {summary}", "tests/test_auth_log_analyzer.py"


def python_quality() -> tuple[str, str, str]:
    ruff = run(sys.executable, "-m", "ruff", "check", ".")
    mypy = run(sys.executable, "-m", "mypy")
    cov = run(
        sys.executable,
        "-m",
        "coverage",
        "run",
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        "--deselect",
        "tests/test_rules.py",
    )
    report = run(sys.executable, "-m", "coverage", "report")
    total = re.search(r"TOTAL\s+\d+\s+\d+\s+(\d+)%", report.stdout)
    percent = int(total.group(1)) if total else 0
    ok = ruff.returncode == 0 and mypy.returncode == 0 and cov.returncode == 0 and percent >= 85
    return (
        (PASS if ok else FAIL),
        f"library scope, capture drivers excluded (72% with them on 2026-11-17); ruff exit {ruff.returncode}; "
        f"mypy exit {mypy.returncode}; pytest exit "
        f"{cov.returncode}; coverage {percent}% (floor 85)",
        "pyproject.toml",
    )


def zeek_falco_web() -> tuple[str, str, str]:
    zeek = run(sys.executable, "-m", "tools.zeek_summary")
    falco = json.loads((ROOT / "artifacts" / "falco" / "web01-events.json").read_text(encoding="utf-8"))
    falco_rules = {e["rule"] for e in falco["events"]}
    web = json.loads((ROOT / "artifacts" / "web" / "attack-requests-indexer-counts.json").read_text(encoding="utf-8"))
    web_rules = {r for r in ("100120", "100121", "100122") if web["counts"].get(r, 0) > 0}
    ok = zeek.returncode == 0 and len(falco_rules) >= 3 and len(web_rules) == 3
    return (
        (PASS if ok else FAIL),
        f"Zeek counts match tshark (rerun): {zeek.returncode == 0}; Falco rules in the recorded run "
        f"{len(falco_rules)}; Juice Shop rules raised {sorted(web_rules)}",
        "artifacts/zeek/, artifacts/falco/web01-events.json, artifacts/web/",
    )


def lab_safety() -> tuple[str, str, str]:
    ok, summary = pytest("tests/test_simulation_safety.py", "tests/test_phishing_send.py", "tests/test_lab_docker.py")
    return (PASS if ok else FAIL), f"target refusal tests: {summary}", "tests/test_simulation_safety.py"


def hygiene() -> tuple[str, str, str]:
    authors = set(run("git", "log", "--all", "--format=%ae").stdout.split())
    committers = set(run("git", "log", "--all", "--format=%ce").stdout.split())
    trailers = run("git", "log", "--all", "--format=%B").stdout.lower().count("co-authored-by")
    tracked = run("git", "ls-files").stdout.split()
    # Tracked files that an ignore rule (.gitignore or the local .git/info/exclude) says should not be
    # in git: local tool folders, private notes, keys and .env.
    tooling = run("git", "ls-files", "--cached", "--ignored", "--exclude-standard").stdout.split()
    tooling += [f for f in tracked if f.endswith((".key", ".pem")) or f == ".env"]
    # Works in any clone, without local ignore rules: editor and tool folders are hidden top-level
    # folders, and the only hidden folder the project tracks is .github.
    tooling += [f for f in tracked if f.startswith(".") and "/" in f and not f.startswith(".github/")]
    leaks = (
        run("gitleaks", "git", "--no-banner", "--redact", "--log-opts=--all", ".") if shutil.which("gitleaks") else None
    )
    style = run(
        powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/check-style.ps1", "-Path", "."
    )
    claims = [
        f
        for f in tracked
        if f.endswith(".md")
        and re.search(
            r"(?i)\b(production[- ]ready|is compliant|fully secure|guaranteed secure|enterprise[- ]grade)\b",
            (ROOT / f).read_text(encoding="utf-8", errors="replace"),
        )
    ]
    ok = (
        len(authors) == 1
        and len(committers) == 1
        and trailers == 0
        and not tooling
        and leaks is not None
        and leaks.returncode == 0
        and style.returncode == 0
        and not claims
    )
    return (
        (PASS if ok else FAIL),
        f"authors {len(authors)}, committers {len(committers)}, co-author trailers {trailers}, "
        f"tracked tooling or key files {tooling or 'none'}, gitleaks "
        f"{'not installed' if leaks is None else 'exit ' + str(leaks.returncode)}, style exit {style.returncode}, "
        f"unsupported claims {claims or 'none'}",
        "git history, gitleaks, scripts/check-style.ps1",
    )


def agent_evidence() -> tuple[str, str, str]:
    paths = [
        "private/plan.md",
        "private/tdd-log.md",
        "private/reviews",
        "private/humanizer-log.md",
        "private/skills-and-tools.md",
    ]
    empty = [
        p
        for p in paths
        if not (ROOT / p).exists()
        or ((ROOT / p).is_file() and not (ROOT / p).read_text(encoding="utf-8").strip())
        or ((ROOT / p).is_dir() and not any((ROOT / p).iterdir()))
    ]
    if not (ROOT / "private").is_dir():
        return NOT_VERIFIED, "private/ is not in this checkout (it is ignored by git)", "private/"
    return (
        (PASS if not empty else FAIL),
        f"owner-held evidence, not in git (a clone shows Not verified); missing or empty: {empty or 'none'}",
        "private/ (ignored by git)",
    )


def images() -> tuple[str, str, str]:
    proc = run(powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/check-readme-images.ps1")
    return (
        (PASS if proc.returncode == 0 else FAIL),
        proc.stdout.strip().splitlines()[-1] if proc.stdout else "no output",
        "scripts/check-readme-images.ps1",
    )


CHECKS: list[tuple[str, Check]] = [
    ("Wazuh SIEM", wazuh_siem),
    ("Log ingestion and normalization", ingestion),
    ("Detection engineering", detection_engineering),
    ("MITRE ATT&CK mapping", attack_mapping),
    ("Severity and alert tuning", tuning),
    ("Threat hunting", hunting),
    ("Incident response protocol", incident_response),
    ("Slack and Jira routing", routing),
    ("Risk assessment", risk),
    ("Security policy writing", policies),
    ("Awareness workshop", awareness),
    ("Phishing simulation basics", phishing),
    ("TCP/IP, DNS and TLS", network_basics),
    ("WireGuard", wireguard),
    ("ufw and iptables", firewall),
    ("Wireshark analysis", wireshark),
    ("Linux auth log analysis", auth_logs),
    ("Python scripting", python_quality),
    ("Zeek, Falco and web attack detection", zeek_falco_web),
    ("Lab safety", lab_safety),
    ("Hygiene", hygiene),
    ("Agent skill evidence", agent_evidence),
    ("Images", images),
]


def run_checks(checks: list[tuple[str, Check]] = CHECKS) -> list[Result]:
    results = []
    for number, (skill, check) in enumerate(checks, start=1):
        try:
            status, detail, evidence = check()
        except Exception as err:  # a crashing check is a Fail with its reason, never a silent Pass
            status, detail, evidence = FAIL, f"check raised {type(err).__name__}: {str(err)[:160]}", "-"
        results.append(Result(number, skill, status, detail.replace("|", "/"), evidence))
        print(f"{number:2}. {status:12} {skill}", flush=True)
    return results


def render(results: list[Result], when: str) -> str:
    counts = {s: sum(r.status == s for r in results) for s in (PASS, FAIL, NOT_VERIFIED)}
    lines = [
        "# Skills report",
        "",
        f"Generated by `scripts/verify-skills.ps1` on {when}.",
        "",
        f"{counts[PASS]} Pass, {counts[FAIL]} Fail, {counts[NOT_VERIFIED]} Not verified.",
        "",
        "| # | Skill | Status | Detail | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    lines += [f"| {r.number} | {r.skill} | {r.status} | {r.detail} | {r.evidence} |" for r in results]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    strict = "--strict" in argv
    when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    results = run_checks()
    report = render(results, when)
    (ROOT / "artifacts" / "skills-report.md").write_text(report, encoding="utf-8")
    evidence = report.replace("# Skills report", "# Skills evidence", 1).replace(
        "| # | Skill |",
        "Each row names the files or commands that prove the skill. See also the\n"
        "[README results](../README.md) and the [ATT&CK coverage](attack-coverage.md).\n\n| # | Skill |",
        1,
    )
    (ROOT / "docs" / "skills-evidence.md").write_text(evidence, encoding="utf-8")
    failed = sum(r.status == FAIL for r in results)
    print(f"Wrote artifacts/skills-report.md and docs/skills-evidence.md: {failed} Fail")
    return 1 if strict and failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
