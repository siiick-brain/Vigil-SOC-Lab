# Vigil SOC Lab

A one-PC security operations lab on Wazuh with ATT&CK-mapped detections, safe simulations, hunts,
incident response and tested Slack and Jira routing.

![Explainer of the detection pipeline: log, decoder, rule, alert, ticket](docs/media/explainer.gif)

An explainer drawn from the lab's real component names, not a recording of a running system
([MP4](docs/media/explainer.mp4), source in `docs/media/explainer/`, rendered with HyperFrames 0.9.6
in Docker mode).

## Problem

Detection skills are hard to practise without logs, attacks and a response process that fit together.
This lab puts endpoints, a firewall, a web app and a JSON application on an isolated Docker network,
sends their logs to Wazuh and tests custom rules against simulated attacks with synthetic data. It is a
learning lab: not a production SOC, with no real users and no compliance claim.

## Architecture

```mermaid
flowchart LR
    subgraph lab["vigil-soc-lab 172.30.0.0/24 (internal)"]
        Web[web01 Ubuntu + agent]
        DB[db01 Rocky + agent]
        FW[firewall iptables]
        App[JSON app]
        Mail[Mailpit]
        Sim[simulator]
        Nginx[nginx]
        Cowrie[Cowrie SSH honeypot]
    end
    subgraph web["vigil-soc-web 172.30.1.0/24 (internal)"]
        Juice[Juice Shop]
    end
    Manager[Wazuh manager]
    Indexer[Wazuh indexer]
    Dash[Wazuh dashboard]
    Router[router.py]
    Sim -->|SSH, scans| Web
    Sim -->|scan| FW
    Sim -->|SSH probe| Cowrie
    Cowrie -.->|wget one lab file| Nginx
    Web -->|agent| Manager
    DB -->|agent| Manager
    FW -->|syslog| Manager
    App -->|JSON volume| Manager
    Nginx -->|access log volume| Manager
    Cowrie -->|JSON log volume| Manager
    Nginx --> Juice
    Manager -->|alerts| Indexer
    Dash --> Indexer
    Indexer -.->|read by scripts/e2e.ps1, not wired into the manager| Router
    Router -->|Slack, Jira or mocks| Out[(notifications)]
```

Published ports bind to `127.0.0.1` only: manager 1514, 1515, 514 and 55000, indexer 9200, dashboard 8443, Mailpit 8025
and nginx 8080. The manager, indexer, dashboard, Mailpit and nginx also join a host-access bridge with IP
masquerading turned off, so their ports can be published. Zeek and Falco run as short-lived containers: Zeek reads the committed pcaps offline
and Falco watches lab containers with no network. See [lab isolation](docs/adr/0004-lab-isolation.md).

### Data flow

```mermaid
flowchart LR
    Log[log line or event] --> Decoder[decoder] --> Rule[rule 1001xx] --> Alert[alert] --> Index[indexer]
    Index -.->|e2e and live-demo scripts| Route[router.py] --> Slack[Slack message]
    Route --> Jira[Jira ticket, deduplicated]
```

## Quick start

On Windows with Docker Desktop (WSL 2 backend), once per machine, set the kernel value the indexer
needs with `powershell -ExecutionPolicy Bypass -File scripts/set-wsl-sysctl.ps1` and turn on the
commit hooks with `git config core.hooksPath scripts/hooks`. Then, in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/init-env.ps1        # credentials into the ignored .env
powershell -ExecutionPolicy Bypass -File scripts/generate-certs.ps1  # lab certificates
docker compose --env-file .env --file lab/compose.yml up --build --detach
```

To check the whole pipeline, build the simulator with
`docker build -t vigil-lab/simulator:0.1.0 lab/simulator` and run
`powershell -ExecutionPolicy Bypass -File scripts/e2e.ps1`. Docker Desktop with the WSL 2 backend
needs at least 8 GB of memory. See [lab setup](docs/lab.md).

## Results from real runs

| Check | Result | Date (UTC) | Evidence |
| --- | --- | --- | --- |
| End-to-end: simulation, indexed alert, Slack and Jira mocks | 9 of 9 scenarios passed (the eight earlier ones and the honeypot probe) | 2026-12-16 | [docs/e2e-results.md](docs/e2e-results.md) |
| Full test suite with the lab up | 621 passed, 0 failed, 11 skipped (the live demo tests need Windows PowerShell; this run was on Linux) | 2026-12-16 | `python -m pytest -q` |
| Suite as CI sees it (fresh clone, no lab, no `.env`) | 523 passed, 109 skipped, 0 failed; coverage 87 percent of library code (floor 85; the five browser and Docker capture drivers are excluded, see `pyproject.toml`) | 2026-12-16 | `coverage run -m pytest`, `coverage report` |
| Rule tests against the manager container alone | 87 passed, including the honeypot window boundaries | 2026-12-16 | `sh scripts/ci-rule-tests.sh` |
| Lint and types | ruff clean; mypy strict clean on `tools/`; yamllint and xmllint clean | 2026-12-16 | `pyproject.toml` |
| GitHub Actions CI on `feat/cowrie-honeypot` | All 5 jobs passed: lint and tests, rule tests against the manager container, config and secret scans, YAML and XML lint, docs and authorship | 2026-12-17 | [run 50002650150](https://github.com/siiick-brain/Vigil-SOC-Lab/actions/runs/50002650150) |
| Hunts over the end-to-end window | 5 of 6 hunts found activity; root SSH login found none (sshd refuses root) | 2026-11-17 | `artifacts/hunts/` |
| Honeypot hunt | 216 honeypot alerts over three hours of probe runs | 2026-12-16 | `artifacts/hunts/honeypot-interaction.json` |
| Cowrie SSH honeypot | Probe raised rules 100123 to 100128 and 100130 within 18 seconds; ingestion continued through a forced log rotation and a container restart; no host outside the lab reachable from the honeypot | 2026-12-16 | [docs/honeypot.md](docs/honeypot.md), `artifacts/honeypot/` |
| Honeypot session correlation | 30 of 30 probe runs correlated with one rule matching thread; 7 of 10 with the Wazuh default | 2026-12-16 | `artifacts/honeypot/correlation-threads.json` |
| Web attack detection | 11 of 11 attack requests raised rules 100120 to 100122; none of the 3 benign requests raised a lab rule | 2026-11-16 | [docs/web-detection.md](docs/web-detection.md) |
| Juice Shop isolation | Manager, indexer and web01 unreachable from its network; reachable from the lab network | 2026-11-16 | `artifacts/web/isolation-check.txt` |
| Falco runtime rules | Shell, write below /etc and shadow read raised 100117 to 100119 | 2026-11-16 | [docs/falco.md](docs/falco.md) |
| Zeek over lab pcaps | Counts cross-checked with tshark; DNS and TLS rules pass logtest | 2026-11-16 | [docs/network/zeek.md](docs/network/zeek.md) |
| Alert tuning | App healthcheck noise from 5 alerts per 5 minutes to 0 | 2026-11-01 | [docs/tuning.md](docs/tuning.md) |
| Real Slack and Jira delivery | One rule 100100 alert posted to Slack and opened Jira ticket SCRUM-9 | 2026-11-17 | [docs/live-verification.md](docs/live-verification.md) |
| Phishing exercise | Training mail delivered to the local Mailpit only; non-lab hosts refused | 2026-11-14 | [docs/phishing-sim.md](docs/phishing-sim.md) |

## Verified and not verified

Of the 32 custom rules (`100100` to `100131`), 25 raised alerts in the live lab, 3 are checked only
through logtest replay and 4 are not verified. The per-rule status is in the
[ATT&CK coverage matrix](docs/attack-coverage.md).

| Item | Status | Reason |
| --- | --- | --- |
| Rules 100114 to 100116 (Zeek) | Logtest only | Zeek logs are replayed, not shipped live |
| Rule 100102 (root SSH login) | Not verified | sshd refuses root logins in the lab |
| Rule 100105 (user added to sudo) | Not verified | No simulation adds a user to the sudo group |
| Rules 100111 and 100113 (application failures) | Not verified | No application failure sequence was indexed |
| Manager throughput with one rule matching thread | Not verified | Set for honeypot correlation; the lab's event rate was not load tested |
| Honeypot under many concurrent sessions | Not verified | Cowrie has no session limit; only the container limits bound it |

## Security controls and limits

Controls:

- Published ports bind to 127.0.0.1; endpoints and Juice Shop sit on internal Docker networks with no
  route out ([ADR 0004](docs/adr/0004-lab-isolation.md), [zero trust](docs/zero-trust.md)).
- Every simulation and the phishing sender refuse a target outside the lab subnet; tests prove it.
- Secrets live only in the ignored `.env`; the simulator mounts only its own code; CI scans the full
  history with gitleaks; the pre-commit hook scans staged changes once `core.hooksPath` is set.
- Container images and GitHub Actions are pinned by digest and commit SHA.

Limits:

- Live alerts are not sent to Slack or Jira automatically. The manager has no integration block;
  the router runs only from `scripts/e2e.ps1` (against mocks) and `scripts/live-demo.ps1`.
- Lab scale: one Docker host, two endpoints and synthetic traffic. Detection rates here say nothing
  about a real network.
- Access log detection sees only request lines; payloads in request bodies need a WAF or
  application logs ([docs/web-detection.md](docs/web-detection.md)).
- Four lab containers run as root by necessity and one is planned to change (`.trivyignore.yaml`).
- The Cowrie honeypot has no concurrent-session limit. Its login alerts carry the lab honeypot
  password into the indexer ([docs/honeypot.md](docs/honeypot.md)).
- Zero trust gaps are listed in [docs/zero-trust.md](docs/zero-trust.md), including no restore test.
- A clean scan or a passing test suite does not prove the lab is secure.

## Project layout

| Path | Purpose |
| --- | --- |
| `lab/` | Compose stack, endpoints, firewall and app |
| `wazuh/` | Decoders, rules and the Slack and Jira integration |
| `simulate/` | Attack simulations that refuse targets outside the lab subnet |
| `tools/` | Hunts, timeline, analyzers, reports and the end-to-end runner |
| `network-lab/`, `falco/`, `web-lab/` | Network, runtime and web detection labs |
| `ir/`, `risk/`, `policies/`, `awareness/`, `phishing-sim/` | Response, risk, policy and training material |
| `docs/` | Guides, decisions and results ([index](docs/README.md)) |
| `artifacts/` | Recorded evidence that the docs and tests cite |

## Roadmap

See [docs/roadmap.md](docs/roadmap.md).

## Licence

MIT. See [LICENSE](LICENSE). Third-party sources and licences are in [docs/references.md](docs/references.md).
