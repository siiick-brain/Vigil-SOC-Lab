# Vigil SOC Lab

Vigil SOC Lab is a local defensive security lab for testing Wazuh detections against synthetic activity.

## Problem

Security monitoring is easier to learn when logs, detections and response steps can be tested together. This repository builds an isolated Docker lab for that work. Simulations use fictional data and lab containers only. The project is for learning and is not a production SOC.

## Architecture

```mermaid
flowchart LR
    Web[Ubuntu web01]
    DB[Rocky Linux db01]
    Firewall[Lab firewall]
    App[JSON application]
    Manager[Wazuh manager]
    Indexer[Wazuh indexer]
    Dashboard[Wazuh dashboard]
    Web -->|Agent logs| Manager
    DB -->|Agent logs| Manager
    Firewall -->|iptables over rsyslog| Manager
    App -->|Shared-volume JSON| Manager
    Manager -->|Alerts| Indexer
    Dashboard -->|Search and review| Indexer
    Dashboard -->|Agent API| Manager
```

Endpoints, the application and firewall run on the internal `172.30.0.0/24` Docker network. The manager, indexer and dashboard also use the `172.31.0.0/24` bridge with masquerading disabled. Published ports bind to `127.0.0.1`.

## Quick start

1. Generate private credentials:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/init-env.ps1
   ```

2. Set the WSL kernel value and generate certificates:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/set-wsl-sysctl.ps1
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/generate-certs.ps1
   ```

3. Start the lab:

   ```powershell
   docker compose --env-file .env --file lab/compose.yml up --build --detach
   ```

Docker Desktop with the WSL 2 backend needs at least 8 GB of memory. See [lab setup](docs/lab.md) before starting.

## Results

| Check | Result | Evidence |
|---|---|---|
| Rule sample tests | 28 passed across 14 rules | `python -m pytest -q tests/test_rules.py` |
| Wazuh rule validation | Passed | `wazuh-analysisd -t` passed with rules `100100` through `100113`. |
| App source normalization | Verified | The live `vigil-app-json` event decoded `srcip` and matched rule `100112` at level 3. |
| ATT&CK mapping | 2 passed | The coverage matrix lists all 14 rules and the generated Navigator JSON contains 10 techniques. |
| Safe sample replay | 8 passed | `python simulate/run_all.py` replayed fixed samples through local Wazuh logtest without contacting endpoints. |
| Prose style check | Passed with 0 warnings | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check-style.ps1 -Path .` |
| Compose configuration | Passed | `docker compose --env-file .env --file lab/compose.yml config --quiet` |
| Certificate verification | Passed | OpenSSL verified the manager, indexer, dashboard and admin certificates on fresh test volumes. |
| WSL kernel setting | Passed | `vm.max_map_count` returned `262144`. |
| Wazuh API, indexer and dashboard | Verified | Authenticated requests returned HTTP 200 on ports `55000`, `9200` and `8443`. |
| Agent enrollment | Verified | `agent_control -lc` showed `web01` and `db01` as active. |
| Host access network | Verified | Docker reported `172.31.0.0/24`, masquerading disabled and loopback-only published ports. |
| Log ingestion | Verified | The live manager archived 3 app events, 4 SSH authentication events and 2 firewall events. SSH events came from both endpoints. |

## Verification status

Configuration tests verify pinned Wazuh images, resource limits, healthchecks, loopback-only ports and the internal network. The runtime checks above apply to this local run only.

## Security controls and limits

- Container images are pinned by version and registry digest.
- Credentials are generated into ignored `.env` and are not printed by the generator.
- Certificates are held in service-scoped Docker volumes outside the repository. The temporary CA private key is not persisted.
- Endpoints, the application and simulations use the internal lab network. Central Wazuh services also join a separate no-masquerade bridge for host access. Simulations must validate targets against the internal lab subnet.
- The lab uses synthetic data and no real users. It is not a production SOC and makes no compliance claim.

## Project layout

| Path | Purpose |
|---|---|
| `lab/` | Compose stack, Wazuh configuration and Linux endpoints |
| `wazuh/decoders/` | Custom application and firewall decoders |
| `wazuh/rules/` | Custom Wazuh detection rules |
| `tools/` | Configuration and lab setup helpers |
| `simulate/` | Fixed log sample replay through local Wazuh logtest |
| `scripts/` | Credential, certificate and WSL setup scripts |
| `tests/` | Stack, ingestion and setup checks |
| `docs/` | Setup guidance, normalization, safety rules and decisions |
| `private/` | Ignored planning and work evidence |

The remaining project areas are added as their checkpoint work is completed.

## Roadmap

1. Add lab-safe simulations, tuning and hypothesis-driven hunts.
2. Build auth log analysis with generated fixtures and tests.
3. Add the incident response protocol, playbooks and timeline evidence.
4. Continue with the remaining project items after checkpoint 9.

## Licence

MIT. See [LICENSE](LICENSE).
