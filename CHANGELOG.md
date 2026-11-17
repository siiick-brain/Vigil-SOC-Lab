# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-11-17

### Added

- Isolated Wazuh 4.14.9 lab: manager, indexer and dashboard, Ubuntu and Rocky endpoints with agents,
  an iptables firewall, a JSON application and Mailpit, with ports on 127.0.0.1 only.
- 23 custom rules (`100100` to `100122`) mapped to ATT&CK, 22 recorded sample sets with positive and
  benign events (100114 is covered inside the 100115 burst sample), a coverage matrix and a Navigator layer.
- Attack simulations that refuse targets outside the lab subnet, alert tuning with recorded counts,
  six hunts and an end-to-end run from simulation to Slack and Jira mocks (`scripts/e2e.ps1`).
- Incident response protocol, three playbooks, checklists, templates and an exercise built from real
  alerts; risk register and report; seven policies; an awareness workshop; a local phishing exercise.
- Network lab: six teaching pcaps, ufw and iptables policy, a WireGuard tunnel with key rotation,
  Zeek cross-checked with tshark, Falco runtime rules and Juice Shop web attack detection with ZAP.
- Slack and Jira routing with deduplication and an hourly cap, verified live once
  (`docs/live-verification.md`).
- CI workflows pinned by commit SHA: lint, types, tests with an 85 percent coverage floor, rule tests
  against the manager container, config and secret scans, slide render, links, style and authorship.
- Documentation, ADRs, references with licences, a zero trust mapping, an explainer video, screenshots
  and a skills gate (`scripts/verify-skills.ps1`).

### Security

- Simulator containers mount only their own code, so `.env` and saved logins stay outside them.
- A pre-commit hook scans staged changes with gitleaks.
