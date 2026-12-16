# Documentation index

## Running the lab

| Page | Purpose |
| --- | --- |
| [Lab setup](lab.md) | Requirements, startup steps and versions |
| [Lab safety](lab-safety.md) | Scope, target limits and data handling |
| [Log normalization](normalization.md) | How endpoint, firewall and application logs are decoded |
| [End-to-end results](e2e-results.md) | Latest `scripts/e2e.ps1` run: simulations, alerts, Slack and Jira mocks |
| [Live verification](live-verification.md) | Real Slack and Jira delivery status |
| [Screenshots](screenshots.md) | Lab pages and Wireshark steps |
| [Image index](images/README.md) | Every expected image, Present or Missing, with the command that makes it |

## Detection

| Page | Purpose |
| --- | --- |
| [ATT&CK coverage](attack-coverage.md) | Every rule with its technique, sample and live status |
| [Rule tuning](tuning.md) | Recorded alert volume before and after tuning |
| [Web attack detection](web-detection.md) | Juice Shop, nginx, ZAP and rules 100120 to 100122 |
| [Falco runtime detection](falco.md) | Container shell, writes below /etc and shadow reads |
| [Cowrie SSH honeypot](honeypot.md) | Honeypot design, rules 100123 to 100131, recorded run, limits and rollback |
| [Phishing simulation](phishing-sim.md) | Local Mailpit exercise with a fictional company |

## Network lab

| Page | Purpose |
| --- | --- |
| [TCP/IP](network/tcp-ip.md) | Handshake and retransmission in the lab captures |
| [DNS](network/dns.md) | Queries and NXDOMAIN answers |
| [TLS 1.3](network/tls.md) | Handshake and server name |
| [Firewall](network/firewall.md) | ufw policy, SSH rate limit and dry run |
| [WireGuard](network/wireguard.md) | Two-peer tunnel, split tunnel and key rotation |
| [Zeek](network/zeek.md) | Zeek over the captures, cross-checked with tshark |

## Decisions, design and sources

| Page | Purpose |
| --- | --- |
| [ADR 0001: Wazuh](adr/0001-wazuh.md) | Why Wazuh is the SIEM |
| [ADR 0002: rule ids and tuning](adr/0002-rule-ids-and-tuning.md) | Rule id range and evidence-based tuning |
| [ADR 0003: mocks and live services](adr/0003-mocks-and-live-services.md) | Mocks in CI and e2e, live delivery separate |
| [ADR 0004: lab isolation](adr/0004-lab-isolation.md) | Internal networks and target checks |
| [ADR 0005: Cowrie honeypot](adr/0005-cowrie-honeypot.md) | Why and how the SSH honeypot runs inside the lab |
| [Plan: Cowrie honeypot](plans/cowrie-honeypot.md) | The plan written before the honeypot was built |
| [Zero trust](zero-trust.md) | Principles mapped to lab controls, with gaps |
| [References](references.md) | Every source with its link and licence |
| [Roadmap](roadmap.md) | Work beyond the current scope |
| [Repository metadata](repo-metadata.md) | One-line description and topics for the repository page |
| [Skills evidence](skills-evidence.md) | The final skills gate: each skill with its status and proof |

Other material lives next to its subject: `ir/` (protocol, playbooks, templates and an exercise),
`risk/`, `policies/`, `awareness/` and `phishing-sim/`.
