# Incident response protocol

This document defines the operational protocol for handling security incidents within the Vigil lab environment.

## Roles and responsibilities

- Incident Commander: Directs containment decisions, authorizes host isolation and leads escalation.
- Lead Investigator: Analyzes Wazuh alerts, extracts endpoint artifacts and documents technical timelines.
- Communications Lead: Coordinates technical notifications and maintains internal shift status updates.
- System Owner: Executes administrative changes, rotates credentials and verifies service recovery.

## Severity classification matrix

| Severity | Definition | Response target | Notification scope |
|---|---|---|---|
| Critical (P1) | Active unauthorized root shell, credential dumping or multi-host lateral movement | 15 minutes | All roles, immediate voice notification |
| High (P2) | Successful authentication following brute force, unauthorized account elevation or log tampering | 30 minutes | Incident Commander and Lead Investigator |
| Medium (P3) | Repeated brute force attempts blocked by policy, port scanning or suspicious cron changes | 2 hours | SOC queue notification |
| Low (P4) | Policy discrepancy, isolated probe below scan thresholds or benign healthcheck alert | 1 business day | Standard ticket log |

## Incident handling phases

1. Preparation:
   Maintain pinned container templates, keep custom rules tuned, verify remote syslog destinations and test integration routers before live runs.

2. Detection and analysis:
   Correlate alerts from the Wazuh manager, parse raw auth logs with `tools/auth_log_analyzer.py` and query the indexer for related events across endpoints.

3. Containment:
   Apply network isolation at the firewall or Docker bridge, terminate rogue SSH sessions and lock compromised accounts.

4. Eradication:
   Remove unauthorized public keys, delete persistence entries from cron directories and terminate rogue processes.

5. Recovery:
   Reset account credentials, verify file integrity through Wazuh Syscheck and return the endpoint to the lab network.

6. Post-incident activity:
   Complete a post-incident review within 5 business days, document root cause and update detection rules to address coverage gaps.

## Communications protocol

- Internal channel: Use dedicated incident response channels in Slack or mock webhook endpoints.
- Out of band contact: If central network infrastructure is untrusted, use prearranged secondary contact numbers.
- Escalation thresholds: If containment is not achieved within 45 minutes of a P1 classification, escalate directly to the Incident Commander.

## Evidence handling and chain of custody

1. Identification:
   Record the hostname, container ID, filesystem path and memory state of target artifacts.

2. Acquisition:
   Copy log files and memory dumps read-only using `dd` or volume snapshots.

3. Hashing and integrity verification:
   Calculate a SHA-256 hash immediately upon artifact acquisition:
   ```bash
   sha256sum /var/log/auth.log > /evidence/auth.log.sha256
   ```
   Reverify the hash before and after any forensic analysis.

4. Chain of custody record:
   Every evidence transfer must be documented with timestamp, custodian name, purpose and matching cryptographic hash in `ir/checklists/evidence-custody-checklist.md`.
