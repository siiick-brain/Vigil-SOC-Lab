# Incident response policy

- Version: 1.0.0
- Review date: 2026-11-06
- Next review: 2027-11-06
- Organization: ExampleCorp (fictional)

## Purpose

This policy establishes requirements for identifying, containing, eradicating and recovering from security incidents while preserving digital evidence.

## Scope

All ExampleCorp IT environments, cloud infrastructure, endpoints, data repositories and employees.

## Roles

- Incident Commander: Directs technical response, authorizes host isolation and coordinates escalation.
- Lead Investigator: Analyzes alert data, acquires forensic evidence and verifies containment.
- Communications Lead: Coordinates stakeholder notifications.
- Employees: Report suspected security anomalies immediately.

## Requirements

1. Reporting: Personnel must report security anomalies (e.g. suspicious prompts, unexpected account changes or ransomware notices) immediately to the SOC.
2. Classification: Incidents must be categorized using the standardized severity matrix (Critical/P1, High/P2, Medium/P3, Low/P4).
3. Playbook adherence: Responders must follow approved incident response playbooks for confirmed threat scenarios.
4. Evidence preservation:
   - Responders must calculate SHA-256 hashes immediately upon artifact acquisition.
   - Maintain a chain of custody record for all evidence files.
   - Never conduct analysis on the primary original evidence copy.
5. Post-incident reviews: A post-incident review must be completed within 5 business days of incident closure to identify corrective actions.

## Exceptions

Deviations from standard playbooks require explicit verbal or written authorization from the Incident Commander.

## Enforcement

Failure to report suspected incidents or obstructing an ongoing investigation is subject to disciplinary action.
