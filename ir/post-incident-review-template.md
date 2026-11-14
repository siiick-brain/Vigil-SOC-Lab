# Post-incident review template

Document post-incident analysis within 5 business days of incident closure.

## Executive summary

- Incident reference: 
- Date and time of incident: 
- Severity classification: 
- Incident Commander: 
- Lead Investigator: 
- Summary statement: Brief factual summary of the incident scope and root cause.

## Incident timeline

| Time (UTC) | Phase | Observation / Action taken |
|---|---|---|
| | Detection | First alert raised in Wazuh manager |
| | Triage | Incident classified and response team mobilized |
| | Containment | Host isolated and rogue sessions terminated |
| | Eradication | Unauthorized artifacts removed |
| | Recovery | Service credentials rotated and restored |

## Root cause analysis

- Initial vector of entry: 
- Contributing vulnerabilities: 
- Why existing preventative controls did not prevent initial access: 

## Response performance

- Mean time to detect (MTTD): 
- Mean time to acknowledge (MTTA): 
- Mean time to contain (MTTC): 
- Mean time to recover (MTTR): 

## Lessons learned and corrective actions

| Action item | Priority | Owner | Target date | Status |
|---|---|---|---|---|
| Rule threshold adjustment | High | Detection Engineer | | Open |
| Policy update | Medium | Security Lead | | Open |
