# Risk treatment plan and residual risk

This document details treatment strategies, residual risk acceptance and the periodic review cadence for ExampleCorp and the lab.

## Treatment strategy framework

1. Mitigate:
   Deploy detective controls in Wazuh (custom rules 100100 through 100113), preventative controls in firewall iptables and restrictive endpoint configurations.
2. Accept:
   Accept low residual risks where cost of additional control exceeds potential impact, subject to documented management sign-off.
3. Avoid:
   Avoid operations requiring unsegmented internet exposure of raw administrative ports.
4. Transfer:
   Transfer cyber liability through insurance policies (relevant for enterprise scope; not applicable to lab).

## Treatment assignments for identified risks

### RSK-01: SSH Credential Guessing
- Inherent risk score: 12 (Medium)
- Control implemented: Wazuh correlation rule 100100 triggers on 5 failures within 120 seconds. Firewall rate-limits incoming connections to 6 per minute.
- Residual score: 4 (Low)
- Treatment status: Implemented and verified via attack simulation.

### RSK-02: Valid Account Abuse After Brute Force
- Inherent risk score: 16 (High)
- Control implemented: Wazuh rule 100101 detects success following failures from the same source address. Automated routing dispatches alerts to Slack and Jira.
- Residual score: 3 (Low)
- Treatment status: Implemented and verified via unit tests.

### RSK-03: Privilege Escalation via Sudo Shell
- Inherent risk score: 12 (Medium)
- Control implemented: Wazuh rule 100103 audits sudo commands and flags interactive shell invocation (`/bin/bash`).
- Residual score: 3 (Low)
- Treatment status: Implemented and verified via unit tests.

### RSK-04: Unauthorized Local Account Creation
- Inherent risk score: 12 (Medium)
- Control implemented: Wazuh rule 100104 alerts on useradd execution. Audit log analyzer monitors new user accounts.
- Residual score: 2 (Low)
- Treatment status: Implemented and verified.

### RSK-05: Scheduled Cron Persistence
- Inherent risk score: 9 (Medium)
- Control implemented: Wazuh rule 100106 alerts on cron table modifications.
- Residual score: 2 (Low)
- Treatment status: Implemented and verified.

### RSK-06: Endpoint Log Tampering and Truncation
- Inherent risk score: 12 (Medium)
- Control implemented: Wazuh rule 100107 detects truncation. Endpoints forward logs in real time over TCP to prevent local deletion from concealing events.
- Residual score: 2 (Low)
- Treatment status: Implemented and verified.

### RSK-07: Network Reconnaissance and Port Scanning
- Inherent risk score: 10 (Medium)
- Control implemented: Wazuh rule 100110 detects bursts of dropped packets. Firewall drops unsolicited traffic by default.
- Residual score: 2 (Low)
- Treatment status: Implemented and verified.

### RSK-08: Phishing Credential Harvesting
- Inherent risk score: 16 (High)
- Control implemented: Employee security awareness workshop and local Mailpit training drills without external exposure.
- Residual score: 4 (Low)
- Treatment status: Implemented and verified.

## Residual risk acceptance and review cadence

- Residual risk profile: All identified threat scenarios reduce to the Low risk tier (score <= 4) following control implementation.
- Review cadence: The Risk Committee reviews the risk register, treatment plan and heatmap quarterly. Ad hoc reviews occur following any P1/Critical security incident or substantial architecture change.
