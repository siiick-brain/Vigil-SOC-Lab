# Risk register and assessment report

## Executive summary

- Total identified threat scenarios: 8
- Inherent risk distribution: High=2, Medium=6, Low=0
- Residual risk distribution after controls: High=0, Medium=0, Low=8

## Risk register

| ID | Asset | Threat scenario | ATT&CK | Inherent rating | Controls | Residual rating | Owner |
|---|---|---|---|---|---|---|---|
| RSK-01 | web01 | SSH Credential Guessing | T1110.001 | Medium (12) | Wazuh Rule 100100 + iptables rate limit | Low (4) | SecOps |
| RSK-02 | web01 | Valid Account Abuse After Brute Force | T1110 | High (16) | Wazuh Rule 100101 + automated Jira/Slack alerts | Low (3) | SecOps |
| RSK-03 | db01 | Privilege Escalation via Sudo Shell | T1548.003 | Medium (12) | Wazuh Rule 100103 + sudoers restricted command configuration | Low (3) | SecOps |
| RSK-04 | web01 | Unauthorized Local Account Creation | T1136.001 | Medium (12) | Wazuh Rule 100104 + identity synchronization audit | Low (2) | Systems Admin |
| RSK-05 | web01 | Persistence via Scheduled Cron Modification | T1053.003 | Medium (9) | Wazuh Rule 100106 + file integrity monitoring on /etc/cron* | Low (2) | Systems Admin |
| RSK-06 | web01 | Endpoint Log Tampering and Truncation | T1070.002 | Medium (12) | Wazuh Rule 100107 + central TCP syslog shipping to manager | Low (2) | SecOps |
| RSK-07 | Firewall | Network Reconnaissance and Port Scanning | T1046 | Medium (10) | Wazuh Rule 100110 + firewall default-drop policy | Low (2) | Network Admin |
| RSK-08 | Corporate Workstations | Phishing Credential Harvesting | T1566.002 | High (16) | Employee awareness workshop + local Mailpit training drills | Low (4) | Security Lead |

## Risk heatmap (residual risk)

| Likelihood \ Impact | 1 (Insignificant) | 2 (Minor) | 3 (Moderate) | 4 (Major) | 5 (Catastrophic) |
|---|---|---|---|---|---|
| **5** | - | - | - | - | - |
| **4** | - | - | - | - | - |
| **3** | - | - | - | - | - |
| **2** | RSK-07 | RSK-01, RSK-08 | - | - | - |
| **1** | - | RSK-04, RSK-05, RSK-06 | RSK-02, RSK-03 | - | - |

## Risk heatmap (inherent risk)

| Likelihood \ Impact | 1 (Insignificant) | 2 (Minor) | 3 (Moderate) | 4 (Major) | 5 (Catastrophic) |
|---|---|---|---|---|---|
| **5** | - | RSK-07 | - | - | - |
| **4** | - | - | RSK-01 | RSK-02, RSK-08 | - |
| **3** | - | - | RSK-05 | RSK-03, RSK-04, RSK-06 | - |
| **2** | - | - | - | - | - |
| **1** | - | - | - | - | - |
