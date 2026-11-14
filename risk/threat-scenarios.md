# Threat scenarios and ATT&CK mapping

This document details threat scenarios evaluated for the lab infrastructure and ExampleCorp enterprise assets.

## Scenarios

### TS-01: SSH credential guessing (brute force)
- Description: An attacker executes automated credential guessing against endpoint SSH daemons.
- Threat actor: External opportunist or automated botnet.
- Target assets: LAB-04 (web01), LAB-05 (db01).
- ATT&CK mapping: T1110.001 (Brute Force: Password Guessing).
- Detection rule: Rule 100100 (Repeated SSH authentication failures from one source address).

### TS-02: Valid account abuse after brute force
- Description: An attacker discovers valid credentials through guessing and establishes an active interactive session.
- Threat actor: External attacker.
- Target assets: LAB-04 (web01), LAB-05 (db01).
- ATT&CK mapping: T1110 (Brute Force) and T1078 (Valid Accounts).
- Detection rule: Rule 100101 (SSH login succeeds after failures from the same source address).

### TS-03: Privilege escalation via sudo shell
- Description: An unprivileged user abuses sudo rights to launch a root shell without authentication or authorization.
- Threat actor: Malicious insider or compromised named user.
- Target assets: LAB-04 (web01), LAB-05 (db01).
- ATT&CK mapping: T1548.003 (Abuse Elevation Control Mechanism: Sudo and Sudo Caching).
- Detection rule: Rule 100103 (Sudo used to start a shell as another user).

### TS-04: Unauthorized local user creation
- Description: An adversary creates a backdoor local account to maintain access.
- Threat actor: Post-exploitation attacker.
- Target assets: LAB-04 (web01), LAB-05 (db01).
- ATT&CK mapping: T1136.001 (Create Account: Local Account).
- Detection rule: Rule 100104 (New local user account created).

### TS-05: Scheduled persistence via cron
- Description: An attacker installs a periodic script in cron directories to retain administrative access.
- Threat actor: Post-exploitation attacker.
- Target assets: LAB-04 (web01), LAB-05 (db01).
- ATT&CK mapping: T1053.003 (Scheduled Task/Job: Cron).
- Detection rule: Rule 100106 (Scheduled cron job modified or added).

### TS-06: Endpoint log tampering and truncation
- Description: An intruder zeroes or deletes authentication log files to hinder forensic analysis.
- Threat actor: Sophisticated intruder seeking evasion.
- Target assets: LAB-04 (web01), LAB-05 (db01).
- ATT&CK mapping: T1070.002 (Indicator Removal: Clear Linux Logs).
- Detection rule: Rule 100107 (Log truncation activity detected).

### TS-07: Network reconnaissance and port scanning
- Description: An adversary probes open ports on the lab subnet to map exposed listening services.
- Threat actor: External scanner or compromised internal host.
- Target assets: LAB-06 (Firewall), all lab endpoints.
- ATT&CK mapping: T1046 (Network Service Discovery).
- Detection rule: Rule 100110 (Several blocked connections from one source indicate a port scan).

### TS-08: Phishing credential harvesting
- Description: An employee receives an email containing a link to a deceptive landing page.
- Threat actor: Social engineer or phishing syndicate.
- Target assets: ENT-01 (Corporate Workstations), ENT-02 (Identity Provider).
- ATT&CK mapping: T1566.002 (Phishing: Spearphishing Link).
- Mitigation: Employee awareness training and local Mailpit simulations.
