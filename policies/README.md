# Information security policies

This directory contains operational security policies for ExampleCorp, a fictional organization used as the reference scenario for the Vigil SOC Lab.

> [!NOTE]
> Disclaimer: These policies are designed strictly for lab demonstration, educational study and defensive engineering validation. They do not claim formal regulatory compliance (e.g. ISO 27001, SOC 2 or PCI-DSS) and must not be used as production corporate policies without qualified legal review.

## Policy index and lab control mapping

The table below maps each policy to the technical defensive controls implemented within the Vigil lab stack:

| Policy document | Purpose | Lab technical control | ATT&CK mapping |
|---|---|---|---|
| [acceptable-use.md](acceptable-use.md) | Responsible use of systems and networks | Firewall default-drop policy and iptables rate limiting | T1046 |
| [access-control.md](access-control.md) | Least privilege and account administration | Wazuh rules 100103 (sudo shell) and 100104 (useradd) | T1548.003, T1136.001 |
| [logging-and-monitoring.md](logging-and-monitoring.md) | Centralized logging and tamper resistance | Wazuh rule 100107 (log truncation) and real-time TCP forwarding | T1070.002 |
| [incident-response.md](incident-response.md) | Incident handling and evidence preservation | `ir/protocol.md`, playbooks and `tools/build_timeline.py` | Full IR lifecycle |
| [password-and-authentication.md](password-and-authentication.md) | Credential standards and brute force defense | Wazuh rules 100100 (brute force) and 100101 (success correlation) | T1110.001, T1078 |
| [remote-access-and-vpn.md](remote-access-and-vpn.md) | Secure encrypted remote administration | WireGuard VPN configuration and split tunneling routes | T1021.004 |
| [phishing-and-social-engineering.md](phishing-and-social-engineering.md) | Phishing defense and employee training | Local Mailpit simulator and `tools/eml_analyzer.py` | T1566.002 |
