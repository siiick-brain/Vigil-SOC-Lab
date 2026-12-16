# ATT&CK coverage

This matrix describes detections tested in the isolated lab. Coverage is lab
scope only and does not measure a real organisation's defensive coverage.

The rule samples ran through the local Wazuh API logtest endpoint. A passing
case checks the expected rule ID, severity level and ATT&CK IDs for positive
and benign inputs. The status column names the simulation run log in
`artifacts/simulations/` whose window contains an indexed alert for the rule.
Per-window alert counts read from the indexer are in
`artifacts/simulations/indexer-rule-counts.json`.

| Technique | Rule | Data source | Test case | Logtest | Status |
|---|---|---|---|---|---|
| T1110.001 | `100100` | SSH authentication events from Ubuntu and Rocky endpoints | `ssh_brute_force` | Pass | Yes, `run-20261115T001157Z` |
| T1110 and T1078 | `100101` | SSH authentication events from Ubuntu and Rocky endpoints | `ssh_success_after_failures` | Pass | Yes, `run-20261115T001157Z` |
| T1078 | `100102` | SSH authentication events from Ubuntu and Rocky endpoints | `ssh_root_login` | Pass | Not verified: sshd refuses root logins in the lab |
| T1548.003 | `100103` | sudo command log | `sudo_shell` | Pass | Yes, `run-20261115T124300Z` |
| T1136.001 | `100104` | useradd log | `new_user` | Pass | Yes, `run-20261115T124300Z` |
| T1098 | `100105` | usermod log | `sudo_group_membership` | Pass | Not verified: no simulation adds a user to the sudo group |
| T1053.003 | `100106` | crontab log routed to `/var/log/vigil-cron.log` | `cron_modification` | Pass | Yes, `run-20261115T124300Z` (cron rerun) |
| T1070.002 | `100107` | sudo command log (truncate under `/var/log`) | `log_truncation` | Pass | Yes, `run-20261115T124300Z` |
| T1098.004 | `100108` | Wazuh file integrity monitoring, realtime on `/home/labuser/.ssh` | `authorized_keys_change` | Indexer check (logtest cannot replay FIM) | Yes, `run-20261115T124300Z` |
| T1046 | `100109` | Lab firewall drop events | `firewall_probe` | Pass | Yes, `run-20261114T235950Z` |
| T1046 | `100110` | Repeated lab firewall drop events from one source | `port_scan` | Pass | Yes, `run-20261115T001157Z` |
| T1110.001 | `100111` | JSON application authentication events | `application_authentication_failure` | Pass | Not verified: no application failure was indexed |
| T1078 | `100112` | JSON application login success events | `application_authentication_success` | Pass | Yes, 23 alerts on 2026-11-01 (`app-ingestion-2026-11-01` in the counts file) |
| T1110.001 and T1078 | `100113` | JSON application login failures and success | `application_success_after_failures` | Pass | Not verified: no correlated application sequence was indexed |
| T1568.002 | `100114` | Zeek DNS log (JSON), one NXDOMAIN answer | `zeek_nxdomain_burst` (benign case) | Pass | Logtest only: Zeek logs are replayed, not shipped live |
| T1568.002 | `100115` | Zeek DNS log, 10 NXDOMAIN answers to one client in 60 seconds | `zeek_nxdomain_burst` | Pass | Logtest only, on records from `network-lab/pcaps/detections.pcap` |
| T1573.002 | `100116` | Zeek SSL log, TLS server name outside the lab allowlist | `zeek_unexpected_tls_server_name` | Pass | Logtest only, on records from `network-lab/pcaps/detections.pcap` |
| T1059.004 | `100117` | Falco alert (JSON) forwarded from the Docker host | `falco_shell_in_container` | Pass | Yes, `artifacts/falco/web01-events.json` (7 alerts indexed, most of them healthcheck noise) |
| T1543 | `100118` | Falco alert (JSON) forwarded from the Docker host | `falco_write_below_etc` | Pass | Yes, `artifacts/falco/web01-events.json` |
| T1003.008 | `100119` | Falco alert (JSON) forwarded from the Docker host | `falco_read_etc_shadow` | Pass | Yes, `artifacts/falco/web01-events.json` |
| T1190 | `100120` | nginx access log (Wazuh web-accesslog decoder) | `web_sql_injection` | Pass | Yes, `artifacts/web/attack-requests-indexer-counts.json` |
| T1190 | `100121` | nginx access log (Wazuh web-accesslog decoder) | `web_xss` | Pass | Yes, `artifacts/web/attack-requests-indexer-counts.json` |
| T1190 | `100122` | nginx access log (Wazuh web-accesslog decoder) | `web_path_traversal` | Pass | Yes, `artifacts/web/attack-requests-indexer-counts.json` |
| T1021.004 | `100123` | Cowrie honeypot JSON log, connection | `honeypot_connection` | Pass | Yes, `artifacts/honeypot/evidence.json` |
| T1110.001 | `100124` | Cowrie honeypot JSON log, failed login | `honeypot_login_failed` | Pass | Yes, `artifacts/honeypot/evidence.json` |
| T1110 | `100125` | Cowrie honeypot JSON log, 5 failed logins from one source in 60 seconds | `honeypot_login_burst` | Pass | Yes, `artifacts/honeypot/evidence.json` |
| T1078 | `100126` | Cowrie honeypot JSON log, successful login | `honeypot_login_success` | Pass | Yes, `artifacts/honeypot/evidence.json` |
| T1059.004 | `100127` | Cowrie honeypot JSON log, command entered | `honeypot_command` | Pass | Yes, `artifacts/honeypot/evidence.json` |
| T1105 | `100128` | Cowrie honeypot JSON log, `wget`, `curl`, `tftp` or `ftpget` command | `honeypot_transfer_command` | Pass | Yes, `artifacts/honeypot/evidence.json` |
| T1105 | `100129` | Cowrie honeypot JSON log, confirmed download | `honeypot_file_download` | Pass | Yes, `artifacts/honeypot/correlation-threads.json` (the 3 uncorrelated runs) |
| T1105 | `100130` | Cowrie honeypot JSON log, command then download in one session | `honeypot_transfer_then_download` | Pass | Yes, `artifacts/honeypot/evidence.json` |
| T1105 | `100131` | Cowrie honeypot JSON log, download matched before its command in one session | `honeypot_download_matched_before_command` | Pass | Yes, `artifacts/honeypot/correlation-threads.json` (5 runs) |

Known limits: rule `100107` sees only `truncate` run directly through sudo with an absolute
`/var/log` path; a truncate inside `sudo /bin/bash -c` or with a relative path is not
matched. Rule `100105` covers `usermod` additions to `sudo` or `wheel`, not `gpasswd`.
Rule `100128` matches four transfer commands by name; see [docs/honeypot.md](honeypot.md) for the
honeypot rules' limits and why `100130` and `100131` both exist.

Rules `100109` and `100111` add lab-specific coverage for blocked firewall
traffic and application authentication failures. Rule `100112` provides a
low-severity success event so rule `100113` can correlate it with prior
failures.

Generate the MITRE ATT&CK Navigator layer JSON from the custom rules:

```powershell
python tools/make_navigator_layer.py
```

The default output is `artifacts/vigil-attack-layer.json`. The layer is built
from ATT&CK IDs and descriptions in `wazuh/rules/vigil_rules.xml`.
