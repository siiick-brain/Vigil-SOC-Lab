# ATT&CK coverage

This matrix describes detections tested in the isolated lab. Coverage is lab
scope only and does not measure a real organisation's defensive coverage.

The rule samples ran through the local Wazuh API logtest endpoint. A passing
case checks the expected rule ID, severity level and ATT&CK IDs for positive
and benign inputs.

| Technique | Rule | Data source | Test case | Status |
|---|---|---|---|---|
| T1110.001 | `100100` | SSH authentication events from Ubuntu and Rocky endpoints | `ssh_brute_force` | Pass |
| T1110 and T1078 | `100101` | SSH authentication events from Ubuntu and Rocky endpoints | `ssh_success_after_failures` | Pass |
| T1078 | `100102` | SSH authentication events from Ubuntu and Rocky endpoints | `ssh_root_login` | Pass |
| T1548.003 | `100103` | Sudo authentication log | `sudo_shell` | Pass |
| T1136.001 | `100104` | User account creation log | `new_user` | Pass |
| T1098 | `100105` | User modification log | `sudo_group_membership` | Pass |
| T1053.003 | `100106` | Cron modification log | `cron_modification` | Pass |
| T1070.002 | `100107` | JSON audit event from the endpoint | `log_truncation` | Pass |
| T1098.004 | `100108` | JSON audit event from the endpoint | `authorized_keys_change` | Pass |
| T1046 | `100109` | Lab firewall drop events | `firewall_probe` | Pass |
| T1046 | `100110` | Repeated lab firewall drop events from one source | `port_scan` | Pass |
| T1110.001 | `100111` | JSON application authentication events | `application_authentication_failure` | Pass |
| T1078 | `100112` | JSON application login success events | `application_authentication_success` | Pass |
| T1110.001 and T1078 | `100113` | JSON application login failures and success | `application_success_after_failures` | Pass |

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
