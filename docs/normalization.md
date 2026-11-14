# Log normalization

The lab uses Wazuh agents for Linux authentication logs and a manager syslog
listener for firewall events. The application service appends one `VIGIL-APP:`
prefix followed by a JSON object per line to a shared Docker volume. The
manager uses the prefix to select its custom JSON decoder.

| Source | Input field | Normalized field | Meaning |
|---|---|---|---|
| Ubuntu `/var/log/auth.log` | `srcip` | source address | Remote address reported by the SSH or PAM event |
| Rocky Linux `/var/log/secure` | `srcip` | source address | Remote address reported by the SSH or PAM event |
| Firewall syslog | `SRC` | source address | Source address in the firewall packet record |
| JSON application log | `srcip` | source address | Application event source address |
| Authentication logs | `dstuser` or `user` | user | Account named by the event |
| JSON application log | `user` | `dstuser` | Account associated with the application event |
| Firewall syslog | `action` | action | Firewall decision added to the lab prefix |
| JSON application log | `action` | action | Application action name |
| Authentication logs | decoder or rule result | outcome | Authentication succeeded or failed |
| Firewall syslog | `action` | outcome | Packet was accepted or blocked |
| JSON application log | `outcome` | outcome | Application event result |

The application decoder removes the `VIGIL-APP:` prefix and uses Wazuh's JSON
decoder for the remaining object. The firewall decoder expects the
`VIGIL-LAB-FW:` prefix and the fields emitted by the lab firewall. Field
names from authentication events can vary by the installed Wazuh decoder and
rule.

The live manager archived application events with the `vigil-app-json` decoder,
firewall events with the `vigil-iptables` decoder and SSH authentication events
from both `web01` and `db01`. A synthetic application event confirmed the
`user` value appears in Wazuh's `dstuser` field. A live application login was
decoded with `srcip` set to `172.30.0.20` and matched low-severity rule `100112`
at level 3. These results apply to the local lab run and do not establish
production coverage.
