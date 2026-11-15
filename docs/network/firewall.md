# Lab firewall policy

The firewall container (172.30.0.30) applies its rules in `lab/firewall/entrypoint.sh`.
The same policy in ufw form is `network-lab/firewall/ufw-policy.txt`.

| Policy | iptables in the container | ufw form |
|---|---|---|
| Inbound | `-P INPUT DROP`, loopback and established traffic accepted | `default deny incoming` |
| Outbound | `-P OUTPUT ACCEPT` | `default allow outgoing` |
| Forwarding | `-P FORWARD DROP` | `default deny routed` |
| SSH | Accepted, but a source that opens 6 or more new connections within 30 seconds is dropped (`recent --update --seconds 30 --hitcount 6`) | `limit 22/tcp` |
| Logging | Drops are logged at up to 30 per minute and new SSH connections at up to 6 per minute, through NFLOG with the prefix `action=DROP` or `action=ALLOW`; ulogd writes them to the file rsyslog forwards to Wazuh | `logging on` |

## Validating the ufw form

`network-lab/firewall/validate-ufw.sh` runs each line through `ufw --dry-run` in a pinned
Debian container. The output is saved in `artifacts/network/ufw-dry-run.txt`. For
`limit 22/tcp`, ufw generates `-m recent --update --seconds 30 --hitcount 6`, the same match
the lab uses. Two differences are deliberate. ufw rejects an over-limit connection where the
lab drops it. ufw logs with a `[UFW ...]` prefix where the lab uses the `action=` prefix its
Wazuh decoder reads. ufw skips the IPv6 limit rule; the lab network is IPv4 only. The dry run prints only the
rules ufw adds for this policy. Stock ufw also ships `before.rules`, which accepts ICMP and
drops invalid packets; the lab firewall has no such rules, so the two are not identical.

Known limit: ulogd runs in the background without a supervisor. If it stops, the container
stays healthy but firewall logging to Wazuh stops.

## Live checks

`tests/test_firewall_policy.py` runs these against the running lab:

| Check | Expected result |
|---|---|
| `iptables -S` in the container | The drop policies and the hitcount 6 SSH rule are present |
| `nc -z` to port 22 from 172.30.0.52 | "Connection refused": the packet passed the firewall and the kernel answered, because nothing listens on 22 |
| `nc -z` to port 23 from 172.30.0.52 | Times out: the default policy dropped the SYN |
| Seven quick SSH connections from 172.30.0.54 | The first five are refused by the kernel, the later ones time out |
| Wazuh | A new rule 100109 alert with source 172.30.0.52 appears in the indexer after the port 23 probe |

The port scan capture in [TCP/IP](tcp-ip.md) shows the same behaviour at packet level:
port 22 answers with RST in frame 11 and the other ports get no reply.
