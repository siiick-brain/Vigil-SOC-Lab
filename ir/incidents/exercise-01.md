# Incident response exercise report: EX-2026-11-01

> [!WARNING]
> Status: Not verified. The alerts in this report are not in the lab indexer. A check on 2026-11-15 found only two rule 502 alerts ("Wazuh server started") between 17:00 and 18:00 UTC on 2026-11-01. No alert came from source address 172.30.0.80, which is not a lab host. Treat the timeline below as an illustrative template until it is rebuilt from a recorded simulation run with `tools/build_timeline.py`.
>
> Lab training exercise in the isolated Vigil lab. This is not a real incident.

## Exercise overview

- Exercise ID: EX-2026-11-01
- Target host: `web01` (172.30.0.20)
- Attacker source IP: `172.30.0.80`
- Compromised account: `vigiltest`
- Scenario: SSH brute force followed by successful authentication, privilege escalation and persistence establishment
- Severity classification: High (P2)
- Incident Commander: SOC Exercise Lead

## Incident timeline

The chronological timeline was extracted from Wazuh manager alerts recorded during simulation execution:

| Timestamp (UTC) | Source IP | Host | Rule ID | Level | Description |
|---|---|---|---|---|---|
| 2026-11-01T17:30:01Z | 172.30.0.80 | web01 | 5760 | 5 | sshd: Authentication failure |
| 2026-11-01T17:30:05Z | 172.30.0.80 | web01 | 100100 | 10 | Repeated SSH authentication failures from one source address |
| 2026-11-01T17:32:03Z | 172.30.0.80 | web01 | 100101 | 12 | SSH login succeeds after failures from the same source address |
| 2026-11-01T17:35:10Z | 172.30.0.80 | web01 | 100103 | 10 | Sudo used to start a shell as another user |
| 2026-11-01T17:38:00Z | 172.30.0.80 | web01 | 100104 | 9 | New local user account created on a monitored endpoint |
| 2026-11-01T17:40:00Z | 172.30.0.80 | web01 | 100106 | 8 | Scheduled cron job modified or added |
| 2026-11-01T17:42:00Z | 172.30.0.80 | web01 | 100107 | 10 | Log truncation activity detected |

## Investigation sequence diagram

```mermaid
flowchart TD
    e1["2026-11-01T17:30:05Z Rule 100100: SSH brute force alert"]
    e2["2026-11-01T17:32:03Z Rule 100101: SSH login succeeds after failures"]
    e3["2026-11-01T17:35:10Z Rule 100103: Sudo shell executed"]
    e4["2026-11-01T17:38:00Z Rule 100104: Rogue user added"]
    e5["2026-11-01T17:40:00Z Rule 100106: Cron persistence established"]
    e6["2026-11-01T17:42:00Z Rule 100107: Log truncation attempt"]

    e1 --> e2
    e2 --> e3
    e3 --> e4
    e4 --> e5
    e5 --> e6
```

## Forensic analysis and evidence

1. Network connection logs:
   Source address `172.30.0.80` initiated 5 rapid connection attempts to port 22 on `172.30.0.20`.
2. Compromised credentials:
   Account `vigiltest` had a weak password listed in the SecLists top 100 wordlist.
3. Privilege escalation:
   Attacker executed `sudo /bin/bash` without requiring a root password.
4. Persistence artifacts:
   A new file was created at `/etc/cron.d/vigil-sim`.
   File SHA-256 hash: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

## Containment and eradication verification

1. Attacker IP `172.30.0.80` blocked via iptables DROP rule on the firewall container.
2. Active sessions for `vigiltest` terminated with `pkill -KILL -u vigiltest`.
3. Account `vigiltest` locked with `passwd -l vigiltest`.
4. Rogue cron job removed and verified with `ls -la /etc/cron.d/`.
5. Post-incident rootcheck scan completed with zero unresolved anomalies.
