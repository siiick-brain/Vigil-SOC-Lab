# Incident investigation timeline

## Chronological alert sequence

| Timestamp | Agent | Rule ID | Level | Source IP | Actor | Description |
|---|---|---|---|---|---|---|
| 2026-11-15T00:12:02.678+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:05.285+0000 | web01 | 5760 | 5 | 172.30.0.6 | labuser | sshd: authentication failed. |
| 2026-11-15T00:12:07.056+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:08.803+0000 | web01 | 5760 | 5 | 172.30.0.6 | labuser | sshd: authentication failed. |
| 2026-11-15T00:12:09.277+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:12.672+0000 | web01 | 5760 | 5 | 172.30.0.6 | labuser | sshd: authentication failed. |
| 2026-11-15T00:12:14.676+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:16.673+0000 | web01 | 5760 | 5 | 172.30.0.6 | labuser | sshd: authentication failed. |
| 2026-11-15T00:12:18.674+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:20.674+0000 | web01 | 100100 | 10 | 172.30.0.6 | labuser | Repeated SSH authentication failures from one source address. |
| 2026-11-15T00:12:20.677+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:22.678+0000 | web01 | 5760 | 5 | 172.30.0.6 | labuser | sshd: authentication failed. |
| 2026-11-15T00:12:22.803+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:24.680+0000 | web01 | 5760 | 5 | 172.30.0.6 | labuser | sshd: authentication failed. |
| 2026-11-15T00:12:25.049+0000 | web01 | 5551 | 10 | 172.30.0.6 | labuser | PAM: Multiple failed logins in a small period of time. |
| 2026-11-15T00:12:26.675+0000 | web01 | 5760 | 5 | 172.30.0.6 | labuser | sshd: authentication failed. |
| 2026-11-15T00:12:34.679+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:36.679+0000 | web01 | 5760 | 5 | 172.30.0.6 | labuser | sshd: authentication failed. |
| 2026-11-15T00:12:37.056+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:38.810+0000 | web01 | 100100 | 10 | 172.30.0.6 | labuser | Repeated SSH authentication failures from one source address. |
| 2026-11-15T00:12:39.047+0000 | web01 | 5503 | 5 | 172.30.0.6 | labuser | PAM: User login failed. |
| 2026-11-15T00:12:42.670+0000 | web01 | 5760 | 5 | 172.30.0.6 | labuser | sshd: authentication failed. |
| 2026-11-15T00:12:44.671+0000 | web01 | 100101 | 12 | 172.30.0.6 | labuser | SSH login succeeds after failures from the same source address. |
| 2026-11-15T00:13:44.003+0000 | wazuh.manager | 100110 | 12 | 172.30.0.6 | - | Several blocked connections from one source indicate a port scan. |
| 2026-11-15T00:13:48.355+0000 | wazuh.manager | 100110 | 12 | 172.30.0.5 | - | Several blocked connections from one source indicate a port scan. |

## Incident event sequence diagram

```mermaid
flowchart TD
    step_0["2026-11-15T00:12:02.678+0000 [web01] Rule 5503: PAM: User login failed."]
    step_1["2026-11-15T00:12:05.285+0000 [web01] Rule 5760: sshd: authentication failed."]
    step_0 --> step_1
    step_2["2026-11-15T00:12:07.056+0000 [web01] Rule 5503: PAM: User login failed."]
    step_1 --> step_2
    step_3["2026-11-15T00:12:08.803+0000 [web01] Rule 5760: sshd: authentication failed."]
    step_2 --> step_3
    step_4["2026-11-15T00:12:09.277+0000 [web01] Rule 5503: PAM: User login failed."]
    step_3 --> step_4
    step_5["2026-11-15T00:12:12.672+0000 [web01] Rule 5760: sshd: authentication failed."]
    step_4 --> step_5
    step_6["2026-11-15T00:12:14.676+0000 [web01] Rule 5503: PAM: User login failed."]
    step_5 --> step_6
    step_7["2026-11-15T00:12:16.673+0000 [web01] Rule 5760: sshd: authentication failed."]
    step_6 --> step_7
    step_8["2026-11-15T00:12:18.674+0000 [web01] Rule 5503: PAM: User login failed."]
    step_7 --> step_8
    step_9["2026-11-15T00:12:20.674+0000 [web01] Rule 100100: Repeated SSH authentication failures from one source address."]
    step_8 --> step_9
    step_10["2026-11-15T00:12:20.677+0000 [web01] Rule 5503: PAM: User login failed."]
    step_9 --> step_10
    step_11["2026-11-15T00:12:22.678+0000 [web01] Rule 5760: sshd: authentication failed."]
    step_10 --> step_11
    step_12["2026-11-15T00:12:22.803+0000 [web01] Rule 5503: PAM: User login failed."]
    step_11 --> step_12
    step_13["2026-11-15T00:12:24.680+0000 [web01] Rule 5760: sshd: authentication failed."]
    step_12 --> step_13
    step_14["2026-11-15T00:12:25.049+0000 [web01] Rule 5551: PAM: Multiple failed logins in a small period of time."]
    step_13 --> step_14
    step_15["2026-11-15T00:12:26.675+0000 [web01] Rule 5760: sshd: authentication failed."]
    step_14 --> step_15
    step_16["2026-11-15T00:12:34.679+0000 [web01] Rule 5503: PAM: User login failed."]
    step_15 --> step_16
    step_17["2026-11-15T00:12:36.679+0000 [web01] Rule 5760: sshd: authentication failed."]
    step_16 --> step_17
    step_18["2026-11-15T00:12:37.056+0000 [web01] Rule 5503: PAM: User login failed."]
    step_17 --> step_18
    step_19["2026-11-15T00:12:38.810+0000 [web01] Rule 100100: Repeated SSH authentication failures from one source address."]
    step_18 --> step_19
    step_20["2026-11-15T00:12:39.047+0000 [web01] Rule 5503: PAM: User login failed."]
    step_19 --> step_20
    step_21["2026-11-15T00:12:42.670+0000 [web01] Rule 5760: sshd: authentication failed."]
    step_20 --> step_21
    step_22["2026-11-15T00:12:44.671+0000 [web01] Rule 100101: SSH login succeeds after failures from the same source address."]
    step_21 --> step_22
    step_23["2026-11-15T00:13:44.003+0000 [wazuh.manager] Rule 100110: Several blocked connections from one source indicate a port scan."]
    step_22 --> step_23
    step_24["2026-11-15T00:13:48.355+0000 [wazuh.manager] Rule 100110: Several blocked connections from one source indicate a port scan."]
    step_23 --> step_24
```
