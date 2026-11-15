# Incident response exercise report: EX-2026-11-15

> Lab training exercise in the isolated Vigil lab. This is not a real incident. Every alert below was raised by Wazuh during a recorded simulation run. The indexer query used for the export is stored in `artifacts/incidents/ex-2026-11-15-context.json`.

## Exercise overview

- Exercise ID: EX-2026-11-15
- Run log: `artifacts/simulations/run-20261115T001157Z.log`. It has two segments: the SSH scenarios end at 00:12:44Z and the port scan was appended, ending at 00:13:45Z.
- Context evidence: `artifacts/incidents/ex-2026-11-15-context.json` (export query, first-run rule counts, lab addresses, endpoint tools, simulator image id)
- Window: 2026-11-15T00:11:57Z to 2026-11-15T00:14:30Z (the alert export range; the last simulation ended at 00:13:45Z)
- Target hosts: `web01` (172.30.0.20) for SSH, the lab firewall (172.30.0.30) for the port scan. `simulate/port_scan.py` defaults to the firewall address and ran without `--target`; the port scan alerts carry `location: 172.30.0.30`.
- Source: the simulator container at 172.30.0.6 on the internal lab network
- Account: `labuser`
- Scenario: SSH password guessing, a successful login from the same source, then a TCP port scan of the firewall
- Severity classification: High (P2), because a login succeeded after repeated failures
- Simulations: `simulate.ssh_brute_force --attempts 8`, `simulate.ssh_success_after_failure`, `simulate.port_scan --fallback-only`, run from `vigil-lab/simulator:0.1.0` (image id `sha256:26c97c905dc7654ea92967e3cc4654abac76cd6acbf684262c62aff5762c37ff` in the context file)

## Key alerts

Alerts at level 10 and above in the window. The full sequence of 25 alerts at level 5 and above is in `artifacts/incidents/ex-2026-11-15-timeline.md`, generated with `tools/build_timeline.py`.

| Timestamp (UTC) | Source IP | Host | Rule ID | Level | Description |
|---|---|---|---|---|---|
| 2026-11-15T00:12:20.674 | 172.30.0.6 | web01 | 100100 | 10 | Repeated SSH authentication failures from one source address |
| 2026-11-15T00:12:25.049 | 172.30.0.6 | web01 | 5551 | 10 | PAM: Multiple failed logins in a small period of time |
| 2026-11-15T00:12:38.810 | 172.30.0.6 | web01 | 100100 | 10 | Repeated SSH authentication failures from one source address |
| 2026-11-15T00:12:44.671 | 172.30.0.6 | web01 | 100101 | 12 | SSH login succeeds after failures from the same source address |
| 2026-11-15T00:13:44.003 | 172.30.0.6 | wazuh.manager | 100110 | 12 | Several blocked connections from one source indicate a port scan |
| 2026-11-15T00:13:48.355 | 172.30.0.5 | wazuh.manager | 100110 | 12 | Several blocked connections from one source indicate a port scan |

## Timeline

```mermaid
timeline
    title EX-2026-11-15 (UTC)
    00:12:02 : First failed SSH login for labuser from 172.30.0.6
    00:12:20 : Rule 100100 brute force (T1110.001)
    00:12:38 : Rule 100100 again after more failures
    00:12:44 : Rule 100101 login succeeds after failures (T1110, T1078)
    00:13:44 : Rule 100110 port scan from 172.30.0.6 (T1046)
    00:13:48 : Rule 100110 from 172.30.0.5, the manager address (false positive)
```

## Findings

1. The brute force and the successful login came from one source, 172.30.0.6, against one account. Rule 100100 fired twice and rule 100101 fired once on the accepted login.
2. Detection gap found and fixed during the exercise. In the first run (`artifacts/simulations/run-20261114T235950Z.log`) the successful login at 00:00:46Z raised built-in rule 40112 and custom rule 100101 did not fire (first-run counts in the context file). Our reading of the Wazuh rule tree (an inference, not an artifact): rule 40112 (multiple authentication failures followed by a success) is a sibling child of 5715 and claimed the event before 100101 was evaluated. The regression test confirms that chaining from 40112 restores 100101. Rule 100101 now also chains from 40112. `tests/test_rules.py::test_success_after_many_failures_still_raises_custom_rule` replays the 34 recorded log lines. The second run raised 100101.
3. The second port scan alert names 172.30.0.5, which is the manager's address on the lab network (lab addresses in the context file), not the simulator. It needs a tuning review: either the firewall rule set blocks manager traffic or the scan rule needs an exception for central services.

## Evidence handling

| File | SHA-256 |
|---|---|
| `artifacts/incidents/ex-2026-11-15-context.json` | `221242c82b63e75c2773b3d9a8a655497582cd51fd6b5e3bb8c55fea4b102544` |
| `artifacts/incidents/ex-2026-11-15-alerts.json` | `3ec0c25f8bb6279934c56351d6af1ec9ed1878291c57d2530107e5d15342e854` |
| `artifacts/incidents/ex-2026-11-15-timeline.md` | `4ddc8e08add92ab26c49924533b8a7e4a486f14f795e7099e32523a8c76f2517` |
| `artifacts/simulations/run-20261115T001157Z.log` | `0791bb1d37186d015420697938d702c1a848237bb5a45d401b54f835e1c3bc96` |
| `artifacts/simulations/run-20261114T235950Z.log` | `2cd95b6e9e3be2da86e15ea8833cdc3baf042640415579b433d3f67d1bf8fe34` |

The alert export was read from the indexer with a query limited to the window and to level 5 and above. Chain of custody follows `ir/checklists/evidence-custody-checklist.md`.

## Containment and eradication

Not performed in this exercise. Following `ir/playbooks/ssh-brute-force-success.md`, the planned steps are to lock `labuser`, rotate `WEB01_SSH_PASSWORD`, block 172.30.0.6 at the lab firewall and review the session opened at 00:12:44 for follow-on activity. The privileged follow-on scenarios (sudo shell, account creation, cron and log tampering) cannot run yet: sudo, cron and auditctl are missing on both endpoints (context file). That work is tracked separately.
