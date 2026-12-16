# Plan: Cowrie SSH honeypot

Written on 2026-12-16 before any code changed. The decision record is
[ADR 0005](../adr/0005-cowrie-honeypot.md); the running design is in [docs/honeypot.md](../honeypot.md).

## Goal

Add a Cowrie SSH honeypot to the internal lab network. Wazuh ingests its JSON log and seven new rules
(`100123` to `100131`) cover connections, failed and successful logins, commands and file transfers.
A probe runs through the same end-to-end path as the other eight scenarios.

## Checked against the pinned image first

A throwaway container of `cowrie/cowrie:3.1.12` (digest `c1eb55a0...`, the same digest as `latest` on
2026-12-16) was started with the planned hardening before writing this plan. Three facts change the brief:

| Brief | What the image does | Plan |
| --- | --- | --- |
| Decoder prematch on `{"eventid":"cowrie.` | Every JSON line starts with `{"session":"` and `eventid` comes later | Prematch `^\{"session":"[0-9a-f]+",.*"eventid":"cowrie\.` |
| Probe wgets a file from the lab nginx | `cowrie.core.network` refuses every private address, 172.16.0.0/12 included; no setting turns that off | A launcher allows exactly one address, the lab nginx `172.30.0.71`; every other blocked range stays blocked |
| Cowrie session limit | No concurrent session setting exists in 3.1.12 | Say so in docs/honeypot.md; rely on the CPU, memory and PID limits |

Two further facts: the image is distroless, so there is no shell for an entrypoint or healthcheck.
Login events carry the attempted password in clear text. Cowrie also closes an SSH connection after one
`exec` request, so the probe drives an interactive shell.

## Steps

1. ADR 0005 and this plan.
2. `lab/cowrie/launch.py`: writes `userdb.txt` from `COWRIE_LAB_USERNAME` and `COWRIE_LAB_PASSWORD`
   into a tmpfs, narrows the download blocklist to allow only the lab file server, rotates `cowrie.json`
   by size or on `SIGUSR1` with a fixed number of kept files, then runs `twistd` in the same process.
3. `lab/compose.yml`: `cowrie` on `vigil-lab` at `172.30.0.90` only, no ports, `cap_drop: ALL`,
   `no-new-privileges`, `read_only`, tmpfs for state, `cowrie-logs` volume, limits and a healthcheck.
   The manager mounts `cowrie-logs` read only. nginx serves one text file from `lab/cowrie/lab-files/`.
4. `.env.example`, `scripts/init-env.ps1` and the tests that read them gain the two Cowrie values.
5. `tools/configure_ingestion.py`: `configure_cowrie_input()` through `_add_localfile`; called in `main()`.
6. `wazuh/decoders/vigil_cowrie_json.xml` and rules `100123` to `100131`. Levels as proposed;
   `100125` correlates on `src_ip`, `100130` and `100131` on `session`.
7. `simulate/honeypot_probe.py`, registered in `simulate/run_all.py`, `tools/e2e.py` and `scripts/e2e.ps1`.
8. Samples recorded from the real container, passwords replaced with `[REDACTED]`. Logtest tests
   cover them and the four correlation boundaries.
9. Hunt, playbook, Navigator layer, docs, references and notices.
10. Evidence in `artifacts/honeypot/`: events, indexer counts, latency, rotation, restart and isolation.
11. Verification in the order the brief gives, then README totals from those runs only.

## Rule plan

| Rule | Event | Level | ATT&CK | Notes |
| --- | --- | --- | --- | --- |
| 100123 | `cowrie.session.connect` | 3 | T1021.004 | The repo's skills gate needs an ATT&CK id on every rule |
| 100124 | `cowrie.login.failed` | 5 | T1110.001 | |
| 100125 | 5 failures from one `src_ip` in 60 seconds | 10 | T1110 | `same_field` `src_ip` |
| 100126 | `cowrie.login.success` | 12 | T1078 | Any success on a honeypot is hostile by design |
| 100127 | `cowrie.command.input` | 8 | T1059.004 | |
| 100128 | Command naming `wget`, `curl`, `tftp` or `ftpget` | 10 | T1105 | Attempted transfer |
| 100129 | `cowrie.session.file_download` | 12 | T1105 | Confirmed transfer, with or without a command |
| 100130 | `100129` after `100128` in the same `session` within 120 seconds | 13 | T1105 | Added during the work: see ADR 0005 |
| 100131 | `100128` after `100129` in the same `session` within 120 seconds | 13 | T1105 | Added after the live runs: see ADR 0005 |

## Risks

- The lab password reaches the indexer inside `cowrie.login.success` alerts. That is inside the lab;
  nothing committed may contain it. A test scans every tracked file for each `.env` password.
- The launcher changes Cowrie's download blocklist. The change is one address inside the lab subnet,
  is unit tested and is the reason the ADR exists.
- Size rotation copies the file and then truncates it, like logrotate's `copytruncate`. A line written
  between the two steps can be lost. The run records whether that happened.
