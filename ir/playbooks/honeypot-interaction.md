# Playbook: honeypot interaction

- Severity: Medium (P3) for a login or command; High (P2) for a transfer or a correlated chain
- ATT&CK techniques: T1110 (Brute Force), T1078 (Valid Accounts), T1059.004 (Unix Shell) and
  T1105 (Ingress Tool Transfer)
- Primary triggers: Wazuh rules 100125, 100126, 100128, 100129, 100130 and 100131 (Cowrie honeypot,
  see `docs/honeypot.md`)

The honeypot has no users and no service depends on it, so any login on it is hostile or a test.
Nothing an intruder does there runs on a real system: Cowrie emulates the shell. The questions are who
it was, what else that source reached and what it tried to bring in.

## Triage and verification

1. Inspect the triggering alert in the Wazuh dashboard or query the indexer:
   - Identify `data.src_ip` (source address) and `data.session` (Cowrie session id).
   - Read every alert with the same `data.session`: logins (100124 to 100126), commands (100127,
     100128) and downloads (100129 to 100131).
   - For a download, note `data.url` and `data.shasum`.
2. Check whether the source is the lab probe:
   - `172.30.0.58` running `simulate/honeypot_probe.py` makes this pattern on purpose. Its START and
     END markers in the simulation log bound the run.
   - Any other source is unexplained and is handled as an intrusion.
3. Run the `honeypot-interaction` hunt for the window:
   ```bash
   python tools/hunt.py --hunt honeypot-interaction --minutes 60
   ```

## Containment steps

1. Search the indexer for the same `data.src_ip` or `data.srcip` on web01, db01, the firewall and
   nginx. Activity there moves the case to `ssh-brute-force-success.md` or the matching playbook.
2. Block the source address at the lab firewall:
   ```bash
   iptables -I INPUT 1 -s <attacker_ip> -j DROP
   ```
3. If the honeypot itself misbehaves (CPU or memory at its limit or a flood of sessions), stop it.
   Nothing else depends on it:
   ```bash
   docker compose --env-file .env --file lab/compose.yml stop cowrie
   ```

## Eradication steps

1. Keep a downloaded file only as evidence. Copy it out by its SHA-256 name from
   `var/lib/cowrie/downloads/` in the container and never run it. Compare `data.shasum` with
   known samples.
2. If the successful login (100126) used the lab account, the account is known. Put new random values
   in `COWRIE_LAB_USERNAME` and `COWRIE_LAB_PASSWORD` in `.env` (`scripts/init-env.ps1` refuses to
   overwrite an existing `.env`), then recreate the container so the launcher writes the new account:
   ```bash
   docker compose --env-file .env --file lab/compose.yml up --detach --force-recreate cowrie
   ```
3. Record the commands from the session (`data.input` on 100127 and 100128) in the incident timeline,
   from the session's alerts exported to a JSON file:
   ```bash
   python tools/build_timeline.py --input <session-alerts.json> --output <timeline.md>
   ```

## Recovery and validation

1. Start the honeypot again and wait for the healthcheck:
   ```bash
   docker compose --env-file .env --file lab/compose.yml up --detach cowrie
   ```
2. Run the probe and confirm the chain is detected again (rule 100130 or 100131):
   ```bash
   python lab/cowrie/record_evidence.py
   ```
3. Keep the source address block in place for at least 7 days.
