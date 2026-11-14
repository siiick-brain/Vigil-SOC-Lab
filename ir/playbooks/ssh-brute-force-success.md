# Playbook: SSH brute force with success

- Severity: High (P2)
- ATT&CK techniques: T1110 (Brute Force) and T1078 (Valid Accounts)
- Primary trigger: Wazuh rule 100101 (SSH login succeeds after failures from the same source address)

## Triage and verification

1. Inspect the triggering alert in the Wazuh dashboard or query the indexer:
   - Identify `data.srcip` (source address).
   - Identify `data.dstuser` (compromised user).
   - Verify prior failed login count from rule 5760 or rule 100100.
2. Verify whether the login matches expected administrative work:
   - Check change records or scheduled maintenance windows.
   - If unapproved, classify as confirmed compromise.

## Containment steps

1. Terminate active sessions for the compromised user:
   ```bash
   pkill -KILL -u <username>
   ```
2. Block the attacker source address at the firewall:
   ```bash
   iptables -I INPUT 1 -s <attacker_ip> -j DROP
   ```
3. Lock the compromised account password:
   ```bash
   passwd -l <username>
   ```

## Eradication steps

1. Inspect `~<username>/.ssh/authorized_keys` for unauthorized SSH keys.
2. Inspect recent process execution and shell history:
   ```bash
   history | tail -n 50
   ```
3. Audit `/var/log/auth.log` or `/var/log/secure` for sudo executions by this account.
4. Check crontab and systemd timers for persistence mechanisms:
   ```bash
   crontab -u <username> -l
   ```

## Recovery and validation

1. Rotate user credentials and distribute new keys through a secure channel.
2. Unlock the account after password rotation:
   ```bash
   passwd -u <username>
   ```
3. Keep the source address block in place for at least 7 days.
4. Run Wazuh Syscheck rootcheck on the affected host.
