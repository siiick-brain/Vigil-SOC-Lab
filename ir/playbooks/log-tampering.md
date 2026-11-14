# Playbook: Log tampering and truncation

- Severity: High (P2)
- ATT&CK techniques: T1070.002 (Clear Linux Logs)
- Primary trigger: Wazuh rule 100107 (Log truncation activity detected)

## Triage and verification

1. Identify the targeted log file and host from the alert:
   - Target path (e.g. `/var/log/auth.log`, `/var/log/secure` or `/var/log/messages`).
   - Reporting agent and actor identity.
2. Verify if truncation occurred during normal log rotation:
   - Check `logrotate` schedules in `/etc/logrotate.d/` and execution timestamps.
   - Truncation outside standard rotation windows constitutes an active indicator of compromise.

## Containment steps

1. Isolate the target endpoint from the lab network:
   ```bash
   iptables -A INPUT -p tcp --dport 22 -j DROP
   ```
2. Preserve current process list and volatile memory before rebooting or stopping the container.
3. Switch log shipping to real-time TCP forwarding if currently buffered.

## Eradication steps

1. Cross-reference events from the centralized Wazuh indexer:
   - Centralized logs retain events sent prior to local endpoint truncation.
   - Reconstruct the commands executed immediately before the truncation attempt.
2. Identify the compromised account used to execute the truncation.
3. Terminate the offending process tree and lock the calling account.

## Recovery and validation

1. Restore log file permissions and ownership:
   ```bash
   touch /var/log/auth.log && chmod 0640 /var/log/auth.log
   ```
2. Restart the rsyslog daemon:
   ```bash
   systemctl restart rsyslog
   ```
3. Verify remote event delivery to the Wazuh manager using a test logger message:
   ```bash
   logger -p auth.info "Vigil recovery verification probe"
   ```
4. Confirm test event receipt in `alerts.json` on the manager.
