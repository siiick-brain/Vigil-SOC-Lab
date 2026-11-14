# Playbook: Suspicious account creation

- Severity: High (P2)
- ATT&CK techniques: T1136.001 (Local Account) and T1098 (Account Manipulation)
- Primary triggers: Wazuh rule 100104 (New local user created) and rule 100105 (User added to sudo group)

## Triage and verification

1. Identify the newly created account from the alert payload:
   - Extracted user name from `data.user` or decoded audit log.
   - Host agent name where the account was created.
2. Identify the parent process and actor responsible:
   - Check auth log for the sudo command or terminal session that ran `useradd` or `usermod`.
   - Cross-reference with authorized provisioning requests.
3. If no approval ticket exists, escalate to P2.

## Containment steps

1. Lock the newly created account immediately:
   ```bash
   passwd -l <new_user>
   ```
2. Remove the account from privileged groups:
   ```bash
   gpasswd -d <new_user> sudo 2>/dev/null || gpasswd -d <new_user> wheel 2>/dev/null
   ```
3. Terminate any active sessions established by the new user:
   ```bash
   pkill -KILL -u <new_user>
   ```

## Eradication steps

1. Inspect files owned by the rogue user:
   ```bash
   find / -user <new_user> 2>/dev/null
   ```
2. Remove the unauthorized user and associated home directory:
   ```bash
   userdel -r <new_user>
   ```
3. Check `/etc/sudoers` and `/etc/sudoers.d/` for persistence entries.

## Recovery and validation

1. Audit all entries in `/etc/passwd` against the corporate identity baseline.
2. Confirm that only approved administrative accounts remain in the sudo group:
   ```bash
   getent group sudo || getent group wheel
   ```
3. Verify manager alerts confirm that unauthorized accounts were removed.
