# Password and authentication policy

- Version: 1.0.0
- Review date: 2026-11-06
- Next review: 2027-11-06
- Organization: ExampleCorp (fictional)

## Purpose

This policy defines standards for creating, protecting and managing passwords and authentication mechanisms across ExampleCorp.

## Scope

All user accounts, service accounts and administrative credentials used to access ExampleCorp systems.

## Roles

- All users: Maintain strong unique passwords and safeguard authentication tokens.
- Systems Administrators: Enforce technical complexity rules, lockout policies and multi-factor authentication.
- SOC Responders: Monitor authentication failures for brute force or credential stuffing attacks.

## Requirements

1. Password complexity and length:
   - User passwords must contain at least 14 characters.
   - Administrative passwords must contain at least 16 characters.
   - Passwords must not match commonly guessed words or entries in public wordlists (such as SecLists).
2. Multi-factor authentication (MFA):
   - Mandatory for all remote access connections, VPN sessions and administrative portals.
3. Brute force prevention:
   - Systems must enforce account lockout or exponential rate-limiting after 5 consecutive failed attempts.
   - Wazuh correlation rule 100100 monitors repeated SSH authentication failures from single source addresses.
4. Credential storage:
   - Plaintext password storage in code, scripts, spreadsheets or unprotected configuration files is prohibited.
   - Production secrets must reside in encrypted key management services or gitignored local environment files (`.env`).

## Exceptions

Legacy systems unable to support 14-character passwords require network isolation and IP allowlisting approved by the Security Lead.

## Enforcement

Accounts with compromised or weak credentials will be locked immediately and subjected to mandatory password resets.
