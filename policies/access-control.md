# Access control policy

- Version: 1.0.0
- Review date: 2026-11-06
- Next review: 2027-11-06
- Organization: ExampleCorp (fictional)

## Purpose

This policy establishes requirements for managing user identities, granting access rights and enforcing least privilege across ExampleCorp systems.

## Scope

This policy covers all logical access to servers, databases, cloud platforms, network devices and internal applications operated by ExampleCorp.

## Roles

- Systems Administrators: Provision and deprovision accounts in accordance with approved access requests.
- Asset Owners: Review and authorize access permissions for specific databases and services.
- SOC Responders: Monitor access logs for anomalous logins and privilege escalations.

## Requirements

1. Principle of least privilege: Users receive only the minimum permissions necessary to perform assigned job functions.
2. Named accounts: Shared or generic administrative accounts are prohibited. Every administrator must use an individual named identity.
3. Elevated access controls:
   - Root login directly over SSH is disabled.
   - Administrative tasks must use `sudo` with full command logging.
   - Direct interactive shells spawned via `sudo` are restricted and monitored.
4. Account provisioning:
   - Creation of new local accounts requires an approved change ticket.
   - Deprovisioning must occur within 24 hours of employee departure.
5. Periodic access review: Asset owners must audit active user permissions quarterly and revoke unneeded privileges.

## Exceptions

Emergency break-glass accounts must have randomized vault-managed passwords, require approval before check-out and trigger immediate SOC alerts upon use.

## Enforcement

Unauthorized creation of local accounts or bypass of access controls triggers high-severity security incidents and disciplinary review.
