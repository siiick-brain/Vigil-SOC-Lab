# Logging and monitoring policy

- Version: 1.0.0
- Review date: 2026-11-06
- Next review: 2027-11-06
- Organization: ExampleCorp (fictional)

## Purpose

This policy mandates the generation, centralized collection, retention and continuous monitoring of audit logs across ExampleCorp systems.

## Scope

All servers, endpoints, network firewalls, web services and security appliances in the ExampleCorp environment.

## Roles

- Systems Administrators: Configure local rsyslog forwarders, auditd rules and Wazuh agents.
- Detection Engineers: Maintain custom detection rules, correlation thresholds and normalization decoders.
- SOC Analysts: Review alerts, triage anomalies and investigate potential security incidents.

## Requirements

1. Mandatory log events: Systems must record:
   - Successful and failed authentication attempts.
   - Sudo command execution and privilege elevation.
   - User account creation, modification and deletion.
   - Scheduled task (cron) changes.
   - Firewall packet drops and connection attempts.
2. Central log transmission:
   - Logs must be forwarded in real time over reliable transport (TCP) to the centralized Wazuh manager.
   - Endpoints must not retain the sole copy of security-relevant audit logs.
3. Log integrity and anti-tampering:
   - Local log truncation, zeroing or deletion is strictly forbidden and triggers immediate P2 security alerts.
   - Central indexer data must be stored on access-controlled volumes with append-only permissions where feasible.
4. Retention: Security event logs must be retained for at least 90 days online and 365 days in archive storage.

## Exceptions

Systems with severe bandwidth constraints may batch logs hourly upon approval by the Detection Engineering Lead.

## Enforcement

Failure to maintain log shipping or intentional interference with logging agents constitutes an immediate security violation.
