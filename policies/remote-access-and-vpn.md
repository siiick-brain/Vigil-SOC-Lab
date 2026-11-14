# Remote access and VPN policy

- Version: 1.0.0
- Review date: 2026-11-06
- Next review: 2027-11-06
- Organization: ExampleCorp (fictional)

## Purpose

This policy establishes requirements for secure remote access to internal ExampleCorp networks and protected server environments.

## Scope

All remote connections initiated by employees, contractors or automated processes into internal subnets.

## Roles

- Remote Users: Use approved corporate VPN software, protect cryptographic keys and disconnect when sessions conclude.
- Network Administrators: Maintain VPN gateways (WireGuard), manage peer routing tables and monitor tunnel health.
- Security Responders: Monitor VPN logs for anomalous connection hours, unexpected geographic locations or brute force attempts.

## Requirements

1. Approved gateway: Remote access to internal subnets must traverse approved WireGuard VPN gateways. Direct exposure of administrative ports (such as SSH port 22) to the public internet is forbidden.
2. Cryptographic key management:
   - WireGuard private keys must be stored with restrictive permissions (`chmod 0600`) and never transmitted over email or chat.
   - Keys must be rotated every 90 days or immediately upon personnel departure.
3. Split tunneling controls:
   - Split tunneling is restricted to authorized lab subnets only (`AllowedIPs = 172.30.0.0/24`).
   - All internal traffic to company databases and servers must pass through the encrypted tunnel.
4. Host hygiene: Remote endpoints connecting to the VPN must run current endpoint protection software and have local firewalls enabled.

## Exceptions

Third-party vendor access requires a time-delimited access window and specific destination port restrictions.

## Enforcement

Unauthorized remote access attempts or sharing of private keys will result in immediate revocation of VPN access privileges.
