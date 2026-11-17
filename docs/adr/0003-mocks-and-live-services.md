# ADR 0003: Separate mock tests from live routing

## Status

Accepted

## Context

External notification systems must not be required for ordinary CI tests.

## Decision

Use mocks in CI and opt into real services only through explicit local configuration. Live credentials remain in ignored `.env`.

## Consequences

CI can test routing logic without contacting real Slack or Jira services. Live delivery remains a separate local verification and must be reported with its date.

## Amendment (2026-11-17, item 20)

`scripts/e2e.ps1` runs the router in real mode against a local mock of the Slack webhook and the
Jira REST API on `127.0.0.1`. That exercises the real HTTP calls, including Jira search before
create, without credentials or network access. The per-hour cap is written but not reached (8
actions against a cap of 10). The mock does not check authentication, issue types, the project or
closed issues the way real Jira does. The mock proves the
requests are well formed for what the mock accepts; it does not prove the real services accept
them, which `docs/live-verification.md` tracks separately.
