# ADR 0003: Separate mock tests from live routing

## Status

Accepted

## Context

External notification systems must not be required for ordinary CI tests.

## Decision

Use mocks in CI and opt into real services only through explicit local configuration. Live credentials remain in ignored `.env`.

## Consequences

CI can test routing logic without contacting real Slack or Jira services. Live delivery remains a separate local verification and must be reported with its date.
