# ADR 0001: Use Wazuh for the lab SIEM

## Status

Accepted

## Context

The lab needs a manager, an indexer and a dashboard that can test custom rules against synthetic events.

## Decision

Use Wazuh as the SIEM stack and pin its components to the same verified stable 4.x release.

## Consequences

The lab can exercise manager rules and agent ingestion in one local stack. The stack has a higher memory requirement than a single-process demo and its runtime must be verified on the user's Docker host.
