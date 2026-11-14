# ADR 0002: Reserve rule identifiers and tune from evidence

## Status

Accepted

## Context

Custom rules need a stable range and their severity should reflect observed benign and simulated activity.

## Decision

Reserve rule identifiers `100100` through `100199` for lab rules. Tune rules from recorded baseline and post-change counts. Keep each positive and benign sample with its expected rule, level and ATT&CK mapping.

## Consequences

The range makes lab rules distinct from built-in rules. Tuning remains traceable to test events and recorded alert counts. The range is a lab convention, not a global Wazuh allocation.
