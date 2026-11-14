# Risk scoring matrix

This document defines the 5x5 qualitative risk assessment scoring framework used by ExampleCorp and the Vigil lab.

## Likelihood criteria

| Rating | Level | Qualitative description | Annual frequency |
|---|---|---|---|
| 1 | Rare | Highly unlikely to occur | Less than once every 5 years |
| 2 | Unlikely | Possible but not anticipated | Once every 2 to 5 years |
| 3 | Possible | Could occur under normal conditions | Once per year |
| 4 | Likely | Expected to occur periodically | Multiple times per year |
| 5 | Almost Certain | Continuous or recurring occurrence | Monthly or weekly |

## Impact criteria

| Rating | Level | Operational and technical impact |
|---|---|---|
| 1 | Insignificant | Negligible service interruption, zero confidential data exposure |
| 2 | Minor | Localized service interruption under 1 hour, minor non-sensitive data leak |
| 3 | Moderate | Single endpoint compromise, internal credentials affected, recovery under 4 hours |
| 4 | Major | Privileged account compromise, multiple hosts affected, recovery under 24 hours |
| 5 | Catastrophic | Domain or central SIEM compromise, widespread data loss or severe operational halt |

## Risk calculation and rating tiers

Risk score is computed as: `Risk Score = Likelihood x Impact`

| Score range | Rating tier | Response mandate |
|---|---|---|
| 15 to 25 | High | Immediate remediation required. Incident response playbooks triggered. |
| 7 to 14 | Medium | Compensating controls required within 30 days. Active monitoring enabled. |
| 1 to 6 | Low | Acceptable risk with standard baseline monitoring. |
