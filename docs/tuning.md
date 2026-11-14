# Rule tuning and volume reduction

This document records alert volume tuning for custom detection rules in the lab.

## Baseline benign activity

The lab stack runs background services that emit periodic healthchecks and administrative telemetry:
- Central app container generating background JSON telemetry to `/var/log/vigil/app.json`.
- Linux endpoints (`web01` and `db01`) running standard systemd timers and periodic cron maintenance.
- Firewall container passing internal healthcheck probes across the isolated Docker network.

During an initial 5-minute observation window (`2026-11-01T20:48:43Z` to `2026-11-01T20:53:43Z`), `tools/alert_volume_report.py` queried the Wazuh indexer to record alert volume.

## Initial alert counts (before tuning)

Data recorded in `artifacts/tuning-blocked.json`:

| Rule ID | Level | Description | Alert count |
|---|---|---|---|
| 100112 | 3 | Application login succeeded | 5 |
| Total | | | 5 |

### False positive analysis

Rule 100112 originally matched any event decoded by `vigil-app-json` containing `"outcome":"success"`. The app service healthcheck emitted an operational ping every 60 seconds with `"outcome":"success"`. Because the rule did not filter on the action field, each healthcheck generated a level 3 alert. Over 5 minutes, 5 unnecessary alerts entered the indexer.

## Tuning adjustments

1. Rule condition update:
   Rule 100112 was updated in `wazuh/rules/vigil_rules.xml` to require an explicit `<action>login</action>` match.
2. Ingestion normalization:
   The background healthcheck in `lab/app/app.py` was normalized to emit `"action":"healthcheck"`.
3. Firewall rate-limiting:
   Firewall logging was configured with iptables limit `--limit 6/min --limit-burst 5` to prevent log saturation from repeated port probes.

## Alert counts after tuning

A second 5-minute observation window (`2026-11-01T20:53:50Z` to `2026-11-01T20:58:50Z`) was recorded in `artifacts/tuning-after.json`:

| Rule ID | Level | Description | Alert count |
|---|---|---|---|
| None | | No alerts triggered | 0 |
| Total | | | 0 |

## Results summary

- Before tuning: 5 alerts per 5-minute window (60 alerts per hour projected).
- After tuning: 0 alerts during normal operation.
- Legitimate security events continue to trigger: simulated brute force attacks and malicious logins match rules 100100, 100101 and 100113 as verified by unit tests.
