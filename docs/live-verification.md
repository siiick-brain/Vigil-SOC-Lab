# Live integration verification

- Date: 2026-11-15
- Status: Not verified
- Reason: missing in .env: SLACK_WEBHOOK_URL, JIRA_URL, JIRA_USER, JIRA_API_TOKEN
- CI runs the integration tests against mocks (INTEGRATION_MODE=mock). This file is the only live check.

## Procedure

1. Put SLACK_WEBHOOK_URL, JIRA_URL, JIRA_USER and JIRA_API_TOKEN in the ignored .env file.
2. Start the lab, then run `powershell -File scripts/live-demo.ps1`.
3. The script runs the SSH brute-force simulation, routes the new rule 100100 alert in real mode and writes this file.
