# Wazuh Integration Configuration Note

This note explains how to wire `custom_slack.py` and `custom_jira.py` into Wazuh's
`ossec.conf` without embedding credentials in the XML file.

## How Wazuh calls integrations

Wazuh runs the integration script as a child process whenever a matching alert fires.
It passes the alert JSON file path as the first argument. The script reads the alert,
calls the destination and exits. Credentials must come from the environment, not the
XML, because `ossec.conf` is world-readable inside the container.

## Wrapper script

Create a shell wrapper that sources credentials from the environment file and then
delegates to the Python integration:

```sh
#!/bin/sh
# /var/ossec/integrations/vigil-route
# Called by Wazuh with args: <alert_file> <api_key> <hook_url> <alert_id> <rule_id> <agent> <all_fields>
set -e
. /run/secrets/vigil-integration-env
# Wazuh's bundled Python 3.10; the image's python3 is 3.9 and cannot import the integration.
exec /var/ossec/framework/python/bin/python3 /var/ossec/integrations/router.py "$@"
```

The file `/run/secrets/vigil-integration-env` is a Docker secret mounted read-only
into the manager container. It contains lines of the form:

```
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
JIRA_URL=https://your-org.atlassian.net
JIRA_USER=you@example.com
JIRA_API_TOKEN=...
INTEGRATION_MODE=real
```

## ossec.conf snippet

Add this block inside the `<ossec_config>` root of the manager's `ossec.conf`:

```xml
<integration>
  <name>vigil-route</name>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

`<name>` must match the wrapper script filename without a path prefix. Wazuh looks
for it in `/var/ossec/integrations/`.

## Deploying the wrapper

1. Copy `wazuh/integrations/router.py` and both `custom_*.py` files into the manager
   image at build time or via a Docker volume mount.
2. Copy the wrapper script to `/var/ossec/integrations/vigil-route` and make it
   executable (`chmod 755`).
3. Create a Docker secret from your `.env` file:
   ```
   docker secret create vigil-integration-env .env
   ```
4. Mount the secret in `lab/compose.yml` under the manager service:
   ```yaml
   secrets:
     - vigil-integration-env
   ```
5. Restart the manager. Wazuh re-reads `ossec.conf` on start.

## Testing without live credentials

Set `INTEGRATION_MODE=mock` in the environment. The router calls both integrations in
mock mode and logs `{"status":"mock_delivered"}` without contacting Slack or Jira.
Run `tests/test_integrations.py` to verify mock behaviour. Run `scripts/live-demo.ps1`
after adding real credentials to `.env` for a live check.

## Security notes

- Never put `SLACK_WEBHOOK_URL` or `JIRA_API_TOKEN` in `ossec.conf` or any
  version-controlled file. Use Docker secrets or the gitignored `.env`.
- The wrapper script itself contains no secrets; it only sources them at runtime.
- Restrict the secret file to root read-only: `chmod 400 /run/secrets/vigil-integration-env`.
- Rotate the Jira API token every 90 days. Record rotation in `private/PROGRESS.md`.
