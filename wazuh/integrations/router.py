import json
import os
import sys
from pathlib import Path
from typing import Any

from wazuh.integrations.custom_jira import route_to_jira
from wazuh.integrations.custom_slack import send_alert


REAL_MODE_VARIABLES = ("SLACK_WEBHOOK_URL", "JIRA_URL", "JIRA_USER", "JIRA_API_TOKEN")


def check_real_mode_environment() -> None:
    """Refuse to start in real mode unless every destination is configured."""
    if os.environ.get("INTEGRATION_MODE", "mock").strip().lower() != "real":
        return
    missing = [name for name in REAL_MODE_VARIABLES if not os.environ.get(name, "").strip()]
    if missing:
        raise ValueError("real mode refused, missing: " + ", ".join(missing))


def route_alert(alert: dict[str, Any]) -> dict[str, Any]:
    check_real_mode_environment()
    slack_res = send_alert(alert)
    jira_res = route_to_jira(alert)
    return {
        "slack": slack_res,
        "jira": jira_res,
    }


def main() -> int:
    if len(sys.argv) > 1:
        alert_file = Path(sys.argv[1])
        alert = json.loads(alert_file.read_text(encoding="utf-8"))
    else:
        alert = json.load(sys.stdin)

    try:
        results = route_alert(alert)
    except ValueError as err:
        print(f"router: {err}", file=sys.stderr)
        return 2
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
