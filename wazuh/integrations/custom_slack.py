import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

PLAYBOOK_MAP = {
    "100100": "ir/playbooks/ssh-brute-force-success.md",
    "100101": "ir/playbooks/ssh-brute-force-success.md",
    "100104": "ir/playbooks/suspicious-account-creation.md",
    "100105": "ir/playbooks/suspicious-account-creation.md",
    "100107": "ir/playbooks/log-tampering.md",
}


def build_slack_blocks(alert: dict[str, Any]) -> dict[str, Any]:
    rule = alert.get("rule", {})
    rule_id = str(rule.get("id", "Unknown"))
    level = rule.get("level", 0)
    description = rule.get("description", "No description provided")
    mitre_ids = rule.get("mitre", {}).get("id", [])
    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]

    agent = alert.get("agent", {})
    agent_name = agent.get("name", "central") if isinstance(agent, dict) else str(agent)

    data = alert.get("data", {})
    srcip = data.get("srcip", "-")
    actor = data.get("dstuser", "") or data.get("srcuser", "") or data.get("user", "-")

    playbook_path = PLAYBOOK_MAP.get(rule_id, "ir/protocol.md")

    blocks = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"Vigil Alert [Level {level}] Rule {rule_id}",
            },
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Agent:*\n{agent_name}"},
                {"type": "mrkdwn", "text": f"*Source IP:*\n{srcip}"},
                {"type": "mrkdwn", "text": f"*Actor:*\n{actor}"},
                {
                    "type": "mrkdwn",
                    "text": f"*ATT&CK:*\n{', '.join(mitre_ids) if mitre_ids else 'None'}",
                },
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Description:*\n{description}",
            },
        },
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"Links: <https://127.0.0.1:443|Dashboard> | <{playbook_path}|Playbook>",
                }
            ],
        },
    ]

    return {"blocks": blocks}


def send_alert(alert: dict[str, Any]) -> dict[str, Any]:
    mode = os.environ.get("INTEGRATION_MODE", "mock").strip().lower()
    webhook_url = os.environ.get("SLACK_WEBHOOK_URL", "").strip()

    if mode == "real":
        if not webhook_url:
            raise ValueError(
                "SLACK_WEBHOOK_URL is required when INTEGRATION_MODE is real"
            )
        payload = build_slack_blocks(alert)
        req = Request(
            webhook_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(req, timeout=10) as resp:
                body = resp.read().decode("utf-8")
                return {"status": "delivered", "response": body}
        except OSError as err:  # URLError and TimeoutError are subclasses
            # The webhook URL is a secret; keep it out of the error even when the reason quotes it.
            reason = str(err).replace(webhook_url, "[webhook]")
            raise RuntimeError(f"Slack delivery failed: {reason}") from None

    # Mock mode for CI and test isolation
    payload = build_slack_blocks(alert)
    return {
        "status": "mock_delivered",
        "channel": os.environ.get("SLACK_CHANNEL", "#soc-alerts"),
        "payload": payload,
    }


def main() -> int:
    if len(sys.argv) > 1:
        alert_file = Path(sys.argv[1])
        alert = json.loads(alert_file.read_text(encoding="utf-8"))
    else:
        alert = json.load(sys.stdin)

    result = send_alert(alert)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
