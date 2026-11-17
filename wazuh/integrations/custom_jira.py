import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def compute_dedupe_hash(alert: dict[str, Any]) -> str:
    """Jira label for one alert group: a hash of rule id, agent name and source address."""
    rule_id = str(alert.get("rule", {}).get("id", "0"))
    agent = alert.get("agent", {})
    agent_name = agent.get("name", "central") if isinstance(agent, dict) else str(agent)
    srcip = alert.get("data", {}).get("srcip", "0.0.0.0")
    digest = hashlib.sha256(f"{rule_id}|{agent_name}|{srcip}".encode()).hexdigest()
    return f"vigil-{digest[:16]}"


def _default_state_path() -> Path:
    configured = os.environ.get("VIGIL_JIRA_CAP_STATE", "").strip()
    return Path(configured) if configured else Path(tempfile.gettempdir()) / "vigil-jira-cap.json"


def _hour_key(now: datetime) -> str:
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H")


def _actions_this_hour(state_path: Path, now: datetime) -> int:
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(state, dict) or state.get("hour") != _hour_key(now):
            return 0
        return max(0, int(state.get("count", 0)))
    except (OSError, ValueError, TypeError):
        # A corrupt state file resets the count for this hour.
        return 0


def _record_action(state_path: Path, now: datetime) -> None:
    count = _actions_this_hour(state_path, now) + 1
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps({"hour": _hour_key(now), "count": count}), encoding="utf-8")


def _error_text(err: Exception) -> str:
    # Never include URLs, headers or bodies: they can carry account details.
    if isinstance(err, HTTPError):
        return f"HTTP {err.code}"
    return type(err).__name__


class JiraClient:
    def __init__(self, base_url: str, user: str, api_token: str, project_key: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.user = user
        self.api_token = api_token
        self.project_key = project_key

    def _headers(self) -> dict[str, str]:
        import base64

        auth_str = f"{self.user}:{self.api_token}"
        encoded = base64.b64encode(auth_str.encode("utf-8")).decode("utf-8")
        return {
            "Authorization": f"Basic {encoded}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def search_issues(self, jql: str) -> list[dict[str, Any]]:
        req = Request(
            # POST /rest/api/3/search was removed from Jira Cloud (HTTP 410); /search/jql replaces it.
            f"{self.base_url}/rest/api/3/search/jql",
            data=json.dumps({"jql": jql, "maxResults": 5, "fields": ["summary", "status"]}).encode("utf-8"),
            headers=self._headers(),
            method="POST",
        )
        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("issues", [])

    def create_issue(self, summary: str, description: str, labels: list[str]) -> dict[str, Any]:
        payload = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": summary,
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [
                        {
                            "type": "paragraph",
                            "content": [{"type": "text", "text": description}],
                        }
                    ],
                },
                # A new Jira Software project has Task, Story, Bug and Epic; "Incident" exists only in
                # Jira Service Management projects. Set JIRA_ISSUE_TYPE to match the target project.
                "issuetype": {"name": os.environ.get("JIRA_ISSUE_TYPE", "").strip() or "Task"},
                "labels": labels,
            }
        }
        req = Request(
            f"{self.base_url}/rest/api/3/issue",
            data=json.dumps(payload).encode("utf-8"),
            headers=self._headers(),
            method="POST",
        )
        with urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def add_comment(self, issue_key: str, body: str) -> dict[str, Any]:
        payload = {
            "body": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [{"type": "text", "text": body}],
                    }
                ],
            }
        }
        req = Request(
            f"{self.base_url}/rest/api/3/issue/{issue_key}/comment",
            data=json.dumps(payload).encode("utf-8"),
            headers=self._headers(),
            method="POST",
        )
        with urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))


def route_to_jira(
    alert: dict[str, Any],
    client: Any | None = None,
    hourly_cap: int = 10,
    state_path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create one ticket per alert group, comment on repeats, cap actions per UTC hour.

    Tickets are never closed here.
    """
    mode = os.environ.get("INTEGRATION_MODE", "mock").strip().lower()
    jira_url = os.environ.get("JIRA_URL", "").strip()
    jira_user = os.environ.get("JIRA_USER", "").strip()
    jira_token = os.environ.get("JIRA_API_TOKEN", "").strip()
    project_key = os.environ.get("JIRA_PROJECT_KEY", "SEC").strip()
    state_path = state_path or _default_state_path()
    now = now or datetime.now(timezone.utc)

    if mode == "real":
        if not jira_url:
            raise ValueError("JIRA_URL is required when INTEGRATION_MODE is real")
        if not jira_user:
            raise ValueError("JIRA_USER is required when INTEGRATION_MODE is real")
        if not jira_token:
            raise ValueError("JIRA_API_TOKEN is required when INTEGRATION_MODE is real")
        if client is None:
            client = JiraClient(jira_url, jira_user, jira_token, project_key)

    dedupe_label = compute_dedupe_hash(alert)
    rule = alert.get("rule", {})
    rule_id = str(rule.get("id", "0"))
    level = rule.get("level", 0)
    desc = rule.get("description", "Vigil Alert")
    timestamp = alert.get("timestamp", now.isoformat())

    if client is None:
        # Mock default return for offline CI
        return {
            "action": "created",
            "key": f"{project_key}-MOCK-1",
            "dedupe_label": dedupe_label,
        }

    used = _actions_this_hour(state_path, now)
    if used >= hourly_cap:
        return {"action": "rate_capped", "dedupe_label": dedupe_label, "count": used, "cap": hourly_cap}

    jql = (
        f'project = "{project_key}" AND labels = "{dedupe_label}" '
        f'AND statusCategory != Done'
    )
    try:
        existing_issues = client.search_issues(jql)
        if existing_issues:
            issue_key = existing_issues[0].get("key", "")
            if not issue_key:
                return {"action": "error", "dedupe_label": dedupe_label, "error": "search result without issue key"}
            comment_body = (
                f"Alert repeat observed at {timestamp}.\n"
                f"Level: {level} | Rule: {rule_id}\n"
                f"Summary: {desc}"
            )
            res = client.add_comment(issue_key, comment_body)
            _record_action(state_path, now)
            return {"action": "commented", "key": issue_key, "comment_id": res.get("id")}

        summary = f"[Vigil Level {level}] Rule {rule_id}: {desc[:100]}"
        description = (
            f"Automated incident ticket created by Vigil SOC Lab.\n"
            f"Timestamp: {timestamp}\n"
            f"Rule ID: {rule_id} (Level {level})\n"
            f"Description: {desc}\n"
            f"Deduplication label: {dedupe_label}\n"
        )
        created = client.create_issue(
            summary=summary,
            description=description,
            labels=[dedupe_label, "vigil-soc-lab"],
        )
        _record_action(state_path, now)
    except (HTTPError, URLError, TimeoutError, OSError, ValueError) as err:
        return {"action": "error", "dedupe_label": dedupe_label, "error": _error_text(err)}
    return {
        "action": "created",
        "key": created.get("key", f"{project_key}-NEW"),
        "dedupe_label": dedupe_label,
    }


def main() -> int:
    if len(sys.argv) > 1:
        alert_file = Path(sys.argv[1])
        alert = json.loads(alert_file.read_text(encoding="utf-8"))
    else:
        alert = json.load(sys.stdin)

    result = route_to_jira(alert)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
