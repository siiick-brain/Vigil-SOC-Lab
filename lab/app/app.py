import ipaddress
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


LAB_NETWORK = ipaddress.ip_network("172.30.0.0/24")
ALLOWED_OUTCOMES = {"success", "failure", "blocked"}


def build_event(
    source_ip: str,
    user: str,
    action: str,
    outcome: str,
    timestamp: str | None = None,
) -> dict[str, str]:
    address = ipaddress.ip_address(source_ip)
    if address not in LAB_NETWORK:
        raise ValueError("source_ip must belong to the lab subnet")
    if not user.strip() or not action.strip():
        raise ValueError("user and action must not be empty")
    if outcome not in ALLOWED_OUTCOMES:
        raise ValueError("outcome must be success, failure or blocked")

    return {
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z"),
        "srcip": str(address),
        "user": user,
        "action": action,
        "outcome": outcome,
    }


def build_periodic_event() -> dict[str, str]:
    return build_event(
        source_ip="172.30.0.20",
        user="labuser",
        action="healthcheck",
        outcome="success",
    )


def write_event(event: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as output:
        output.write(
            "VIGIL-APP:"
            + json.dumps(event, separators=(",", ":"), sort_keys=True)
        )
        output.write("\n")


def main() -> None:
    output_path = Path(os.environ.get("APP_LOG_PATH", "/var/log/vigil/app.json"))
    while True:
        write_event(
            build_periodic_event(),
            output_path,
        )
        time.sleep(60)


if __name__ == "__main__":
    main()
