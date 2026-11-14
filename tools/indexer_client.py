import base64
import json
import ssl
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


DEFAULT_INDEXER_URL = "https://127.0.0.1:9200"
ALERT_INDEX_PATTERN = "wazuh-alerts-4.x-*"


def read_indexer_password(env_path: Path) -> str:
    if not env_path.is_file():
        raise ValueError("INDEXER_PASSWORD is required in the ignored .env file")

    for line in env_path.read_text(encoding="utf-8").splitlines():
        name, separator, value = line.partition("=")
        if separator and name.strip() == "INDEXER_PASSWORD":
            password = value.strip().strip("\"'")
            if password:
                return password
            break
    raise ValueError("INDEXER_PASSWORD is required in the ignored .env file")


def _validate_local_indexer_url(base_url: str) -> str:
    parsed = urlsplit(base_url)
    try:
        port = parsed.port
    except ValueError:
        port = None
    if (
        parsed.scheme != "https"
        or parsed.hostname not in {"127.0.0.1", "localhost"}
        or port != 9200
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("URL must target the local Wazuh indexer over HTTPS")
    return f"https://{parsed.hostname}:9200"


def _request_json(request: Request) -> Any:
    try:
        with urlopen(
            request,
            context=ssl._create_unverified_context(),
            timeout=10,
        ) as response:
            return json.loads(response.read())
    except HTTPError as error:
        raise RuntimeError(
            f"Local Wazuh indexer returned HTTP {error.code}"
        ) from None
    except URLError:
        raise RuntimeError("Could not reach the local Wazuh indexer") from None


def search_alerts(
    base_url: str,
    password: str,
    query: dict[str, Any],
) -> dict[str, Any]:
    indexer_url = _validate_local_indexer_url(base_url)
    credentials = base64.b64encode(f"admin:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {credentials}"}
    indices_request = Request(
        f"{indexer_url}/_cat/indices/{ALERT_INDEX_PATTERN}?format=json&h=index",
        headers=headers,
    )
    indices = _request_json(indices_request)
    if not isinstance(indices, list) or not indices:
        raise RuntimeError("No Wazuh alert indices are available in the local indexer")

    request = Request(
        f"{indexer_url}/{ALERT_INDEX_PATTERN}/_search",
        data=json.dumps(query).encode(),
        method="POST",
        headers={**headers, "Content-Type": "application/json"},
    )
    result = _request_json(request)
    if not isinstance(result, dict):
        raise RuntimeError("Local Wazuh indexer returned an invalid search response")
    return result
