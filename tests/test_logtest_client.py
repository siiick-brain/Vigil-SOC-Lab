"""The logtest client survives the Wazuh API token expiring during a long rule run."""
import sys
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import tests.test_rules as rules  # noqa: E402


class FakeResponse(BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_expired_token_is_renewed_once(monkeypatch) -> None:
    # Regression: a 51-minute suite outlived the 15-minute token and logtest returned HTTP 401.
    calls = []
    tokens = iter(["token-1", "token-2"])

    def fake_urlopen(request, context=None, timeout=None):
        calls.append((request.full_url, request.headers.get("Authorization")))
        if request.full_url.endswith("/security/user/authenticate?raw=true"):
            return FakeResponse(next(tokens).encode())
        if request.headers.get("Authorization") == "Bearer token-1":
            raise HTTPError(request.full_url, 401, "Unauthorized", {}, None)
        return FakeResponse(b'{"data": {"output": {}, "token": "s"}}')

    monkeypatch.setattr(rules, "urlopen", fake_urlopen)
    client = rules.WazuhLogtestClient("https://127.0.0.1:55000", "wazuh-wui", "fake-password")
    assert client.log_event("line")["token"] == "s"
    authenticate_calls = [c for c in calls if c[0].endswith("authenticate?raw=true")]
    assert len(authenticate_calls) == 2
    assert calls[-1][1] == "Bearer token-2"


def test_a_second_401_is_not_retried_forever(monkeypatch) -> None:
    def fake_urlopen(request, context=None, timeout=None):
        if request.full_url.endswith("authenticate?raw=true"):
            return FakeResponse(b"token")
        raise HTTPError(request.full_url, 401, "Unauthorized", {}, None)

    monkeypatch.setattr(rules, "urlopen", fake_urlopen)
    client = rules.WazuhLogtestClient("https://127.0.0.1:55000", "wazuh-wui", "fake-password")
    import pytest
    with pytest.raises(RuntimeError, match="401"):
        client.log_event("line")
