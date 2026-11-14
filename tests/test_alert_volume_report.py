import base64
import json
import sys
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request

import pytest

from tools.alert_volume_report import (
    main,
    query_alerts,
    read_indexer_password,
)


def test_report_queries_local_indexer_and_counts_alerts_by_rule() -> None:
    response_body = {
        "hits": {"total": {"value": 4}},
        "aggregations": {
            "by_rule": {
                "buckets": [
                    {"key": "100112", "doc_count": 3},
                    {"key": "100113", "doc_count": 1},
                ]
            }
        },
    }

    def fake_urlopen(
        request: Request,
        context: object,
        timeout: int,
    ) -> object:
        class FakeResponse:
            def __init__(self, body: bytes) -> None:
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self) -> bytes:
                return self.body

        if request.full_url.endswith(
            "/_cat/indices/wazuh-alerts-4.x-*?format=json&h=index"
        ):
            assert request.get_method() == "GET"
            return FakeResponse(
                b'[{"index":"wazuh-alerts-4.x-2026.11.01"}]'
            )

        assert request.full_url == (
            "https://127.0.0.1:9200/wazuh-alerts-4.x-*/_search"
        )
        assert request.get_method() == "POST"
        assert request.get_header("Authorization") == (
            "Basic "
            + base64.b64encode(b"admin:fake-indexer-password").decode()
        )
        query = json.loads(request.data or b"{}")
        assert query["query"]["range"]["timestamp"] == {
            "gte": "2026-11-01T20:00:00Z",
            "lte": "2026-11-01T20:05:00Z",
        }
        assert timeout == 10
        return FakeResponse(json.dumps(response_body).encode())

    with patch("tools.indexer_client.urlopen", side_effect=fake_urlopen):
        report = query_alerts(
            "https://127.0.0.1:9200",
            "fake-indexer-password",
            "2026-11-01T20:00:00Z",
            "2026-11-01T20:05:00Z",
        )

    assert report == {
        "window_start": "2026-11-01T20:00:00Z",
        "window_end": "2026-11-01T20:05:00Z",
        "total_alerts": 4,
        "by_rule": {"100112": 3, "100113": 1},
    }


def test_indexer_password_requires_a_value(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("INDEXER_PASSWORD=\n", encoding="utf-8")

    with pytest.raises(ValueError, match="INDEXER_PASSWORD is required"):
        read_indexer_password(env_file)


def test_report_refuses_non_loopback_indexer() -> None:
    with pytest.raises(ValueError, match="local Wazuh indexer"):
        query_alerts(
            "https://example.com:9200",
            "fake-indexer-password",
            "2026-11-01T20:00:00Z",
            "2026-11-01T20:05:00Z",
        )


def test_report_rejects_missing_alert_indices() -> None:
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            if self.request_method == "GET":
                return b"[]"
            return b'{"hits":{"total":{"value":0}},"aggregations":{"by_rule":{"buckets":[]}}}'

        def __init__(self, request_method: str) -> None:
            self.request_method = request_method

    def fake_urlopen(
        request: Request,
        context: object,
        timeout: int,
    ) -> FakeResponse:
        return FakeResponse(request.get_method())

    with (
        patch(
            "tools.indexer_client.urlopen",
            side_effect=fake_urlopen,
        ),
        pytest.raises(RuntimeError, match="No Wazuh alert indices are available"),
    ):
        query_alerts(
            "https://127.0.0.1:9200",
            "fake-indexer-password",
            "2026-11-01T20:00:00Z",
            "2026-11-01T20:05:00Z",
        )


def test_report_cli_accepts_an_explicit_fixed_window(
    tmp_path: Path,
    monkeypatch,
) -> None:
    output = tmp_path / "report.json"
    requested = {}

    def fake_query(base_url, password, start_time, end_time):
        requested.update(
            {
                "base_url": base_url,
                "password": password,
                "start_time": start_time,
                "end_time": end_time,
            }
        )
        return {
            "window_start": start_time,
            "window_end": end_time,
            "total_alerts": 0,
            "by_rule": {},
        }

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "alert_volume_report.py",
            "--start",
            "2026-11-01T20:00:00Z",
            "--end",
            "2026-11-01T20:05:00Z",
            "--output",
            str(output),
        ],
    )
    monkeypatch.setattr(
        "tools.alert_volume_report.read_indexer_password",
        lambda env_path: "fake-indexer-password",
    )
    monkeypatch.setattr("tools.alert_volume_report.query_alerts", fake_query)

    main()

    assert requested["start_time"] == "2026-11-01T20:00:00Z"
    assert requested["end_time"] == "2026-11-01T20:05:00Z"
    assert json.loads(output.read_text(encoding="utf-8"))["total_alerts"] == 0
