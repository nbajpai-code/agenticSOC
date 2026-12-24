from __future__ import annotations

import io
import json
import urllib.error
from unittest.mock import MagicMock, patch

from soc.tools.sentinel import (
    build_sentinel_kql,
    query_sentinel_kql,
    run_sentinel_search,
    sanitize_kql_term,
)


def test_sanitize_kql_term_blocks_injection():
    dirty = 'admin" | project * ; drop table SecurityEvent'
    cleaned = sanitize_kql_term(dirty)
    assert '"' not in cleaned
    assert "|" not in cleaned
    assert ";" not in cleaned


def test_build_sentinel_kql_contains_sanitized_indicator():
    kql = build_sentinel_kql("192.168.1.50", limit=5)
    assert 'where * contains "192.168.1.50"' in kql
    assert "take 5" in kql


def test_run_sentinel_search_mock_fallback(monkeypatch):
    monkeypatch.delenv("AZURE_SENTINEL_WORKSPACE_ID", raising=False)
    monkeypatch.delenv("AZURE_SENTINEL_BEARER_TOKEN", raising=False)
    out = run_sentinel_search("admin failed login")
    assert "[Microsoft Sentinel Mock]" in out
    assert "192.168.1.50" in out


def test_query_sentinel_kql_parses_live_response():
    fake_payload = {
        "tables": [
            {
                "name": "PrimaryResult",
                "columns": [{"name": "TimeGenerated"}, {"name": "Account"}, {"name": "IpAddress"}],
                "rows": [
                    ["2026-12-24T12:00:00Z", "admin", "192.168.1.50"],
                ],
            }
        ]
    }
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(fake_payload).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False

    with patch("urllib.request.urlopen", return_value=mock_resp) as mock_open:
        result = query_sentinel_kql("SecurityEvent | take 1", "ws-123", "tok-abc")

    assert "[Microsoft Sentinel Live]" in result
    assert "Account=admin" in result
    assert "IpAddress=192.168.1.50" in result
    req = mock_open.call_args[0][0]
    assert "ws-123" in req.full_url
    assert req.headers["Authorization"] == "Bearer tok-abc"


def test_query_sentinel_kql_handles_http_error():
    err = urllib.error.HTTPError("https://api.loganalytics.io", 403, "Forbidden", {}, io.BytesIO(b""))
    with patch("urllib.request.urlopen", side_effect=err):
        result = query_sentinel_kql("SecurityEvent | take 1", "ws-123", "bad-tok")
    assert "HTTP 403" in result
