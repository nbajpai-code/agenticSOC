from __future__ import annotations

import io
import json
import urllib.error
from unittest.mock import MagicMock, patch

from soc.tools.siem_connectors import (
    query_elastic_security,
    query_splunk_rest,
    run_elastic_search,
    run_splunk_search,
    sanitize_siem_term,
)


def test_sanitize_siem_term_strips_metachars():
    assert '"' not in sanitize_siem_term('admin" | delete')
    assert "|" not in sanitize_siem_term('admin" | delete')


def test_run_splunk_and_elastic_mock_fallbacks(monkeypatch):
    for var in ("SPLUNK_BASE_URL", "SPLUNK_TOKEN", "ELASTIC_URL", "ELASTIC_API_KEY"):
        monkeypatch.delenv(var, raising=False)

    splunk_out = run_splunk_search("192.168.1.50")
    elastic_out = run_elastic_search("admin failed login")
    assert "[Splunk Mock]" in splunk_out
    assert "[Elastic Security Mock]" in elastic_out


def test_query_splunk_rest_parses_ndjson():
    ndjson = (
        json.dumps({"result": {"src_ip": "192.168.1.50", "user": "admin", "action": "failure"}})
        + "\n"
        + json.dumps({"result": {"src_ip": "192.168.1.50", "user": "admin", "action": "success"}})
    )
    mock_resp = MagicMock()
    mock_resp.read.return_value = ndjson.encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False

    with patch("urllib.request.urlopen", return_value=mock_resp) as mock_open:
        out = query_splunk_rest("192.168.1.50", "https://splunk.local:8089", "tok-123")

    assert "[Splunk Live]" in out
    assert "Returned 2 event(s)" in out
    assert "src_ip=192.168.1.50" in out
    assert mock_open.call_args[0][0].headers["Authorization"] == "Bearer tok-123"


def test_query_elastic_security_parses_hits():
    payload = {
        "hits": {
            "hits": [
                {"_source": {"source.ip": "192.168.1.50", "user.name": "admin", "event.outcome": "failure"}}
            ]
        }
    }
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(payload).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False

    with patch("urllib.request.urlopen", return_value=mock_resp) as mock_open:
        out = query_elastic_security("192.168.1.50", "https://elastic.local:9200", "key-xyz")

    assert "[Elastic Security Live]" in out
    assert "source.ip=192.168.1.50" in out
    assert mock_open.call_args[0][0].headers["Authorization"] == "ApiKey key-xyz"


def test_siem_connectors_handle_http_errors():
    err = urllib.error.HTTPError("https://siem.local", 401, "Unauthorized", {}, io.BytesIO(b""))
    with patch("urllib.request.urlopen", side_effect=err):
        assert "HTTP 401" in query_splunk_rest("admin", "https://splunk.local", "bad")
        assert "HTTP 401" in query_elastic_security("admin", "https://elastic.local", "bad")
