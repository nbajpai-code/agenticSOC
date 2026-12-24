from __future__ import annotations

import io
import json
import urllib.error
from unittest.mock import MagicMock, patch

from soc.tools.soar_webhooks import (
    create_jira_ticket,
    create_servicenow_incident,
    run_slack_notification,
    run_ticket_creation,
    send_slack_alert,
)


def test_soar_mock_fallbacks(monkeypatch):
    for var in (
        "SLACK_WEBHOOK_URL",
        "JIRA_BASE_URL",
        "JIRA_EMAIL",
        "JIRA_API_TOKEN",
        "SERVICENOW_INSTANCE",
        "SERVICENOW_USER",
        "SERVICENOW_PASSWORD",
    ):
        monkeypatch.delenv(var, raising=False)

    assert "[Slack Mock]" in run_slack_notification("SSH Brute Force", "15 failures", "high")
    assert "[Jira Mock]" in run_ticket_creation("SSH Brute Force", "Details", "high", "jira")
    assert "[ServiceNow Mock]" in run_ticket_creation("SSH Brute Force", "Details", "critical", "servicenow")


def test_send_slack_alert_live():
    mock_resp = MagicMock(status=200)
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False

    with patch("urllib.request.urlopen", return_value=mock_resp) as mock_open:
        out = send_slack_alert("C2 Beacon", "Outbound beacon to 203.0.113.77", "critical", "https://hooks.slack.com/x")

    assert "[Slack Live]" in out
    assert "HTTP 200" in out
    assert mock_open.call_args[0][0].full_url == "https://hooks.slack.com/x"


def test_create_jira_ticket_live():
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps({"key": "SOC-555"}).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False

    with patch("urllib.request.urlopen", return_value=mock_resp):
        out = create_jira_ticket("Ransomware", "Encrypted drive", "critical", "https://org.atlassian.net", "bot@org", "tok", "SOC")

    assert "[Jira Live]" in out
    assert "SOC-555" in out


def test_create_servicenow_incident_live():
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps({"result": {"number": "INC0042420"}}).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False

    with patch("urllib.request.urlopen", return_value=mock_resp):
        out = create_servicenow_incident("LSASS Dump", "Mimikatz detected", "critical", "https://inst.service-now.com", "u", "p")

    assert "[ServiceNow Live]" in out
    assert "INC0042420" in out


def test_soar_connectors_handle_http_errors():
    err = urllib.error.HTTPError("https://soar.local", 500, "Server Error", {}, io.BytesIO(b""))
    with patch("urllib.request.urlopen", side_effect=err):
        assert "HTTP 500" in send_slack_alert("T", "S", "high", "https://hooks.slack.com/x")
        assert "HTTP 500" in create_jira_ticket("T", "D", "high", "https://jira.local", "a@b", "t", "SOC")
        assert "HTTP 500" in create_servicenow_incident("T", "D", "high", "https://sn.local", "u", "p")
