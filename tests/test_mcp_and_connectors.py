from __future__ import annotations

import io
import json
import urllib.error
from unittest.mock import MagicMock, patch

from soc.policy import PolicyEngine
from soc.tools.identity_cloud_edr import (
    query_entra_signins,
    query_okta_system_log,
    query_wazuh_agent,
    run_aws_cloudtrail_lookup,
    run_entra_signin_lookup,
    run_okta_log_lookup,
    run_wazuh_agent_lookup,
)
from soc.tools.mcp_bridge import MCPClient, MCPServerConfig


def test_mcp_client_enforces_policy_before_tool_call():
    policy = PolicyEngine()
    client = MCPClient(
        policy=policy,
        servers={"wazuh": MCPServerConfig(name="wazuh", url="https://mcp.local/rpc")},
        mock_handlers={
            "wazuh_agent_lookup": lambda args: f"Agent {args['host']} healthy",
            "isolate_host": lambda args: f"Isolated {args['host']}",
        },
    )

    # Read-only allowed
    res_read = client.call_tool("wazuh", "wazuh_agent_lookup", {"host": "web-03"})
    assert res_read["ok"] is True
    assert res_read["blocked_by_policy"] is False
    assert "web-03" in res_read["output"]

    # Containment blocked without HITL
    res_blocked = client.call_tool("wazuh", "isolate_host", {"host": "web-03"}, human_approved=False)
    assert res_blocked["ok"] is False
    assert res_blocked["blocked_by_policy"] is True
    assert res_blocked["policy"]["action"] == "require_hitl"

    # Containment allowed with explicit HITL
    res_approved = client.call_tool("wazuh", "isolate_host", {"host": "web-03"}, human_approved=True)
    assert res_approved["ok"] is True
    assert "Isolated web-03" in res_approved["output"]

    # Unlisted tool denied (fail-closed)
    res_denied = client.call_tool("wazuh", "drop_database", {})
    assert res_denied["ok"] is False
    assert res_denied["blocked_by_policy"] is True
    assert res_denied["policy"]["action"] == "deny"


def test_mcp_client_jsonrpc_list_and_call():
    client = MCPClient(
        servers={"secops": MCPServerConfig(name="secops", url="https://secops-mcp.local/rpc")},
    )
    list_resp = MagicMock()
    list_resp.read.return_value = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "wazuh_agent_lookup"}]}}
    ).encode("utf-8")
    list_resp.__enter__.return_value = list_resp
    list_resp.__exit__.return_value = False

    call_resp = MagicMock()
    call_resp.read.return_value = json.dumps(
        {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "Agent 003 active"}]}}
    ).encode("utf-8")
    call_resp.__enter__.return_value = call_resp
    call_resp.__exit__.return_value = False

    with patch("urllib.request.urlopen", side_effect=[list_resp, call_resp]):
        tools = client.list_tools("secops")
        assert len(tools) == 1
        out = client.call_tool("secops", "wazuh_agent_lookup", {"host": "web-03"})
        assert out["ok"] is True
        assert "Agent 003 active" in out["output"]


def test_identity_cloud_edr_mock_fallbacks(monkeypatch):
    for var in (
        "AZURE_GRAPH_BEARER_TOKEN",
        "OKTA_DOMAIN",
        "OKTA_API_TOKEN",
        "AWS_CLOUDTRAIL_GATEWAY_URL",
        "AWS_CLOUDTRAIL_API_KEY",
        "WAZUH_MANAGER_URL",
        "WAZUH_BEARER_TOKEN",
    ):
        monkeypatch.delenv(var, raising=False)

    assert "[Entra ID Mock]" in run_entra_signin_lookup("admin@corp.local")
    assert "[Okta Mock]" in run_okta_log_lookup("192.168.1.50")
    assert "[AWS CloudTrail Mock]" in run_aws_cloudtrail_lookup("admin")
    assert "[Wazuh Mock]" in run_wazuh_agent_lookup("web-03")


def test_identity_cloud_edr_live_parsers_and_errors():
    entra_resp = MagicMock()
    entra_resp.read.return_value = json.dumps(
        {"value": [{"userPrincipalName": "admin@corp.local", "ipAddress": "192.168.1.50", "riskLevelDuringSignIn": "high", "appDisplayName": "Azure Portal"}]}
    ).encode("utf-8")
    entra_resp.__enter__.return_value = entra_resp
    entra_resp.__exit__.return_value = False

    okta_resp = MagicMock()
    okta_resp.read.return_value = json.dumps(
        [{"eventType": "user.session.start", "actor": {"alternateId": "admin@corp.local"}, "outcome": {"result": "SUCCESS"}}]
    ).encode("utf-8")
    okta_resp.__enter__.return_value = okta_resp
    okta_resp.__exit__.return_value = False

    wazuh_resp = MagicMock()
    wazuh_resp.read.return_value = json.dumps(
        {"data": {"affected_items": [{"id": "003", "name": "web-03", "ip": "10.0.4.15", "status": "active", "os": {"name": "Ubuntu"}}]}}
    ).encode("utf-8")
    wazuh_resp.__enter__.return_value = wazuh_resp
    wazuh_resp.__exit__.return_value = False

    with patch("urllib.request.urlopen", side_effect=[entra_resp, okta_resp, wazuh_resp]):
        assert "[Entra ID Live]" in query_entra_signins("admin", "tok")
        assert "[Okta Live]" in query_okta_system_log("admin", "corp.okta.com", "tok")
        assert "[Wazuh Live]" in query_wazuh_agent("web-03", "https://wazuh.local:55000", "tok")

    err = urllib.error.HTTPError("https://api.local", 403, "Forbidden", {}, io.BytesIO(b""))
    with patch("urllib.request.urlopen", side_effect=err):
        assert "HTTP 403" in query_entra_signins("admin", "bad")
        assert "HTTP 403" in query_okta_system_log("admin", "corp.okta.com", "bad")
        assert "HTTP 403" in query_wazuh_agent("web-03", "https://wazuh.local:55000", "bad")
