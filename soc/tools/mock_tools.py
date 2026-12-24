from __future__ import annotations

import os

from langchain_core.tools import tool

from .identity_cloud_edr import (
    run_aws_cloudtrail_lookup,
    run_entra_signin_lookup,
    run_okta_log_lookup,
    run_wazuh_agent_lookup,
)
from .sentinel import run_sentinel_search
from .siem_connectors import run_elastic_search, run_splunk_search
from .soar_webhooks import run_slack_notification, run_ticket_creation
from .threat_intel import query_abuseipdb, query_virustotal_v3


@tool
def search_sim_logs(query: str) -> str:
    """
    Simulates searching a SIEM (like Splunk or Sentinel) for logs related to a query.
    Useful for finding login attempts, traffic patterns, or error messages.
    """
    print(f"\n[Tool] Searching SIEM logs for: {query}")
    if "admin" in query.lower() or "failed" in query.lower():
        return "Found 15 failed login attempts for user 'admin' from IP 192.168.1.50 in the last 1 hour."
    if "192.168.1.50" in query:
        return "IP 192.168.1.50 has been flagged by the firewall for port scanning behavior."
    return "No significant anomalies found in logs."


@tool
def virustotal_lookup(indicator: str) -> str:
    """
    Checks a file hash, IP address, or domain against VirusTotal threat intelligence.
    Uses the live VirusTotal API v3 when VT_API_KEY is set; otherwise falls back to mock data.
    """
    api_key = os.getenv("VT_API_KEY", "").strip()
    if api_key:
        print(f"\n[Tool] Querying live VirusTotal v3 API for: {indicator}")
        return query_virustotal_v3(indicator, api_key)

    print(f"\n[Tool] Checking VirusTotal (mock) for: {indicator}")
    if "192.168.1.50" in indicator:
        return "Reputation: Malicious. Score: 85/100. Category: Known Scanner/Botnet."
    if "bad_hash" in indicator:
        return "Reputation: Malicious. Score: 98/100. Ransomware signature detected."
    return "Reputation: Clean. Score: 0/100."


@tool
def abuseipdb_lookup(ip: str) -> str:
    """
    Checks an IP address against AbuseIPDB for abuse confidence and report volume.
    Uses the live AbuseIPDB API v2 when ABUSEIPDB_API_KEY is set; otherwise falls back to mock data.
    """
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if api_key:
        print(f"\n[Tool] Querying live AbuseIPDB v2 API for: {ip}")
        return query_abuseipdb(ip, api_key)

    print(f"\n[Tool] Checking AbuseIPDB (mock) for: {ip}")
    if "192.168.1.50" in ip:
        return "[AbuseIPDB Mock] IP: 192.168.1.50 | Abuse Confidence: 92% | Total Reports (90d): 47 | Category: SSH/Auth Brute Force."
    return f"[AbuseIPDB Mock] IP: {ip} | Abuse Confidence: 0% | Total Reports (90d): 0."


@tool
def sentinel_kql_search(query: str) -> str:
    """
    Searches Microsoft Sentinel logs (SecurityEvent, SigninLogs, CommonSecurityLog) via KQL.
    Uses live Azure Monitor Log Analytics REST API when AZURE_SENTINEL_WORKSPACE_ID and
    AZURE_SENTINEL_BEARER_TOKEN are set; otherwise falls back to mock Sentinel events.
    """
    print(f"\n[Tool] Searching Microsoft Sentinel logs for: {query}")
    return run_sentinel_search(query)


@tool
def splunk_search(query: str) -> str:
    """
    Searches Splunk SIEM events via SPL REST export API.
    Uses live Splunk when SPLUNK_BASE_URL and SPLUNK_TOKEN are set; otherwise falls back to mock logs.
    """
    print(f"\n[Tool] Searching Splunk SIEM logs for: {query}")
    return run_splunk_search(query)


@tool
def elastic_security_search(query: str) -> str:
    """
    Searches Elastic Security / Elasticsearch logs via _search REST API.
    Uses live Elastic when ELASTIC_URL and ELASTIC_API_KEY are set; otherwise falls back to mock hits.
    """
    print(f"\n[Tool] Searching Elastic Security logs for: {query}")
    return run_elastic_search(query)


@tool
def notify_slack_soc(title: str, summary: str, severity: str = "high") -> str:
    """
    Posts a SOC incident notification card to Slack via SLACK_WEBHOOK_URL,
    falling back to an offline mock notification when unset.
    """
    print(f"\n[Tool] Sending Slack SOC notification: {title}")
    return run_slack_notification(title, summary, severity)


@tool
def create_incident_ticket(
    summary: str, description: str, severity: str = "high", system: str = "jira"
) -> str:
    """
    Opens a SOC incident ticket in Jira or ServiceNow when credentials are configured,
    falling back to an offline mock ticket ID when unset.
    """
    print(f"\n[Tool] Creating {system} incident ticket: {summary}")
    return run_ticket_creation(summary, description, severity, system)


@tool
def entra_signin_lookup(user_principal: str) -> str:
    """
    Queries Microsoft Entra ID sign-in logs via Graph API when AZURE_GRAPH_BEARER_TOKEN
    is configured; otherwise falls back to mock Entra ID sign-in events.
    """
    print(f"\n[Tool] Checking Entra ID sign-ins for: {user_principal}")
    return run_entra_signin_lookup(user_principal)


@tool
def okta_log_lookup(query: str) -> str:
    """
    Queries Okta System Log API when OKTA_DOMAIN and OKTA_API_TOKEN are set;
    otherwise falls back to mock Okta authentication events.
    """
    print(f"\n[Tool] Checking Okta System Log for: {query}")
    return run_okta_log_lookup(query)


@tool
def aws_cloudtrail_lookup(indicator: str) -> str:
    """
    Queries AWS CloudTrail events via configured gateway or falls back to mock IAM/CloudTrail events.
    """
    print(f"\n[Tool] Checking AWS CloudTrail for: {indicator}")
    return run_aws_cloudtrail_lookup(indicator)


@tool
def wazuh_agent_lookup(agent_query: str) -> str:
    """
    Queries Wazuh Manager REST API for endpoint status & EDR telemetry when configured;
    otherwise falls back to mock Wazuh endpoint alerts.
    """
    print(f"\n[Tool] Checking Wazuh EDR for: {agent_query}")
    return run_wazuh_agent_lookup(agent_query)


@tool
def firewall_block_ip(ip: str) -> str:
    """
    Simulates a firewall action to block a specific IP address.
    """
    print(f"\n[Tool] Blocking IP on Firewall: {ip}")
    return f"Successfully executed block rule for IP {ip}."


mock_tools_list = [
    search_sim_logs,
    sentinel_kql_search,
    splunk_search,
    elastic_security_search,
    entra_signin_lookup,
    okta_log_lookup,
    aws_cloudtrail_lookup,
    wazuh_agent_lookup,
    virustotal_lookup,
    abuseipdb_lookup,
    notify_slack_soc,
    create_incident_ticket,
    firewall_block_ip,
]
