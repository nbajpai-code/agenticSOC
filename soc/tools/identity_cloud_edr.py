from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

_SAFE_FILTER_RE = re.compile(r"[^a-zA-Z0-9._@:\-\s]")


def _sanitize(value: str) -> str:
    return _SAFE_FILTER_RE.sub("", value).strip()[:128]


def query_entra_signins(user_principal: str, bearer_token: str, timeout: int = 15) -> str:
    """Query Microsoft Entra ID Sign-In logs via Microsoft Graph API."""
    safe = _sanitize(user_principal)
    flt = urllib.parse.quote(f"startswith(userPrincipalName,'{safe}')", safe="")
    url = f"https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=5&$filter={flt}"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {bearer_token.strip()}",
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return f"Entra ID Graph API error (HTTP {exc.code})."
    except urllib.error.URLError as exc:
        return f"Entra ID network error: {exc.reason}"

    events = payload.get("value") or []
    if not events:
        return f"[Entra ID Live] 0 sign-in events found for '{safe}'."
    lines = [
        f"- user={e.get('userPrincipalName')} ip={e.get('ipAddress')} risk={e.get('riskLevelDuringSignIn', 'none')} app={e.get('appDisplayName')}"
        for e in events[:5]
    ]
    return f"[Entra ID Live] Returned {len(events)} sign-in event(s):\n" + "\n".join(lines)


def query_okta_system_log(query: str, domain: str, api_token: str, timeout: int = 15) -> str:
    """Query Okta System Log API (/api/v1/logs)."""
    safe = _sanitize(query)
    base = domain.strip().rstrip("/")
    if not base.startswith("http"):
        base = f"https://{base}"
    params = urllib.parse.urlencode({"q": safe, "limit": 5})
    url = f"{base}/api/v1/logs?{params}"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"SSWS {api_token.strip()}",
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            events = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return f"Okta API error (HTTP {exc.code})."
    except urllib.error.URLError as exc:
        return f"Okta network error: {exc.reason}"

    if not events:
        return f"[Okta Live] 0 System Log events found for '{safe}'."
    lines = [
        f"- event={e.get('eventType')} actor={(e.get('actor') or {}).get('alternateId')} outcome={(e.get('outcome') or {}).get('result')}"
        for e in events[:5]
    ]
    return f"[Okta Live] Returned {len(events)} System Log event(s):\n" + "\n".join(lines)


def query_wazuh_agent(agent_query: str, manager_url: str, bearer_token: str, timeout: int = 15) -> str:
    """Query Wazuh Manager REST API (/agents) for endpoint status and telemetry."""
    safe = _sanitize(agent_query)
    params = urllib.parse.urlencode({"search": safe, "limit": 5})
    url = f"{manager_url.rstrip('/')}/agents?{params}"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {bearer_token.strip()}",
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return f"Wazuh Manager API error (HTTP {exc.code})."
    except urllib.error.URLError as exc:
        return f"Wazuh network error: {exc.reason}"

    items = ((payload.get("data") or {}).get("affected_items")) or []
    if not items:
        return f"[Wazuh Live] 0 agents matching '{safe}'."
    lines = [
        f"- id={a.get('id')} name={a.get('name')} ip={a.get('ip')} status={a.get('status')} os={(a.get('os') or {}).get('name', 'unknown')}"
        for a in items[:5]
    ]
    return f"[Wazuh Live] Found {len(items)} endpoint agent(s):\n" + "\n".join(lines)


def run_entra_signin_lookup(user_principal: str) -> str:
    token = os.getenv("AZURE_GRAPH_BEARER_TOKEN", "").strip()
    if token:
        return query_entra_signins(user_principal, token)
    if "admin" in user_principal.lower():
        return (
            "[Entra ID Mock] user=admin@corp.local | 5 failed MFA challenges + 1 impossible-travel "
            "sign-in from 192.168.1.50 | RiskLevel=high."
        )
    return f"[Entra ID Mock] No risky sign-ins detected for '{user_principal}'."


def run_okta_log_lookup(query: str) -> str:
    domain = os.getenv("OKTA_DOMAIN", "").strip()
    token = os.getenv("OKTA_API_TOKEN", "").strip()
    if domain and token:
        return query_okta_system_log(query, domain, token)
    if "admin" in query.lower() or "192.168.1.50" in query:
        return (
            "[Okta Mock] user.authentication.auth_via_mfa FAILURE (6x) followed by "
            "user.session.start SUCCESS from 192.168.1.50 (unmanaged device)."
        )
    return f"[Okta Mock] No anomalous Okta System Log events for '{query}'."


def run_aws_cloudtrail_lookup(indicator: str) -> str:
    """Query AWS CloudTrail via optional custom gateway URL or offline mock fallback."""
    gateway = os.getenv("AWS_CLOUDTRAIL_GATEWAY_URL", "").strip()
    api_key = os.getenv("AWS_CLOUDTRAIL_API_KEY", "").strip()
    if gateway and api_key:
        safe = _sanitize(indicator)
        url = f"{gateway.rstrip('/')}/lookup?{urllib.parse.urlencode({'q': safe})}"
        req = urllib.request.Request(
            url,
            headers={"x-api-key": api_key, "Accept": "application/json", "User-Agent": "agenticSOC/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return f"[AWS CloudTrail Live] {json.dumps(data)[:600]}"
        except (urllib.error.HTTPError, urllib.error.URLError) as exc:
            return f"AWS CloudTrail gateway error: {exc}"

    lowered = indicator.lower()
    if "admin" in lowered or "192.168.1.50" in indicator or "iam" in lowered:
        return (
            "[AWS CloudTrail Mock] ConsoleLogin + CreateAccessKey + AttachUserPolicy "
            "(AdministratorAccess) by IAM user 'admin' from sourceIPAddress=192.168.1.50."
        )
    return f"[AWS CloudTrail Mock] No high-risk CloudTrail API events found for '{indicator}'."


def run_wazuh_agent_lookup(agent_query: str) -> str:
    url = os.getenv("WAZUH_MANAGER_URL", "").strip()
    token = os.getenv("WAZUH_BEARER_TOKEN", "").strip()
    if url and token:
        return query_wazuh_agent(agent_query, url, token)
    if "web-03" in agent_query.lower() or "192.168.1.50" in agent_query:
        return (
            "[Wazuh Mock] Agent id=003 name=web-03 ip=10.0.4.15 status=active | "
            "FIM alert: /etc/cron.d/backdoor modified; FIM + Syscheck high severity."
        )
    return f"[Wazuh Mock] Agent '{agent_query}' status=active, 0 critical EDR alerts."
