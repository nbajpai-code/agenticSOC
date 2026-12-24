from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request


def send_slack_alert(
    title: str,
    summary: str,
    severity: str,
    webhook_url: str,
    timeout: int = 15,
) -> str:
    """Post a formatted SOC alert card to a Slack Incoming Webhook."""
    payload = {
        "text": f"[{severity.upper()}] {title}",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"SOC Alert ({severity.upper()}): {title[:120]}"},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": summary[:2800]},
            },
        ],
    }
    req = urllib.request.Request(
        webhook_url.strip(),
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "agenticSOC/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            return f"[Slack Live] Alert posted successfully (HTTP {status}): {title}"
    except urllib.error.HTTPError as exc:
        return f"Slack webhook error (HTTP {exc.code})."
    except urllib.error.URLError as exc:
        return f"Slack network error: {exc.reason}"


def create_jira_ticket(
    summary: str,
    description: str,
    severity: str,
    base_url: str,
    email: str,
    api_token: str,
    project_key: str,
    timeout: int = 15,
) -> str:
    """Create a Jira Security Incident issue via Jira Cloud REST API v3."""
    url = base_url.rstrip("/") + "/rest/api/3/issue"
    auth = base64.b64encode(f"{email.strip()}:{api_token.strip()}".encode("utf-8")).decode("ascii")
    payload = {
        "fields": {
            "project": {"key": project_key.strip()},
            "summary": f"[{severity.upper()}] {summary[:200]}",
            "issuetype": {"name": "Task"},
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [{"type": "text", "text": description[:4000]}],
                    }
                ],
            },
        }
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            key = data.get("key", "UNKNOWN")
            return f"[Jira Live] Created incident ticket {key} in project {project_key}."
    except urllib.error.HTTPError as exc:
        return f"Jira API error (HTTP {exc.code})."
    except urllib.error.URLError as exc:
        return f"Jira network error: {exc.reason}"


def create_servicenow_incident(
    short_description: str,
    description: str,
    severity: str,
    instance_url: str,
    username: str,
    password: str,
    timeout: int = 15,
) -> str:
    """Create a ServiceNow incident record via the Table API (/api/now/table/incident)."""
    url = instance_url.rstrip("/") + "/api/now/table/incident"
    auth = base64.b64encode(f"{username.strip()}:{password.strip()}".encode("utf-8")).decode("ascii")
    urgency_map = {"critical": "1", "high": "1", "medium": "2", "low": "3"}
    payload = {
        "short_description": f"[{severity.upper()}] {short_description[:160]}",
        "description": description[:4000],
        "urgency": urgency_map.get(severity.lower(), "2"),
        "impact": urgency_map.get(severity.lower(), "2"),
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            number = (data.get("result") or {}).get("number", "INC-UNKNOWN")
            return f"[ServiceNow Live] Created incident {number}."
    except urllib.error.HTTPError as exc:
        return f"ServiceNow API error (HTTP {exc.code})."
    except urllib.error.URLError as exc:
        return f"ServiceNow network error: {exc.reason}"


def run_slack_notification(title: str, summary: str, severity: str = "high") -> str:
    webhook_url = os.getenv("SLACK_WEBHOOK_URL", "").strip()
    if webhook_url:
        return send_slack_alert(title, summary, severity, webhook_url)
    return f"[Slack Mock] Posted {severity.upper()} SOC alert to #soc-triage: {title}"


def run_ticket_creation(
    summary: str, description: str, severity: str = "high", system: str = "jira"
) -> str:
    target = system.lower().strip()
    if target == "servicenow":
        inst = os.getenv("SERVICENOW_INSTANCE", "").strip()
        user = os.getenv("SERVICENOW_USER", "").strip()
        pwd = os.getenv("SERVICENOW_PASSWORD", "").strip()
        if inst and user and pwd:
            return create_servicenow_incident(summary, description, severity, inst, user, pwd)
        return f"[ServiceNow Mock] Created {severity.upper()} incident INC0091421: {summary}"

    base = os.getenv("JIRA_BASE_URL", "").strip()
    email = os.getenv("JIRA_EMAIL", "").strip()
    token = os.getenv("JIRA_API_TOKEN", "").strip()
    project = os.getenv("JIRA_PROJECT_KEY", "SOC").strip() or "SOC"
    if base and email and token:
        return create_jira_ticket(summary, description, severity, base, email, token, project)
    return f"[Jira Mock] Created {severity.upper()} incident {project}-1042: {summary}"
