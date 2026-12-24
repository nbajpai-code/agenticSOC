from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

_SAFE_TERM_RE = re.compile(r"[^a-zA-Z0-9._:/\-\s]")


def sanitize_kql_term(term: str) -> str:
    """Strip KQL metacharacters and quotes to prevent query injection."""
    cleaned = _SAFE_TERM_RE.sub("", term).strip()
    return cleaned[:128]


def build_sentinel_kql(query: str, limit: int = 10) -> str:
    """Build a safe KQL query across SecurityEvent and SigninLogs for an indicator."""
    safe = sanitize_kql_term(query)
    if not safe:
        return f"SecurityEvent | sort by TimeGenerated desc | take {limit}"
    return (
        f'union isfuzzy=true SecurityEvent, SigninLogs, CommonSecurityLog '
        f'| where * contains "{safe}" '
        f'| sort by TimeGenerated desc '
        f'| take {limit}'
    )


def query_sentinel_kql(
    kql_query: str,
    workspace_id: str,
    bearer_token: str,
    timespan: str = "PT24H",
    timeout: int = 15,
) -> str:
    """Execute a KQL query against the Azure Monitor / Microsoft Sentinel REST API."""
    ws = urllib.parse.quote(workspace_id.strip(), safe="")
    url = f"https://api.loganalytics.io/v1/workspaces/{ws}/query"
    body = json.dumps({"query": kql_query, "timespan": timespan}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {bearer_token.strip()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return f"Microsoft Sentinel API error (HTTP {exc.code})."
    except urllib.error.URLError as exc:
        return f"Microsoft Sentinel network error: {exc.reason}"

    tables = payload.get("tables") or []
    if not tables:
        return "[Microsoft Sentinel Live] Query returned no tables."

    primary = tables[0]
    columns = [c.get("name", f"col_{i}") for i, c in enumerate(primary.get("columns") or [])]
    rows = primary.get("rows") or []
    if not rows:
        return f"[Microsoft Sentinel Live] 0 matching events in window {timespan}."

    preview_lines = []
    for row in rows[:5]:
        pairs = ", ".join(f"{col}={val}" for col, val in zip(columns, row))
        preview_lines.append(f"- {pairs}")
    return (
        f"[Microsoft Sentinel Live] Returned {len(rows)} event(s) in {timespan}:\n"
        + "\n".join(preview_lines)
    )


def run_sentinel_search(query: str) -> str:
    """Query live Microsoft Sentinel when configured; otherwise fall back to mock logs."""
    workspace_id = os.getenv("AZURE_SENTINEL_WORKSPACE_ID", "").strip()
    bearer_token = os.getenv("AZURE_SENTINEL_BEARER_TOKEN", "").strip()
    timespan = os.getenv("AZURE_SENTINEL_TIMESPAN", "PT24H").strip() or "PT24H"

    if workspace_id and bearer_token:
        kql = build_sentinel_kql(query)
        return query_sentinel_kql(kql, workspace_id, bearer_token, timespan=timespan)

    lowered = query.lower()
    if "admin" in lowered or "failed" in lowered:
        return (
            "[Microsoft Sentinel Mock] Found 15 failed SigninLogs/SecurityEvent attempts "
            "for user 'admin' from IP 192.168.1.50 in the last 1 hour."
        )
    if "192.168.1.50" in query:
        return (
            "[Microsoft Sentinel Mock] CommonSecurityLog flagged 192.168.1.50 "
            "for port scanning and brute-force activity."
        )
    return f"[Microsoft Sentinel Mock] No significant events found for query '{query}'."
