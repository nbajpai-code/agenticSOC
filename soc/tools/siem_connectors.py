from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

_SAFE_QUERY_RE = re.compile(r"[^a-zA-Z0-9._:/\-\s]")


def sanitize_siem_term(term: str) -> str:
    """Strip SPL/Lucene metacharacters to prevent SIEM query injection."""
    return _SAFE_QUERY_RE.sub("", term).strip()[:128]


def query_splunk_rest(
    query: str,
    base_url: str,
    bearer_token: str,
    earliest_time: str = "-24h",
    timeout: int = 15,
) -> str:
    """Run a one-shot SPL export search against Splunk REST API (/services/search/jobs/export)."""
    safe = sanitize_siem_term(query)
    spl = f'search "{safe}" | head 5' if safe else "search index=* | head 5"
    url = base_url.rstrip("/") + "/services/search/jobs/export"
    form = urllib.parse.urlencode(
        {"search": spl, "earliest_time": earliest_time, "output_mode": "json"}
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=form,
        method="POST",
        headers={
            "Authorization": f"Bearer {bearer_token.strip()}",
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8").strip()
    except urllib.error.HTTPError as exc:
        return f"Splunk API error (HTTP {exc.code})."
    except urllib.error.URLError as exc:
        return f"Splunk network error: {exc.reason}"

    events = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        result = obj.get("result")
        if isinstance(result, dict):
            events.append(result)

    if not events:
        return f"[Splunk Live] 0 matching events in window {earliest_time}."

    lines = [
        "- " + ", ".join(f"{k}={v}" for k, v in list(ev.items())[:5])
        for ev in events[:5]
    ]
    return f"[Splunk Live] Returned {len(events)} event(s) ({earliest_time}):\n" + "\n".join(lines)


def query_elastic_security(
    query: str,
    base_url: str,
    api_key: str,
    index: str = "logs-*",
    timeout: int = 15,
) -> str:
    """Query Elastic Security / Elasticsearch via _search REST API."""
    safe = sanitize_siem_term(query)
    idx = urllib.parse.quote(index.strip() or "logs-*", safe="*-_.")
    url = f"{base_url.rstrip('/')}/{idx}/_search"
    body = json.dumps(
        {
            "size": 5,
            "query": {"query_string": {"query": safe or "*"}},
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"ApiKey {api_key.strip()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return f"Elastic Security API error (HTTP {exc.code})."
    except urllib.error.URLError as exc:
        return f"Elastic Security network error: {exc.reason}"

    hits = (payload.get("hits") or {}).get("hits") or []
    if not hits:
        return f"[Elastic Security Live] 0 matching hits in index '{index}'."

    lines = []
    for hit in hits[:5]:
        src = hit.get("_source") or {}
        pairs = ", ".join(f"{k}={v}" for k, v in list(src.items())[:5])
        lines.append(f"- {pairs}")
    return f"[Elastic Security Live] Returned {len(hits)} hit(s) in '{index}':\n" + "\n".join(lines)


def run_splunk_search(query: str) -> str:
    """Query live Splunk when SPLUNK_BASE_URL & SPLUNK_TOKEN are set; else mock."""
    base_url = os.getenv("SPLUNK_BASE_URL", "").strip()
    token = os.getenv("SPLUNK_TOKEN", "").strip()
    if base_url and token:
        return query_splunk_rest(query, base_url, token)

    lowered = query.lower()
    if "admin" in lowered or "failed" in lowered or "192.168.1.50" in query:
        return (
            "[Splunk Mock] index=security sourcetype=linux_secure: 15 failed SSH logins "
            "for user=admin from src_ip=192.168.1.50 followed by accepted login."
        )
    return f"[Splunk Mock] No significant events found for query '{query}'."


def run_elastic_search(query: str) -> str:
    """Query live Elastic Security when ELASTIC_URL & ELASTIC_API_KEY are set; else mock."""
    base_url = os.getenv("ELASTIC_URL", "").strip()
    api_key = os.getenv("ELASTIC_API_KEY", "").strip()
    index = os.getenv("ELASTIC_INDEX", "logs-*").strip() or "logs-*"
    if base_url and api_key:
        return query_elastic_security(query, base_url, api_key, index=index)

    lowered = query.lower()
    if "admin" in lowered or "failed" in lowered or "192.168.1.50" in query:
        return (
            "[Elastic Security Mock] logs-auth: event.outcome=failure (15x) then success "
            "for user.name=admin source.ip=192.168.1.50."
        )
    return f"[Elastic Security Mock] No significant hits found for query '{query}'."
