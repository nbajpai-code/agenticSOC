"""
GCP Cloud Audit Logs & CrowdStrike Falcon EDR connectors for agenticSOC (v1.2.0).

Zero extra dependencies (Python stdlib urllib). Automatically falls back to
deterministic mock telemetry when live credentials are not configured.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Optional
import urllib.error
import urllib.request

_SAFE_INDICATOR_RE = re.compile(r"[^A-Za-z0-9._:@/-]")


def sanitize_indicator(value: str) -> str:
    return _SAFE_INDICATOR_RE.sub("", value.strip())[:128]


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    payload: Optional[Dict[str, Any]] = None,
    timeout: int = 10,
) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Accept": "application/json", "User-Agent": "agenticSOC/1.2"}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_gcp_audit_lookup(indicator: str, *, project_id: Optional[str] = None, access_token: Optional[str] = None) -> Dict[str, Any]:
    """Query GCP Cloud Audit Logs for an IP, principal, or resource indicator."""
    clean = sanitize_indicator(indicator)
    proj = project_id or os.getenv("GCP_PROJECT_ID")
    token = access_token or os.getenv("GCP_ACCESS_TOKEN")

    if not proj or not token:
        return {
            "provider": "gcp_cloud_audit",
            "mode": "mock",
            "indicator": clean,
            "events": [
                {
                    "timestamp": "2026-12-24T19:12:04Z",
                    "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
                    "principalEmail": f"{clean}@prod-gcp.iam.gserviceaccount.com" if "@" not in clean else clean,
                    "callerIp": "192.168.1.50",
                    "severity": "WARNING",
                }
            ],
        }

    url = "https://logging.googleapis.com/v2/entries:list"
    body = {
        "resourceNames": [f"projects/{sanitize_indicator(proj)}"],
        "filter": f'logName:"cloudaudit.googleapis.com" AND "{clean}"',
        "pageSize": 10,
    }
    try:
        raw = _http_json(url, method="POST", headers={"Authorization": f"Bearer {token}"}, payload=body)
        return {
            "provider": "gcp_cloud_audit",
            "mode": "live",
            "indicator": clean,
            "events": raw.get("entries", []),
        }
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as exc:
        return {
            "provider": "gcp_cloud_audit",
            "mode": "error",
            "indicator": clean,
            "error": str(exc),
            "events": [],
        }


def run_crowdstrike_host_lookup(
    hostname: str, *, base_url: Optional[str] = None, bearer_token: Optional[str] = None
) -> Dict[str, Any]:
    """Query CrowdStrike Falcon host inventory & containment status."""
    clean = sanitize_indicator(hostname)
    api_base = (base_url or os.getenv("CROWDSTRIKE_BASE_URL") or "").rstrip("/")
    token = bearer_token or os.getenv("CROWDSTRIKE_BEARER_TOKEN")

    if not api_base or not token:
        return {
            "provider": "crowdstrike_falcon",
            "mode": "mock",
            "hostname": clean,
            "device_id": f"aid-mock-{clean}",
            "status": "normal",
            "platform": "Linux",
            "sensor_version": "7.18.17004",
            "recent_detections": [
                {"tactic": "Execution", "technique_id": "T1059", "severity": "high"}
            ],
        }

    url = f"{api_base}/devices/queries/devices/v1?filter=hostname:'{clean}'"
    try:
        raw = _http_json(url, headers={"Authorization": f"Bearer {token}"})
        resources = raw.get("resources", [])
        return {
            "provider": "crowdstrike_falcon",
            "mode": "live",
            "hostname": clean,
            "device_id": resources[0] if resources else None,
            "resources": resources,
        }
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as exc:
        return {
            "provider": "crowdstrike_falcon",
            "mode": "error",
            "hostname": clean,
            "error": str(exc),
        }


def run_crowdstrike_contain_host(
    hostname: str, *, base_url: Optional[str] = None, bearer_token: Optional[str] = None
) -> Dict[str, Any]:
    """Network-contain a host via CrowdStrike Falcon (must be gated by PolicyEngine)."""
    clean = sanitize_indicator(hostname)
    api_base = (base_url or os.getenv("CROWDSTRIKE_BASE_URL") or "").rstrip("/")
    token = bearer_token or os.getenv("CROWDSTRIKE_BEARER_TOKEN")

    if not api_base or not token:
        return {
            "provider": "crowdstrike_falcon",
            "mode": "mock",
            "action": "contain",
            "hostname": clean,
            "status": "containment_pending",
            "rollback": f"lift_containment({clean})",
        }

    lookup = run_crowdstrike_host_lookup(clean, base_url=api_base, bearer_token=token)
    device_id = lookup.get("device_id")
    if not device_id:
        return {
            "provider": "crowdstrike_falcon",
            "mode": "error",
            "action": "contain",
            "hostname": clean,
            "error": "No matching Falcon device_id found.",
        }

    url = f"{api_base}/devices/entities/devices-actions/v2?action_name=contain"
    try:
        raw = _http_json(
            url,
            method="POST",
            headers={"Authorization": f"Bearer {token}"},
            payload={"ids": [device_id]},
        )
        return {
            "provider": "crowdstrike_falcon",
            "mode": "live",
            "action": "contain",
            "hostname": clean,
            "device_id": device_id,
            "response": raw,
        }
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as exc:
        return {
            "provider": "crowdstrike_falcon",
            "mode": "error",
            "action": "contain",
            "hostname": clean,
            "error": str(exc),
        }
