"""
Native Vendor SIEM/EDR Webhook Adapters for agenticSOC v2.1.0.

Translates real-world webhook payloads from Splunk, Microsoft Sentinel,
Elastic Security, CrowdStrike Falcon, and Wazuh into normalized OCSF-ready
alert dicts before correlation and OWASP ASI01 inspection.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

SUPPORTED_VENDORS = ("splunk", "sentinel", "elastic", "crowdstrike", "wazuh", "auto")


def _severity_id_from_name(name: Any, default: int = 3) -> int:
    text = str(name or "").strip().lower()
    if text in ("critical", "5", "fatal", "very high"):
        return 5
    if text in ("high", "4", "error"):
        return 4
    if text in ("medium", "3", "warning", "warn"):
        return 3
    if text in ("low", "2"):
        return 2
    if text in ("informational", "info", "1"):
        return 1
    return default


def adapt_splunk(payload: Dict[str, Any]) -> Dict[str, Any]:
    result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    title = str(payload.get("search_name") or result.get("signature") or "Splunk Alert")
    message = str(result.get("_raw") or payload.get("message") or title)
    src_ip = result.get("src_ip") or result.get("src") or payload.get("src_ip")
    dst_ip = result.get("dest_ip") or result.get("dest")
    host = result.get("host") or result.get("dvc")
    user = result.get("user") or result.get("src_user")
    return {
        "class_uid": 2004,
        "severity_id": _severity_id_from_name(result.get("severity") or payload.get("severity"), 4),
        "finding_info": {"title": title, "uid": str(payload.get("sid") or "")},
        "message": message,
        "src_endpoint": {"ip": str(src_ip)} if src_ip else {},
        "dst_endpoint": {"ip": str(dst_ip)} if dst_ip else {},
        "device": {"hostname": str(host)} if host else {},
        "actor": {"user": {"name": str(user)}} if user else {},
        "metadata": {"product": {"name": "Splunk SIEM"}, "adapter": "splunk"},
    }


def adapt_sentinel(payload: Dict[str, Any]) -> Dict[str, Any]:
    obj = payload.get("object") if isinstance(payload.get("object"), dict) else payload
    props = obj.get("properties") if isinstance(obj.get("properties"), dict) else obj
    title = str(props.get("title") or props.get("alertDisplayName") or "Microsoft Sentinel Incident")
    desc = str(props.get("description") or title)
    src_ip, host, user = None, None, None
    for ent in props.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        kind = str(ent.get("kind") or ent.get("type") or "").lower()
        ep = ent.get("properties") if isinstance(ent.get("properties"), dict) else ent
        if "ip" in kind and not src_ip:
            src_ip = ep.get("address") or ep.get("ip")
        elif "host" in kind and not host:
            host = ep.get("hostName") or ep.get("hostname")
        elif "account" in kind and not user:
            user = ep.get("accountName") or ep.get("name")
    return {
        "class_uid": 2004,
        "severity_id": _severity_id_from_name(props.get("severity"), 4),
        "finding_info": {"title": title, "uid": str(obj.get("name") or "")},
        "message": desc,
        "src_endpoint": {"ip": str(src_ip)} if src_ip else {},
        "device": {"hostname": str(host)} if host else {},
        "actor": {"user": {"name": str(user)}} if user else {},
        "metadata": {"product": {"name": "Microsoft Sentinel"}, "adapter": "sentinel"},
    }


def adapt_elastic(payload: Dict[str, Any]) -> Dict[str, Any]:
    rule = payload.get("rule") if isinstance(payload.get("rule"), dict) else {}
    ctx = payload.get("context") if isinstance(payload.get("context"), dict) else {}
    alert = payload.get("alert") if isinstance(payload.get("alert"), dict) else {}
    title = str(rule.get("name") or payload.get("title") or "Elastic Security Alert")
    message = str(ctx.get("message") or payload.get("message") or title)
    sev = ctx.get("severity") or payload.get("kibana.alert.severity") or rule.get("severity")
    return {
        "class_uid": 2004,
        "severity_id": _severity_id_from_name(sev, 3),
        "finding_info": {"title": title, "uid": str(alert.get("id") or "")},
        "message": message,
        "src_endpoint": {"ip": str(ctx["source_ip"])} if ctx.get("source_ip") else {},
        "device": {"hostname": str(ctx["host"])} if ctx.get("host") else {},
        "actor": {"user": {"name": str(ctx["user"])}} if ctx.get("user") else {},
        "metadata": {"product": {"name": "Elastic Security"}, "adapter": "elastic"},
    }


def adapt_crowdstrike(payload: Dict[str, Any]) -> Dict[str, Any]:
    ev = payload.get("event") if isinstance(payload.get("event"), dict) else payload
    title = str(ev.get("DetectName") or ev.get("Name") or "CrowdStrike Falcon Detection")
    message = str(ev.get("DetectDescription") or ev.get("CommandLine") or title)
    return {
        "class_uid": 2004,
        "severity_id": _severity_id_from_name(ev.get("SeverityName") or ev.get("Severity"), 4),
        "finding_info": {"title": title, "uid": str(ev.get("DetectId") or "")},
        "message": message,
        "src_endpoint": {"ip": str(ev["LocalIP"])} if ev.get("LocalIP") else {},
        "device": {"hostname": str(ev["Hostname"])} if ev.get("Hostname") else {},
        "actor": {"user": {"name": str(ev["UserName"])}} if ev.get("UserName") else {},
        "metadata": {"product": {"name": "CrowdStrike Falcon"}, "adapter": "crowdstrike"},
    }


def adapt_wazuh(payload: Dict[str, Any]) -> Dict[str, Any]:
    rule = payload.get("rule") if isinstance(payload.get("rule"), dict) else {}
    agent = payload.get("agent") if isinstance(payload.get("agent"), dict) else {}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    level = int(rule.get("level") or 6)
    sev_id = 5 if level >= 12 else (4 if level >= 8 else (3 if level >= 5 else 2))
    title = str(rule.get("description") or "Wazuh Alert")
    message = str(payload.get("full_log") or title)
    return {
        "class_uid": 2004,
        "severity_id": sev_id,
        "finding_info": {"title": title, "uid": str(rule.get("id") or "")},
        "message": message,
        "src_endpoint": {"ip": str(data["srcip"])} if data.get("srcip") else {},
        "device": {"hostname": str(agent["name"])} if agent.get("name") else {},
        "actor": {"user": {"name": str(data["dstuser"])}} if data.get("dstuser") else {},
        "metadata": {"product": {"name": "Wazuh EDR"}, "adapter": "wazuh"},
    }


def detect_vendor(payload: Dict[str, Any]) -> str:
    if "search_name" in payload or ("result" in payload and "sid" in payload):
        return "splunk"
    if "object" in payload and isinstance(payload.get("object"), dict) and "properties" in payload["object"]:
        return "sentinel"
    if "rule" in payload and "agent" in payload:
        return "wazuh"
    if "event" in payload and isinstance(payload.get("event"), dict) and (
        "DetectName" in payload["event"] or "DetectDescription" in payload["event"]
    ):
        return "crowdstrike"
    if "rule" in payload and ("context" in payload or "alert" in payload):
        return "elastic"
    return "ocsf"


def adapt_vendor_webhook(vendor: str, payload: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """Normalize a vendor-native webhook payload into an OCSF-ready dict.

    Returns (resolved_vendor, normalized_payload).
    """
    v = vendor.strip().lower()
    if v not in SUPPORTED_VENDORS:
        raise ValueError(f"Unsupported webhook vendor '{vendor}'. Supported: {', '.join(SUPPORTED_VENDORS)}")
    resolved = detect_vendor(payload) if v == "auto" else v
    adapters = {
        "splunk": adapt_splunk,
        "sentinel": adapt_sentinel,
        "elastic": adapt_elastic,
        "crowdstrike": adapt_crowdstrike,
        "wazuh": adapt_wazuh,
    }
    fn = adapters.get(resolved)
    return resolved, (fn(payload) if fn else dict(payload))
