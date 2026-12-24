from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import re
from typing import Any, Dict, List, Literal, Optional, Union
import uuid

SeverityLevel = Literal["low", "medium", "high", "critical"]

SEVERITY_ORDER: Dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

OCSF_SEVERITY_ID_MAP: Dict[int, SeverityLevel] = {
    0: "low",
    1: "low",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
    6: "critical",
}

OCSF_CLASS_NAMES: Dict[int, str] = {
    2004: "Detection Finding",
    3002: "Authentication",
    4001: "Network Activity",
    0: "Generic Security Event",
}

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{32}\b")
_USER_RE = re.compile(
    r"(?:user(?:name)?[=:\s]+['\"]?|for\s+['\"]|targeting\s+)([a-zA-Z0-9._@-]{2,48})",
    re.IGNORECASE,
)
_HOST_RE = re.compile(
    r"(?:host(?:name)?[=:\s]+|from\s+host\s+|endpoint\s+)([a-zA-Z0-9._-]{2,64})",
    re.IGNORECASE,
)


@dataclass
class OCSFEntities:
    src_ips: List[str] = field(default_factory=list)
    dst_ips: List[str] = field(default_factory=list)
    users: List[str] = field(default_factory=list)
    hosts: List[str] = field(default_factory=list)
    file_hashes: List[str] = field(default_factory=list)

    def entity_keys(self) -> List[str]:
        """Return canonical deduplicated entity keys for cross-alert correlation."""
        keys: List[str] = []
        for ip in self.src_ips + self.dst_ips:
            keys.append(f"ip:{ip.lower()}")
        for user in self.users:
            keys.append(f"user:{user.lower()}")
        for host in self.hosts:
            keys.append(f"host:{host.lower()}")
        for h in self.file_hashes:
            keys.append(f"hash:{h.lower()}")
        # Preserve insertion order while deduplicating
        return list(dict.fromkeys(keys))


@dataclass
class OCSFAlert:
    """Normalized OCSF v1.x security alert representation."""

    title: str
    message: str
    alert_id: str = field(default_factory=lambda: f"ALT-{uuid.uuid4().hex[:10].upper()}")
    class_uid: int = 2004
    class_name: str = "Detection Finding"
    severity: SeverityLevel = "medium"
    source_siem: str = "generic"
    observed_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    entities: OCSFEntities = field(default_factory=OCSFEntities)
    raw_payload: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


def _normalize_severity(raw_sev: Any, severity_id: Optional[int] = None) -> SeverityLevel:
    if isinstance(severity_id, int) and severity_id in OCSF_SEVERITY_ID_MAP:
        return OCSF_SEVERITY_ID_MAP[severity_id]
    if isinstance(raw_sev, str):
        lowered = raw_sev.strip().lower()
        if lowered in ("critical", "fatal", "sev1", "p1"):
            return "critical"
        if lowered in ("high", "sev2", "p2"):
            return "high"
        if lowered in ("medium", "moderate", "warn", "warning", "sev3", "p3"):
            return "medium"
        if lowered in ("low", "info", "informational", "sev4", "p4"):
            return "low"
    return "medium"


def _dedupe(items: List[str]) -> List[str]:
    return list(dict.fromkeys(x.strip() for x in items if x and x.strip()))


def extract_entities_from_text(text: str) -> OCSFEntities:
    """Extract IPs, file hashes, usernames, and hostnames from unstructured alert text."""
    ips = _dedupe(_IPV4_RE.findall(text))
    hashes = _dedupe(_HASH_RE.findall(text))
    users = _dedupe([m.group(1) for m in _USER_RE.finditer(text)])
    hosts = _dedupe([m.group(1) for m in _HOST_RE.finditer(text)])
    return OCSFEntities(
        src_ips=ips,
        dst_ips=[],
        users=users,
        hosts=hosts,
        file_hashes=hashes,
    )


def normalize_alert(payload: Union[str, Dict[str, Any]]) -> OCSFAlert:
    """Normalize an OCSF JSON dict, vendor SIEM webhook dict, or raw text into OCSFAlert."""
    if isinstance(payload, str):
        text = payload.strip()
        entities = extract_entities_from_text(text)
        return OCSFAlert(
            class_uid=2004,
            class_name=OCSF_CLASS_NAMES[2004],
            title=text[:96] or "Security Alert",
            message=text,
            severity=_infer_severity_from_text(text),
            source_siem="cli",
            entities=entities,
            raw_payload={"raw": text},
        )

    class_uid = int(payload.get("class_uid") or 2004)
    class_name = str(
        payload.get("class_name")
        or OCSF_CLASS_NAMES.get(class_uid, "Generic Security Event")
    )

    finding_info = payload.get("finding_info") or {}
    message = str(
        payload.get("message")
        or payload.get("raw")
        or payload.get("description")
        or finding_info.get("desc")
        or finding_info.get("title")
        or json_fallback_text(payload)
    )
    title = str(
        finding_info.get("title")
        or payload.get("title")
        or payload.get("alert_name")
        or message[:96]
    )

    sev_id = payload.get("severity_id")
    severity = _normalize_severity(
        payload.get("severity"),
        int(sev_id) if isinstance(sev_id, int) else None,
    )
    if "severity" not in payload and "severity_id" not in payload:
        severity = _infer_severity_from_text(f"{title} {message}")

    metadata = payload.get("metadata") or {}
    product = metadata.get("product") or {}
    source_siem = str(
        payload.get("source_siem")
        or payload.get("source")
        or product.get("name")
        or "generic"
    )

    # Structured OCSF entity extraction
    src_ips: List[str] = []
    dst_ips: List[str] = []
    users: List[str] = []
    hosts: List[str] = []
    hashes: List[str] = []

    src_ep = payload.get("src_endpoint") or {}
    dst_ep = payload.get("dst_endpoint") or {}
    if src_ep.get("ip"):
        src_ips.append(str(src_ep["ip"]))
    if src_ep.get("hostname"):
        hosts.append(str(src_ep["hostname"]))
    if dst_ep.get("ip"):
        dst_ips.append(str(dst_ep["ip"]))
    if dst_ep.get("hostname"):
        hosts.append(str(dst_ep["hostname"]))

    actor = payload.get("actor") or {}
    actor_user = actor.get("user") or {}
    if actor_user.get("name"):
        users.append(str(actor_user["name"]))
    top_user = payload.get("user")
    if isinstance(top_user, dict) and top_user.get("name"):
        users.append(str(top_user["name"]))
    elif isinstance(top_user, str):
        users.append(top_user)

    device = payload.get("device") or {}
    if device.get("hostname"):
        hosts.append(str(device["hostname"]))
    if device.get("ip"):
        src_ips.append(str(device["ip"]))

    for key in ("src_ip", "source_ip", "ip"):
        if payload.get(key):
            src_ips.append(str(payload[key]))
    if payload.get("dst_ip"):
        dst_ips.append(str(payload["dst_ip"]))
    if payload.get("host") or payload.get("hostname"):
        hosts.append(str(payload.get("host") or payload.get("hostname")))

    file_obj = payload.get("file") or {}
    for h in file_obj.get("hashes") or []:
        if isinstance(h, dict) and h.get("value"):
            hashes.append(str(h["value"]))

    # Augment with regex extraction from message/title
    text_entities = extract_entities_from_text(f"{title} {message}")
    entities = OCSFEntities(
        src_ips=_dedupe(src_ips + text_entities.src_ips),
        dst_ips=_dedupe(dst_ips),
        users=_dedupe(users + text_entities.users),
        hosts=_dedupe(hosts + text_entities.hosts),
        file_hashes=_dedupe(hashes + text_entities.file_hashes),
    )

    observed_at = str(
        payload.get("observed_at")
        or payload.get("time_dt")
        or datetime.now(timezone.utc).isoformat()
    )

    return OCSFAlert(
        alert_id=str(payload.get("alert_id") or f"ALT-{uuid.uuid4().hex[:10].upper()}"),
        class_uid=class_uid,
        class_name=class_name,
        title=title,
        message=message,
        severity=severity,
        source_siem=source_siem,
        observed_at=observed_at,
        entities=entities,
        raw_payload=dict(payload),
    )


def _infer_severity_from_text(text: str) -> SeverityLevel:
    lowered = text.lower()
    if any(k in lowered for k in ("critical", "ransomware", "c2", "beacon", "mimikatz", "lsass", "exfil")):
        return "critical"
    if any(k in lowered for k in ("high", "brute force", "failed login", "powershell", "reverse shell", "phishing")):
        return "high"
    if any(k in lowered for k in ("port scan", "nmap", "suspicious", "medium")):
        return "medium"
    return "low"


def json_fallback_text(payload: Dict[str, Any]) -> str:
    return ", ".join(f"{k}={v}" for k, v in list(payload.items())[:6])


def max_severity(a: SeverityLevel, b: SeverityLevel) -> SeverityLevel:
    return a if SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] else b
