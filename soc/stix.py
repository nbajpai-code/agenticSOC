"""
STIX 2.1 Threat Intelligence Bundle Exporter & Importer for agenticSOC (v1.2.0).

Zero external dependencies. Produces valid STIX 2.1 JSON bundles from correlated
cases and ingests STIX 2.1 indicator patterns to enrich/escalate matching alerts.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Set
import uuid

_STIX_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
_PATTERN_VALUE_RE = re.compile(
    r"(ipv4-addr:value|domain-name:value|file:hashes\.['\"]?SHA-256['\"]?|user-account:account_login)\s*=\s*'([^']+)'"
)


def _stix_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(_STIX_NAMESPACE, f'{stix_type}:{seed}')}"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_case_entities(case_dict: Dict[str, Any]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {"ips": [], "hosts": [], "users": [], "hashes": []}
    for k in out:
        for v in (case_dict.get("entities") or {}).get(k) or []:
            if str(v) not in out[k]:
                out[k].append(str(v))
    prefix_map = {"ip:": "ips", "host:": "hosts", "user:": "users", "hash:": "hashes"}
    for key in case_dict.get("entity_keys") or []:
        s = str(key)
        for prefix, bucket in prefix_map.items():
            if s.startswith(prefix):
                val = s[len(prefix) :]
                if val and val not in out[bucket]:
                    out[bucket].append(val)
    return out


def export_case_to_stix(case_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Export a correlated agenticSOC case and its IOCs as a STIX 2.1 JSON Bundle."""
    now = _utc_now()
    case_id = str(case_dict.get("case_id", "unknown"))
    title = str(case_dict.get("title", "Correlated SOC Incident"))
    severity = str(case_dict.get("severity", "medium"))
    entities = _parse_case_entities(case_dict)

    objects: List[Dict[str, Any]] = []
    incident_id = _stix_id("incident", case_id)
    objects.append(
        {
            "type": "incident",
            "spec_version": "2.1",
            "id": incident_id,
            "created": now,
            "modified": now,
            "name": title,
            "description": f"agenticSOC correlated case {case_id} (severity={severity}, alerts={case_dict.get('alert_count', 0)})",
            "labels": [f"severity:{severity}", f"status:{case_dict.get('status', 'open')}"],
        }
    )

    for ip in sorted(set(entities.get("ips") or [])):
        ind_id = _stix_id("indicator", f"{case_id}:ip:{ip}")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now,
                "modified": now,
                "name": f"Suspicious IPv4 {ip}",
                "pattern_type": "stix",
                "pattern": f"[ipv4-addr:value = '{ip}']",
                "valid_from": now,
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": _stix_id("relationship", f"{ind_id}:indicates:{incident_id}"),
                "created": now,
                "modified": now,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": incident_id,
            }
        )

    for file_hash in sorted(set(entities.get("hashes") or [])):
        ind_id = _stix_id("indicator", f"{case_id}:hash:{file_hash}")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now,
                "modified": now,
                "name": f"Suspicious File Hash {file_hash[:16]}",
                "pattern_type": "stix",
                "pattern": f"[file:hashes.'SHA-256' = '{file_hash}']",
                "valid_from": now,
            }
        )

    for tech in case_dict.get("mitre_techniques") or []:
        tech_id = tech.get("technique_id", str(tech)) if isinstance(tech, dict) else str(tech)
        tech_name = tech.get("name", tech_id) if isinstance(tech, dict) else tech_id
        ap_id = _stix_id("attack-pattern", tech_id)
        objects.append(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": ap_id,
                "created": now,
                "modified": now,
                "name": tech_name,
                "external_references": [{"source_name": "mitre-attack", "external_id": tech_id}],
            }
        )

    return {
        "type": "bundle",
        "id": _stix_id("bundle", f"{case_id}:{len(objects)}"),
        "spec_version": "2.1",
        "objects": objects,
    }


class StixIntelStore:
    """In-memory STIX 2.1 indicator store for real-time alert enrichment."""

    def __init__(self) -> None:
        self._indicators: Dict[str, Dict[str, Any]] = {}

    def import_bundle(self, bundle: Dict[str, Any]) -> Dict[str, Any]:
        if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
            raise ValueError("Invalid STIX 2.1 bundle: expected 'type': 'bundle' and 'objects' list.")

        imported = 0
        for obj in bundle["objects"]:
            if not isinstance(obj, dict) or obj.get("type") != "indicator":
                continue
            pattern = str(obj.get("pattern") or "")
            for field_name, val in _PATTERN_VALUE_RE.findall(pattern):
                key = val.strip().lower()
                self._indicators[key] = {
                    "indicator_id": obj.get("id", ""),
                    "name": obj.get("name", key),
                    "field": field_name,
                    "value": val.strip(),
                    "pattern": pattern,
                }
                imported += 1
        return {"imported_indicators": imported, "total_indicators": len(self._indicators)}

    def match_case(self, case_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
        return self.match_entities(_parse_case_entities(case_dict))

    def match_entities(self, entities: Dict[str, List[str]]) -> List[Dict[str, Any]]:
        candidates: Set[str] = set()
        for vals in entities.values():
            for v in vals or []:
                candidates.add(str(v).strip().lower())
        return [self._indicators[c] for c in sorted(candidates) if c in self._indicators]
