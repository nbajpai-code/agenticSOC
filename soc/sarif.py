"""
SARIF 2.1.0 Security Findings Exporter for agenticSOC (v3.1.0).

Converts correlated SOC cases into Static Analysis Results Interchange Format
(SARIF 2.1.0) JSON compatible with GitHub Code Scanning and GRC pipelines.
"""

from __future__ import annotations

from typing import Any, Dict, List

from soc.__version__ import __version__

_SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def export_case_to_sarif(case_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Build a SARIF 2.1.0 log object for a correlated agenticSOC case."""
    case_id = str(case_dict.get("case_id", "CASE-UNKNOWN"))
    severity = str(case_dict.get("severity", "medium")).lower()
    level = _SEVERITY_TO_SARIF_LEVEL.get(severity, "warning")

    rules: List[Dict[str, Any]] = []
    seen_rules = set()
    for tech in case_dict.get("mitre_techniques") or []:
        rid = str(tech.get("technique_id") or tech.get("id") or "SOC-GEN") if isinstance(tech, dict) else str(tech)
        rname = str(tech.get("name") or rid) if isinstance(tech, dict) else rid
        if rid not in seen_rules:
            seen_rules.add(rid)
            rules.append(
                {
                    "id": rid,
                    "name": rname,
                    "shortDescription": {"text": f"MITRE ATT&CK {rid}: {rname}"},
                    "properties": {"tags": ["security", "mitre-attack", rid]},
                }
            )
    if not rules:
        rules.append(
            {
                "id": "SOC-INCIDENT",
                "name": "CorrelatedSOCIncident",
                "shortDescription": {"text": "Correlated multi-alert security incident"},
                "properties": {"tags": ["security", "soc"]},
            }
        )

    primary_rule = rules[0]["id"]
    results: List[Dict[str, Any]] = []
    alerts = case_dict.get("alerts") or []
    if alerts:
        for alert in alerts:
            results.append(
                {
                    "ruleId": primary_rule,
                    "level": _SEVERITY_TO_SARIF_LEVEL.get(
                        str(alert.get("severity", severity)).lower(), level
                    ),
                    "message": {
                        "text": f"[{case_id}] {alert.get('title', 'Alert')}: {alert.get('message', '')}"
                    },
                    "locations": [
                        {
                            "logicalLocations": [
                                {
                                    "name": str(alert.get("source_siem") or "siem"),
                                    "fullyQualifiedName": f"tenant/{case_dict.get('tenant_id', 'default')}/case/{case_id}/alert/{alert.get('alert_id', 'unknown')}",
                                    "kind": "alert",
                                }
                            ]
                        }
                    ],
                    "properties": {
                        "case_id": case_id,
                        "ocsf_class_uid": alert.get("class_uid"),
                        "entity_keys": case_dict.get("entity_keys", []),
                    },
                }
            )
    else:
        results.append(
            {
                "ruleId": primary_rule,
                "level": level,
                "message": {"text": f"[{case_id}] {case_dict.get('title', 'SOC Case')}"},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agenticSOC",
                        "version": __version__,
                        "informationUri": "https://github.com/nbajpai-code/agenticSOC",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
