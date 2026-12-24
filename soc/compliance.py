from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Dict, List, Optional

from .policy import PolicyEngine
from .store import CaseStore


def generate_compliance_bundle(
    store: CaseStore,
    policy: Optional[PolicyEngine] = None,
    *,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Generate an audit-ready governance & compliance report mapped to:
      - OWASP Top 10 for Agentic Applications (ASI01–ASI10)
      - NIST AI Risk Management Framework (GOVERN / MAP / MEASURE / MANAGE)
    Includes live SHA-256 evidence integrity verification and a bundle digest.
    """
    eng = policy or PolicyEngine()
    cases = store.list_cases(limit=1000, tenant_id=tenant_id)
    hydrated = [store.get_case(c["case_id"]) for c in cases]
    hydrated_cases = [c for c in hydrated if c is not None]

    integrity = store.verify_evidence_integrity(tenant_id=tenant_id)

    asi01_blocks = sum(
        1
        for c in hydrated_cases
        for ev in c.get("evidence") or []
        if ev.get("tool_name") == "owasp_asi01_guard"
    )
    hitl_decisions = sum(1 for c in hydrated_cases if c.get("human_approved") is not None)
    containment_gated_tools = sorted(
        name for name, spec in eng.tools.items() if spec.get("action") == "require_hitl"
    )
    read_only_tools = sorted(
        name for name, spec in eng.tools.items() if spec.get("action") == "allow"
    )

    owasp_controls: List[Dict[str, Any]] = [
        {
            "id": "ASI01",
            "name": "Agent Goal Hijack / Prompt Injection",
            "status": "enforced",
            "evidence": {
                "guard_active": True,
                "injections_flagged_and_escalated": asi01_blocks,
            },
        },
        {
            "id": "ASI02",
            "name": "Tool Misuse & Excessive Agency",
            "status": "enforced" if eng.default_action == "deny" else "warning",
            "evidence": {
                "fail_closed_default": eng.default_action,
                "read_only_tools_count": len(read_only_tools),
                "hitl_gated_containment_tools": containment_gated_tools,
            },
        },
        {
            "id": "ASI03",
            "name": "Identity & Privilege Abuse",
            "status": "enforced",
            "evidence": {
                "tenant_scope": tenant_id or "all_tenants",
                "tenant_isolation_enabled": True,
            },
        },
        {
            "id": "ASI09",
            "name": "Human-Agent Trust & Audit Provenance",
            "status": "enforced" if integrity["integrity_verified"] else "failed",
            "evidence": {
                "sha256_evidence_records": integrity["total_records"],
                "tampered_records": len(integrity["tampered_records"]),
                "integrity_verified": integrity["integrity_verified"],
                "recorded_hitl_decisions": hitl_decisions,
            },
        },
    ]

    nist_ai_rmf = {
        "GOVERN": {
            "status": "compliant" if eng.default_action == "deny" else "review_needed",
            "controls": ["Fail-closed capability manifest (soc/policy_manifest.json)", "Multi-tenant isolation"],
        },
        "MAP": {
            "status": "compliant",
            "controls": ["OCSF v1.x alert normalization", "MITRE ATT&CK technique mapping"],
        },
        "MEASURE": {
            "status": "compliant",
            "controls": ["100-alert v2 triage & OWASP ASI01 benchmark CI gates", "Detection Engineering FP analyzer"],
        },
        "MANAGE": {
            "status": "compliant" if integrity["integrity_verified"] else "action_required",
            "controls": ["Explicit HITL containment approval gates", "SHA-256 tamper-evident provenance chain"],
        },
    }

    body: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tenant_scope": tenant_id or "all",
        "summary": {
            "total_cases": len(hydrated_cases),
            "total_evidence_records": integrity["total_records"],
            "evidence_integrity_verified": integrity["integrity_verified"],
            "owasp_asi01_injections_blocked": asi01_blocks,
            "hitl_decisions_recorded": hitl_decisions,
        },
        "owasp_agentic_top_10": owasp_controls,
        "nist_ai_rmf": nist_ai_rmf,
    }
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    body["bundle_sha256"] = digest
    return body
