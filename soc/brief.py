"""
Executive Incident Brief Generator for agenticSOC (v3.1.0).

Produces concise, CISO-ready Markdown incident briefs summarizing case metadata,
MITRE ATT&CK techniques, correlated alert timeline, cryptographic Merkle-root
evidence custody, and containment status.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from soc.attack_graph import build_case_attack_graph
from soc.custody import build_custody_certificate


def generate_executive_brief(
    store: Any, case_id: str, *, tenant_id: str = "default"
) -> Optional[Dict[str, Any]]:
    """Build a structured + Markdown executive incident brief for a case."""
    case = store.get_case(case_id, tenant_id=tenant_id)
    if not case:
        return None

    custody = build_custody_certificate(store, case_id, tenant_id=tenant_id) or {}
    attack_graph = build_case_attack_graph(case)
    blast = attack_graph["blast_radius"]
    kill_chain_str = (
        " -> ".join(stage["tactic"] for stage in attack_graph["kill_chain"])
        or "_No kill-chain stages mapped._"
    )
    mitre_items: List[str] = []
    for t in case.get("mitre_techniques") or []:
        if isinstance(t, dict):
            tid = t.get("technique_id") or t.get("id") or ""
            tname = t.get("name") or tid
            mitre_items.append(f"`{tid}` ({tname})")
        else:
            mitre_items.append(f"`{t}`")

    alert_lines = [
        f"- **[{str(a.get('severity', 'medium')).upper()}]** `{a.get('received_at', '')}` — "
        f"{a.get('title', 'Alert')} (*{a.get('source_siem', 'SIEM')}*)"
        for a in (case.get("alerts") or [])
    ]

    md_lines = [
        f"# Executive Incident Brief — `{case_id}`",
        "",
        f"**Title:** {case.get('title', 'Untitled Case')}  ",
        f"**Tenant:** `{tenant_id}` | **Severity:** `{str(case.get('severity', 'medium')).upper()}` | "
        f"**Status:** `{case.get('status', 'open')}` | **Containment:** `{case.get('containment_status', 'pending')}`",
        "",
        "## Executive Assessment",
        case.get("rationale") or "Correlated security incident under active triage.",
        "",
        "## MITRE ATT&CK Coverage",
        ", ".join(mitre_items) if mitre_items else "_None mapped._",
        "",
        "## Attack Graph & Blast Radius",
        f"- **Blast Radius Score:** `{blast['score']}/100` (`{blast['tier'].upper()}`)",
        f"- **Kill-Chain Progression:** {kill_chain_str}",
        f"- **Pivot Entities:** `{blast['pivot_entity_count']}` | **Affected Hosts:** `{blast['affected_hosts']}` | **Affected Users:** `{blast['affected_users']}`",
        "",
        "## Correlated Entities",
        ", ".join(f"`{e}`" for e in (case.get("entity_keys") or [])) or "_None extracted._",
        "",
        f"## Alert Timeline ({len(alert_lines)} event(s))",
        *(alert_lines or ["_No alerts recorded._"]),
        "",
        "## Cryptographic Evidence Custody",
        f"- **Evidence Records:** `{custody.get('evidence_count', 0)}`",
        f"- **Integrity Verified:** `{custody.get('db_integrity_verified', False)}`",
        f"- **Merkle Root (SHA-256):** `{custody.get('merkle_root', 'n/a')}`",
        "",
        "## Recommended Next Steps",
        case.get("response_plan")
        or "1. Review correlated evidence provenance.\n2. Approve or reject containment via HITL gate.\n3. Export STIX 2.1 / SARIF 2.1.0 artifacts for GRC archival.",
    ]

    return {
        "case_id": case_id,
        "tenant_id": tenant_id,
        "severity": case.get("severity"),
        "status": case.get("status"),
        "merkle_root": custody.get("merkle_root"),
        "blast_radius_score": blast["score"],
        "markdown": "\n".join(md_lines) + "\n",
    }
