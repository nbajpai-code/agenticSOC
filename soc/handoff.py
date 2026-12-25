"""
24/7 SOC Shift Handoff & Analyst Escalation Digest for agenticSOC (v3.3.0).

Synthesizes active prioritized incidents (severity x blast radius), pending HITL
containment approvals, SLA breaches, autonomous threat-hunt leads, and resilient
outbox / DLQ backlog into a shift-ready JSON + Markdown handoff report.

Zero extra dependencies (Python stdlib only).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from soc.__version__ import __version__
from soc.attack_graph import build_case_attack_graph
from soc.hunter import ThreatHunter
from soc.ocsf import SEVERITY_ORDER
from soc.sla import compute_tenant_sla


def generate_shift_handoff(
    store: Any,
    *,
    tenant_id: str = "default",
    outbox: Any = None,
    bus: Any = None,
    hunter: Optional[ThreatHunter] = None,
    shift_label: str = "Current Shift",
) -> Dict[str, Any]:
    """Build a structured + Markdown shift handoff report for incoming SOC analysts."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cases = store.list_cases(limit=500, tenant_id=tenant_id)
    sla = compute_tenant_sla(store, tenant_id=tenant_id)
    active_hunter = hunter or ThreatHunter()
    hunt_report = active_hunter.run_hunt(store, tenant_id=tenant_id)

    prioritized_open: List[Dict[str, Any]] = []
    pending_hitl: List[Dict[str, Any]] = []

    for c in cases:
        if c.get("status") != "open":
            continue
        full = store.get_case(c["case_id"], tenant_id=tenant_id) or c
        graph = build_case_attack_graph(full)
        entry = {
            "case_id": full["case_id"],
            "title": full.get("title", "Untitled"),
            "severity": full.get("severity", "medium"),
            "triage_decision": full.get("triage_decision", "pending"),
            "containment_status": full.get("containment_status", "pending"),
            "alert_count": full.get("alert_count", 0),
            "blast_radius_score": graph["blast_radius"]["score"],
            "kill_chain_stages": len(graph["kill_chain"]),
        }
        prioritized_open.append(entry)
        if full.get("triage_decision") == "incident" and full.get("containment_status") == "pending":
            pending_hitl.append(entry)

    prioritized_open.sort(
        key=lambda x: (
            -SEVERITY_ORDER.get(str(x["severity"]).lower(), 0),
            -x["blast_radius_score"],
            x["case_id"],
        )
    )
    pending_hitl.sort(
        key=lambda x: (
            -SEVERITY_ORDER.get(str(x["severity"]).lower(), 0),
            -x["blast_radius_score"],
        )
    )

    outbox_pending = (
        len(outbox.list_items(tenant_id=tenant_id, status="pending"))
        if outbox is not None
        else 0
    )
    outbox_dead = (
        len(outbox.list_items(tenant_id=tenant_id, status="dead_letter"))
        if outbox is not None
        else 0
    )
    dlq_count = len(bus.list_dlq(tenant_id=tenant_id)) if bus is not None else 0

    md_lines: List[str] = [
        f"# SOC Shift Handoff Digest — `{tenant_id}` ({shift_label})",
        "",
        f"**Generated:** `{now_iso}` | **agenticSOC:** `v{__version__}` | "
        f"**SLA Compliance:** `{sla['sla_compliance_pct']}%` (`{sla['breached_count']}` breach(es))",
        "",
        "## Shift Queue Summary",
        f"- **Open Cases:** `{len(prioritized_open)}` | **Pending HITL Containment:** `{len(pending_hitl)}`",
        f"- **Active Hunt Leads:** `{hunt_report['findings_count']}` | **SOAR Outbox Pending / Dead:** `{outbox_pending}` / `{outbox_dead}` | **Ingest DLQ:** `{dlq_count}`",
        "",
        "## Top Priority Open Incidents",
    ]
    if prioritized_open:
        for item in prioritized_open[:10]:
            md_lines.append(
                f"- **[{str(item['severity']).upper()}]** `{item['case_id']}` — {item['title']} "
                f"(Blast Radius `{item['blast_radius_score']}/100`, `{item['alert_count']}` alert(s), containment: `{item['containment_status']}`)"
            )
    else:
        md_lines.append("_No open cases awaiting triage._")

    md_lines.extend(["", "## SLA Breaches"])
    if sla["breached_cases"]:
        for b in sla["breached_cases"][:10]:
            md_lines.append(
                f"- `{b['case_id']}` (`{b['severity']}`) — elapsed `{b['elapsed_minutes']}m` vs target `{b['target_minutes']}m`"
            )
    else:
        md_lines.append("_Zero SLA breaches._")

    md_lines.extend(["", "## Autonomous Threat-Hunt Leads"])
    if hunt_report["findings"]:
        for f in hunt_report["findings"]:
            fname = f.get("hypothesis_name") or f.get("title") or f["hypothesis_id"]
            fcases = f.get("matched_case_ids") or f.get("matched_cases") or []
            md_lines.append(
                f"- `{f['hypothesis_id']}` **{fname}** — confidence `{int(round(f['confidence'] * 100))}%`, "
                f"cases: {', '.join(fcases[:5])}"
            )
    else:
        md_lines.append("_No active hunt leads triggered._")

    return {
        "tenant_id": tenant_id,
        "shift_label": shift_label,
        "generated_at": now_iso,
        "open_cases_count": len(prioritized_open),
        "pending_hitl_count": len(pending_hitl),
        "sla_compliance_pct": sla["sla_compliance_pct"],
        "sla_breached_count": sla["breached_count"],
        "hunt_findings_count": hunt_report["findings_count"],
        "backlog": {
            "outbox_pending": outbox_pending,
            "outbox_dead_letter": outbox_dead,
            "ingest_dlq": dlq_count,
        },
        "priority_cases": prioritized_open[:10],
        "pending_hitl_cases": pending_hitl[:10],
        "markdown": "\n".join(md_lines) + "\n",
    }
