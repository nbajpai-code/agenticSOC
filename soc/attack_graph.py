"""
Incident Attack Graph & Kill-Chain Reconstruction for agenticSOC (v3.2.0).

Builds a deterministic entity-alert-technique-tactic graph for correlated cases,
computes a blast radius score (0-100), identifies cross-alert pivot entities,
orders MITRE Enterprise kill-chain progression, and renders a Mermaid flowchart.

Zero extra dependencies (Python stdlib only).
"""

from __future__ import annotations

from collections import defaultdict
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from soc.mitre import map_text_to_mitre
from soc.ocsf import SEVERITY_ORDER

# Canonical MITRE ATT&CK Enterprise kill-chain tactic order
KILL_CHAIN_ORDER: List[str] = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

_TACTIC_RANK: Dict[str, int] = {t: i for i, t in enumerate(KILL_CHAIN_ORDER)}

_SEVERITY_WEIGHT: Dict[str, float] = {
    "low": 8.0,
    "medium": 16.0,
    "high": 28.0,
    "critical": 40.0,
}


def _safe_mermaid_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]", "_", raw)
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"n_{cleaned}"
    return cleaned


def _safe_mermaid_label(raw: str, max_len: int = 48) -> str:
    label = raw.replace('"', "'").replace("\n", " ").strip()
    if len(label) > max_len:
        label = label[: max_len - 3].rstrip() + "..."
    return label


def _split_tactics(tactic_str: str) -> List[str]:
    parts = [p.strip() for p in tactic_str.split("/") if p.strip()]
    return parts or ["Uncategorized"]


def _compute_blast_radius(
    *,
    severity: str,
    entity_keys: List[str],
    alert_count: int,
    tactic_count: int,
    pivot_count: int,
    technique_count: int,
) -> Dict[str, Any]:
    """Compute a deterministic 0-100 blast radius score with transparent factors."""
    sev_pts = _SEVERITY_WEIGHT.get(severity.lower(), 16.0)
    host_count = sum(1 for k in entity_keys if k.startswith("host:"))
    user_count = sum(1 for k in entity_keys if k.startswith("user:"))
    ip_count = sum(1 for k in entity_keys if k.startswith("ip:"))

    entity_pts = min(25.0, len(entity_keys) * 4.5 + host_count * 3.0 + user_count * 2.5)
    stage_pts = min(20.0, tactic_count * 5.0 + technique_count * 1.5)
    pivot_pts = min(15.0, pivot_count * 5.0 + max(0, alert_count - 1) * 2.0)

    score = int(round(min(100.0, sev_pts + entity_pts + stage_pts + pivot_pts)))
    if score >= 80:
        tier = "critical"
    elif score >= 60:
        tier = "high"
    elif score >= 35:
        tier = "medium"
    else:
        tier = "low"

    return {
        "score": score,
        "tier": tier,
        "affected_hosts": host_count,
        "affected_users": user_count,
        "affected_ips": ip_count,
        "total_entities": len(entity_keys),
        "kill_chain_stages": tactic_count,
        "pivot_entity_count": pivot_count,
    }


def _render_mermaid(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
) -> str:
    lines: List[str] = ["flowchart LR"]
    for node in nodes:
        nid = _safe_mermaid_id(node["id"])
        lbl = _safe_mermaid_label(node["label"])
        kind = node["type"]
        if kind == "entity":
            lines.append(f'    {nid}(["{lbl}"])')
        elif kind == "technique":
            lines.append(f'    {nid}{{"{lbl}"}}')
        elif kind == "tactic":
            lines.append(f'    {nid}[/"{lbl}"/]')
        else:
            lines.append(f'    {nid}["{lbl}"]')

    for edge in edges:
        src = _safe_mermaid_id(edge["source"])
        dst = _safe_mermaid_id(edge["target"])
        rel = _safe_mermaid_label(edge["relation"], max_len=24)
        lines.append(f'    {src} -->|"{rel}"| {dst}')

    return "\n".join(lines)


def build_case_attack_graph(case_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Construct a directed attack graph and kill-chain summary for one case."""
    case_id = str(case_dict.get("case_id", "CASE-UNKNOWN"))
    tenant_id = str(case_dict.get("tenant_id", "default"))
    severity = str(case_dict.get("severity", "medium")).lower()

    nodes_map: Dict[str, Dict[str, Any]] = {}
    edges_set: Set[Tuple[str, str, str]] = set()
    edges: List[Dict[str, Any]] = []

    def add_node(node_id: str, node_type: str, label: str, **meta: Any) -> None:
        if node_id not in nodes_map:
            entry: Dict[str, Any] = {"id": node_id, "type": node_type, "label": label}
            if meta:
                entry["metadata"] = meta
            nodes_map[node_id] = entry

    def add_edge(source: str, target: str, relation: str) -> None:
        key = (source, target, relation)
        if key not in edges_set:
            edges_set.add(key)
            edges.append({"source": source, "target": target, "relation": relation})

    alerts = case_dict.get("alerts") or []
    entity_alert_map: Dict[str, Set[str]] = defaultdict(set)
    observed_tactics: Dict[str, List[str]] = defaultdict(list)
    all_techniques: Dict[str, Dict[str, str]] = {}

    for t in case_dict.get("mitre_techniques") or []:
        if isinstance(t, dict) and t.get("id"):
            all_techniques[str(t["id"])] = {
                "id": str(t["id"]),
                "name": str(t.get("name") or t["id"]),
                "tactic": str(t.get("tactic") or "Uncategorized"),
            }

    for idx, alert in enumerate(alerts):
        aid = str(alert.get("alert_id") or f"ALT-{idx + 1}")
        alert_node = f"alert:{aid}"
        add_node(
            alert_node,
            "alert",
            f"[{str(alert.get('severity', severity)).upper()}] {alert.get('title', 'Alert')}",
            severity=str(alert.get("severity", severity)).lower(),
            source_siem=str(alert.get("source_siem", "siem")),
            received_at=str(alert.get("received_at", "")),
            ocsf_class_uid=alert.get("class_uid"),
        )

        # Link entities -> alert
        for ek in alert.get("entity_keys") or []:
            ek_str = str(ek)
            ent_node = f"entity:{ek_str}"
            ent_kind, _, ent_val = ek_str.partition(":")
            add_node(ent_node, "entity", ek_str, entity_type=ent_kind or "entity", value=ent_val or ek_str)
            add_edge(ent_node, alert_node, "OBSERVED_IN")
            entity_alert_map[ek_str].add(aid)

        # Map alert text to MITRE techniques -> tactics
        alert_text = f"{alert.get('title', '')} {alert.get('message', '')}"
        alert_techs = map_text_to_mitre(alert_text)
        for tech in alert_techs:
            tid = tech["id"]
            all_techniques[tid] = tech
            tech_node = f"technique:{tid}"
            add_node(tech_node, "technique", f"{tid}: {tech['name']}", tactic=tech["tactic"])
            add_edge(alert_node, tech_node, "MAPS_TO")
            for tactic in _split_tactics(tech["tactic"]):
                tac_node = f"tactic:{tactic}"
                add_node(
                    tac_node,
                    "tactic",
                    tactic,
                    kill_chain_order=_TACTIC_RANK.get(tactic, 99),
                )
                add_edge(tech_node, tac_node, "BELONGS_TO_TACTIC")
                if tid not in observed_tactics[tactic]:
                    observed_tactics[tactic].append(tid)

    # Ensure case-level entities and techniques without direct alert links are represented
    case_entities = list(dict.fromkeys(str(k) for k in (case_dict.get("entity_keys") or [])))
    for ek in case_entities:
        ent_node = f"entity:{ek}"
        ent_kind, _, ent_val = ek.partition(":")
        add_node(ent_node, "entity", ek, entity_type=ent_kind or "entity", value=ent_val or ek)

    for tid, tech in all_techniques.items():
        tech_node = f"technique:{tid}"
        add_node(tech_node, "technique", f"{tid}: {tech['name']}", tactic=tech["tactic"])
        for tactic in _split_tactics(tech["tactic"]):
            tac_node = f"tactic:{tactic}"
            add_node(
                tac_node,
                "tactic",
                tactic,
                kill_chain_order=_TACTIC_RANK.get(tactic, 99),
            )
            add_edge(tech_node, tac_node, "BELONGS_TO_TACTIC")
            if tid not in observed_tactics[tactic]:
                observed_tactics[tactic].append(tid)

    # Order kill-chain stages and connect consecutive progression edges
    ordered_tactics = sorted(
        observed_tactics.keys(),
        key=lambda t: (_TACTIC_RANK.get(t, 99), t),
    )
    for prev_tac, next_tac in zip(ordered_tactics, ordered_tactics[1:]):
        add_edge(f"tactic:{prev_tac}", f"tactic:{next_tac}", "PROGRESSED_TO")

    kill_chain = [
        {
            "stage": idx + 1,
            "tactic": tac,
            "kill_chain_rank": _TACTIC_RANK.get(tac, 99),
            "techniques": observed_tactics[tac],
        }
        for idx, tac in enumerate(ordered_tactics)
    ]

    pivot_entities = [
        {
            "entity": ek,
            "alert_count": len(aids),
            "alert_ids": sorted(aids),
        }
        for ek, aids in sorted(entity_alert_map.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        if len(aids) >= 2
    ]

    blast_radius = _compute_blast_radius(
        severity=severity,
        entity_keys=case_entities,
        alert_count=len(alerts),
        tactic_count=len(ordered_tactics),
        pivot_count=len(pivot_entities),
        technique_count=len(all_techniques),
    )

    nodes = list(nodes_map.values())
    mermaid = _render_mermaid(nodes, edges)

    return {
        "case_id": case_id,
        "tenant_id": tenant_id,
        "severity": severity,
        "blast_radius": blast_radius,
        "kill_chain": kill_chain,
        "pivot_entities": pivot_entities,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes,
        "edges": edges,
        "mermaid": mermaid,
    }


def build_tenant_attack_summary(
    store: Any, *, tenant_id: str = "default", limit: int = 200
) -> Dict[str, Any]:
    """Summarize blast radius and shared cross-case pivot entities across a tenant."""
    cases = store.list_cases(limit=limit, tenant_id=tenant_id)
    entity_cases: Dict[str, List[str]] = defaultdict(list)
    max_blast = 0
    highest_case: Optional[str] = None
    case_scores: List[Dict[str, Any]] = []

    for c in cases:
        full = store.get_case(c["case_id"], tenant_id=tenant_id)
        if not full:
            continue
        graph = build_case_attack_graph(full)
        br = graph["blast_radius"]["score"]
        if br > max_blast:
            max_blast = br
            highest_case = c["case_id"]
        case_scores.append(
            {
                "case_id": c["case_id"],
                "severity": full.get("severity", "medium"),
                "blast_radius_score": br,
                "kill_chain_stages": len(graph["kill_chain"]),
            }
        )
        for ek in full.get("entity_keys") or []:
            entity_cases[str(ek)].append(c["case_id"])

    cross_case_pivots = [
        {"entity": ek, "case_count": len(cids), "case_ids": cids}
        for ek, cids in sorted(entity_cases.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        if len(cids) >= 2
    ]

    case_scores.sort(
        key=lambda x: (
            -x["blast_radius_score"],
            -SEVERITY_ORDER.get(str(x["severity"]).lower(), 0),
        )
    )

    return {
        "tenant_id": tenant_id,
        "cases_analyzed": len(case_scores),
        "max_blast_radius_score": max_blast,
        "highest_risk_case_id": highest_case,
        "cross_case_pivots": cross_case_pivots,
        "top_cases": case_scores[:10],
    }
