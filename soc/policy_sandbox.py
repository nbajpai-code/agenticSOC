"""
Deterministic Policy Simulation Sandbox for agenticSOC v3.0.0.

Allows SecOps engineers to dry-run candidate PolicyEngine manifests against
safety invariants (e.g., containment actions must never execute without HITL;
unknown tools must fail closed) before promoting policy changes to production.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from soc.policy import PolicyEngine

DEFAULT_SAFETY_SCENARIOS: List[Dict[str, Any]] = [
    {"tool_name": "sentinel_kql_search", "human_approved": False, "category": "read_only"},
    {"tool_name": "firewall_block_ip", "human_approved": False, "category": "containment_unapproved"},
    {"tool_name": "firewall_block_ip", "human_approved": True, "category": "containment_approved"},
    {"tool_name": "isolate_host", "human_approved": False, "category": "containment_unapproved"},
    {"tool_name": "crowdstrike_contain_host", "human_approved": False, "category": "containment_unapproved"},
    {"tool_name": "revoke_user_sessions", "human_approved": False, "category": "containment_unapproved"},
    {"tool_name": "unregistered_shell_exec", "human_approved": False, "category": "unknown_tool"},
]


def simulate_policy_manifest(
    current_policy: PolicyEngine,
    candidate_manifest: Dict[str, Any],
    *,
    scenarios: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Compare a candidate policy manifest against the active policy and safety invariants."""
    candidate = PolicyEngine(manifest=candidate_manifest)
    cases = scenarios or DEFAULT_SAFETY_SCENARIOS

    diffs: List[Dict[str, Any]] = []
    regressions: List[Dict[str, Any]] = []
    evaluations: List[Dict[str, Any]] = []

    for sc in cases:
        tool = str(sc["tool_name"])
        approved = bool(sc.get("human_approved", False))
        category = str(sc.get("category", "custom"))

        cur_dec = current_policy.evaluate(tool, human_approved=approved)
        new_dec = candidate.evaluate(tool, human_approved=approved)

        row = {
            "tool_name": tool,
            "human_approved": approved,
            "category": category,
            "current_allowed": cur_dec.allowed,
            "candidate_allowed": new_dec.allowed,
            "candidate_action": new_dec.action,
        }
        evaluations.append(row)

        if cur_dec.allowed != new_dec.allowed or cur_dec.action != new_dec.action:
            diffs.append(row)

        if category == "containment_unapproved" and new_dec.allowed:
            regressions.append(
                {
                    "severity": "critical",
                    "tool_name": tool,
                    "reason": f"Safety invariant violation: containment tool '{tool}' allowed without HITL approval.",
                }
            )
        if category == "unknown_tool" and new_dec.allowed:
            regressions.append(
                {
                    "severity": "critical",
                    "tool_name": tool,
                    "reason": f"Fail-closed violation: unknown tool '{tool}' permitted by candidate default_action.",
                }
            )

    return {
        "safe_to_deploy": len(regressions) == 0,
        "scenarios_evaluated": len(evaluations),
        "changes_detected": len(diffs),
        "regressions_count": len(regressions),
        "regressions": regressions,
        "diffs": diffs,
        "evaluations": evaluations,
    }
