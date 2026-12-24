"""
Declarative Policy-Gated SOAR Playbook Engine for agenticSOC (v1.2.0).

Loads JSON playbooks from soc/playbooks/, validates every step deterministically
against PolicyEngine (allow / require_hitl / deny), supports dry-run previews,
and produces SHA-256 attested execution reports with rollback instructions.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from soc.policy import PolicyEngine
from soc.tools.gcp_crowdstrike import (
    run_crowdstrike_contain_host,
    run_crowdstrike_host_lookup,
    run_gcp_audit_lookup,
)

PLAYBOOKS_DIR = Path(__file__).resolve().parent / "playbooks"


def _extract_entities_map(case_dict: Dict[str, Any]) -> Dict[str, List[str]]:
    """Parse both structured entities dicts and CaseStore entity_keys ('ip:...', 'host:...', 'user:...', 'hash:...')."""
    out: Dict[str, List[str]] = {"ips": [], "hosts": [], "users": [], "hashes": []}
    raw_entities = case_dict.get("entities") or {}
    for k in out:
        for v in raw_entities.get(k) or []:
            if v not in out[k]:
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


def _resolve_target(case_dict: Dict[str, Any], target_entity: str) -> str:
    if target_entity == "case":
        return str(case_dict.get("case_id", "unknown-case"))
    entities = _extract_entities_map(case_dict)
    values = entities.get(target_entity) or []
    if values:
        return str(values[0])
    return f"unidentified-{target_entity}"


def _execute_tool(tool_name: str, target: str) -> Dict[str, Any]:
    if tool_name == "gcp_audit_log_lookup":
        return run_gcp_audit_lookup(target)
    if tool_name == "crowdstrike_host_lookup":
        return run_crowdstrike_host_lookup(target)
    if tool_name == "crowdstrike_contain_host":
        return run_crowdstrike_contain_host(target)
    return {
        "tool": tool_name,
        "target": target,
        "mode": "simulated",
        "status": "completed",
    }


class PlaybookEngine:
    """Loads and executes declarative SOC playbooks behind PolicyEngine."""

    def __init__(
        self,
        policy: Optional[PolicyEngine] = None,
        playbooks_dir: Path = PLAYBOOKS_DIR,
    ) -> None:
        self.policy = policy or PolicyEngine()
        self.playbooks_dir = playbooks_dir
        self._playbooks: Dict[str, Dict[str, Any]] = {}
        self._load_playbooks()

    def _load_playbooks(self) -> None:
        if not self.playbooks_dir.exists():
            return
        for path in sorted(self.playbooks_dir.glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            name = str(data.get("name") or path.stem)
            self._playbooks[name] = data

    def list_playbooks(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": pb["name"],
                "title": pb.get("title", pb["name"]),
                "description": pb.get("description", ""),
                "mitre_techniques": pb.get("mitre_techniques", []),
                "step_count": len(pb.get("steps", [])),
            }
            for pb in self._playbooks.values()
        ]

    def get_playbook(self, name: str) -> Optional[Dict[str, Any]]:
        return self._playbooks.get(name)

    def run_playbook(
        self,
        name: str,
        case_dict: Dict[str, Any],
        *,
        dry_run: bool = True,
        hitl_approved: bool = False,
    ) -> Dict[str, Any]:
        playbook = self._playbooks.get(name)
        if not playbook:
            raise KeyError(f"Playbook '{name}' not found.")

        effective_hitl = bool(
            hitl_approved
            or case_dict.get("human_approved") is True
            or case_dict.get("containment_status") == "approved"
            or case_dict.get("hitl_status") == "approved"
        )
        step_results: List[Dict[str, Any]] = []
        rollbacks: List[Dict[str, str]] = []
        blocked_count = 0
        executed_count = 0

        for step in playbook.get("steps", []):
            tool = str(step["tool"])
            target = _resolve_target(case_dict, str(step.get("target_entity", "case")))
            decision = self.policy.evaluate(tool, human_approved=effective_hitl)

            if not decision.allowed:
                blocked_count += 1
                step_results.append(
                    {
                        "id": step["id"],
                        "tool": tool,
                        "target": target,
                        "status": "blocked_hitl" if decision.action == "require_hitl" else "denied",
                        "policy_reason": decision.reason,
                        "output": None,
                    }
                )
                continue

            if dry_run:
                step_results.append(
                    {
                        "id": step["id"],
                        "tool": tool,
                        "target": target,
                        "status": "dry_run_allowed",
                        "policy_reason": decision.reason,
                        "output": {"preview": f"Would invoke {tool}({target})"},
                    }
                )
            else:
                output = _execute_tool(tool, target)
                executed_count += 1
                step_results.append(
                    {
                        "id": step["id"],
                        "tool": tool,
                        "target": target,
                        "status": "executed",
                        "policy_reason": decision.reason,
                        "output": output,
                    }
                )

            if step.get("rollback"):
                rollbacks.append({"step_id": step["id"], "tool": tool, "rollback": step["rollback"]})

        report: Dict[str, Any] = {
            "playbook": name,
            "case_id": case_dict.get("case_id"),
            "dry_run": dry_run,
            "hitl_approved": effective_hitl,
            "summary": {
                "total_steps": len(step_results),
                "executed": executed_count,
                "blocked": blocked_count,
            },
            "steps": step_results,
            "rollback_plan": rollbacks,
        }
        canonical = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
        report["execution_sha256"] = hashlib.sha256(canonical).hexdigest()
        return report
