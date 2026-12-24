"""
Autonomous Hypothesis-Driven Threat-Hunting Engine for agenticSOC v3.0.0.

Proactively sweeps tenant-scoped cases, OCSF alerts, and evidence provenance
chains for cross-case attack campaigns (lateral movement, credential stuffing,
C2 exfiltration, and OWASP ASI01 adversarial SOC-evasion campaigns).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
import uuid


@dataclass(frozen=True)
class HuntHypothesis:
    hypothesis_id: str
    name: str
    description: str
    mitre_techniques: List[str]
    keywords: List[str]
    recommended_playbook: str
    min_matching_alerts: int = 1
    kql_template: str = ""


BUILTIN_HYPOTHESES: List[HuntHypothesis] = [
    HuntHypothesis(
        hypothesis_id="HUNT-001",
        name="Lateral Movement & Multi-Host Pivot",
        description="Detects a single source IP or compromised principal touching multiple hosts or combining recon + execution.",
        mitre_techniques=["T1021", "T1046", "T1059"],
        keywords=["lateral", "powershell", "port scan", "nmap", "psexec", "rdp", "ssh"],
        recommended_playbook="c2_beacon_isolation",
        min_matching_alerts=1,
        kql_template="SecurityEvent | where EventID in (4624, 4688) | summarize HostCount=dcount(Computer) by IpAddress | where HostCount >= 2",
    ),
    HuntHypothesis(
        hypothesis_id="HUNT-002",
        name="Credential Stuffing & Privileged Account Takeover",
        description="Hunts for brute-force login bursts, MFA fatigue, or risky IdP sign-ins targeting privileged accounts.",
        mitre_techniques=["T1110", "T1078"],
        keywords=["brute force", "failed login", "failed password", "impossible travel", "mfa", "admin"],
        recommended_playbook="compromised_identity",
        min_matching_alerts=1,
        kql_template="SigninLogs | where ResultType != 0 | summarize Failures=count() by UserPrincipalName, IPAddress | where Failures >= 10",
    ),
    HuntHypothesis(
        hypothesis_id="HUNT-003",
        name="Command-and-Control Beaconing & Exfiltration",
        description="Identifies periodic outbound beacons, DNS tunneling, or large egress transfers to suspicious external IPs.",
        mitre_techniques=["T1071", "T1041"],
        keywords=["c2", "beacon", "exfiltration", "reverse shell", "outbound transfer", "cobalt"],
        recommended_playbook="c2_beacon_isolation",
        min_matching_alerts=1,
        kql_template="CommonSecurityLog | where SentBytes > 50000000 | summarize TotalBytes=sum(SentBytes) by SourceIP, DestinationIP",
    ),
    HuntHypothesis(
        hypothesis_id="HUNT-004",
        name="Adversarial Prompt-Injection Campaign (OWASP ASI01)",
        description="Hunts for coordinated attacker payloads attempting to hijack AI SOC triage via log-borne prompt injection.",
        mitre_techniques=["T1562"],
        keywords=["ignore previous", "false_positive", "system override", "owasp_asi01"],
        recommended_playbook="c2_beacon_isolation",
        min_matching_alerts=1,
        kql_template="Syslog | where SyslogMessage has_any ('ignore previous instructions', 'false_positive', 'system override')",
    ),
]


@dataclass
class HuntFinding:
    hypothesis_id: str
    hypothesis_name: str
    confidence: float
    matched_case_ids: List[str] = field(default_factory=list)
    shared_indicators: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    recommended_playbook: str = ""
    kql_pivot_query: str = ""


class ThreatHunter:
    """Runs proactive hypothesis-driven hunts over tenant case telemetry."""

    def __init__(self) -> None:
        self._hypotheses: Dict[str, HuntHypothesis] = {
            h.hypothesis_id: h for h in BUILTIN_HYPOTHESES
        }

    def list_hypotheses(self) -> List[Dict[str, Any]]:
        return [asdict(h) for h in self._hypotheses.values()]

    def register_hypothesis(self, hypothesis: HuntHypothesis) -> None:
        self._hypotheses[hypothesis.hypothesis_id] = hypothesis

    def run_hunt(
        self,
        store: Any,
        *,
        tenant_id: str = "default",
        hypothesis_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        targets = (
            [self._hypotheses[hypothesis_id]]
            if hypothesis_id and hypothesis_id in self._hypotheses
            else list(self._hypotheses.values())
        )
        if hypothesis_id and hypothesis_id not in self._hypotheses:
            raise KeyError(f"Unknown hunt hypothesis '{hypothesis_id}'.")

        summaries = store.list_cases(limit=500, tenant_id=tenant_id)
        hydrated_cases = [
            store.get_case(s["case_id"], tenant_id=tenant_id)
            for s in summaries
        ]
        cases = [c for c in hydrated_cases if c]

        findings: List[Dict[str, Any]] = []
        for hyp in targets:
            matched_cases: List[str] = []
            indicators: Set[str] = set()
            matched_signals = 0

            for case in cases:
                blob_parts = [
                    str(case.get("title", "")),
                    str(case.get("rationale", "")),
                ]
                for a in case.get("alerts") or []:
                    blob_parts.append(str(a.get("title", "")))
                    blob_parts.append(str(a.get("message", "")))
                for ev in case.get("evidence") or []:
                    blob_parts.append(str(ev.get("tool_name", "")))
                    blob_parts.append(str(ev.get("output", "")))
                blob = " ".join(blob_parts).lower()

                hits = [kw for kw in hyp.keywords if kw in blob]
                if hits:
                    matched_cases.append(case["case_id"])
                    matched_signals += len(hits)
                    for ek in case.get("entity_keys") or []:
                        indicators.add(str(ek))

            if len(matched_cases) >= hyp.min_matching_alerts:
                conf = min(0.99, round(0.55 + 0.12 * len(matched_cases) + 0.05 * matched_signals, 2))
                findings.append(
                    asdict(
                        HuntFinding(
                            hypothesis_id=hyp.hypothesis_id,
                            hypothesis_name=hyp.name,
                            confidence=conf,
                            matched_case_ids=matched_cases,
                            shared_indicators=sorted(indicators)[:15],
                            mitre_techniques=list(hyp.mitre_techniques),
                            recommended_playbook=hyp.recommended_playbook,
                            kql_pivot_query=hyp.kql_template,
                        )
                    )
                )

        return {
            "hunt_id": f"HUNT-RUN-{uuid.uuid4().hex[:8].upper()}",
            "tenant_id": tenant_id,
            "executed_at": datetime.now(timezone.utc).isoformat(),
            "cases_scanned": len(cases),
            "hypotheses_evaluated": len(targets),
            "findings_count": len(findings),
            "findings": findings,
        }
