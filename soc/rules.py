"""
Live Declarative Detection-as-Code Rule Engine for agenticSOC (v3.2.0).

Supports deterministic Sigma-inspired detection, enrichment, playbook-suggestion,
and maintenance-suppression rules evaluated at alert ingestion time, plus safe
dry-run backtesting against existing tenant cases before activation.

Zero extra dependencies (Python stdlib only).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import re
from typing import Any, Dict, List, Optional

from soc.ocsf import SEVERITY_ORDER, max_severity

VALID_ACTIONS = ("escalate", "suppress", "tag", "trigger_playbook")


@dataclass
class DetectionRule:
    rule_id: str
    title: str
    description: str
    action: str  # escalate | suppress | tag | trigger_playbook
    keywords: List[str] = field(default_factory=list)
    regex_patterns: List[str] = field(default_factory=list)
    min_severity: str = "low"
    target_severity: Optional[str] = None
    mitre_id: Optional[str] = None
    playbook: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    enabled: bool = True

    def matches(self, text: str, severity: str = "medium") -> List[str]:
        """Return list of matched trigger strings if the rule matches, else empty list."""
        if not self.enabled:
            return []
        if SEVERITY_ORDER.get(severity.lower(), 2) < SEVERITY_ORDER.get(self.min_severity.lower(), 1):
            return []
        lowered = text.lower()
        hits: List[str] = []
        for kw in self.keywords:
            if kw.lower() in lowered:
                hits.append(f"keyword:{kw}")
        for pat in self.regex_patterns:
            try:
                if re.search(pat, text, flags=re.IGNORECASE):
                    hits.append(f"regex:{pat}")
            except re.error:
                continue
        return hits

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def default_detection_rules() -> List[DetectionRule]:
    """Return built-in deterministic SOC detection & suppression rules."""
    return [
        DetectionRule(
            rule_id="RULE-001",
            title="Privileged Account Compromise Escalation",
            description="Escalate alerts combining admin/root credential activity with brute-force or suspicious login.",
            action="escalate",
            keywords=["admin login", "root login", "domain admin", "compromised account"],
            min_severity="medium",
            target_severity="critical",
            mitre_id="T1078",
            playbook="compromised_identity",
            tags=["identity", "privesc"],
        ),
        DetectionRule(
            rule_id="RULE-002",
            title="Encoded Command & Living-off-the-Land Execution",
            description="Tag and recommend isolation on obfuscated PowerShell or reverse-shell execution.",
            action="trigger_playbook",
            keywords=["encoded powershell", "encoded command", "reverse shell", "bash -c"],
            regex_patterns=[r"powershell[^\n]*-(?:enc|encodedcommand)\b"],
            min_severity="medium",
            target_severity="high",
            mitre_id="T1059",
            playbook="c2_beacon_isolation",
            tags=["lotl", "execution"],
        ),
        DetectionRule(
            rule_id="RULE-003",
            title="Ransomware Rapid Encryption Containment",
            description="Escalate ransomware or mass encryption indicators to critical and recommend containment playbook.",
            action="escalate",
            keywords=["ransomware", "encrypted files", "ransom note", "vssadmin delete shadows"],
            min_severity="low",
            target_severity="critical",
            mitre_id="T1486",
            playbook="ransomware_containment",
            tags=["impact", "ransomware"],
        ),
        DetectionRule(
            rule_id="RULE-004",
            title="Approved Scheduled Backup Maintenance Suppression",
            description="Suppress low-severity scheduled nightly backup telemetry within approved maintenance windows.",
            action="suppress",
            keywords=["scheduled nightly backup", "approved maintenance window"],
            min_severity="low",
            tags=["maintenance", "benign-noise"],
        ),
    ]


class DetectionRuleEngine:
    """In-memory registry, real-time evaluator, and historical backtester for Detection-as-Code rules."""

    def __init__(self, rules: Optional[List[DetectionRule]] = None) -> None:
        self._rules: Dict[str, DetectionRule] = {}
        for r in (rules if rules is not None else default_detection_rules()):
            self._rules[r.rule_id] = r

    def list_rules(self) -> List[Dict[str, Any]]:
        return [self._rules[rid].to_dict() for rid in sorted(self._rules.keys())]

    def get_rule(self, rule_id: str) -> Optional[DetectionRule]:
        return self._rules.get(rule_id)

    def digest(self) -> str:
        canonical = json.dumps(self.list_rules(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def register_rule(self, payload: Dict[str, Any]) -> DetectionRule:
        rule_id = str(payload.get("rule_id") or "").strip().upper()
        title = str(payload.get("title") or "").strip()
        action = str(payload.get("action") or "tag").strip().lower()
        if not rule_id or not title:
            raise ValueError("Fields 'rule_id' and 'title' are required.")
        if action not in VALID_ACTIONS:
            raise ValueError(f"Unsupported action '{action}'. Must be one of {VALID_ACTIONS}.")

        keywords = [str(k).strip() for k in (payload.get("keywords") or []) if str(k).strip()]
        regex_patterns = [str(p).strip() for p in (payload.get("regex_patterns") or []) if str(p).strip()]
        if not keywords and not regex_patterns:
            raise ValueError("Rule must define at least one keyword or regex_pattern.")
        for pat in regex_patterns:
            try:
                re.compile(pat)
            except re.error as exc:
                raise ValueError(f"Invalid regex pattern '{pat}': {exc}") from exc

        rule = DetectionRule(
            rule_id=rule_id,
            title=title,
            description=str(payload.get("description") or ""),
            action=action,
            keywords=keywords,
            regex_patterns=regex_patterns,
            min_severity=str(payload.get("min_severity") or "low").lower(),
            target_severity=(
                str(payload["target_severity"]).lower()
                if payload.get("target_severity")
                else None
            ),
            mitre_id=str(payload["mitre_id"]) if payload.get("mitre_id") else None,
            playbook=str(payload["playbook"]) if payload.get("playbook") else None,
            tags=[str(t).strip() for t in (payload.get("tags") or []) if str(t).strip()],
            enabled=bool(payload.get("enabled", True)),
        )
        self._rules[rule.rule_id] = rule
        return rule

    def evaluate_text(self, text: str, *, severity: str = "medium") -> Dict[str, Any]:
        """Evaluate all enabled rules against an alert's text and severity."""
        matched_rules: List[Dict[str, Any]] = []
        effective_severity = severity.lower()
        suppressed = False
        recommended_playbooks: List[str] = []
        tags: List[str] = []

        for rid in sorted(self._rules.keys()):
            rule = self._rules[rid]
            hits = rule.matches(text, severity=effective_severity)
            if not hits:
                continue
            matched_rules.append(
                {
                    "rule_id": rule.rule_id,
                    "title": rule.title,
                    "action": rule.action,
                    "matched_on": hits,
                    "mitre_id": rule.mitre_id,
                    "playbook": rule.playbook,
                }
            )
            for t in rule.tags:
                if t not in tags:
                    tags.append(t)
            if rule.playbook and rule.playbook not in recommended_playbooks:
                recommended_playbooks.append(rule.playbook)
            if rule.action == "escalate" and rule.target_severity:
                effective_severity = max_severity(effective_severity, rule.target_severity)  # type: ignore[arg-type]
            elif rule.action == "suppress" and severity.lower() in ("low", "medium"):
                suppressed = True

        # Never suppress if an escalation rule also matched (fail-safe)
        if any(m["action"] in ("escalate", "trigger_playbook") for m in matched_rules):
            suppressed = False

        return {
            "matched_count": len(matched_rules),
            "matches": matched_rules,
            "effective_severity": effective_severity,
            "suppressed": suppressed,
            "recommended_playbooks": recommended_playbooks,
            "tags": tags,
        }

    def backtest_rule(
        self,
        rule_payload: Dict[str, Any],
        store: Any,
        *,
        tenant_id: str = "default",
        limit: int = 200,
    ) -> Dict[str, Any]:
        """Dry-run a candidate rule against historical tenant cases without mutating state."""
        temp_engine = DetectionRuleEngine(rules=[])
        candidate = temp_engine.register_rule(rule_payload)
        cases = store.list_cases(limit=limit, tenant_id=tenant_id)
        matched_cases: List[Dict[str, Any]] = []

        for c in cases:
            full = store.get_case(c["case_id"], tenant_id=tenant_id)
            if not full:
                continue
            corpus_parts = [str(full.get("title", "")), str(full.get("rationale", ""))]
            for a in full.get("alerts") or []:
                corpus_parts.append(str(a.get("title", "")))
                corpus_parts.append(str(a.get("message", "")))
            combined = " ".join(corpus_parts)
            hits = candidate.matches(combined, severity=str(full.get("severity", "medium")))
            if hits:
                matched_cases.append(
                    {
                        "case_id": c["case_id"],
                        "title": full.get("title"),
                        "severity": full.get("severity"),
                        "triage_decision": full.get("triage_decision"),
                        "matched_on": hits,
                    }
                )

        total = len(cases)
        return {
            "rule": candidate.to_dict(),
            "tenant_id": tenant_id,
            "cases_scanned": total,
            "cases_matched": len(matched_cases),
            "match_rate_pct": round((len(matched_cases) / total) * 100.0, 2) if total else 0.0,
            "matches": matched_cases,
        }
