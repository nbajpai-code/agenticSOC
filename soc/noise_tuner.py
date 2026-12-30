"""Autonomous detection-rule drift and SOC alert-fatigue noise optimization engine."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Dict, List, Sequence, Tuple


@dataclass(frozen=True)
class RuleTelemetry:
    """Historical alert quality telemetry for a single SIEM/EDR detection rule."""

    rule_id: str
    rule_name: str
    total_alerts: int
    true_positives: int
    false_positives: int
    avg_triage_minutes: float = 5.0
    top_noisy_entities: Tuple[str, ...] = ()


@dataclass(frozen=True)
class RuleTuningRecommendation:
    """Actionable tuning recommendation to reduce SOC alert fatigue."""

    rule_id: str
    rule_name: str
    precision: float
    false_positive_rate: float
    analyst_hours_wasted: float
    action: str  # KEEP | TUNE_THRESHOLD | ADD_ENTITY_EXCLUSION | DISABLE_OR_REWRITE
    suppression_candidates: List[str]
    rationale: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class NoiseOptimizationReport:
    """Aggregate SOC detection-rule noise and recoverable Tier-1 analyst capacity report."""

    total_rules: int
    noisy_rules: int
    total_fp_alerts: int
    recoverable_analyst_hours: float
    recommendations: List[RuleTuningRecommendation]
    digest_sha256: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "total_rules": self.total_rules,
            "noisy_rules": self.noisy_rules,
            "total_fp_alerts": self.total_fp_alerts,
            "recoverable_analyst_hours": self.recoverable_analyst_hours,
            "recommendations": [r.to_dict() for r in self.recommendations],
            "digest_sha256": self.digest_sha256,
        }


def analyze_alert_noise(
    rule_metrics: Sequence[RuleTelemetry],
    *,
    max_fpr: float = 0.50,
    min_alerts_for_tuning: int = 10,
) -> NoiseOptimizationReport:
    """Evaluate SIEM/EDR detection-rule precision, FPR, and wasted Tier-1 analyst hours."""
    if not (0.0 < max_fpr < 1.0):
        raise ValueError("max_fpr must be strictly in (0.0, 1.0).")
    if min_alerts_for_tuning <= 0:
        raise ValueError("min_alerts_for_tuning must be positive.")

    recs: List[RuleTuningRecommendation] = []
    total_fp = 0
    recoverable_hours = 0.0
    noisy_count = 0

    for rm in rule_metrics:
        if not rm.rule_id.strip():
            raise ValueError("rule_id cannot be empty.")
        if rm.total_alerts < 0 or rm.true_positives < 0 or rm.false_positives < 0:
            raise ValueError("Alert counts must be non-negative.")
        if rm.true_positives + rm.false_positives > rm.total_alerts:
            raise ValueError("true_positives + false_positives cannot exceed total_alerts.")
        if rm.avg_triage_minutes <= 0:
            raise ValueError("avg_triage_minutes must be positive.")

        labeled = rm.true_positives + rm.false_positives
        precision = (rm.true_positives / labeled) if labeled > 0 else 1.0
        fpr = (rm.false_positives / labeled) if labeled > 0 else 0.0
        wasted_hrs = (rm.false_positives * rm.avg_triage_minutes) / 60.0
        total_fp += rm.false_positives

        suppression: List[str] = []
        if labeled < min_alerts_for_tuning or fpr <= max_fpr:
            action = "KEEP"
            rationale = (
                f"Rule precision {precision:.0%} (FPR {fpr:.0%}) is within target threshold."
            )
        elif fpr >= 0.85 and rm.true_positives == 0:
            action = "DISABLE_OR_REWRITE"
            noisy_count += 1
            recoverable_hours += wasted_hrs
            rationale = (
                f"Zero true positives across {labeled} alerts ({rm.false_positives} FPs); disable or rewrite logic."
            )
        elif rm.top_noisy_entities:
            action = "ADD_ENTITY_EXCLUSION"
            noisy_count += 1
            suppression = list(rm.top_noisy_entities)
            recoverable_hours += wasted_hrs * 0.70
            rationale = (
                f"High FPR ({fpr:.0%}) driven by recurring entities; add scoped allowlist/exclusion."
            )
        else:
            action = "TUNE_THRESHOLD"
            noisy_count += 1
            recoverable_hours += wasted_hrs * 0.50
            rationale = (
                f"FPR ({fpr:.0%}) exceeds {max_fpr:.0%}; raise aggregation window or severity threshold."
            )

        recs.append(
            RuleTuningRecommendation(
                rule_id=rm.rule_id.strip(),
                rule_name=rm.rule_name,
                precision=round(precision, 4),
                false_positive_rate=round(fpr, 4),
                analyst_hours_wasted=round(wasted_hrs, 2),
                action=action,
                suppression_candidates=suppression,
                rationale=rationale,
            )
        )

    recs.sort(key=lambda r: (-r.analyst_hours_wasted, r.rule_id))
    sig = json.dumps(
        {
            "total_rules": len(recs),
            "noisy_rules": noisy_count,
            "actions": [{"id": r.rule_id, "action": r.action} for r in recs],
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(sig.encode("utf-8")).hexdigest()

    return NoiseOptimizationReport(
        total_rules=len(recs),
        noisy_rules=noisy_count,
        total_fp_alerts=total_fp,
        recoverable_analyst_hours=round(recoverable_hours, 2),
        recommendations=recs,
        digest_sha256=digest,
    )
