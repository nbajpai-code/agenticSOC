"""SOC KPI, MTTD/MTTR, and Executive CISO SLA Scorecard Engine (agenticSOC v3.4).

Computes Mean Time to Detect (MTTD), Mean Time to Respond/Contain (MTTR),
P95 containment latency, false-positive ratio, SLA compliance percentage, and
emits a canonical SHA-256 executive scorecard digest.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Any, Dict, Sequence


@dataclass(frozen=True)
class ClosedIncident:
    incident_id: str
    severity: str  # critical | high | medium | low
    detect_minutes: float
    contain_minutes: float
    false_positive: bool = False
    auto_contained: bool = False


SLA_CONTAIN_LIMIT_MIN = {"critical": 15.0, "high": 60.0, "medium": 240.0, "low": 1440.0}


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.ceil((pct / 100.0) * len(sorted_vals))) - 1))
    return sorted_vals[idx]


def compute_soc_kpi_scorecard(incidents: Sequence[ClosedIncident]) -> Dict[str, Any]:
    """Compute executive SOC KPI metrics and SLA attainment with SHA-256 attestation."""
    if not incidents:
        raise ValueError("incidents must not be empty")

    detect_times = sorted(i.detect_minutes for i in incidents)
    contain_times = sorted(i.contain_minutes for i in incidents)
    fp_count = sum(1 for i in incidents if i.false_positive)
    auto_count = sum(1 for i in incidents if i.auto_contained)

    sla_met = 0
    for inc in incidents:
        limit = SLA_CONTAIN_LIMIT_MIN.get(inc.severity.lower(), 240.0)
        if inc.contain_minutes <= limit:
            sla_met += 1

    n = len(incidents)
    core = {
        "total_incidents": n,
        "mttd_minutes": round(sum(detect_times) / n, 2),
        "mttr_minutes": round(sum(contain_times) / n, 2),
        "p95_contain_minutes": round(_percentile(contain_times, 95.0), 2),
        "false_positive_rate_pct": round((fp_count / n) * 100.0, 2),
        "autonomous_containment_rate_pct": round((auto_count / n) * 100.0, 2),
        "sla_attainment_pct": round((sla_met / n) * 100.0, 2),
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {**core, "attestation_sha256": hashlib.sha256(canonical).hexdigest()}
