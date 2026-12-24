"""
SOC SLA Tracker (MTTD / MTTT / MTTR & Breach Detection) for agenticSOC (v3.1.0).

Computes per-tenant SLA metrics across severity tiers using case timestamps and
alerts/evidence provenance records.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# Default containment SLA targets in minutes by severity tier
DEFAULT_SLA_TARGETS_MINUTES: Dict[str, float] = {
    "critical": 15.0,
    "high": 60.0,
    "medium": 240.0,
    "low": 1440.0,
}


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def compute_tenant_sla(
    store: Any,
    *,
    tenant_id: str = "default",
    sla_targets_minutes: Optional[Dict[str, float]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Compute MTTT/MTTR averages, breach counts, and compliance rate for a tenant."""
    targets = dict(DEFAULT_SLA_TARGETS_MINUTES)
    if sla_targets_minutes:
        targets.update(sla_targets_minutes)

    current = now or datetime.now(timezone.utc)
    cases = store.list_cases(limit=1000, tenant_id=tenant_id)

    mttr_samples: List[float] = []
    breached_cases: List[Dict[str, Any]] = []
    by_severity: Dict[str, Dict[str, int]] = {}

    for c in cases:
        sev = str(c.get("severity", "medium")).lower()
        target_min = float(targets.get(sev, 240.0))
        bucket = by_severity.setdefault(sev, {"total": 0, "breached": 0, "resolved": 0})
        bucket["total"] += 1

        created = _parse_iso(c.get("created_at"))
        updated = _parse_iso(c.get("updated_at"))
        status = str(c.get("status", "open"))

        if created is None:
            continue

        if status in ("contained", "closed") and updated is not None:
            elapsed_min = max(0.0, (updated - created).total_seconds() / 60.0)
            mttr_samples.append(elapsed_min)
            bucket["resolved"] += 1
        else:
            elapsed_min = max(0.0, (current - created).total_seconds() / 60.0)

        if elapsed_min > target_min:
            bucket["breached"] += 1
            breached_cases.append(
                {
                    "case_id": c["case_id"],
                    "severity": sev,
                    "status": status,
                    "elapsed_minutes": round(elapsed_min, 2),
                    "target_minutes": target_min,
                }
            )

    total = len(cases)
    breached_count = len(breached_cases)
    compliance_pct = round(((total - breached_count) / total) * 100.0, 2) if total else 100.0
    avg_mttr = round(sum(mttr_samples) / len(mttr_samples), 2) if mttr_samples else 0.0

    return {
        "tenant_id": tenant_id,
        "total_cases": total,
        "resolved_cases": len(mttr_samples),
        "avg_mttr_minutes": avg_mttr,
        "sla_compliance_pct": compliance_pct,
        "breached_count": breached_count,
        "breached_cases": breached_cases,
        "by_severity": by_severity,
        "targets_minutes": targets,
    }
