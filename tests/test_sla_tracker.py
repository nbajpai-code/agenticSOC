from __future__ import annotations

from datetime import datetime, timedelta, timezone

from api.server import AgenticSOCApp
from soc.sla import compute_tenant_sla


def test_sla_tracker_measures_mttr_and_detects_breaches():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        _, _, c = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {
                "title": "Critical Ransomware",
                "message": "Ransomware mass file encryption on fin-01",
                "severity_id": 5,
            },
            tenant_id="sla-org",
        )
        # Immediately after ingestion -> 100% compliant
        now = datetime.now(timezone.utc)
        ok_sla = compute_tenant_sla(app.store, tenant_id="sla-org", now=now + timedelta(minutes=2))
        assert ok_sla["total_cases"] == 1
        assert ok_sla["breached_count"] == 0
        assert ok_sla["sla_compliance_pct"] == 100.0

        # 45 minutes later while still open -> exceeds 15-min critical SLA
        breach_sla = compute_tenant_sla(
            app.store, tenant_id="sla-org", now=now + timedelta(minutes=45)
        )
        assert breach_sla["breached_count"] == 1
        assert breach_sla["breached_cases"][0]["case_id"] == c["case_id"]
        assert breach_sla["sla_compliance_pct"] == 0.0
    finally:
        app.close()
