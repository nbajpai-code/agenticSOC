from __future__ import annotations

from api.server import AgenticSOCApp
from soc.agents.detection_agent import analyze_false_positives, generate_tuning_bundle
from soc.correlator import IncidentCorrelator
from soc.store import CaseStore


def test_detection_agent_generates_sigma_kql_and_spl_for_recurring_fp():
    store = CaseStore(":memory:")
    correlator = IncidentCorrelator(store)

    for _ in range(3):
        correlator.ingest(
            {
                "title": "Scheduled Nightly Backup Completed",
                "message": "Scheduled nightly backup from host db-01 to internal backup vault",
                "host": "db-01",
                "severity": "low",
            }
        )

    recs = analyze_false_positives(store, min_occurrences=2)
    assert len(recs) == 1
    rec = recs[0]
    assert rec.occurrences == 3
    assert "host:db-01" in rec.entity_keys
    assert "condition: selection and not filter_benign" in rec.sigma_yaml
    assert 'Computer == "db-01"' in rec.sentinel_kql
    assert 'host="db-01"' in rec.splunk_spl
    store.close()


def test_detection_agent_respects_min_occurrences_and_includes_rejected_cases():
    store = CaseStore(":memory:")
    correlator = IncidentCorrelator(store)

    # Single FP should not trigger min_occurrences=2
    correlator.ingest({"title": "One-off Benign Alert", "message": "Routine health check", "severity": "low"})
    assert analyze_false_positives(store, min_occurrences=2) == []

    # Analyst-rejected incident with 2 alerts SHOULD trigger tuning recommendation
    r1 = correlator.ingest({"title": "Authorized Scanner Noise", "message": "nmap port scan from 10.1.1.5", "src_ip": "10.1.1.5"})
    correlator.ingest({"title": "Authorized Scanner Noise", "message": "nmap port scan from 10.1.1.5", "src_ip": "10.1.1.5"})
    store.record_hitl_decision(r1.case_id, approved=False, analyst="niraj", note="Known Qualys scanner")

    bundle = generate_tuning_bundle(store, min_occurrences=2)
    assert bundle["recommendations_count"] == 1
    assert "10.1.1.5" in bundle["recommendations"][0]["sentinel_kql"]
    store.close()


def test_api_tuning_endpoint_returns_recommendations():
    app = AgenticSOCApp(db_path=":memory:")
    for _ in range(2):
        app.dispatch(
            "POST",
            "/api/v1/alerts",
            {"title": "LB Health Probe", "message": "Load balancer health check on host web-01", "host": "web-01", "severity": "low"},
        )
    status, _, payload = app.dispatch("GET", "/api/v1/tuning?min_occurrences=2")
    assert status == 200
    assert payload["recommendations_count"] == 1
    assert "sigma_yaml" in payload["recommendations"][0]
    app.close()
