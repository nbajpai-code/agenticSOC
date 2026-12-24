from __future__ import annotations

from api.server import AgenticSOCApp
from scripts.attack_simulator import SIMULATION_SCENARIOS, run_simulation


def test_attack_simulator_dry_run_and_full_pipeline_correlation():
    dry = run_simulation("http://127.0.0.1:8000", dry_run=True)
    assert len(dry) == 6
    assert all(item["dry_run"] is True for item in dry)

    # Replay all 6 simulated scenarios directly through AgenticSOCApp
    app = AgenticSOCApp(db_path=":memory:")
    for item in SIMULATION_SCENARIOS:
        status, _, _ = app.dispatch("POST", "/api/v1/alerts", item["payload"], tenant_id="demo-mssp")
        assert status in (200, 201)

    # 4 attack stages correlate into 1 critical case; 2 backup alerts correlate into 1 benign case
    _, _, cases_payload = app.dispatch("GET", "/api/v1/cases", tenant_id="demo-mssp")
    assert cases_payload["stats"]["total_cases"] == 2
    assert cases_payload["stats"]["total_alerts"] == 6

    # Compliance report confirms ASI01 prompt injection was caught and SHA-256 chain is intact
    _, _, report = app.dispatch("GET", "/api/v1/compliance/report", tenant_id="demo-mssp")
    assert report["summary"]["evidence_integrity_verified"] is True
    assert report["summary"]["owasp_asi01_injections_blocked"] == 1

    # Detection Engineering Agent emits Sigma/KQL/SPL tuning rule for the 2 recurring backup alerts
    _, _, tuning = app.dispatch("GET", "/api/v1/tuning?min_occurrences=2", tenant_id="demo-mssp")
    assert tuning["recommendations_count"] == 1
    app.close()
