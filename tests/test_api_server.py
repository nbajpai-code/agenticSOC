from __future__ import annotations

import pytest

from api.server import AgenticSOCApp


@pytest.fixture()
def app():
    instance = AgenticSOCApp(db_path=":memory:", window_minutes=60)
    yield instance
    instance.close()


def test_health_and_glass_box_console(app):
    status, ctype, payload = app.dispatch("GET", "/health")
    assert status == 200
    assert "application/json" in ctype
    assert payload["status"] == "ok"

    status, ctype, html = app.dispatch("GET", "/")
    assert status == 200
    assert "text/html" in ctype
    assert "Glass-Box Case Trace Console" in html


def test_webhook_ingestion_correlation_and_hitl_approval(app):
    s1, _, r1 = app.dispatch(
        "POST",
        "/api/v1/alerts",
        {
            "class_uid": 4001,
            "severity_id": 3,
            "title": "Port Scan from 192.168.1.50",
            "message": "Nmap port scan from 192.168.1.50",
            "src_ip": "192.168.1.50",
        },
    )
    assert s1 == 201
    assert r1["is_new_case"] is True
    case_id = r1["case_id"]

    s2, _, r2 = app.dispatch(
        "POST",
        "/api/v1/alerts",
        {"alert": "Critical outbound C2 beacon to 192.168.1.50 from host web-03"},
    )
    assert s2 == 200
    assert r2["is_new_case"] is False
    assert r2["case_id"] == case_id
    assert r2["alert_count"] == 2
    assert r2["severity"] == "critical"

    s3, _, case = app.dispatch("GET", f"/api/v1/cases/{case_id}")
    assert s3 == 200
    assert len(case["alerts"]) == 2
    assert len(case["evidence"]) >= 2
    assert all(len(e["sha256_hash"]) == 64 for e in case["evidence"])

    s4, _, approved_case = app.dispatch(
        "POST",
        f"/api/v1/cases/{case_id}/approve",
        {"approved": True, "analyst": "niraj", "note": "Isolate web-03 and block IP"},
    )
    assert s4 == 200
    assert approved_case["human_approved"] is True
    assert approved_case["status"] == "contained"


def test_demo_seed_endpoint_clusters_attack_chain(app):
    status, _, payload = app.dispatch("POST", "/api/v1/demo/seed", {})
    assert status == 201
    assert payload["seeded"] == 4

    status, _, cases_payload = app.dispatch("GET", "/api/v1/cases")
    assert status == 200
    # 3 attack alerts sharing 192.168.1.50 cluster into 1 incident + 1 benign backup = 2 cases
    assert cases_payload["stats"]["total_cases"] == 2
    assert cases_payload["stats"]["total_alerts"] == 4


def test_error_handling_404_and_400(app):
    s1, _, _ = app.dispatch("GET", "/api/v1/cases/CASE-DOESNOTEXIST")
    assert s1 == 404

    s2, _, _ = app.dispatch("POST", "/api/v1/alerts", {})
    assert s2 == 400

    s3, _, _ = app.dispatch("POST", "/api/v1/cases/CASE-123/approve", {"note": "missing bool"})
    assert s3 == 400
