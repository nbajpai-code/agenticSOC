from __future__ import annotations

from api.server import AgenticSOCApp


def test_v3_1_sarif_brief_and_sla_api_endpoints():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        _, _, c = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {"title": "SSH Brute Force", "message": "20 failed ssh logins from 192.168.1.50"},
            tenant_id="v31",
        )
        cid = c["case_id"]

        st_s, ctype_s, sarif = app.dispatch("GET", f"/api/v3/cases/{cid}/sarif", tenant_id="v31")
        assert st_s == 200
        assert "sarif+json" in ctype_s
        assert sarif["version"] == "2.1.0"

        st_b, _, brief_env = app.dispatch("GET", f"/api/v3/cases/{cid}/brief", tenant_id="v31")
        assert st_b == 200
        assert brief_env["api_version"] == "3.0"
        assert "# Executive Incident Brief" in brief_env["data"]["markdown"]

        st_sla, _, sla_env = app.dispatch("GET", "/api/v3/sla", tenant_id="v31")
        assert st_sla == 200
        assert sla_env["data"]["total_cases"] == 1
        assert sla_env["data"]["sla_compliance_pct"] == 100.0
    finally:
        app.close()
