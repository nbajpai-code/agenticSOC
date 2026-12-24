from __future__ import annotations

from api.server import AgenticSOCApp
from soc.sarif import export_case_to_sarif


def test_sarif_2_1_exporter_emits_valid_schema():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        _, _, created = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {
                "title": "SSH Brute Force",
                "message": "15 failed ssh logins from 192.168.1.50 targeting admin",
                "src_ip": "192.168.1.50",
            },
            tenant_id="sec-team",
        )
        case = app.store.get_case(created["case_id"], tenant_id="sec-team")
        sarif = export_case_to_sarif(case)

        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"]) == 1
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "agenticSOC"
        assert len(run["tool"]["driver"]["rules"]) >= 1
        assert len(run["results"]) == 1
        assert run["results"][0]["properties"]["case_id"] == created["case_id"]
    finally:
        app.close()
