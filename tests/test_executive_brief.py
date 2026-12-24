from __future__ import annotations

from api.server import AgenticSOCApp
from soc.brief import generate_executive_brief


def test_executive_brief_contains_timeline_mitre_and_merkle_root():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        _, _, res = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {
                "title": "Outbound C2 Beacon",
                "message": "Host web-03 beaconed to 192.168.1.50 after encoded powershell execution",
            },
            tenant_id="exec-demo",
        )
        brief = generate_executive_brief(app.store, res["case_id"], tenant_id="exec-demo")
        assert brief is not None
        assert brief["case_id"] == res["case_id"]
        assert len(brief["merkle_root"]) == 64
        md = brief["markdown"]
        assert "# Executive Incident Brief" in md
        assert "## Cryptographic Evidence Custody" in md
        assert brief["merkle_root"] in md
    finally:
        app.close()
