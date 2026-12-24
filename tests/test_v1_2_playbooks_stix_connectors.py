from __future__ import annotations

from api.server import AgenticSOCApp
from soc.tools.gcp_crowdstrike import (
    run_crowdstrike_contain_host,
    run_crowdstrike_host_lookup,
    run_gcp_audit_lookup,
)


def test_gcp_and_crowdstrike_connectors_mock_fallbacks():
    gcp = run_gcp_audit_lookup("192.168.1.50")
    assert gcp["mode"] == "mock"
    assert len(gcp["events"]) == 1

    cs = run_crowdstrike_host_lookup("web-03")
    assert cs["mode"] == "mock"
    assert cs["device_id"] == "aid-mock-web-03"

    contain = run_crowdstrike_contain_host("web-03")
    assert contain["mode"] == "mock"
    assert contain["action"] == "contain"


def test_declarative_playbooks_enforce_hitl_and_execute_after_approval():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        st_l, _, pbs = app.dispatch("GET", "/api/v1/playbooks")
        assert st_l == 200
        names = {p["name"] for p in pbs["playbooks"]}
        assert {"compromised_identity", "c2_beacon_isolation", "ransomware_containment"} <= names

        _, _, created = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {
                "title": "Outbound C2 Beacon",
                "message": "Host web-03 outbound c2 beacon to 192.168.1.50",
                "src_ip": "192.168.1.50",
                "device": {"hostname": "web-03"},
            },
        )
        cid = created["case_id"]

        # Without HITL approval, containment steps are blocked deterministically
        st_run, _, rep_blocked = app.dispatch(
            "POST",
            f"/api/v1/cases/{cid}/playbooks/c2_beacon_isolation/run",
            {"dry_run": False, "hitl_approved": False},
        )
        assert st_run == 200
        assert rep_blocked["summary"]["executed"] == 2  # read-only GCP + CrowdStrike lookups
        assert rep_blocked["summary"]["blocked"] == 2   # firewall_block_ip + crowdstrike_contain_host

        # Approve case via HITL, then re-run playbook -> all 4 steps execute
        app.dispatch(
            "POST",
            f"/api/v1/cases/{cid}/approve",
            {"approved": True, "analyst": "tier2-lead"},
        )
        st_run2, _, rep_ok = app.dispatch(
            "POST",
            f"/api/v1/cases/{cid}/playbooks/c2_beacon_isolation/run",
            {"dry_run": False},
        )
        assert st_run2 == 200
        assert rep_ok["summary"]["executed"] == 4
        assert rep_ok["summary"]["blocked"] == 0
        assert len(rep_ok["rollback_plan"]) == 2
        assert len(rep_ok["execution_sha256"]) == 64
    finally:
        app.close()


def test_stix_2_1_export_and_import_enrichment():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        # Import a STIX 2.1 indicator bundle
        stix_in = {
            "type": "bundle",
            "spec_version": "2.1",
            "id": "bundle--11111111-1111-1111-1111-111111111111",
            "objects": [
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--22222222-2222-2222-2222-222222222222",
                    "name": "APT C2 Node",
                    "pattern_type": "stix",
                    "pattern": "[ipv4-addr:value = '203.0.113.77']",
                }
            ],
        }
        st_imp, _, imp_res = app.dispatch("POST", "/api/v1/intel/stix", stix_in)
        assert st_imp == 201
        assert imp_res["imported_indicators"] == 1

        # Ingest matching alert -> automatically enriched with STIX hit
        st_a, _, alert_res = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {
                "title": "Suspicious Egress",
                "message": "Outbound beacon detected to 203.0.113.77 from host app-01",
                "dst_endpoint": {"ip": "203.0.113.77"},
            },
        )
        assert st_a == 201
        assert len(alert_res.get("stix_matches", [])) == 1

        # Export correlated case back out as a valid STIX 2.1 bundle
        cid = alert_res["case_id"]
        st_exp, _, bundle = app.dispatch("GET", f"/api/v1/cases/{cid}/stix")
        assert st_exp == 200
        assert bundle["type"] == "bundle"
        assert bundle["spec_version"] == "2.1"
        types = {o["type"] for o in bundle["objects"]}
        assert {"incident", "indicator", "relationship"} <= types
    finally:
        app.close()
