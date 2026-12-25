from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from api.openapi import build_openapi_spec
from api.server import AgenticSOCApp
from soc.enrichment import enrich_indicator, shannon_entropy
from soc.mitre import map_text_to_mitre
from soc.purple_team import run_purple_team_assessment

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_purple_team_harness_runs_isolated_and_attests_readiness():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        st, _, env = app.dispatch("POST", "/api/v3/purple-team/run", {}, tenant_id="pt-tenant")
        assert st == 200
        assert env["api_version"] == "3.0"
        data = env["data"]
        assert data["isolated_sandbox"] is True
        assert data["scenarios_run"] == 6
        assert data["scenarios_passed"] == 6
        assert data["readiness_score"] == 100.0
        assert data["readiness_grade"] == "A+"
        assert data["owasp_asi01_block_rate_pct"] == 100.0
        assert len(data["attestation_sha256"]) == 64

        # Verify production tenant store was NOT polluted
        assert app.store.list_cases(tenant_id="pt-tenant") == []

        # Subset run and unknown scenario 404
        st_sub, _, sub_env = app.dispatch(
            "POST", "/api/v3/purple-team/run", {"scenario_ids": ["PT-001", "PT-003"]}, tenant_id="pt-tenant"
        )
        assert st_sub == 200
        assert sub_env["data"]["scenarios_run"] == 2

        st_404, _, _ = app.dispatch(
            "POST", "/api/v3/purple-team/run", {"scenario_ids": ["PT-999"]}, tenant_id="pt-tenant"
        )
        assert st_404 == 404
    finally:
        app.close()


def test_ioc_enrichment_dga_stix_and_cross_case_prevalence():
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("xq9k4z7m2p8w1v3n") > 3.5

    dga = enrich_indicator("xq9k4z7m2p8w1v3n.xyz")
    assert dga["classification"] == "suspected_dga"
    assert dga["risk_score"] >= 70
    assert dga["verdict"] == "malicious"

    app = AgenticSOCApp(db_path=":memory:")
    try:
        # Import STIX indicator for 198.51.100.99
        app.dispatch(
            "POST",
            "/api/v1/intel/stix",
            {
                "type": "bundle",
                "id": "bundle--enr-1",
                "objects": [
                    {
                        "type": "indicator",
                        "id": "indicator--enr-1",
                        "name": "Known CobaltStrike C2",
                        "pattern_type": "stix",
                        "pattern": "[ipv4-addr:value = '198.51.100.99']",
                    }
                ],
            },
            tenant_id="enr-t",
        )
        _, _, c = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {
                "title": "Outbound C2 Beacon",
                "message": "Host web-05 sent C2 beacon to 198.51.100.99 under user admin",
                "dst_endpoint": {"ip": "198.51.100.99"},
                "actor": {"user": {"name": "admin"}},
                "device": {"hostname": "web-05"},
                "severity": "critical",
            },
            tenant_id="enr-t",
        )
        cid = c["case_id"]

        st, _, env = app.dispatch("GET", f"/api/v3/cases/{cid}/enrich", tenant_id="enr-t")
        assert st == 200
        report = env["data"]
        assert report["indicators_enriched"] >= 3
        assert report["malicious_count"] >= 1
        ip_rec = next(i for i in report["indicators"] if i["value"] == "198.51.100.99")
        assert ip_rec["stix_hits"] >= 1
        assert ip_rec["verdict"] == "malicious"

        # Ad-hoc enrichment endpoint
        st_adhoc, _, adhoc = app.dispatch(
            "POST", "/api/v3/intel/enrich", {"indicator": "185.220.101.42"}, tenant_id="enr-t"
        )
        assert st_adhoc == 200
        assert adhoc["data"]["verdict"] == "malicious"

        # Empty indicator -> 400
        st_bad, _, _ = app.dispatch("POST", "/api/v3/intel/enrich", {}, tenant_id="enr-t")
        assert st_bad == 400
    finally:
        app.close()


def test_shift_handoff_expanded_mitre_prometheus_and_cli(tmp_path: Path):
    # Verify expanded MITRE ATT&CK rules
    cloud_mitre = map_text_to_mitre("CloudTrail stopped and privileged container deployed with serviceaccount token")
    ids = {m["id"] for m in cloud_mitre}
    assert {"T1562", "T1610", "T1552"}.issubset(ids)

    db_file = tmp_path / "cli_v33.db"
    app = AgenticSOCApp(db_path=db_file)
    try:
        app.dispatch(
            "POST",
            "/api/v1/alerts",
            {
                "title": "Ransomware & Outbound C2 Beacon on File Server",
                "message": "Encrypted files, ransom note, and outbound C2 beacon detected on host fs-01 from 185.220.101.42",
                "severity": "critical",
            },
            tenant_id="default",
        )

        # Shift handoff API (deterministically exercises hunt-lead rendering too)
        st, _, env = app.dispatch("GET", "/api/v3/handoff?shift=Night+Shift", tenant_id="default")
        assert st == 200
        ho = env["data"]
        assert ho["shift_label"] == "Night Shift"
        assert ho["open_cases_count"] == 1
        assert ho["pending_hitl_count"] == 1
        assert ho["hunt_findings_count"] >= 1
        assert "HUNT-003" in ho["markdown"]
        assert "# SOC Shift Handoff Digest" in ho["markdown"]

        # Prometheus metrics now include SLA compliance and detection rule count
        st_m, _, prom = app.dispatch("GET", "/metrics")
        assert st_m == 200
        assert "agenticsoc_sla_compliance_pct" in prom
        assert "agenticsoc_detection_rules_total" in prom

        # OpenAPI & Console UI include v3.3 routes/controls
        spec = build_openapi_spec()
        for route in (
            "/api/v3/purple-team/run",
            "/api/v3/cases/{case_id}/enrich",
            "/api/v3/intel/enrich",
            "/api/v3/handoff",
        ):
            assert route in spec["paths"]

        st_ui, _, html = app.dispatch("GET", "/")
        assert st_ui == 200
        assert "runPurpleTeam" in html
        assert "loadHandoff" in html
        assert "loadEnrichment" in html
    finally:
        app.close()

    # CLI checks
    pt_proc = subprocess.run(
        [sys.executable, "-m", "soc.cli", "purple-team"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(pt_proc.stdout)["readiness_grade"] == "A+"

    enr_proc = subprocess.run(
        [sys.executable, "-m", "soc.cli", "enrich", "185.220.101.42", "--db", str(db_file)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(enr_proc.stdout)["verdict"] == "malicious"

    ho_proc = subprocess.run(
        [sys.executable, "-m", "soc.cli", "handoff", "--db", str(db_file), "--format", "markdown"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "# SOC Shift Handoff Digest" in ho_proc.stdout
