from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from api.openapi import build_openapi_spec
from api.server import AgenticSOCApp
from soc.attack_graph import build_case_attack_graph, build_tenant_attack_summary
from soc.navigator import export_attack_navigator_layer
from soc.rules import DetectionRuleEngine
from soc.store import CaseStore

REPO_ROOT = Path(__file__).resolve().parent.parent


def _seed_multistage_case(app: AgenticSOCApp, tenant_id: str = "v32") -> str:
    _, _, r1 = app.dispatch(
        "POST",
        "/api/v1/alerts",
        {
            "title": "Internal Network Port Scan",
            "message": "High-rate nmap port scan from 192.168.1.50 targeting subnet 10.0.4.0/24",
            "src_endpoint": {"ip": "192.168.1.50"},
            "severity_id": 3,
        },
        tenant_id=tenant_id,
    )
    _, _, r2 = app.dispatch(
        "POST",
        "/api/v1/alerts",
        {
            "title": "SSH Brute Force Admin Login",
            "message": "15 failed login attempts from 192.168.1.50 targeting admin followed by a success on host web-03",
            "src_endpoint": {"ip": "192.168.1.50"},
            "actor": {"user": {"name": "admin"}},
            "device": {"hostname": "web-03"},
            "severity_id": 4,
        },
        tenant_id=tenant_id,
    )
    _, _, r3 = app.dispatch(
        "POST",
        "/api/v1/alerts",
        {
            "title": "Outbound C2 Beacon & Encoded PowerShell",
            "message": "Host web-03 initiated outbound C2 beacon to 192.168.1.50 after encoded powershell command",
            "dst_endpoint": {"ip": "192.168.1.50"},
            "device": {"hostname": "web-03"},
            "severity_id": 5,
        },
        tenant_id=tenant_id,
    )
    assert r1["case_id"] == r2["case_id"] == r3["case_id"]
    return r1["case_id"]


def test_attack_graph_kill_chain_pivots_blast_radius_and_mermaid():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        cid = _seed_multistage_case(app, tenant_id="graph-t")
        st, _, env = app.dispatch("GET", f"/api/v3/cases/{cid}/graph", tenant_id="graph-t")
        assert st == 200
        assert env["api_version"] == "3.0"
        g = env["data"]
        assert g["case_id"] == cid
        assert g["blast_radius"]["score"] >= 60
        assert g["blast_radius"]["tier"] in ("high", "critical")
        assert len(g["kill_chain"]) >= 3
        assert any(p["entity"] == "ip:192.168.1.50" and p["alert_count"] == 3 for p in g["pivot_entities"])
        assert g["mermaid"].startswith("flowchart LR")
        assert "PROGRESSED_TO" in g["mermaid"]

        # Tenant-wide attack graph summary
        st_sum, _, sum_env = app.dispatch("GET", "/api/v3/graph/summary", tenant_id="graph-t")
        assert st_sum == 200
        assert sum_env["data"]["cases_analyzed"] == 1
        assert sum_env["data"]["highest_risk_case_id"] == cid

        # Executive brief now surfaces blast radius
        st_b, _, b_env = app.dispatch("GET", f"/api/v3/cases/{cid}/brief", tenant_id="graph-t")
        assert st_b == 200
        assert b_env["data"]["blast_radius_score"] == g["blast_radius"]["score"]
        assert "Blast Radius Score" in b_env["data"]["markdown"]

        # Unknown case returns 404
        st_404, _, _ = app.dispatch("GET", "/api/v3/cases/CASE-DOESNOTEXIST/graph", tenant_id="graph-t")
        assert st_404 == 404
    finally:
        app.close()


def test_mitre_attack_navigator_v45_export():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        cid = _seed_multistage_case(app, tenant_id="nav-t")
        st, _, layer = app.dispatch("GET", "/api/v3/mitre/navigator", tenant_id="nav-t")
        assert st == 200
        assert layer["domain"] == "enterprise-attack"
        assert layer["versions"]["navigator"] == "4.5"
        tech_ids = {t["techniqueID"] for t in layer["techniques"]}
        assert {"T1046", "T1110", "T1071", "T1059"}.issubset(tech_ids)
        assert layer["x_agenticsoc_summary"]["cases_analyzed"] == 1

        # Single-case filter
        st_c, _, single_layer = app.dispatch(
            "GET", f"/api/v3/mitre/navigator?case_id={cid}", tenant_id="nav-t"
        )
        assert st_c == 200
        assert cid in single_layer["name"]
    finally:
        app.close()


def test_detection_rule_engine_live_ingest_registration_and_backtest():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        # List built-in rules
        st, _, env = app.dispatch("GET", "/api/v3/rules", tenant_id="rules-t")
        assert st == 200
        assert env["data"]["rule_count"] >= 4
        assert len(env["data"]["ruleset_sha256"]) == 64

        # Built-in RULE-002 matches encoded powershell and recommends c2_beacon_isolation
        st_in, _, ingested = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {
                "title": "Suspicious Encoded PowerShell",
                "message": "Host app-09 ran encoded powershell command contacting 198.51.100.77",
                "severity": "medium",
            },
            tenant_id="rules-t",
        )
        assert st_in == 201
        assert any(m["rule_id"] == "RULE-002" for m in ingested["rule_matches"])
        assert "c2_beacon_isolation" in ingested["recommended_playbooks"]

        # Register custom escalation rule
        st_reg, _, reg_env = app.dispatch(
            "POST",
            "/api/v3/rules",
            {
                "rule_id": "RULE-900",
                "title": "K8s Secret Exfil Escalation",
                "description": "Escalate serviceaccount token theft to critical",
                "action": "escalate",
                "keywords": ["serviceaccount token"],
                "target_severity": "critical",
                "tags": ["kubernetes"],
            },
            tenant_id="rules-t",
        )
        assert st_reg == 201
        assert reg_env["data"]["rule"]["rule_id"] == "RULE-900"

        # Custom rule escalates live alert severity from low -> critical
        st_k8s, _, k8s_res = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {
                "title": "Pod Token Access",
                "message": "Suspicious read of serviceaccount token on host k8s-node-2",
                "severity": "low",
            },
            tenant_id="rules-t",
        )
        assert st_k8s == 201
        assert k8s_res["severity"] == "critical"
        assert any(m["rule_id"] == "RULE-900" for m in k8s_res["rule_matches"])

        # Dry-run backtest against historical tenant cases
        st_bt, _, bt_env = app.dispatch(
            "POST",
            "/api/v3/rules/test",
            {
                "rule": {
                    "rule_id": "RULE-CANDIDATE",
                    "title": "PowerShell Hunter",
                    "action": "tag",
                    "regex_patterns": [r"powershell"],
                }
            },
            tenant_id="rules-t",
        )
        assert st_bt == 200
        assert bt_env["data"]["cases_scanned"] == 2
        assert bt_env["data"]["cases_matched"] == 1

        # Invalid regex returns 400
        st_bad, _, _ = app.dispatch(
            "POST",
            "/api/v3/rules",
            {
                "rule_id": "RULE-BAD",
                "title": "Broken Regex",
                "action": "tag",
                "regex_patterns": ["[unclosed"],
            },
            tenant_id="rules-t",
        )
        assert st_bad == 400
    finally:
        app.close()


def test_v3_2_openapi_console_and_cli(tmp_path: Path):
    spec = build_openapi_spec()
    for route in (
        "/api/v3/cases/{case_id}/graph",
        "/api/v3/graph/summary",
        "/api/v3/mitre/navigator",
        "/api/v3/rules",
        "/api/v3/rules/test",
    ):
        assert route in spec["paths"]

    # CLI: rules + graph + navigator on a temp DB
    db_file = tmp_path / "cli_v32.db"
    app = AgenticSOCApp(db_path=db_file)
    try:
        cid = _seed_multistage_case(app, tenant_id="default")
    finally:
        app.close()

    rules_proc = subprocess.run(
        [sys.executable, "-m", "soc.cli", "rules"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert len(json.loads(rules_proc.stdout)["rules"]) >= 4

    graph_proc = subprocess.run(
        [sys.executable, "-m", "soc.cli", "graph", cid, "--db", str(db_file), "--format", "mermaid"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert graph_proc.stdout.strip().startswith("flowchart LR")

    nav_proc = subprocess.run(
        [sys.executable, "-m", "soc.cli", "navigator", "--db", str(db_file)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(nav_proc.stdout)["domain"] == "enterprise-attack"

    # Console UI exposes v3.2 controls
    app2 = AgenticSOCApp(db_path=":memory:")
    try:
        st_ui, _, html = app2.dispatch("GET", "/")
        assert st_ui == 200
        assert "/api/v3/mitre/navigator" in html
        assert "loadAttackGraph" in html
        assert "loadCustody" in html
        assert "runHunt" in html
    finally:
        app2.close()
