"""Unified CLI entrypoint for agenticSOC (zero-dep core with lazy LLM loading)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from soc.__version__ import __version__


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentic-soc",
        description="agenticSOC — Open-source Glass-Box Agentic Security Operations Center",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"agentic-soc {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", help="Run the Glass-Box Webhook API & Console")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--db", default="agentic_soc.db")
    p_serve.add_argument("--window", type=int, default=60)

    p_comp = sub.add_parser("compliance", help="Export signed OWASP ASI & NIST AI RMF audit bundle")
    p_comp.add_argument("--db", default="agentic_soc.db")
    p_comp.add_argument("--tenant", default="default")

    sub.add_parser("db-sql", help="Print idempotent PostgreSQL v2.0 schema migration DDL")

    p_hunt = sub.add_parser("hunt", help="Run autonomous hypothesis-driven threat hunt")
    p_hunt.add_argument("--db", default="agentic_soc.db")
    p_hunt.add_argument("--tenant", default="default")
    p_hunt.add_argument("--hypothesis", default=None)

    p_graph = sub.add_parser("graph", help="Build incident attack graph, blast radius, and Mermaid diagram")
    p_graph.add_argument("case_id", help="Target case ID (e.g., CASE-XXXXXXXX)")
    p_graph.add_argument("--db", default="agentic_soc.db")
    p_graph.add_argument("--tenant", default="default")
    p_graph.add_argument("--format", choices=["json", "mermaid"], default="json")

    p_nav = sub.add_parser("navigator", help="Export MITRE ATT&CK Navigator v4.5 layer JSON")
    p_nav.add_argument("--db", default="agentic_soc.db")
    p_nav.add_argument("--tenant", default="default")
    p_nav.add_argument("--case", dest="case_id", default=None)

    sub.add_parser("rules", help="List built-in Detection-as-Code rules and SHA-256 digest")

    p_pt = sub.add_parser("purple-team", help="Run isolated autonomous purple-team & OWASP ASI01 readiness harness")
    p_pt.add_argument("--scenario", action="append", dest="scenarios", default=None)

    p_enrich = sub.add_parser("enrich", help="Enrich an IOC indicator (IP, domain, user, hash)")
    p_enrich.add_argument("indicator", help="Indicator to enrich (e.g., 185.220.101.42 or user:admin)")
    p_enrich.add_argument("--db", default="agentic_soc.db")
    p_enrich.add_argument("--tenant", default="default")

    p_handoff = sub.add_parser("handoff", help="Generate 24/7 SOC Shift Handoff Digest")
    p_handoff.add_argument("--db", default="agentic_soc.db")
    p_handoff.add_argument("--tenant", default="default")
    p_handoff.add_argument("--shift", default="Current Shift")
    p_handoff.add_argument("--format", choices=["json", "markdown"], default="markdown")

    p_iam = sub.add_parser("iam-audit", help="Run Cloud IAM / Non-Human Identity privilege-escalation audit")
    p_iam.add_argument("--max-key-age-days", type=int, default=90)
    p_iam.add_argument("--stale-days", type=int, default=60)

    p_noise = sub.add_parser("noise-audit", help="Run autonomous detection-rule drift and alert-fatigue noise audit")
    p_noise.add_argument("--max-fpr", type=float, default=0.50)

    args = parser.parse_args(argv)

    if args.command == "serve":
        from api.server import AgenticSOCServer

        server = AgenticSOCServer(
            (args.host, args.port), db_path=args.db, window_minutes=args.window
        )
        print(
            f"agenticSOC v{__version__} listening on http://{args.host}:{args.port}/"
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0

    if args.command == "compliance":
        from soc.compliance import generate_compliance_bundle
        from soc.policy import PolicyEngine
        from soc.store import CaseStore

        store = CaseStore(args.db)
        try:
            bundle = generate_compliance_bundle(store, PolicyEngine(), tenant_id=args.tenant)
            print(json.dumps(bundle, indent=2))
        finally:
            store.close()
        return 0

    if args.command == "db-sql":
        from soc.storage import generate_postgres_migration_sql

        print(generate_postgres_migration_sql(), end="")
        return 0

    if args.command == "hunt":
        from soc.hunter import ThreatHunter
        from soc.store import CaseStore

        store = CaseStore(args.db)
        try:
            report = ThreatHunter().run_hunt(
                store, tenant_id=args.tenant, hypothesis_id=args.hypothesis
            )
            print(json.dumps(report, indent=2))
        finally:
            store.close()
        return 0

    if args.command == "graph":
        from soc.attack_graph import build_case_attack_graph
        from soc.store import CaseStore

        store = CaseStore(args.db)
        try:
            case = store.get_case(args.case_id, tenant_id=args.tenant)
            if not case:
                print(f"Case '{args.case_id}' not found.", file=sys.stderr)
                return 1
            graph = build_case_attack_graph(case)
            if args.format == "mermaid":
                print(graph["mermaid"])
            else:
                print(json.dumps(graph, indent=2))
        finally:
            store.close()
        return 0

    if args.command == "navigator":
        from soc.navigator import export_attack_navigator_layer
        from soc.store import CaseStore

        store = CaseStore(args.db)
        try:
            layer = export_attack_navigator_layer(
                store, tenant_id=args.tenant, case_id=args.case_id
            )
            print(json.dumps(layer, indent=2))
        finally:
            store.close()
        return 0

    if args.command == "rules":
        from soc.rules import DetectionRuleEngine

        engine = DetectionRuleEngine()
        print(
            json.dumps(
                {"rules": engine.list_rules(), "ruleset_sha256": engine.digest()},
                indent=2,
            )
        )
        return 0

    if args.command == "purple-team":
        from soc.purple_team import run_purple_team_assessment

        report = run_purple_team_assessment(scenario_ids=args.scenarios)
        print(json.dumps(report, indent=2))
        return 0 if report["all_invariants_passed"] else 1

    if args.command == "enrich":
        from soc.enrichment import enrich_indicator
        from soc.store import CaseStore

        store = CaseStore(args.db)
        try:
            res = enrich_indicator(args.indicator, store=store, tenant_id=args.tenant)
            print(json.dumps(res, indent=2))
        finally:
            store.close()
        return 0

    if args.command == "handoff":
        from soc.handoff import generate_shift_handoff
        from soc.store import CaseStore

        store = CaseStore(args.db)
        try:
            report = generate_shift_handoff(
                store, tenant_id=args.tenant, shift_label=args.shift
            )
            if args.format == "markdown":
                print(report["markdown"], end="")
            else:
                print(json.dumps(report, indent=2))
        finally:
            store.close()
        return 0

    if args.command == "iam-audit":
        from soc.iam_drift import IdentityPrincipal, audit_iam_principals

        sample = [
            IdentityPrincipal(
                principal_id="svc-ci-deployer",
                principal_type="service_account",
                permissions=("iam:PassRole", "lambda:CreateFunction", "sts:AssumeRole"),
                key_age_days=145,
                external_trust=True,
                last_used_days=2,
            ),
            IdentityPrincipal(
                principal_id="svc-metrics-reader",
                principal_type="service_account",
                permissions=("cloudwatch:GetMetricData",),
                key_age_days=15,
                last_used_days=1,
            ),
        ]
        report = audit_iam_principals(
            sample,
            max_key_age_days=args.max_key_age_days,
            stale_days=args.stale_days,
        )
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    if args.command == "noise-audit":
        from soc.noise_tuner import RuleTelemetry, analyze_alert_noise

        sample_rules = [
            RuleTelemetry(
                rule_id="SIGMA-001",
                rule_name="Internal Port Scan Detection",
                total_alerts=80,
                true_positives=12,
                false_positives=68,
                avg_triage_minutes=5.0,
                top_noisy_entities=("qualys-scanner-01",),
            ),
            RuleTelemetry(
                rule_id="SIGMA-002",
                rule_name="LSASS Memory Access",
                total_alerts=25,
                true_positives=23,
                false_positives=2,
                avg_triage_minutes=8.0,
            ),
        ]
        report = analyze_alert_noise(sample_rules, max_fpr=args.max_fpr)
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
