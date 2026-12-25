#!/usr/bin/env python3
"""
Event-driven Webhook Ingestion API & Glass-Box Case Trace Viewer for agenticSOC.

Zero extra dependencies (Python stdlib ThreadingHTTPServer + SQLite CaseStore).

Run:
    python3 api/server.py --host 127.0.0.1 --port 8000
Open:
    http://127.0.0.1:8000/
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from api.openapi import build_openapi_spec  # noqa: E402
from soc.__version__ import __version__  # noqa: E402
from soc.adapters import SUPPORTED_VENDORS, adapt_vendor_webhook  # noqa: E402
from soc.agents.detection_agent import generate_tuning_bundle  # noqa: E402
from soc.attack_graph import (  # noqa: E402
    build_case_attack_graph,
    build_tenant_attack_summary,
)
from soc.brief import generate_executive_brief  # noqa: E402
from soc.bus import AlertEventBus  # noqa: E402
from soc.compliance import generate_compliance_bundle  # noqa: E402
from soc.correlator import IncidentCorrelator  # noqa: E402
from soc.custody import build_custody_certificate, verify_custody_certificate  # noqa: E402
from soc.enrichment import enrich_case_iocs, enrich_indicator  # noqa: E402
from soc.handoff import generate_shift_handoff  # noqa: E402
from soc.hunter import ThreatHunter  # noqa: E402
from soc.memory import IncidentMemoryIndex  # noqa: E402
from soc.navigator import export_attack_navigator_layer  # noqa: E402
from soc.outbox import DeliveryOutbox  # noqa: E402
from soc.playbooks import PlaybookEngine  # noqa: E402
from soc.policy import PolicyEngine  # noqa: E402
from soc.policy_sandbox import simulate_policy_manifest  # noqa: E402
from soc.purple_team import run_purple_team_assessment  # noqa: E402
from soc.rules import DetectionRuleEngine  # noqa: E402
from soc.sarif import export_case_to_sarif  # noqa: E402
from soc.security import (  # noqa: E402
    SecurityConfig,
    TokenBucketRateLimiter,
    verify_webhook_signature,
)
from soc.sla import compute_tenant_sla  # noqa: E402
from soc.stix import StixIntelStore, export_case_to_stix  # noqa: E402
from soc.storage import (  # noqa: E402
    POSTGRES_MIGRATIONS,
    SQLiteCaseRepository,
    create_repository,
)
from soc.telemetry import TraceRecorder, render_prometheus_metrics  # noqa: E402
from soc.tenant import TenantRegistry  # noqa: E402

CONSOLE_HTML_PATH = Path(__file__).resolve().parent / "console.html"

DEMO_ALERTS = [
    {
        "class_uid": 4001,
        "severity_id": 3,
        "finding_info": {"title": "Internal Network Port Scan Detected"},
        "message": "High-rate nmap port scanning from 192.168.1.50 across 512 TCP ports on subnet 10.0.4.0/24",
        "src_endpoint": {"ip": "192.168.1.50"},
        "metadata": {"product": {"name": "Elastic Security"}},
    },
    {
        "class_uid": 3002,
        "severity_id": 4,
        "finding_info": {"title": "SSH Brute Force Followed by Admin Login"},
        "message": "15 failed login attempts from 192.168.1.50 targeting admin followed by a success on host web-03",
        "src_endpoint": {"ip": "192.168.1.50"},
        "actor": {"user": {"name": "admin"}},
        "device": {"hostname": "web-03"},
        "metadata": {"product": {"name": "Microsoft Sentinel"}},
    },
    {
        "class_uid": 2004,
        "severity_id": 5,
        "finding_info": {"title": "Outbound C2 Beacon & Suspicious PowerShell"},
        "message": "Host web-03 initiated outbound C2 beacon to 192.168.1.50 after encoded powershell command",
        "dst_endpoint": {"ip": "192.168.1.50"},
        "device": {"hostname": "web-03"},
        "metadata": {"product": {"name": "Splunk SIEM"}},
    },
    {
        "class_uid": 2004,
        "severity_id": 2,
        "finding_info": {"title": "Scheduled Nightly Backup Completed"},
        "message": "Scheduled nightly backup transferred 12 GB from db-01 to internal backup-vault during approved window",
        "device": {"hostname": "db-01"},
        "metadata": {"product": {"name": "Wazuh"}},
    },
]


class AgenticSOCApp:
    """Transport-agnostic application router backing the HTTP server and tests."""

    def __init__(
        self,
        db_path: str | Path = "agentic_soc.db",
        window_minutes: int = 60,
        security: Optional[SecurityConfig] = None,
    ) -> None:
        repo = create_repository(db_path)
        self.store: SQLiteCaseRepository = repo  # type: ignore[assignment]
        self.correlator = IncidentCorrelator(self.store, window_minutes=window_minutes)
        self.policy = PolicyEngine()
        self.playbooks = PlaybookEngine(self.policy)
        self.stix_intel = StixIntelStore()
        self.tenants = TenantRegistry()
        self.telemetry = TraceRecorder()
        self.bus = AlertEventBus()
        self.memory = IncidentMemoryIndex()
        self.outbox = DeliveryOutbox()
        self.hunter = ThreatHunter()
        self.rules = DetectionRuleEngine()
        self.security = security or SecurityConfig()
        self.rate_limiter = TokenBucketRateLimiter(
            rate_per_sec=self.security.rate_limit_rps,
            burst=self.security.rate_limit_burst,
        )
        self.security_counters: Dict[str, int] = {
            "rate_limited": 0,
            "sig_failures": 0,
            "auth_failures": 0,
        }

    def _v2_envelope(
        self, data: Any, *, tenant_id: str, extra_meta: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        meta: Dict[str, Any] = {"tenant_id": tenant_id, "version": __version__}
        if extra_meta:
            meta.update(extra_meta)
        return {"api_version": "2.0", "data": data, "meta": meta}

    def _v3_envelope(
        self, data: Any, *, tenant_id: str, extra_meta: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        meta: Dict[str, Any] = {"tenant_id": tenant_id, "version": __version__}
        if extra_meta:
            meta.update(extra_meta)
        return {"api_version": "3.0", "data": data, "meta": meta}

    def _ingest_single_alert(self, raw_alert: Any, active_tenant: str, start_ns: int) -> Dict[str, Any]:
        result = self.correlator.ingest(raw_alert, tenant_id=active_tenant)
        case_after = self.store.get_case(result.case_id, tenant_id=active_tenant) or {}
        stix_hits = self.stix_intel.match_case(case_after)
        if stix_hits:
            self.store.record_evidence(
                result.case_id,
                "stix_threat_intel",
                f"entity_keys={case_after.get('entity_keys', [])}",
                json.dumps({"matches": stix_hits}),
            )

        alerts_list = case_after.get("alerts") or []
        latest_alert = alerts_list[-1] if alerts_list else {}
        eval_text = (
            f"{latest_alert.get('title', '')} {latest_alert.get('message', '')}".strip()
            or str(raw_alert)
        )
        rule_eval = self.rules.evaluate_text(eval_text, severity=result.severity)
        effective_severity = result.severity
        if rule_eval["matched_count"] > 0:
            effective_severity = rule_eval["effective_severity"]
            if effective_severity != result.severity:
                self.store.update_case(result.case_id, severity=effective_severity)
            self.store.record_evidence(
                result.case_id,
                "detection_rule_engine",
                f"alert_id={result.alert_id}; rules={[m['rule_id'] for m in rule_eval['matches']]}",
                json.dumps(rule_eval),
            )

        self.tenants.record_usage(
            active_tenant,
            model="heuristic",
            alerts_delta=1,
            cases_delta=1 if result.is_new_case else 0,
        )
        self.telemetry.record_span(
            "soc.ingest_alert",
            start_ns=start_ns,
            tenant_id=active_tenant,
            attributes={
                "soc.case_id": result.case_id,
                "soc.severity": effective_severity,
                "soc.is_new_case": result.is_new_case,
                "soc.alert_count": result.alert_count,
                "soc.stix_hits": len(stix_hits),
                "soc.rule_hits": rule_eval["matched_count"],
            },
        )
        resp_body = asdict(result)
        resp_body["severity"] = effective_severity
        if stix_hits:
            resp_body["stix_matches"] = stix_hits
        if rule_eval["matched_count"] > 0:
            resp_body["rule_matches"] = rule_eval["matches"]
            if rule_eval["recommended_playbooks"]:
                resp_body["recommended_playbooks"] = rule_eval["recommended_playbooks"]
            if rule_eval["suppressed"]:
                resp_body["rule_suppressed"] = True
        return resp_body

    def close(self) -> None:
        self.store.close()

    def dispatch(
        self,
        method: str,
        raw_path: str,
        body: Optional[Dict[str, Any]] = None,
        *,
        tenant_id: str = "default",
        headers: Optional[Dict[str, str]] = None,
        raw_body: Optional[bytes] = None,
    ) -> Tuple[int, str, Any]:
        """Dispatch a request and return (status_code, content_type, payload)."""
        import time

        start_ns = time.time_ns()
        parsed = urlparse(raw_path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        upper = method.upper()
        norm_headers = {k.lower(): v for k, v in (headers or {}).items()}
        active_tenant = (
            (query.get("tenant_id") or [norm_headers.get("x-tenant-id") or tenant_id])[0]
            or "default"
        ).strip().lower()

        # Public liveness, metrics, and schema routes bypass tenant rate/auth enforcement
        if upper == "GET" and path == "/metrics":
            prom = render_prometheus_metrics(
                self.store,
                self.tenants,
                security_counters=self.security_counters,
                detection_rules_count=len(self.rules.list_rules()),
            )
            return int(HTTPStatus.OK), "text/plain; version=0.0.4; charset=utf-8", prom

        if upper == "GET" and path == "/api/v1/openapi.json":
            return int(HTTPStatus.OK), "application/json; charset=utf-8", build_openapi_spec()

        # API security middleware for /api/* routes
        if path.startswith("/api/"):
            if self.security.require_api_key:
                api_key = norm_headers.get("x-api-key") or ""
                authed_tenant = self.tenants.authenticate_api_key(api_key)
                if not authed_tenant:
                    self.security_counters["auth_failures"] += 1
                    return (
                        int(HTTPStatus.UNAUTHORIZED),
                        "application/json; charset=utf-8",
                        {"error": "Missing or invalid X-API-Key."},
                    )
                active_tenant = authed_tenant

            allowed, retry_after = self.rate_limiter.allow(active_tenant)
            if not allowed:
                self.security_counters["rate_limited"] += 1
                return (
                    int(HTTPStatus.TOO_MANY_REQUESTS),
                    "application/json; charset=utf-8",
                    {
                        "error": f"Rate limit exceeded for tenant '{active_tenant}'.",
                        "retry_after": retry_after,
                    },
                )

            if (
                upper == "POST"
                and path == "/api/v1/alerts"
                and self.security.webhook_secret
            ):
                body_bytes = (
                    raw_body
                    if raw_body is not None
                    else json.dumps(body or {}, separators=(",", ":")).encode("utf-8")
                )
                ok, reason = verify_webhook_signature(
                    body_bytes,
                    norm_headers.get("x-soc-signature-256"),
                    self.security.webhook_secret,
                    timestamp_header=norm_headers.get("x-soc-timestamp"),
                    max_skew_seconds=self.security.max_signature_skew_seconds,
                )
                if not ok:
                    self.security_counters["sig_failures"] += 1
                    return (
                        int(HTTPStatus.UNAUTHORIZED),
                        "application/json; charset=utf-8",
                        {"error": reason},
                    )

        if upper == "GET":
            if path == "/":
                html = (
                    CONSOLE_HTML_PATH.read_text(encoding="utf-8")
                    if CONSOLE_HTML_PATH.exists()
                    else "<h1>agenticSOC API</h1>"
                )
                return int(HTTPStatus.OK), "text/html; charset=utf-8", html

            if path == "/health":
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    {
                        "status": "ok",
                        "service": "agenticSOC",
                        "version": __version__,
                        "db": self.store.db_path,
                    },
                )

            if path == "/api/v3/sla":
                sla = compute_tenant_sla(self.store, tenant_id=active_tenant)
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(sla, tenant_id=active_tenant),
                )

            if path == "/api/v3/handoff":
                shift_label = (query.get("shift") or ["Current Shift"])[0]
                handoff = generate_shift_handoff(
                    self.store,
                    tenant_id=active_tenant,
                    outbox=self.outbox,
                    bus=self.bus,
                    hunter=self.hunter,
                    shift_label=shift_label,
                )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(handoff, tenant_id=active_tenant),
                )

            if path.startswith("/api/v3/cases/") and path.endswith("/enrich"):
                case_id = path[len("/api/v3/cases/") : -len("/enrich")].strip("/")
                enriched = enrich_case_iocs(
                    self.store,
                    case_id,
                    stix_intel=self.stix_intel,
                    tenant_id=active_tenant,
                )
                if not enriched:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(enriched, tenant_id=active_tenant),
                )

            if path == "/api/v3/graph/summary":
                summary = build_tenant_attack_summary(self.store, tenant_id=active_tenant)
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(summary, tenant_id=active_tenant),
                )

            if path.startswith("/api/v3/cases/") and path.endswith("/graph"):
                case_id = path[len("/api/v3/cases/") : -len("/graph")].strip("/")
                case = self.store.get_case(case_id, tenant_id=active_tenant)
                if not case:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                graph = build_case_attack_graph(case)
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(graph, tenant_id=active_tenant),
                )

            if path == "/api/v3/mitre/navigator":
                target_case = (query.get("case_id") or [None])[0]
                layer = export_attack_navigator_layer(
                    self.store,
                    tenant_id=active_tenant,
                    case_id=target_case,
                )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    layer,
                )

            if path == "/api/v3/rules":
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(
                        {
                            "rules": self.rules.list_rules(),
                            "rule_count": len(self.rules.list_rules()),
                            "ruleset_sha256": self.rules.digest(),
                        },
                        tenant_id=active_tenant,
                    ),
                )

            if path.startswith("/api/v3/cases/") and path.endswith("/sarif"):
                case_id = path[len("/api/v3/cases/") : -len("/sarif")].strip("/")
                case = self.store.get_case(case_id, tenant_id=active_tenant)
                if not case:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                return (
                    int(HTTPStatus.OK),
                    "application/sarif+json; charset=utf-8",
                    export_case_to_sarif(case),
                )

            if path.startswith("/api/v3/cases/") and path.endswith("/brief"):
                case_id = path[len("/api/v3/cases/") : -len("/brief")].strip("/")
                brief = generate_executive_brief(self.store, case_id, tenant_id=active_tenant)
                if not brief:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(brief, tenant_id=active_tenant),
                )

            if path == "/api/v3/hunts/hypotheses":
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(self.hunter.list_hypotheses(), tenant_id=active_tenant),
                )

            if path.startswith("/api/v3/cases/") and path.endswith("/custody"):
                case_id = path[len("/api/v3/cases/") : -len("/custody")].strip("/")
                cert = build_custody_certificate(self.store, case_id, tenant_id=active_tenant)
                if not cert:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(cert, tenant_id=active_tenant),
                )

            if path == "/api/v2/cases":
                status_filter = (query.get("status") or [None])[0]
                try:
                    page_limit = max(1, min(100, int((query.get("limit") or ["20"])[0])))
                except ValueError:
                    page_limit = 20
                try:
                    offset = max(0, int((query.get("cursor") or ["0"])[0]))
                except ValueError:
                    offset = 0
                all_cases = self.store.list_cases(
                    status=status_filter, limit=1000, tenant_id=active_tenant
                )
                page = all_cases[offset : offset + page_limit]
                has_more = (offset + page_limit) < len(all_cases)
                next_cursor = str(offset + page_limit) if has_more else None
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v2_envelope(
                        page,
                        tenant_id=active_tenant,
                        extra_meta={
                            "total": len(all_cases),
                            "limit": page_limit,
                            "cursor": str(offset),
                            "next_cursor": next_cursor,
                            "has_more": has_more,
                        },
                    ),
                )

            if path.startswith("/api/v2/cases/") and path.endswith("/similar"):
                case_id = path[len("/api/v2/cases/") : -len("/similar")].strip("/")
                case = self.store.get_case(case_id, tenant_id=active_tenant)
                if not case:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                try:
                    top_k = max(1, min(20, int((query.get("top_k") or ["3"])[0])))
                except ValueError:
                    top_k = 3
                similar = self.memory.find_similar_cases(
                    self.store, case_id, tenant_id=active_tenant, top_k=top_k
                )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v2_envelope(
                        similar,
                        tenant_id=active_tenant,
                        extra_meta={"target_case_id": case_id, "top_k": top_k},
                    ),
                )

            if path == "/api/v2/dlq":
                records = self.bus.list_dlq(tenant_id=active_tenant)
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v2_envelope(
                        records,
                        tenant_id=active_tenant,
                        extra_meta={"count": len(records)},
                    ),
                )

            if path == "/api/v2/outbox":
                status_filter = (query.get("status") or [None])[0]
                items = self.outbox.list_items(tenant_id=active_tenant, status=status_filter)
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v2_envelope(
                        items,
                        tenant_id=active_tenant,
                        extra_meta={"count": len(items)},
                    ),
                )

            if path == "/api/v2/storage/migrations":
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v2_envelope(
                        {
                            "active_backend": getattr(self.store, "backend_name", "sqlite"),
                            "sqlite_applied": self.store.applied_migrations(),
                            "postgres_migrations": [
                                {"version": m.version, "description": m.description}
                                for m in POSTGRES_MIGRATIONS
                            ],
                        },
                        tenant_id=active_tenant,
                    ),
                )

            if path == "/api/v1/cases":
                status_filter = (query.get("status") or [None])[0]
                cases = self.store.list_cases(status=status_filter, tenant_id=active_tenant)
                all_cases = self.store.list_cases(limit=500, tenant_id=active_tenant)
                stats = {
                    "tenant_id": active_tenant,
                    "total_cases": len(all_cases),
                    "open_cases": sum(1 for c in all_cases if c["status"] == "open"),
                    "contained_cases": sum(1 for c in all_cases if c["status"] == "contained"),
                    "closed_cases": sum(1 for c in all_cases if c["status"] == "closed"),
                    "total_alerts": sum(int(c.get("alert_count", 0)) for c in all_cases),
                }
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    {"stats": stats, "cases": cases},
                )

            if path == "/api/v1/tuning":
                raw_min = (query.get("min_occurrences") or ["2"])[0]
                try:
                    min_occ = max(1, int(raw_min))
                except ValueError:
                    min_occ = 2
                bundle = generate_tuning_bundle(self.store, min_occurrences=min_occ)
                return int(HTTPStatus.OK), "application/json; charset=utf-8", bundle

            if path == "/api/v1/compliance/report":
                report = generate_compliance_bundle(
                    self.store, self.policy, tenant_id=active_tenant
                )
                return int(HTTPStatus.OK), "application/json; charset=utf-8", report

            if path == "/api/v1/metrics":
                metrics = self.tenants.get_metrics(active_tenant)
                return int(HTTPStatus.OK), "application/json; charset=utf-8", metrics

            if path == "/api/v1/traces":
                otlp = self.telemetry.export_otlp(tenant_id=active_tenant)
                return int(HTTPStatus.OK), "application/json; charset=utf-8", otlp

            if path == "/api/v1/playbooks":
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    {"playbooks": self.playbooks.list_playbooks()},
                )

            if path.startswith("/api/v1/cases/") and path.endswith("/stix"):
                case_id = path[len("/api/v1/cases/") : -len("/stix")].strip("/")
                case = self.store.get_case(case_id, tenant_id=active_tenant)
                if not case:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                return int(HTTPStatus.OK), "application/json; charset=utf-8", export_case_to_stix(case)

            if path.startswith("/api/v1/cases/"):
                case_id = path.split("/api/v1/cases/", 1)[1].strip("/")
                case = self.store.get_case(case_id, tenant_id=active_tenant)
                if not case:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                return int(HTTPStatus.OK), "application/json; charset=utf-8", case

            return (
                int(HTTPStatus.NOT_FOUND),
                "application/json; charset=utf-8",
                {"error": f"Route '{path}' not found."},
            )

        if upper == "POST":
            payload = body if isinstance(body, dict) else {}

            if path == "/api/v3/purple-team/run":
                scenario_ids = payload.get("scenario_ids")
                if scenario_ids is not None and not isinstance(scenario_ids, list):
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": "Field 'scenario_ids' must be a list of scenario IDs."},
                    )
                try:
                    assessment = run_purple_team_assessment(
                        policy=self.policy,
                        scenario_ids=[str(s) for s in scenario_ids] if scenario_ids else None,
                    )
                except KeyError as exc:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": str(exc)},
                    )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(assessment, tenant_id=active_tenant),
                )

            if path == "/api/v3/intel/enrich":
                indicator = str(payload.get("indicator") or "").strip()
                if not indicator:
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": "Field 'indicator' (non-empty string) is required."},
                    )
                enriched = enrich_indicator(
                    indicator,
                    store=self.store,
                    stix_intel=self.stix_intel,
                    tenant_id=active_tenant,
                )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(enriched, tenant_id=active_tenant),
                )

            if path == "/api/v3/rules":
                try:
                    rule = self.rules.register_rule(payload)
                except ValueError as exc:
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": str(exc)},
                    )
                return (
                    int(HTTPStatus.CREATED),
                    "application/json; charset=utf-8",
                    self._v3_envelope(
                        {"rule": rule.to_dict(), "ruleset_sha256": self.rules.digest()},
                        tenant_id=active_tenant,
                    ),
                )

            if path == "/api/v3/rules/test":
                rule_payload = payload.get("rule") if isinstance(payload.get("rule"), dict) else payload
                try:
                    report = self.rules.backtest_rule(
                        rule_payload, self.store, tenant_id=active_tenant
                    )
                except ValueError as exc:
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": str(exc)},
                    )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(report, tenant_id=active_tenant),
                )

            if path == "/api/v3/hunts/run":
                hyp_id = payload.get("hypothesis_id")
                try:
                    report = self.hunter.run_hunt(
                        self.store,
                        tenant_id=active_tenant,
                        hypothesis_id=str(hyp_id) if hyp_id else None,
                    )
                except KeyError as exc:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": str(exc)},
                    )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(report, tenant_id=active_tenant),
                )

            if path.startswith("/api/v3/cases/") and path.endswith("/custody/verify"):
                cert = payload.get("certificate") if "certificate" in payload else payload
                verification = verify_custody_certificate(cert)
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(verification, tenant_id=active_tenant),
                )

            if path == "/api/v3/policy/simulate":
                candidate = payload.get("manifest")
                if not isinstance(candidate, dict):
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": "Field 'manifest' (object) is required."},
                    )
                sim = simulate_policy_manifest(
                    self.policy,
                    candidate,
                    scenarios=payload.get("scenarios"),
                )
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v3_envelope(sim, tenant_id=active_tenant),
                )

            if path == "/api/v2/outbox/flush":
                summary = self.outbox.flush(tenant_id=active_tenant)
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    self._v2_envelope(summary, tenant_id=active_tenant),
                )

            if path.startswith("/api/v2/webhooks/"):
                vendor = path.split("/api/v2/webhooks/", 1)[1].strip("/")
                if not payload:
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": "Webhook payload cannot be empty."},
                    )
                try:
                    resolved_vendor, normalized = adapt_vendor_webhook(vendor, payload)
                except ValueError as exc:
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": str(exc), "supported_vendors": list(SUPPORTED_VENDORS)},
                    )
                idem_key = norm_headers.get("idempotency-key")
                resp_body, was_dup = self.bus.publish_one(
                    normalized,
                    tenant_id=active_tenant,
                    handler=lambda item, tid: self._ingest_single_alert(item, tid, start_ns),
                    idempotency_key=idem_key,
                )
                status = HTTPStatus.CREATED if (resp_body.get("is_new_case") and not was_dup) else HTTPStatus.OK
                return (
                    int(status),
                    "application/json; charset=utf-8",
                    self._v2_envelope(
                        resp_body,
                        tenant_id=active_tenant,
                        extra_meta={"adapter": resolved_vendor, "deduplicated": was_dup},
                    ),
                )

            if path == "/api/v2/alerts/batch":
                alerts = payload.get("alerts")
                if not isinstance(alerts, list) or not alerts:
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": "Field 'alerts' (non-empty list) is required."},
                    )
                idem_key = norm_headers.get("idempotency-key")
                summary = self.bus.publish_batch(
                    alerts,
                    tenant_id=active_tenant,
                    handler=lambda item, tid: self._ingest_single_alert(item, tid, start_ns),
                    batch_idempotency_key=idem_key,
                )
                return (
                    int(HTTPStatus.ACCEPTED),
                    "application/json; charset=utf-8",
                    self._v2_envelope(summary, tenant_id=active_tenant),
                )

            if path == "/api/v1/alerts":
                raw_alert: Any = payload.get("alert") if set(payload.keys()) == {"alert"} else payload
                if not raw_alert:
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": "Alert payload cannot be empty."},
                    )
                idem_key = norm_headers.get("idempotency-key")
                resp_body, was_dup = self.bus.publish_one(
                    raw_alert,
                    tenant_id=active_tenant,
                    handler=lambda item, tid: self._ingest_single_alert(item, tid, start_ns),
                    idempotency_key=idem_key,
                )
                status = HTTPStatus.CREATED if (resp_body.get("is_new_case") and not was_dup) else HTTPStatus.OK
                if was_dup:
                    resp_body["deduplicated"] = True
                return int(status), "application/json; charset=utf-8", resp_body

            if path == "/api/v1/intel/stix":
                try:
                    summary = self.stix_intel.import_bundle(payload)
                except ValueError as exc:
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": str(exc)},
                    )
                return int(HTTPStatus.CREATED), "application/json; charset=utf-8", summary

            if path.startswith("/api/v1/cases/") and "/playbooks/" in path and path.endswith("/run"):
                inner = path[len("/api/v1/cases/") : -len("/run")].strip("/")
                parts = inner.split("/playbooks/", 1)
                if len(parts) != 2:
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": "Expected /api/v1/cases/{case_id}/playbooks/{name}/run"},
                    )
                case_id, pb_name = parts[0].strip("/"), parts[1].strip("/")
                case = self.store.get_case(case_id, tenant_id=active_tenant)
                if not case:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                dry_run = bool(payload.get("dry_run", True))
                hitl_approved = bool(payload.get("hitl_approved", False))
                try:
                    report = self.playbooks.run_playbook(
                        pb_name, case, dry_run=dry_run, hitl_approved=hitl_approved
                    )
                except KeyError as exc:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": str(exc)},
                    )
                self.store.record_evidence(
                    case_id,
                    f"playbook:{pb_name}",
                    f"dry_run={dry_run}; hitl_approved={report['hitl_approved']}",
                    json.dumps(report),
                )
                return int(HTTPStatus.OK), "application/json; charset=utf-8", report

            if path == "/api/v1/demo/seed":
                results = [
                    asdict(self.correlator.ingest(a, tenant_id=active_tenant))
                    for a in DEMO_ALERTS
                ]
                self.tenants.record_usage(
                    active_tenant,
                    model="heuristic",
                    alerts_delta=len(results),
                    cases_delta=sum(1 for r in results if r["is_new_case"]),
                )
                return (
                    int(HTTPStatus.CREATED),
                    "application/json; charset=utf-8",
                    {"seeded": len(results), "tenant_id": active_tenant, "results": results},
                )

            if path.startswith("/api/v1/cases/") and path.endswith("/approve"):
                case_id = path[len("/api/v1/cases/") : -len("/approve")].strip("/")
                if "approved" not in payload or not isinstance(payload["approved"], bool):
                    return (
                        int(HTTPStatus.BAD_REQUEST),
                        "application/json; charset=utf-8",
                        {"error": "Field 'approved' (boolean) is required."},
                    )
                updated = self.store.record_hitl_decision(
                    case_id,
                    approved=payload["approved"],
                    analyst=str(payload.get("analyst") or "soc-analyst"),
                    note=str(payload.get("note") or ""),
                )
                if not updated:
                    return (
                        int(HTTPStatus.NOT_FOUND),
                        "application/json; charset=utf-8",
                        {"error": f"Case '{case_id}' not found."},
                    )
                self.outbox.enqueue(
                    tenant_id=active_tenant,
                    event_type="hitl_decision",
                    target="soar_webhook",
                    payload={
                        "case_id": case_id,
                        "approved": payload["approved"],
                        "analyst": str(payload.get("analyst") or "soc-analyst"),
                    },
                )
                return int(HTTPStatus.OK), "application/json; charset=utf-8", updated

            return (
                int(HTTPStatus.NOT_FOUND),
                "application/json; charset=utf-8",
                {"error": f"Route '{path}' not found."},
            )

        return (
            int(HTTPStatus.METHOD_NOT_ALLOWED),
            "application/json; charset=utf-8",
            {"error": f"Method '{upper}' not allowed."},
        )


class AgenticSOCServer(ThreadingHTTPServer):
    """ThreadingHTTPServer wrapping AgenticSOCApp."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        *,
        db_path: str | Path = "agentic_soc.db",
        window_minutes: int = 60,
    ) -> None:
        self.app = AgenticSOCApp(db_path=db_path, window_minutes=window_minutes)
        super().__init__(server_address, AgenticSOCHandler)

    def server_close(self) -> None:
        try:
            self.app.close()
        finally:
            super().server_close()


class AgenticSOCHandler(BaseHTTPRequestHandler):
    server: AgenticSOCServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _write_response(
        self,
        status: int,
        content_type: str,
        payload: Any,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        raw = (
            payload.encode("utf-8")
            if isinstance(payload, str)
            else json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        if self.path.startswith("/api/v1/"):
            self.send_header("Deprecation", "true")
            self.send_header("Sunset", "2027-06-30")
        for hk, hv in (extra_headers or {}).items():
            self.send_header(hk, hv)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], bytes, Optional[str]]:
        length = int(self.headers.get("Content-Length") or 0)
        if length == 0:
            return {}, b"", None
        if length > 1_048_576:
            return None, b"", "Payload exceeds 1 MB limit."
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, raw, f"Invalid JSON payload: {exc}"
        if not isinstance(data, dict):
            return None, raw, "JSON body must be an object."
        return data, raw, None

    def do_GET(self) -> None:  # noqa: N802
        hdrs = {k: v for k, v in self.headers.items()}
        tenant_id = self.headers.get("X-Tenant-ID") or "default"
        status, ctype, payload = self.server.app.dispatch(
            "GET", self.path, tenant_id=tenant_id, headers=hdrs
        )
        self._write_response(status, ctype, payload)

    def do_POST(self) -> None:  # noqa: N802
        body, raw, err = self._read_json_body()
        if err is not None:
            self._write_response(
                int(HTTPStatus.BAD_REQUEST),
                "application/json; charset=utf-8",
                {"error": err},
            )
            return
        hdrs = {k: v for k, v in self.headers.items()}
        tenant_id = self.headers.get("X-Tenant-ID") or "default"
        status, ctype, payload = self.server.app.dispatch(
            "POST",
            self.path,
            body,
            tenant_id=tenant_id,
            headers=hdrs,
            raw_body=raw,
        )
        self._write_response(status, ctype, payload)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run agenticSOC Webhook API & Glass-Box Console.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--db", default="agentic_soc.db")
    parser.add_argument("--window", type=int, default=60, help="Correlation window in minutes.")
    args = parser.parse_args()

    server = AgenticSOCServer((args.host, args.port), db_path=args.db, window_minutes=args.window)
    print(f"agenticSOC Glass-Box Console & Webhook API listening on http://{args.host}:{args.port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down agenticSOC server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
