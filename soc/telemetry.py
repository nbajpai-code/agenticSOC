"""
OpenTelemetry-compatible tracing & Prometheus metrics exporter for agenticSOC.

Zero extra dependencies (Python stdlib only). Emits OTLP-shaped JSON spans and
Prometheus 0.0.4 text exposition format.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
import time
from typing import Any, Deque, Dict, List, Optional
import uuid

from soc.__version__ import __version__
from soc.sla import compute_tenant_sla


@dataclass
class SpanRecord:
    trace_id: str
    span_id: str
    name: str
    start_time_unix_nano: int
    end_time_unix_nano: int
    status: str = "OK"
    tenant_id: str = "default"
    parent_span_id: Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_otlp_span(self) -> Dict[str, Any]:
        attrs = [
            {"key": k, "value": {"stringValue": str(v)}}
            for k, v in self.attributes.items()
        ]
        attrs.append({"key": "soc.tenant_id", "value": {"stringValue": self.tenant_id}})
        return {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "parentSpanId": self.parent_span_id or "",
            "name": self.name,
            "kind": 2,
            "startTimeUnixNano": str(self.start_time_unix_nano),
            "endTimeUnixNano": str(self.end_time_unix_nano),
            "attributes": attrs,
            "status": {"code": 1 if self.status == "OK" else 2, "message": self.status},
        }


class TraceRecorder:
    """In-memory ring buffer of OTLP-compatible spans."""

    def __init__(self, max_spans: int = 500) -> None:
        self._spans: Deque[SpanRecord] = deque(maxlen=max_spans)

    def record_span(
        self,
        name: str,
        *,
        start_ns: Optional[int] = None,
        end_ns: Optional[int] = None,
        status: str = "OK",
        tenant_id: str = "default",
        trace_id: Optional[str] = None,
        parent_span_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> SpanRecord:
        now = time.time_ns()
        span = SpanRecord(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            start_time_unix_nano=start_ns if start_ns is not None else now,
            end_time_unix_nano=end_ns if end_ns is not None else max(now, start_ns or now),
            status=status,
            tenant_id=tenant_id,
            parent_span_id=parent_span_id,
            attributes=dict(attributes or {}),
        )
        self._spans.append(span)
        return span

    def get_spans(self, *, tenant_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        items = list(self._spans)
        if tenant_id:
            items = [s for s in items if s.tenant_id == tenant_id]
        return [asdict(s) for s in items[-limit:]]

    def export_otlp(self, *, tenant_id: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
        items = list(self._spans)
        if tenant_id:
            items = [s for s in items if s.tenant_id == tenant_id]
        items = items[-limit:]
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": "agentic-soc"}},
                            {"key": "service.version", "value": {"stringValue": __version__}},
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "soc.telemetry", "version": __version__},
                            "spans": [s.to_otlp_span() for s in items],
                        }
                    ],
                }
            ]
        }


def _prom_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_metrics(
    store: Any,
    tenants: Any,
    *,
    security_counters: Optional[Dict[str, int]] = None,
    detection_rules_count: Optional[int] = None,
) -> str:
    """Render Prometheus text exposition format (version 0.0.4)."""
    lines: List[str] = [
        f'# HELP agenticsoc_build_info Build and version metadata for agenticSOC.',
        f'# TYPE agenticsoc_build_info gauge',
        f'agenticsoc_build_info{{version="{_prom_escape(__version__)}"}} 1',
    ]

    tenant_ids = sorted(set(["default"] + [t["tenant_id"] for t in tenants.list_tenants()]))

    lines.append("# HELP agenticsoc_cases_total Total cases per tenant and status.")
    lines.append("# TYPE agenticsoc_cases_total gauge")
    lines.append("# HELP agenticsoc_alerts_total Total alerts ingested per tenant.")
    lines.append("# TYPE agenticsoc_alerts_total counter")
    lines.append("# HELP agenticsoc_asi01_blocked_total OWASP ASI01 prompt injection alerts detected.")
    lines.append("# TYPE agenticsoc_asi01_blocked_total counter")
    lines.append("# HELP agenticsoc_tokens_total Total LLM tokens attributed to tenant.")
    lines.append("# TYPE agenticsoc_tokens_total counter")
    lines.append("# HELP agenticsoc_cost_usd_total Estimated USD cost attributed to tenant.")
    lines.append("# TYPE agenticsoc_cost_usd_total counter")

    for tid in tenant_ids:
        t_lbl = _prom_escape(tid)
        cases = store.list_cases(limit=1000, tenant_id=tid)
        by_status = {"open": 0, "contained": 0, "closed": 0}
        total_alerts = 0
        asi01_count = 0
        for c in cases:
            st = str(c.get("status", "open"))
            by_status[st] = by_status.get(st, 0) + 1
            total_alerts += int(c.get("alert_count", 0))
            full = store.get_case(c["case_id"], tenant_id=tid) or {}
            for ev in full.get("evidence", []):
                if ev.get("tool_name") in ("owasp_asi01_firewall", "owasp_asi01_guard") or ev.get("source") == "owasp_asi01_guard":
                    asi01_count += 1
        for st, count in sorted(by_status.items()):
            lines.append(f'agenticsoc_cases_total{{tenant="{t_lbl}",status="{_prom_escape(st)}"}} {count}')
        lines.append(f'agenticsoc_alerts_total{{tenant="{t_lbl}"}} {total_alerts}')
        lines.append(f'agenticsoc_asi01_blocked_total{{tenant="{t_lbl}"}} {asi01_count}')

        m = tenants.get_metrics(tid)
        tokens = int(m.get("prompt_tokens", 0)) + int(m.get("completion_tokens", 0))
        cost = float(m.get("estimated_cost_usd", 0.0))
        lines.append(f'agenticsoc_tokens_total{{tenant="{t_lbl}"}} {tokens}')
        lines.append(f'agenticsoc_cost_usd_total{{tenant="{t_lbl}"}} {cost:.6f}')

        sla = compute_tenant_sla(store, tenant_id=tid)
        lines.append(
            f'agenticsoc_sla_compliance_pct{{tenant="{t_lbl}"}} {float(sla.get("sla_compliance_pct", 100.0)):.2f}'
        )

    if detection_rules_count is not None:
        lines.append("# HELP agenticsoc_detection_rules_total Number of active Detection-as-Code rules.")
        lines.append("# TYPE agenticsoc_detection_rules_total gauge")
        lines.append(f"agenticsoc_detection_rules_total {int(detection_rules_count)}")

    sec = security_counters or {}
    lines.append("# HELP agenticsoc_rate_limited_total Total API requests rejected by rate limiter.")
    lines.append("# TYPE agenticsoc_rate_limited_total counter")
    lines.append(f'agenticsoc_rate_limited_total {int(sec.get("rate_limited", 0))}')
    lines.append("# HELP agenticsoc_webhook_sig_failures_total Total webhook requests failing HMAC verification.")
    lines.append("# TYPE agenticsoc_webhook_sig_failures_total counter")
    lines.append(f'agenticsoc_webhook_sig_failures_total {int(sec.get("sig_failures", 0))}')
    lines.append("# HELP agenticsoc_auth_failures_total Total requests rejected due to missing/invalid API key.")
    lines.append("# TYPE agenticsoc_auth_failures_total counter")
    lines.append(f'agenticsoc_auth_failures_total {int(sec.get("auth_failures", 0))}')

    return "\n".join(lines) + "\n"
