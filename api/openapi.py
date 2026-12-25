"""OpenAPI 3.1.0 machine-readable specification builder for agenticSOC."""

from __future__ import annotations

from typing import Any, Dict

from soc.__version__ import __version__


def build_openapi_spec(version: str = __version__) -> Dict[str, Any]:
    """Return the OpenAPI 3.1.0 document describing the agenticSOC HTTP API."""
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "agenticSOC API",
            "version": version,
            "description": (
                "Open-source Glass-Box Agentic SOC API for OCSF alert ingestion, "
                "multi-alert correlation, OWASP ASI01 prompt-injection defense, HITL "
                "containment approvals, Sigma/KQL/SPL tuning, and compliance reporting."
            ),
            "license": {"name": "MIT", "url": "https://opensource.org/licenses/MIT"},
        },
        "components": {
            "securitySchemes": {
                "ApiKeyAuth": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-API-Key",
                },
                "WebhookHmac": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-SOC-Signature-256",
                    "description": "HMAC-SHA256 signature over '<timestamp>.<raw_body>'",
                },
            },
            "parameters": {
                "TenantHeader": {
                    "name": "X-Tenant-ID",
                    "in": "header",
                    "required": False,
                    "schema": {"type": "string", "default": "default"},
                }
            },
        },
        "paths": {
            "/health": {
                "get": {
                    "summary": "Liveness & version check",
                    "responses": {"200": {"description": "Service is healthy"}},
                }
            },
            "/metrics": {
                "get": {
                    "summary": "Prometheus text exposition metrics (0.0.4)",
                    "responses": {"200": {"description": "Prometheus metrics payload"}},
                }
            },
            "/api/v1/openapi.json": {
                "get": {
                    "summary": "OpenAPI 3.1.0 schema",
                    "responses": {"200": {"description": "OpenAPI JSON document"}},
                }
            },
            "/api/v1/traces": {
                "get": {
                    "summary": "Export OpenTelemetry (OTLP JSON) spans",
                    "parameters": [{"$ref": "#/components/parameters/TenantHeader"}],
                    "responses": {"200": {"description": "OTLP resourceSpans document"}},
                }
            },
            "/api/v1/alerts": {
                "post": {
                    "summary": "Ingest and correlate an OCSF or raw SIEM alert",
                    "parameters": [{"$ref": "#/components/parameters/TenantHeader"}],
                    "responses": {
                        "201": {"description": "New correlated case opened"},
                        "200": {"description": "Alert attached to existing case"},
                        "401": {"description": "Invalid HMAC signature or API key"},
                        "429": {"description": "Tenant rate limit exceeded"},
                    },
                }
            },
            "/api/v1/cases": {
                "get": {
                    "summary": "List tenant-scoped correlated cases",
                    "parameters": [{"$ref": "#/components/parameters/TenantHeader"}],
                    "responses": {"200": {"description": "Case list and summary stats"}},
                }
            },
            "/api/v1/cases/{case_id}": {
                "get": {
                    "summary": "Retrieve full glass-box case with SHA-256 evidence provenance",
                    "parameters": [
                        {"$ref": "#/components/parameters/TenantHeader"},
                        {"name": "case_id", "in": "path", "required": True, "schema": {"type": "string"}},
                    ],
                    "responses": {
                        "200": {"description": "Case details"},
                        "404": {"description": "Case not found"},
                    },
                }
            },
            "/api/v1/cases/{case_id}/approve": {
                "post": {
                    "summary": "Record HITL analyst approval or rejection for containment",
                    "parameters": [
                        {"$ref": "#/components/parameters/TenantHeader"},
                        {"name": "case_id", "in": "path", "required": True, "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "Updated case with HITL audit record"}},
                }
            },
            "/api/v1/tuning": {
                "get": {
                    "summary": "Generate Sigma YAML, Sentinel KQL, and Splunk SPL tuning rules",
                    "responses": {"200": {"description": "Detection tuning bundle"}},
                }
            },
            "/api/v1/compliance/report": {
                "get": {
                    "summary": "Export SHA-256 signed OWASP ASI01-09 & NIST AI RMF compliance bundle",
                    "parameters": [{"$ref": "#/components/parameters/TenantHeader"}],
                    "responses": {"200": {"description": "Signed compliance bundle"}},
                }
            },
            "/api/v1/metrics": {
                "get": {
                    "summary": "Tenant JSON usage & cost attribution metrics",
                    "parameters": [{"$ref": "#/components/parameters/TenantHeader"}],
                    "responses": {"200": {"description": "Tenant metrics JSON"}},
                }
            },
            "/api/v1/playbooks": {
                "get": {
                    "summary": "List declarative policy-gated SOAR playbooks",
                    "responses": {"200": {"description": "Available playbooks"}},
                }
            },
            "/api/v1/cases/{case_id}/playbooks/{name}/run": {
                "post": {
                    "summary": "Execute or dry-run a policy-gated SOAR playbook for a case",
                    "responses": {"200": {"description": "Playbook execution report with rollback plan"}},
                }
            },
            "/api/v1/cases/{case_id}/stix": {
                "get": {
                    "summary": "Export correlated case & IOCs as a STIX 2.1 JSON Bundle",
                    "responses": {"200": {"description": "STIX 2.1 Bundle"}},
                }
            },
            "/api/v1/intel/stix": {
                "post": {
                    "summary": "Import a STIX 2.1 indicator bundle for real-time alert enrichment",
                    "responses": {"201": {"description": "STIX import summary"}},
                }
            },
            "/api/v2/cases": {
                "get": {
                    "summary": "Cursor-paginated v2 case list wrapped in standard v2 envelope",
                    "responses": {"200": {"description": "Paginated cases with next_cursor"}},
                }
            },
            "/api/v2/alerts/batch": {
                "post": {
                    "summary": "Idempotent batch alert ingestion with per-item DLQ isolation",
                    "responses": {"202": {"description": "Batch ingestion & DLQ summary"}},
                }
            },
            "/api/v2/cases/{case_id}/similar": {
                "get": {
                    "summary": "Retrieve top-K similar historical cases via TF-IDF incident memory",
                    "responses": {"200": {"description": "Ranked similar historical cases"}},
                }
            },
            "/api/v2/dlq": {
                "get": {
                    "summary": "Inspect tenant Dead-Letter Queue entries for failed alert payloads",
                    "responses": {"200": {"description": "Tenant DLQ records"}},
                }
            },
            "/api/v2/storage/migrations": {
                "get": {
                    "summary": "Inspect active storage backend and SQLite/PostgreSQL migrations",
                    "responses": {"200": {"description": "Storage migration metadata"}},
                }
            },
            "/api/v2/webhooks/{vendor}": {
                "post": {
                    "summary": "Ingest native Splunk, Sentinel, Elastic, CrowdStrike, Wazuh, or auto-detected webhook payloads",
                    "responses": {"201": {"description": "Normalized and correlated alert"}},
                }
            },
            "/api/v2/outbox": {
                "get": {
                    "summary": "Inspect resilient SOAR delivery outbox items per tenant",
                    "responses": {"200": {"description": "Tenant outbox queue"}},
                }
            },
            "/api/v2/outbox/flush": {
                "post": {
                    "summary": "Deliver all due outbox items with exponential-backoff retry handling",
                    "responses": {"200": {"description": "Outbox flush summary"}},
                }
            },
            "/api/v3/hunts/hypotheses": {
                "get": {
                    "summary": "List autonomous threat-hunting hypotheses",
                    "responses": {"200": {"description": "Threat-hunting hypotheses"}},
                }
            },
            "/api/v3/hunts/run": {
                "post": {
                    "summary": "Execute proactive hypothesis-driven threat hunt across tenant cases",
                    "responses": {"200": {"description": "Threat-hunt findings & KQL pivot queries"}},
                }
            },
            "/api/v3/cases/{case_id}/custody": {
                "get": {
                    "summary": "Generate Merkle-root Cryptographic Chain-of-Custody Certificate",
                    "responses": {"200": {"description": "Verifiable Merkle-root custody certificate"}},
                }
            },
            "/api/v3/cases/{case_id}/custody/verify": {
                "post": {
                    "summary": "Verify Merkle proofs, root hash, and attestation on a custody certificate",
                    "responses": {"200": {"description": "Verification result"}},
                }
            },
            "/api/v3/policy/simulate": {
                "post": {
                    "summary": "Dry-run candidate PolicyEngine manifest against safety invariants",
                    "responses": {"200": {"description": "Policy simulation & regression report"}},
                }
            },
            "/api/v3/cases/{case_id}/sarif": {
                "get": {
                    "summary": "Export correlated case findings in SARIF 2.1.0 format",
                    "responses": {"200": {"description": "SARIF 2.1.0 JSON log"}},
                }
            },
            "/api/v3/cases/{case_id}/brief": {
                "get": {
                    "summary": "Generate CISO-ready Markdown Executive Incident Brief",
                    "responses": {"200": {"description": "Executive brief with Merkle custody root"}},
                }
            },
            "/api/v3/sla": {
                "get": {
                    "summary": "Compute tenant MTTD/MTTT/MTTR SLA compliance and breaches",
                    "responses": {"200": {"description": "Tenant SLA compliance metrics"}},
                }
            },
            "/api/v3/cases/{case_id}/graph": {
                "get": {
                    "summary": "Build incident attack graph, blast radius score, kill-chain progression, and Mermaid diagram",
                    "responses": {"200": {"description": "Incident attack graph payload"}},
                }
            },
            "/api/v3/graph/summary": {
                "get": {
                    "summary": "Summarize tenant blast radius rankings and cross-case pivot entities",
                    "responses": {"200": {"description": "Tenant attack graph summary"}},
                }
            },
            "/api/v3/mitre/navigator": {
                "get": {
                    "summary": "Export MITRE ATT&CK Navigator v4.5 layer JSON heatmap across tenant or case",
                    "responses": {"200": {"description": "ATT&CK Navigator v4.5 layer JSON"}},
                }
            },
            "/api/v3/rules": {
                "get": {
                    "summary": "List active Detection-as-Code rules and SHA-256 ruleset digest",
                    "responses": {"200": {"description": "Active detection rules"}},
                },
                "post": {
                    "summary": "Register or update a live Detection-as-Code escalation, suppression, or playbook rule",
                    "responses": {"201": {"description": "Registered rule and updated ruleset digest"}},
                },
            },
            "/api/v3/rules/test": {
                "post": {
                    "summary": "Dry-run backtest a candidate Detection-as-Code rule against historical tenant cases",
                    "responses": {"200": {"description": "Historical backtest match summary"}},
                }
            },
            "/api/v3/purple-team/run": {
                "post": {
                    "summary": "Run isolated autonomous purple-team & OWASP ASI01 readiness self-test harness",
                    "responses": {"200": {"description": "SHA-256 attested SOC readiness report"}},
                }
            },
            "/api/v3/cases/{case_id}/enrich": {
                "get": {
                    "summary": "Enrich all extracted case IOCs across STIX 2.1, heuristics, DGA entropy, and tenant prevalence",
                    "responses": {"200": {"description": "Enriched case IOC risk report"}},
                }
            },
            "/api/v3/intel/enrich": {
                "post": {
                    "summary": "Perform ad-hoc IOC threat-intelligence reputation, DGA entropy, and prevalence lookup",
                    "responses": {"200": {"description": "Enriched indicator risk score and signals"}},
                }
            },
            "/api/v3/handoff": {
                "get": {
                    "summary": "Generate 24/7 SOC Shift Handoff & Analyst Escalation Digest (JSON + Markdown)",
                    "responses": {"200": {"description": "Shift handoff report with priority cases, SLA breaches, and hunt leads"}},
                }
            },
        },
    }
