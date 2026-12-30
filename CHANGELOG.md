# Changelog

All notable changes to **agenticSOC** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.6.0] - 2026-12-29

### Added
- **Cloud IAM & Non-Human Identity (NHI) Privilege-Escalation Analyzer (`soc/iam_drift.py`, `agentic-soc iam-audit`):** Detects wildcard admin permissions, toxic cloud privilege-escalation pairs (`iam:PassRole` + `lambda:CreateFunction`/`ec2:RunInstances`, `iam:AttachRolePolicy`, `iam:CreatePolicyVersion`, `secretsmanager:GetSecretValue` + `s3:PutObject`), external trust exposure, missing MFA, over-aged static keys, and dormant identities with MITRE ATT&CK mapping and SHA-256 attestation digests.
- **Autonomous Detection-Rule Drift & Alert-Fatigue Noise Optimizer (`soc/noise_tuner.py`, `agentic-soc noise-audit`):** Evaluates per-rule precision, false-positive rate, and wasted Tier-1 analyst hours, recommending `KEEP`, `TUNE_THRESHOLD`, `ADD_ENTITY_EXCLUSION`, or `DISABLE_OR_REWRITE` with recoverable analyst capacity and SHA-256 digests.

## [3.5.0] - 2026-12-25

### Added
- **Zero-Trust Blast-Radius & Lateral-Movement Containment Simulator (`soc/blast_radius.py`, #71, #74):** BFS lateral-movement reachability over IAM/network graphs, crown-jewel exposure scoring, choke-point isolation ranking, and SHA-256 containment plans.
- **Threat-Intel IOC Exponential Decay & Multi-Feed Consensus Scorer (`soc/ioc_scoring.py`, #72, #75):** Indicator-type half-life decay (IP/URL/domain/SHA-256), multi-feed consensus confidence, TLP metadata, and automated blocklist expiration.

## [3.4.0] - 2026-12-25

### Added
- **Canary / Honeytoken Deception Engine (`soc/deception.py`, #68):** Zero-false-positive honeytoken tripwire registry for decoy AWS keys, S3 buckets, SSH keys, and DB credentials emitting OCSF Detection Findings with MITRE ATT&CK mapping and SHA-256 chain-of-custody digests.
- **SOC KPI & MTTD/MTTR Executive Scorecard (`soc/kpi.py`, #69):** Computes MTTD, MTTR, P95 containment latency, false-positive rate, autonomous containment ratio, SLA attainment, and SHA-256 executive scorecards.

## [3.3.1] - 2026-12-25

### Fixed
- **Shift Handoff & Console Hunt Lead Rendering (`soc/handoff.py`, `api/console.html`):** Aligned threat-hunt finding rendering with `HuntFinding` fields (`hypothesis_name`, `matched_case_ids`) and added deterministic test coverage exercising active hunt findings in shift handoff digests.

## [3.3.0] - 2026-12-25

### Added
- **Autonomous Purple-Team & OWASP ASI01 Readiness Harness (`soc/purple_team.py`, `POST /api/v3/purple-team/run`, `agentic-soc purple-team`):** Runs 6 deterministic adversarial and resilience scenarios (OWASP ASI01 overrides & role-tag hijacks, fail-closed policy invariants, HITL containment gate bypasses, multi-stage kill-chain correlation, and benign-noise suppression) inside an isolated in-memory sandbox, producing a 0–100 Readiness Score, letter grade, and SHA-256 attestation digest without polluting tenant data.
- **Threat Intelligence IOC Enrichment & Reputation Aggregator (`soc/enrichment.py`, `GET /api/v3/cases/{case_id}/enrich`, `POST /api/v3/intel/enrich`, `agentic-soc enrich`):** Combines imported STIX 2.1 indicators, offline threat-intel classification (RFC1918 vs external, DGA Shannon entropy, high-risk TLDs, privileged identity patterns, hash detection), and cross-case tenant prevalence into composite 0–100 IOC risk scores.
- **24/7 SOC Shift Handoff & Analyst Escalation Digest (`soc/handoff.py`, `GET /api/v3/handoff`, `agentic-soc handoff`):** Generates shift-ready JSON and Markdown digests synthesizing open incidents ranked by severity × blast radius, pending HITL approvals, SLA breaches, autonomous threat-hunt leads, and SOAR outbox/DLQ backlogs.
- **Extended Cloud, Container & Defense-Evasion MITRE ATT&CK Coverage (`soc/mitre.py`):** Added `EXTENDED_MITRE_RULES` (`T1098`, `T1548`, `T1562`, `T1070`, `T1552`, `T1610`) while preserving 100% benchmark parity with v1/v2 evaluation corpora.
- **Enhanced Prometheus Metrics & Glass-Box Console v3.3 (`soc/telemetry.py`, `api/console.html`):** Added `agenticsoc_sla_compliance_pct` and `agenticsoc_detection_rules_total` gauges to `GET /metrics` plus one-click Purple-Team Readiness, Shift Handoff, and IOC Enrichment controls in the Console UI.

## [3.2.0] - 2026-12-25

### Added
- **Incident Attack Graph & Kill-Chain Reconstruction (`soc/attack_graph.py`, `GET /api/v3/cases/{case_id}/graph`, `GET /api/v3/graph/summary`, `agentic-soc graph`):** Builds directed entity-alert-technique-tactic attack graphs, computes deterministic 0–100 Blast Radius scores, detects cross-alert pivot entities, orders MITRE Enterprise kill-chain stage progression, and exports Mermaid flowcharts (also embedded into Executive Incident Briefs).
- **MITRE ATT&CK Navigator v4.5 Layer Exporter (`soc/navigator.py`, `GET /api/v3/mitre/navigator`, `agentic-soc navigator`):** Generates spec-compliant ATT&CK Navigator v4.5 heatmap layers across a tenant or single case with severity color coding, technique scores, case comments, and catalog coverage gaps.
- **Live Detection-as-Code Rule Engine (`soc/rules.py`, `GET/POST /api/v3/rules`, `POST /api/v3/rules/test`, `agentic-soc rules`):** Evaluates declarative escalation, playbook-recommendation, tagging, and maintenance-suppression rules during live alert ingestion with SHA-256 ruleset digests, tamper-evident evidence logging, and dry-run historical backtesting before activation.
- **Glass-Box Console v3.2 (`api/console.html`):** Added live SLA compliance KPI, one-click Attack Graph & Blast Radius viewer, Executive Brief preview, Merkle Custody verifier, SARIF 2.1.0 download, ATT&CK Navigator export, and Autonomous Hunt trigger.

## [3.1.0] - 2026-12-24

### Added
- **SARIF 2.1.0 Exporter (`soc/sarif.py`, `GET /api/v3/cases/{case_id}/sarif`):** Export correlated SOC findings in SARIF 2.1.0 format for GitHub Code Scanning and GRC pipelines.
- **Executive Incident Briefs (`soc/brief.py`, `GET /api/v3/cases/{case_id}/brief`):** CISO-ready Markdown summaries combining MITRE ATT&CK coverage, alert timelines, and Merkle-root evidence custody.
- **SLA Tracker (`soc/sla.py`, `GET /api/v3/sla`):** Per-tenant MTTR tracking, severity-tier targets, breach reporting, and compliance percentage calculation.
- **LangGraph OWASP ASI01 Prompt Guard (`soc/agents/prompt_guard.py`):** Sanitizes untrusted telemetry and escalates log-borne prompt injections inside LangGraph Triage & Investigation agents.
- **Security CI & Dependabot:** Added `.github/workflows/security.yml` (Ruff + Bandit) and `.github/dependabot.yml`.

## [3.0.0] - 2026-12-24

### Added
- **Autonomous Threat-Hunting Engine (`soc/hunter.py`):**
  - Proactive hypothesis-driven sweeps (`HUNT-001` Lateral Movement, `HUNT-002` Credential Stuffing, `HUNT-003` C2/Exfiltration, `HUNT-004` OWASP ASI01 Evasion Campaigns) returning confidence scores, shared indicators, recommended playbooks, and KQL pivot queries (`GET /api/v3/hunts/hypotheses`, `POST /api/v3/hunts/run`, `agentic-soc hunt`).
- **Cryptographic Merkle-Root Evidence Chain-of-Custody (`soc/custody.py`):**
  - Deterministic binary SHA-256 Merkle tree root & per-leaf inclusion proofs over case evidence with optional HMAC-SHA256 attestation (`GET /api/v3/cases/{case_id}/custody`, `POST /api/v3/cases/{case_id}/custody/verify`).
- **Policy Simulation Sandbox (`soc/policy_sandbox.py`):**
  - Dry-run candidate `policy_manifest.json` changes against fail-closed and HITL containment invariants before production deployment (`POST /api/v3/policy/simulate`).
- **Versioned `/api/v3/` Contract & Migration Guide:**
  - Standardized `{"api_version": "3.0", "data": ..., "meta": ...}` envelope and `MIGRATION_v2_to_v3.md`.

## [2.1.0] - 2026-12-24

### Added
- **Native Vendor SIEM/EDR Webhook Adapters (`soc/adapters.py`):**
  - Added native normalizers for **Splunk**, **Microsoft Sentinel**, **Elastic Security**, **CrowdStrike Falcon**, and **Wazuh** plus automatic vendor detection at `POST /api/v2/webhooks/{vendor|auto}`.
- **Resilient SOAR Delivery Outbox (`soc/outbox.py`):**
  - Added transactional outbox with exponential-backoff retry and dead-lettering (`GET /api/v2/outbox`, `POST /api/v2/outbox/flush`), automatically queueing HITL containment decisions for downstream SOAR webhooks.
- **Glass-Box Console v2 Controls (`api/console.html`):**
  - Added one-click STIX 2.1 bundle export, similar historical case lookup (`/api/v2/cases/{id}/similar`), and policy-gated playbook dry-run buttons directly inside the case inspector.

## [2.0.0] - 2026-12-24

### Added
- **Pluggable Storage Architecture (`soc/storage/`):**
  - Added `CaseRepository` protocol, `SQLiteCaseRepository` (default zero-dep backend), and `PostgresCaseRepository` with idempotent PostgreSQL DDL migrations (`agentic-soc db-sql`, `GET /api/v2/storage/migrations`).
- **Idempotent Event Bus & Dead-Letter Queue (`soc/bus.py`):**
  - Added `AlertEventBus` with `Idempotency-Key` deduplication, per-item DLQ isolation (`POST /api/v2/alerts/batch`, `GET /api/v2/dlq`), and a pluggable `QueueAdapter` protocol for Redis Streams / Kafka workers.
- **Zero-Dependency Historical Incident Memory (`soc/memory.py`):**
  - Added TF-IDF cosine similarity indexing across tenant-scoped cases (`GET /api/v2/cases/{case_id}/similar`) surfacing similar past verdicts and shared indicators.
- **Versioned `/api/v2/` HTTP Contract & Migration Guide:**
  - Standardized `{"api_version": "2.0", "data": ..., "meta": ...}` response envelope and cursor-paginated `GET /api/v2/cases?limit=20&cursor=...`.
  - Added `MIGRATION_v1_to_v2.md` detailing upgrade steps from v1.x to v2.0.0.

### Changed
- `/api/v1/*` routes remain backward-compatible in v2.0.0 and now emit HTTP `Deprecation: true` and `Sunset: 2027-06-30` headers.

## [1.2.0] - 2026-12-24

### Added
- **Declarative Policy-Gated SOAR Playbook Engine (`soc/playbooks.py`, `soc/playbooks/*.json`):**
  - Built-in playbooks (`compromised_identity`, `c2_beacon_isolation`, `ransomware_containment`) with dry-run previews, HITL policy gates, SHA-256 execution digests, and rollback instructions.
  - Added `GET /api/v1/playbooks` and `POST /api/v1/cases/{case_id}/playbooks/{name}/run`.
- **STIX 2.1 Threat Intelligence Interoperability (`soc/stix.py`):**
  - Added STIX 2.1 JSON bundle export per case (`GET /api/v1/cases/{case_id}/stix`) and STIX indicator import (`POST /api/v1/intel/stix`) for real-time alert enrichment.
- **GCP & CrowdStrike Falcon Connectors (`soc/tools/gcp_crowdstrike.py`):**
  - Added GCP Cloud Audit Logs lookup and CrowdStrike Falcon host lookup/containment with offline mock fallbacks and PolicyEngine manifest controls.

## [1.1.0] - 2026-12-24

### Added
- **OpenTelemetry & Prometheus Observability (`soc/telemetry.py`):**
  - Added `TraceRecorder` emitting OTLP-compatible JSON spans (`GET /api/v1/traces`) on alert ingestion.
  - Added Prometheus 0.0.4 text exposition endpoint (`GET /metrics`) covering build info, per-tenant alerts, case counts by status, OWASP ASI01 blocks, LLM tokens, estimated cost, and security rejection counters.
- **Webhook & API Security Middleware (`soc/security.py`):**
  - Added HMAC-SHA256 inbound webhook signing/verification (`X-SOC-Signature-256` + `X-SOC-Timestamp` replay-window protection).
  - Added per-tenant `TokenBucketRateLimiter` (`429 Too Many Requests`) and optional `X-API-Key` authentication enforcement.
- **OpenAPI 3.1.0 Schema (`api/openapi.py`):**
  - Added machine-readable API contract at `GET /api/v1/openapi.json`.

## [1.0.0] - 2026-12-24

### Added
- **Packaging & Release Engineering:** Added `pyproject.toml`, single-source `soc/__version__.py`, unified `agentic-soc` & `agentic-soc-api` CLI entrypoints, `SECURITY.md`, and automated tag-triggered `.github/workflows/release.yml` (wheel/sdist build, clean install verification, SHA-256 checksums, and GitHub Release publication).
- **Phase 1 — Event-Driven OCSF Core & Glass-Box Console:**
  - `soc/ocsf.py`: OCSF v1.x alert normalization (`2004`, `3002`, `4001`) and entity extraction.
  - `soc/store.py`: Persistent SQLite Case & SHA-256 Evidence Provenance Store.
  - `soc/correlator.py`: Multi-alert incident clustering and severity escalation.
  - `api/server.py` & `api/console.html`: Zero-dependency Webhook API and Glass-Box Trace Console with HITL approvals.
- **Phase 2 — Policy-as-Code, OWASP ASI01 Guard, MCP & Cloud/Identity/EDR Connectors:**
  - `soc/policy.py` & `soc/policy_manifest.json`: Fail-closed deterministic capability manifest and log-borne prompt-injection firewall (OWASP ASI01).
  - `soc/tools/mcp_bridge.py`: MCP JSON-RPC 2.0 tool bus guarded by `PolicyEngine`.
  - `soc/tools/identity_cloud_edr.py`: Microsoft Entra ID, Okta, AWS CloudTrail, and Wazuh connectors with offline mock fallback (alongside Sentinel, Splunk, Elastic, Slack, Jira, ServiceNow, VirusTotal v3, and AbuseIPDB).
- **Phase 3 — 100-Alert Adversarial Benchmark Leaderboard & Detection Engineering Agent:**
  - `evals/alert_corpus_v2.json` & `evals/LEADERBOARD.md`: 100-alert multi-domain & 20-alert OWASP ASI01 adversarial evaluation corpus and public leaderboard.
  - `soc/agents/detection_agent.py` & `GET /api/v1/tuning`: Automatic Sigma YAML, Microsoft Sentinel KQL, and Splunk SPL tuning rules from recurring false positives.
- **Phase 4 — Multi-Tenant MSSP Isolation, Compliance Export & Docker Cyber-Range Lab:**
  - `soc/tenant.py`: Per-tenant MSSP registry, API keys, token/cost metering, and budget alerts (`X-Tenant-ID`, `GET /api/v1/metrics`).
  - `soc/compliance.py`: SHA-256 signed OWASP ASI01/02/03/09 & NIST AI RMF compliance export (`GET /api/v1/compliance/report`).
  - `Dockerfile`, `docker-compose.demo.yml`, and `scripts/attack_simulator.py`: 1-command turnkey cyber-range demo lab.
