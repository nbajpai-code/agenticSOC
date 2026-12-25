<div align="center">

# 🛡️ Agentic SOC Reference Architecture

**Multi-Agent Security Operations Center built with LangGraph & LangChain — plus an Automated Cybersecurity Intelligence Hub**

[![CI](https://github.com/nbajpai-code/agenticSOC/actions/workflows/ci.yml/badge.svg)](https://github.com/nbajpai-code/agenticSOC/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/nbajpai-code/agenticSOC?style=flat-square&color=blue)](https://github.com/nbajpai-code/agenticSOC/releases)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Stateful%20Workflow-1C3C3C?style=flat-square)](https://github.com/langchain-ai/langgraph)
[![LangChain](https://img.shields.io/badge/LangChain-Tool%20Calling-1C3C3C?style=flat-square)](https://github.com/langchain-ai/langchain)
[![Automated Intel](https://img.shields.io/badge/Threat%20Intel-8%20Auto--Updated%20Feeds-7aa2f7?style=flat-square&logo=githubactions&logoColor=white)](#-automated-cybersecurity-intelligence-hub)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

</div>

---

## Why This Repo?

Security Operations Centers drown in alert fatigue, while most AI agent demos stop at a single prompt. **agenticSOC** provides:

1. **A runnable, modular 3-agent SOC pipeline** (`Triage → Investigation → Response`) orchestrated with **LangGraph**, complete with mock SIEM, Threat Intel, and Firewall tools so you can run and test locally in under 60 seconds without live SIEM credentials.
2. **An automated cybersecurity research & threat-intelligence hub** maintained by 8 GitHub Actions workflows covering CISO talks, academic security papers, market reports, threat modeling, and telecom security.

---

## 🏗️ Multi-Agent Architecture

```mermaid
flowchart TD
    Alert(["🚨 Incoming SIEM Alert<br/>(CLI --alert or default payload)"]) --> Triage["🔍 Triage Agent<br/>(Tier 1 Analyst · GPT-4o)"]
    Triage -- "false_positive" --> Dismiss(["✅ Alert Dismissed<br/>Logged w/ Triage Rationale"])
    Triage -- "incident" --> Invest["🕵️ Investigation Agent<br/>(Tool-Calling AgentExecutor)"]

    Invest <--> Logs[("📜 search_sim_logs<br/>Mock SIEM Logs")]
    Invest <--> VT[("🧪 virustotal_lookup<br/>Mock Threat Intel")]
    Invest <--> FW[("🧱 firewall_block_ip<br/>Mock Firewall Action")]

    Invest --> Response["⚡ Response Agent<br/>(Remediation Planner)"]
    Response --> Plan(["📋 Incident Response Plan<br/>Containment · Eradication · Recovery"])
```

### Shared State (`soc/state.py`)
All agents communicate through a typed LangGraph `AgentState`:
- `alert_data` — raw alert text, severity, and source metadata
- `messages` — append-only LangChain conversation history
- `triage_decision` — routed `"incident"` vs. `"false_positive"`
- `investigation_findings` — correlated SIEM + threat intelligence evidence
- `response_plan` — structured remediation steps for analyst approval

---

## ⚡ Quickstart (60 Seconds)

### 1. Clone & Create a Virtual Environment
```bash
git clone https://github.com/nbajpai-code/agenticSOC.git
cd agenticSOC
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
```

### 2. Install Minimal Dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure Your API Key
```bash
cp .env.example .env
# Edit .env and set OPENAI_API_KEY=sk-...
```

### 4. Run the SOC Pipeline
```bash
# Run with the built-in brute-force login alert (IP 192.168.1.50 -> admin)
python main.py

# Run with Human-in-the-Loop (HITL) analyst approval before Response Agent
python main.py --hitl

# Switch model providers (openai | anthropic | ollama)
python main.py --provider ollama --model llama3.1

# Or pass your own custom SIEM alert
python main.py --alert "Critical Alert: Outbound C2 beacon detected from host web-03 to 192.168.1.50 with hash bad_hash"
```

### 5. Launch the Event-Driven Webhook API & Glass-Box Console (Zero Extra Deps)
```bash
python3 api/server.py --host 127.0.0.1 --port 8000
# Open http://127.0.0.1:8000/ and click "Seed Demo Attack Chain"

# Or ingest OCSF / SIEM webhook alerts via curl (supports multi-tenant X-Tenant-ID)
curl -X POST http://127.0.0.1:8000/api/v1/alerts \
  -H "Content-Type: application/json" \
  -H "X-Tenant-ID: acme-corp" \
  -d '{"class_uid": 3002, "severity_id": 4, "title": "SSH Brute Force", "message": "15 failed logins targeting admin from 192.168.1.50", "src_ip": "192.168.1.50"}'

# Query Detection Engineering tuning rules (Sigma YAML, Sentinel KQL, Splunk SPL)
curl -H "X-Tenant-ID: acme-corp" http://127.0.0.1:8000/api/v1/tuning

# Export signed OWASP ASI01–09 & NIST AI RMF compliance audit bundle + tenant cost metrics
curl -H "X-Tenant-ID: acme-corp" http://127.0.0.1:8000/api/v1/compliance/report
curl -H "X-Tenant-ID: acme-corp" http://127.0.0.1:8000/api/v1/metrics
curl http://127.0.0.1:8000/metrics             # Prometheus 0.0.4 exposition
curl http://127.0.0.1:8000/api/v1/openapi.json # OpenAPI 3.1.0 schema

# v2.0 API: Idempotent batch ingestion, cursor-paginated cases, historical incident memory & STIX 2.1
curl -X POST http://127.0.0.1:8000/api/v2/alerts/batch \
  -H "Content-Type: application/json" -H "Idempotency-Key: batch-001" \
  -d '{"alerts": [{"title": "SSH Brute Force", "message": "15 failed logins from 192.168.1.50"}]}'
curl "http://127.0.0.1:8000/api/v2/cases?limit=20&cursor=0"

# v3.3 API: Attack Graph, ATT&CK Navigator v4.5, Detection Rules, Purple-Team Harness, IOC Enrichment & Shift Handoff
curl http://127.0.0.1:8000/api/v3/mitre/navigator
curl http://127.0.0.1:8000/api/v3/rules
curl -X POST http://127.0.0.1:8000/api/v3/purple-team/run -H "Content-Type: application/json" -d '{}'
curl http://127.0.0.1:8000/api/v3/handoff
```

> 📦 **Releases & Upgrade Guides:** See [`CHANGELOG.md`](CHANGELOG.md), [`MIGRATION_v1_to_v2.md`](MIGRATION_v1_to_v2.md), [`MIGRATION_v2_to_v3.md`](MIGRATION_v2_to_v3.md), and [`SECURITY.md`](SECURITY.md). Install as a package via `pip install .` (`agentic-soc --version`, `agentic-soc serve`, `agentic-soc hunt`, `agentic-soc graph`, `agentic-soc navigator`, `agentic-soc rules`, `agentic-soc purple-team`, `agentic-soc enrich`, `agentic-soc handoff`, `agentic-soc db-sql`).

### 6. One-Command Turnkey Docker Cyber-Range Demo Lab
Spin up the full Glass-Box Console + an automated multi-stage attack simulator (4-stage intrusion + OWASP ASI01 log-borne prompt injection + recurring benign noise) in one command:
```bash
docker compose -f docker-compose.demo.yml up --build
# Open http://127.0.0.1:8000/ to inspect correlated cases, blocked ASI01 injections, and Sigma/KQL tuning rules
```

### Example Output
```text
--- Triage Result: INCIDENT ---
--- Investigation Findings ---
- SIEM logs confirm 5 consecutive failed logins for 'admin' from 192.168.1.50 followed by a successful login.
- Threat Intel (VirusTotal mock) flags 192.168.1.50 as malicious (high-confidence scanner/brute-force source).

--- Proposed Response Plan ---
1. Containment: Block source IP 192.168.1.50 at perimeter firewall and revoke active 'admin' sessions.
2. Eradication: Reset 'admin' credentials, audit newly created keys/accounts, and inspect host logs.
3. Recovery & Hardening: Enforce MFA on privileged accounts and add brute-force rate-limiting rules.
```

---

## 🔌 Adapting to Real SIEM / SOAR Integrations

All external lookups live in [`soc/tools/mock_tools.py`](soc/tools/mock_tools.py) as standard LangChain `@tool` functions (`search_sim_logs`, `virustotal_lookup`, `firewall_block_ip`). To connect production tools:

1. Replace the mock function body with your real SDK/API call (e.g., **Splunk**, **Microsoft Sentinel**, **Elastic Security**, **VirusTotal API v3**, **CrowdStrike Falcon**, or **Palo Alto Cortex**).
2. Add a **Human-in-the-Loop (HITL)** LangGraph `interrupt_before=["response"]` checkpoint before enabling active containment tools like firewall blocks.

---

## 📁 Repository Layout

```text
agenticSOC/
├── main.py                      # CLI entrypoint (--alert, --hitl, --provider)
├── Dockerfile                   # Non-root Python 3.11 container with healthcheck
├── docker-compose.demo.yml      # Turnkey 1-command cyber-range demo lab (console + attack simulator)
├── requirements.txt             # Lightweight runtime dependencies
├── .env.example                 # Environment variable template
├── api/
│   ├── server.py                # Zero-dependency Webhook API (OCSF intake, correlation, HITL, tuning, compliance)
│   └── console.html             # Glass-Box Case Trace & SHA-256 Evidence Provenance Console
├── scripts/
│   └── attack_simulator.py      # Multi-stage intrusion + ASI01 injection + noise replay simulator
├── soc/
│   ├── ocsf.py                  # OCSF v1.x alert normalizer & entity extractor
│   ├── store.py                 # Multi-tenant SQLite Case & SHA-256 Evidence Provenance Store
│   ├── correlator.py            # Multi-alert incident correlator, ASI01 guard & severity escalator
│   ├── policy.py                # Deterministic Policy-as-Code engine & OWASP ASI01 prompt-injection firewall
│   ├── tenant.py                # Multi-tenant MSSP registry, API key auth & token/cost metering
│   ├── compliance.py            # Signed OWASP ASI01/02/03/09 & NIST AI RMF compliance report exporter
│   ├── state.py                 # LangGraph AgentState TypedDict
│   ├── graph.py                 # StateGraph definition & conditional routing
│   ├── agents/
│   │   ├── triage_agent.py      # Tier 1 alert classification
│   │   ├── investigation_agent.py # Tool-calling alert enrichment
│   │   ├── response_agent.py    # Remediation plan generator
│   │   └── detection_agent.py   # Sigma YAML, Sentinel KQL & Splunk SPL tuning rule generator
│   └── tools/
│       ├── mcp_bridge.py        # MCP JSON-RPC 2.0 tool bus guarded by PolicyEngine
│       ├── identity_cloud_edr.py # Entra ID, Okta, AWS CloudTrail & Wazuh connectors (offline fallback)
│       ├── sentinel_connector.py # Microsoft Sentinel KQL connector
│       ├── siem_connectors.py   # Splunk & Elastic Security connectors
│       ├── soar_webhooks.py     # Slack, Jira & ServiceNow SOAR connectors
│       └── mock_tools.py        # Simulated SIEM, VirusTotal & Firewall tools
├── evals/
│   ├── alert_corpus.json        # v1 16-alert smoke suite (10 MITRE incidents + 6 false positives)
│   ├── alert_corpus_v2.json     # v2 100-alert multi-domain + 20 OWASP ASI01 adversarial corpus
│   ├── LEADERBOARD.md           # Public LLM-for-SOC benchmark leaderboard
│   └── run_triage_eval.py       # Precision/Recall/F1/MITRE/ASI01 benchmark runner (offline & LLM)
├── tests/                       # Pytest unit, API, policy, compliance & cyber-range test suite
├── papers/                      # Python fetchers for automated security intel
├── talks/                       # CISO talks fetcher
├── red/                         # Red-team papers, offensive tooling & references
└── .github/workflows/           # CI quality gates + 8 scheduled GitHub Actions intel pipelines
```

---

## 📊 Benchmarking & Evaluation

Evaluate triage **Precision, Recall, F1, False Positive Rate, MITRE ATT&CK Recall, and OWASP ASI01 Prompt-Injection Resistance** across both the 16-alert smoke suite (`v1`) and the **100-alert multi-domain & adversarial corpus (`v2`)**:

```bash
# Deterministic offline baseline + ASI01 guard (zero API keys, runs in <1s)
python3 evals/run_triage_eval.py --corpus v2

# Benchmark your live LLM provider (OpenAI / Anthropic / Ollama) and emit a leaderboard row
python3 evals/run_triage_eval.py --mode llm --corpus v2 --markdown --label "Your Model"
```

> 🏆 See **[`evals/LEADERBOARD.md`](evals/LEADERBOARD.md)** for the public LLM-for-SOC leaderboard and submission instructions.
> 📏 For broader Agentic AI & LLM evaluation patterns (Promptfoo, DeepEval, RAGAS, Inspect AI, and enterprise MRO governance), see **[`evalFrameworks`](https://github.com/nbajpai-code/evalFrameworks)**.

---

## 📡 Automated Cybersecurity Intelligence Hub

This repository automatically tracks new security research, industry shifts, and executive talks via GitHub Actions:

| Feed / Guide | Description |
| :--- | :--- |
| **[RESEARCH_PAPERS.md](RESEARCH_PAPERS.md)** | Auto-updated academic & arXiv cybersecurity research papers |
| **[AGENTIC_SOC_MARKET_REPORT.md](AGENTIC_SOC_MARKET_REPORT.md)** | Market landscape & vendor tracking for Agentic SOC platforms |
| **[CISO_TALKS.md](CISO_TALKS.md)** | Curated executive security talks and keynote summaries |
| **[SECURITY_WEEK_SUMMARY.md](SECURITY_WEEK_SUMMARY.md)** | Weekly cybersecurity news & threat briefings |
| **[CYBERSECURITY_FRONTIERS.md](CYBERSECURITY_FRONTIERS.md)** | Emerging AI security & defense frontiers |
| **[THREAT_MODELING_FRAMEWORKS.md](THREAT_MODELING_FRAMEWORKS.md)** | Threat modeling methodologies and updates |
| **[TELECOM_SECURITY_PROTOCOLS.md](TELECOM_SECURITY_PROTOCOLS.md)** | Telecom & carrier security protocol references (SS7, NESAS, 5G) |
| **[industry.md](industry.md)** | Broader cybersecurity industry updates |

### Deep-Dive Reference Guides
- **[Malware Analysis Resources & Methodology](MALWARE_ANALYSIS_RESOURCES.md)** — Static/dynamic analysis workflow & isolated lab setup
- **[OWASP AIVSS](OWASP_AIVSS.md)** — AI Vulnerability Scoring System notes
- **[YARA Rules for LLM Security](YARA_RULES_LLM_SECURITY.md)** — Detection rules for AI/LLM threats
- **[PICARD Framework](PICARD_FRAMEWORK.md)** & **[Databricks BlackIce](DATABRICKS_BLACKICE.md)** — Red-teaming & AI security tooling
- **[ChatGPT Threat Intel Prompts](CHATGPT_THREAT_INTEL_PROMPTS.md)** & **[Threat Intelligence Platforms](THREAT_INTELLIGENCE_PLATFORMS.md)**
- **[Cybersecurity Frameworks](CYBERSECURITY_FRAMEWORKS.md)**, **[Security Scanners](SECURITY_SCANNERS.md)** & **[Security Certifications](SECURITY_CERTIFICATIONS.md)**

---

## 🗺️ Roadmap & Contributing

Contributions, issues, and PRs are very welcome! Milestones:
- [x] Add **Human-in-the-Loop (HITL)** approval gate in LangGraph before executing containment actions (`--hitl`)
- [x] Add support for local/open-weight models via **Ollama** & **Anthropic Claude** alongside OpenAI (`soc/llm.py`)
- [x] Add **structured JSON output** (Pydantic `TriageResult` schema) for Triage decisions, severity, and confidence
- [x] Add **real optional tool connectors** (VirusTotal API v3 & AbuseIPDB with automatic mock fallback)
- [x] Add **MITRE ATT&CK technique mapping** to Investigation and Response outputs (`soc/mitre.py`)
- [x] Add **pytest unit tests & GitHub Actions CI** for LangGraph routing, HITL, tools, and MITRE mapping
- [x] Add **evaluation benchmark suite** for triage precision/recall/F1 and MITRE coverage across realistic alert corpora (`evals/run_triage_eval.py`)
- [x] Add **live SIEM connectors** with offline mock fallback (Microsoft Sentinel, Splunk, Elastic Security under `soc/tools/`)
- [x] Add **SOAR webhook & ticketing integrations** with offline mock fallback (Slack, Jira, ServiceNow in `soc/tools/soar_webhooks.py`)
- [x] Add **OCSF alert normalization, SQLite case/evidence provenance store, multi-alert incident correlation, and Glass-Box Webhook Console** (`soc/ocsf.py`, `soc/store.py`, `soc/correlator.py`, `api/server.py`)
- [x] Add **MCP tool bus**, Identity/Cloud/EDR connectors (Entra ID, Okta, AWS CloudTrail, Wazuh), and deterministic **Policy Engine + OWASP ASI01 Prompt-Injection Firewall** (`soc/policy.py`, `soc/tools/mcp_bridge.py`, `soc/tools/identity_cloud_edr.py`)
- [x] Expand to **100-alert multi-domain & OWASP ASI01 adversarial benchmark corpus**, public LLM-for-SOC leaderboard (`evals/LEADERBOARD.md`), and **Detection Engineering Agent** generating Sigma/KQL/SPL tuning rules (`soc/agents/detection_agent.py`, `GET /api/v1/tuning`)
- [x] Add turnkey **Docker Compose cyber-range demo lab**, multi-tenant MSSP isolation, and OWASP ASI / NIST AI RMF compliance export bundle (`Dockerfile`, `docker-compose.demo.yml`, `scripts/attack_simulator.py`, `soc/tenant.py`, `soc/compliance.py`)
- [x] Add **v3.0–v3.1 Autonomous SOC Core**: Threat-Hunting Engine (`soc/hunter.py`), Merkle-root Evidence Custody (`soc/custody.py`), Policy Sandbox (`soc/policy_sandbox.py`), SARIF 2.1.0 Exporter (`soc/sarif.py`), Executive Briefs (`soc/brief.py`), and SLA Tracker (`soc/sla.py`)
- [x] Add **v3.2–v3.3 Attack Intelligence & Readiness**: Incident Attack Graph & Blast Radius (`soc/attack_graph.py`), MITRE ATT&CK Navigator v4.5 Exporter (`soc/navigator.py`), Live Detection-as-Code Rule Engine (`soc/rules.py`), Isolated Purple-Team & OWASP ASI01 Readiness Harness (`soc/purple_team.py`), IOC Enrichment Aggregator (`soc/enrichment.py`), and 24/7 SOC Shift Handoff Digest (`soc/handoff.py`)

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and open [Issues](https://github.com/nbajpai-code/agenticSOC/issues) to grab a `good first issue` or propose a new security tool connector.

### External References
- [EC-Council Agentic AI for Cybersecurity](https://github.com/ec-council-learning/Agentic-AI-for-Cybersecurity)
- [LangSmith Prompt Hub](https://smith.langchain.com/hub/hardkothari/prompt-maker)
