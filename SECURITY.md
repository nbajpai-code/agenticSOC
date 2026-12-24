# Security Policy

## Supported Versions

Security patches and critical fixes are provided for the latest minor release on active major lines:

| Version | Supported |
| :--- | :---: |
| `3.x` | Yes |
| `2.x` | Yes |
| `1.x` | Security fixes only |
| `< 1.0` | No |

## Security Architecture Highlights

- **Deterministic Policy Boundary (`soc/policy.py`):** Tool authorization (`allow` / `require_hitl` / `deny`) is enforced deterministically outside the LLM via `soc/policy_manifest.json` with fail-closed defaults for unknown tools.
- **OWASP ASI01 Prompt-Injection Firewall:** Incoming alert telemetry is scanned and delimited before LLM prompt construction; detected log-borne prompt injection attempts are escalated and recorded in the SHA-256 evidence provenance ledger.
- **Multi-Tenant Isolation:** All case, alert, evidence, and compliance queries are scoped by `tenant_id` (`X-Tenant-ID`).
- **Least-Privilege Containers:** The official `Dockerfile` runs as an unprivileged non-root user (`socuser`).

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

Instead, report vulnerabilities via GitHub Private Vulnerability Reporting (**Security → Advisories → Report a vulnerability**) on [`nbajpai-code/agenticSOC`](https://github.com/nbajpai-code/agenticSOC/security). Include:
1. Affected version/commit and component (`soc/policy.py`, `api/server.py`, connector, etc.)
2. Minimal reproduction steps or sanitized proof-of-concept payload
3. Potential impact assessment

We aim to acknowledge reports within **48 hours** and deliver a verified fix or mitigation within **7 days** for critical issues.
