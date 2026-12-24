# Migration Guide: `agenticSOC` v2.x → v3.0.0

**agenticSOC v3.0.0** elevates the platform from reactive alert triage into proactive **Autonomous Threat Hunting**, court/audit-grade **Merkle-Root Evidence Chain-of-Custody**, and a **Policy Simulation Sandbox** under a versioned `/api/v3/` contract.

---

## 1. What's New in `/api/v3/`

All `/api/v3/*` endpoints use the standardized v3 response envelope:
```json
{
  "api_version": "3.0",
  "data": { ... },
  "meta": { "tenant_id": "default", "version": "3.0.0" }
}
```

| Endpoint | Purpose |
| :--- | :--- |
| `GET /api/v3/hunts/hypotheses` | List built-in MITRE ATT&CK & OWASP ASI01 threat-hunting hypotheses |
| `POST /api/v3/hunts/run` | Execute a proactive threat-hunt sweep across tenant cases and evidence |
| `GET /api/v3/cases/{case_id}/custody` | Generate a Merkle-root Cryptographic Chain-of-Custody Certificate with leaf inclusion proofs |
| `POST /api/v3/cases/{case_id}/custody/verify` | Independently verify a submitted custody certificate (root hash, proofs & optional HMAC signature) |
| `POST /api/v3/policy/simulate` | Dry-run a candidate `policy_manifest.json` against safety invariants before production rollout |

---

## 2. Backward Compatibility & CLI Additions

- **`/api/v2/*`** remains fully supported in `v3.0.0` (webhooks, batch ingestion, cursor pagination, historical incident memory, outbox).
- **`/api/v1/*`** remains operational with `Deprecation: true` headers for smooth upgrades.
- **New CLI command:** Run proactive hunts from cron or CI with:
  ```bash
  agentic-soc hunt --db agentic_soc.db --tenant default
  ```
- **Optional Custody Signing:** Set `SOC_CUSTODY_SIGNING_KEY` to attach an HMAC-SHA256 attestation signature to every Merkle-root Chain-of-Custody certificate.
