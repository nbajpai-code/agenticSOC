# Migration Guide: `agenticSOC` v1.x → v2.0.0

**agenticSOC v2.0.0** introduces pluggable SQLite/PostgreSQL storage repositories, an idempotent batch Event Bus with Dead-Letter Queue (DLQ), zero-dependency TF-IDF Historical Incident Memory, and a standardized `/api/v2/` HTTP contract.

---

## 1. API Contract Changes (`/api/v1/*` → `/api/v2/*`)

- **Standardized v2 Envelope:** All `/api/v2/*` endpoints wrap payloads in:
  ```json
  {
    "api_version": "2.0",
    "data": { ... },
    "meta": { "tenant_id": "default" }
  }
  ```
- **Cursor Pagination:** `GET /api/v2/cases?limit=20&cursor=<offset>` replaces unbounded `GET /api/v1/cases` lists and returns `meta.next_cursor` and `meta.has_more`.
- **Idempotent Batch Ingestion + DLQ:** Use `POST /api/v2/alerts/batch` with an optional `Idempotency-Key` header to ingest SIEM batches without aborting on malformed records. Inspect failures via `GET /api/v2/dlq`.
- **Historical Incident Memory:** Query `GET /api/v2/cases/{case_id}/similar?top_k=3` to retrieve the most similar prior cases within the same tenant.
- **v1 Compatibility & Sunset:** Existing `/api/v1/*` endpoints remain operational in `v2.0.0` for smooth upgrades and emit `Deprecation: true` and `Sunset: 2027-06-30` response headers.

---

## 2. Pluggable Storage (`soc/storage/`)

- **Default (Zero Config):** Existing SQLite databases (`agentic_soc.db`) work out of the box via `SQLiteCaseRepository`.
- **PostgreSQL Production Migration:**
  1. Generate idempotent PostgreSQL DDL:
     ```bash
     agentic-soc db-sql > schema_v2.sql
     psql "$DATABASE_URL" -f schema_v2.sql
     ```
  2. Install the optional Postgres driver:
     ```bash
     pip install "agentic-soc[postgres]"
     ```
  3. Pass a `postgresql://` DSN to `soc.storage.create_repository(dsn, connect_postgres=True)`.

---

## 3. Recommended Upgrade Checklist

1. Upgrade package: `pip install --upgrade agentic-soc` (verify `agentic-soc --version` prints `2.0.0`).
2. Switch webhook forwarders to `POST /api/v2/alerts/batch` with `X-SOC-Signature-256` and `Idempotency-Key` headers.
3. Update case-list consumers to paginate via `GET /api/v2/cases` and read `response["data"]`.
4. Scrape `GET /metrics` (Prometheus) and `GET /api/v1/traces` (OTLP JSON) for production alerting.
