"""
PostgreSQL CaseRepository & DDL Migrations for agenticSOC v2.0.

Zero required dependencies at import time: schema SQL generation works offline
for DBA review/CI, and live DSN connections lazily load `psycopg` or `psycopg2`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from soc.storage.base import SchemaMigration

POSTGRES_MIGRATIONS: List[SchemaMigration] = [
    SchemaMigration(
        version="001_initial_schema",
        description="Create tenant-scoped cases, alerts, evidence, and schema_migrations tables.",
        sql="""
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    status TEXT NOT NULL DEFAULT 'open',
    title TEXT NOT NULL,
    triage_decision TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    rationale TEXT NOT NULL,
    mitre_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    entity_keys_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    response_plan TEXT NOT NULL DEFAULT '',
    human_approved BOOLEAN,
    containment_status TEXT NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cases_tenant_updated ON cases (tenant_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    class_uid INTEGER NOT NULL,
    source_siem TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    entities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    raw_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_case_id ON alerts (case_id);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    query TEXT NOT NULL,
    output TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_evidence_case_id ON evidence (case_id);
""".strip(),
    ),
]


def generate_postgres_migration_sql() -> str:
    """Return full idempotent PostgreSQL DDL migration script."""
    sections = [
        f"-- Migration {m.version}: {m.description}\n{m.sql}"
        for m in POSTGRES_MIGRATIONS
    ]
    return "\n\n".join(sections) + "\n"


class PostgresCaseRepository:
    """Production PostgreSQL repository adapter (requires psycopg or psycopg2 at runtime)."""

    backend_name: str = "postgres"

    def __init__(self, dsn: str, *, connect: bool = False) -> None:
        if not (dsn.startswith("postgres://") or dsn.startswith("postgresql://")):
            raise ValueError("PostgresCaseRepository requires a postgresql:// DSN.")
        self.dsn = dsn
        self._conn: Any = None
        if connect:
            self.connect()

    def connect(self) -> None:
        try:
            import psycopg  # type: ignore[import-not-found]

            self._conn = psycopg.connect(self.dsn)
        except ImportError:
            try:
                import psycopg2  # type: ignore[import-not-found]

                self._conn = psycopg2.connect(self.dsn)
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL driver not installed. Install with: pip install 'agentic-soc[postgres]' or psycopg[binary]"
                ) from exc

    def migration_plan(self) -> List[Dict[str, str]]:
        return [
            {"version": m.version, "description": m.description}
            for m in POSTGRES_MIGRATIONS
        ]

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
