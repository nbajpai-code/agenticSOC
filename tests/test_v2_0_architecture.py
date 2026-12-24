from __future__ import annotations

from pathlib import Path
import subprocess
import sys

from api.server import AgenticSOCApp
from soc.storage import (
    CaseRepository,
    PostgresCaseRepository,
    SQLiteCaseRepository,
    create_repository,
    generate_postgres_migration_sql,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_pluggable_storage_factory_and_postgres_ddl():
    sqlite_repo = create_repository(":memory:")
    assert isinstance(sqlite_repo, SQLiteCaseRepository)
    assert isinstance(sqlite_repo, CaseRepository)
    assert sqlite_repo.backend_name == "sqlite"
    assert len(sqlite_repo.applied_migrations()) >= 1
    sqlite_repo.close()

    pg_repo = create_repository("postgresql://user:pass@localhost:5432/agentic_soc")
    assert isinstance(pg_repo, PostgresCaseRepository)
    assert pg_repo.backend_name == "postgres"
    assert len(pg_repo.migration_plan()) >= 1

    ddl = generate_postgres_migration_sql()
    assert "CREATE TABLE IF NOT EXISTS cases" in ddl
    assert "CREATE TABLE IF NOT EXISTS evidence" in ddl

    proc = subprocess.run(
        [sys.executable, "-m", "soc.cli", "db-sql"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "CREATE TABLE IF NOT EXISTS schema_migrations" in proc.stdout


def test_v2_idempotent_batch_ingestion_dlq_and_cursor_pagination():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        batch_payload = {
            "alerts": [
                {"title": "SSH Brute Force #1", "message": "Failed ssh logins from 10.1.1.10", "src_ip": "10.1.1.10"},
                {"title": "Ransomware Activity", "message": "Mass file encryption on host fin-01", "device": {"hostname": "fin-01"}},
                {"title": "Cloud IAM Escalation", "message": "Admin role granted to unknown user bob", "actor": {"user": {"name": "bob"}}},
                {},  # Invalid empty alert -> routed to DLQ without aborting batch
            ]
        }
        st, _, res = app.dispatch(
            "POST",
            "/api/v2/alerts/batch",
            batch_payload,
            tenant_id="mssp-v2",
            headers={"Idempotency-Key": "batch-req-001"},
        )
        assert st == 202
        assert res["api_version"] == "2.0"
        assert res["data"]["ingested"] == 3
        assert res["data"]["failed_to_dlq"] == 1
        assert res["data"]["deduplicated"] == 0

        # Replay identical batch with same Idempotency-Key -> deduplicated!
        st_dup, _, res_dup = app.dispatch(
            "POST",
            "/api/v2/alerts/batch",
            batch_payload,
            tenant_id="mssp-v2",
            headers={"Idempotency-Key": "batch-req-001"},
        )
        assert st_dup == 202
        assert res_dup["data"]["deduplicated"] == 3

        # Inspect DLQ
        st_dlq, _, dlq_res = app.dispatch("GET", "/api/v2/dlq", tenant_id="mssp-v2")
        assert st_dlq == 200
        assert dlq_res["meta"]["count"] >= 1

        # Cursor pagination over 3 cases (limit=2 -> page 1 has 2 + has_more=True, page 2 has 1)
        st_p1, _, p1 = app.dispatch("GET", "/api/v2/cases?limit=2&cursor=0", tenant_id="mssp-v2")
        assert st_p1 == 200
        assert len(p1["data"]) == 2
        assert p1["meta"]["has_more"] is True
        assert p1["meta"]["next_cursor"] == "2"

        st_p2, _, p2 = app.dispatch(
            "GET",
            f"/api/v2/cases?limit=2&cursor={p1['meta']['next_cursor']}",
            tenant_id="mssp-v2",
        )
        assert st_p2 == 200
        assert len(p2["data"]) == 1
        assert p2["meta"]["has_more"] is False
    finally:
        app.close()


def test_v2_historical_incident_memory_and_storage_migrations_endpoint():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        # Create two distinct SSH brute-force cases (different users/IPs) and one unrelated backup case
        _, _, c1 = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {"title": "SSH Brute Force Attack", "message": "20 failed ssh password logins from 198.51.100.11 targeting alice"},
            tenant_id="mem-org",
        )
        _, _, c2 = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {"title": "SSH Brute Force Login", "message": "30 failed ssh password logins from 198.51.100.22 targeting bob"},
            tenant_id="mem-org",
        )
        assert c1["case_id"] != c2["case_id"]
        _, _, c3 = app.dispatch(
            "POST",
            "/api/v1/alerts",
            {"title": "Nightly Database Snapshot", "message": "Scheduled backup snapshot completed on storage-09"},
            tenant_id="mem-org",
        )

        st_sim, _, sim_res = app.dispatch(
            "GET", f"/api/v2/cases/{c1['case_id']}/similar?top_k=2", tenant_id="mem-org"
        )
        assert st_sim == 200
        assert sim_res["api_version"] == "2.0"
        matches = sim_res["data"]
        assert len(matches) >= 1
        # The other SSH brute-force case must rank #1 over the unrelated backup case
        assert matches[0]["case_id"] == c2["case_id"]
        assert matches[0]["similarity"] > 0.2
        assert c3["case_id"] != matches[0]["case_id"]

        st_mig, _, mig_res = app.dispatch("GET", "/api/v2/storage/migrations", tenant_id="mem-org")
        assert st_mig == 200
        assert mig_res["data"]["active_backend"] == "sqlite"
        assert len(mig_res["data"]["postgres_migrations"]) >= 1
    finally:
        app.close()
