"""Pluggable storage factory for agenticSOC v2.0 (SQLite default + PostgreSQL adapter)."""

from __future__ import annotations

from pathlib import Path
from typing import Union

from soc.storage.base import CaseRepository, SchemaMigration
from soc.storage.postgres_repo import (
    POSTGRES_MIGRATIONS,
    PostgresCaseRepository,
    generate_postgres_migration_sql,
)
from soc.storage.sqlite_repo import SQLiteCaseRepository


def create_repository(
    target: Union[str, Path] = "agentic_soc.db", *, connect_postgres: bool = False
) -> Union[SQLiteCaseRepository, PostgresCaseRepository]:
    target_str = str(target)
    if target_str.startswith("postgres://") or target_str.startswith("postgresql://"):
        return PostgresCaseRepository(target_str, connect=connect_postgres)
    return SQLiteCaseRepository(target)


__all__ = [
    "CaseRepository",
    "POSTGRES_MIGRATIONS",
    "PostgresCaseRepository",
    "SQLiteCaseRepository",
    "SchemaMigration",
    "create_repository",
    "generate_postgres_migration_sql",
]
