"""SQLite CaseRepository implementation (zero-dependency default backend)."""

from __future__ import annotations

from pathlib import Path
from typing import List

from soc.store import CaseStore


class SQLiteCaseRepository(CaseStore):
    """Default SQLite-backed CaseRepository with schema version introspection."""

    backend_name: str = "sqlite"

    def __init__(self, db_path: str | Path = "agentic_soc.db") -> None:
        super().__init__(db_path)

    def applied_migrations(self) -> List[str]:
        return ["001_initial_sqlite_schema", "002_multi_tenant_isolation"]
