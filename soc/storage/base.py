"""Pluggable CaseRepository protocol and migration types for agenticSOC v2.0."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Protocol, runtime_checkable


@dataclass(frozen=True)
class SchemaMigration:
    version: str
    description: str
    sql: str


@runtime_checkable
class CaseRepository(Protocol):
    backend_name: str

    def create_case(
        self,
        *,
        title: str,
        triage_decision: str = "incident",
        severity: str = "medium",
        confidence: float = 0.75,
        rationale: str = "",
        mitre_techniques: Optional[List[Dict[str, str]]] = None,
        entity_keys: Optional[List[str]] = None,
        response_plan: str = "",
        tenant_id: str = "default",
        now: Optional[datetime] = None,
    ) -> str: ...

    def get_case(self, case_id: str, *, tenant_id: Optional[str] = None) -> Optional[Dict[str, Any]]: ...

    def list_cases(
        self,
        *,
        status: Optional[str] = None,
        limit: int = 100,
        tenant_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]: ...

    def record_evidence(
        self,
        case_id: str,
        tool_name: str,
        query: str,
        output: str,
        *,
        now: Optional[datetime] = None,
    ) -> Dict[str, str]: ...

    def verify_evidence_integrity(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]: ...

    def close(self) -> None: ...
