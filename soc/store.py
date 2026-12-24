from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional
import uuid

from .ocsf import OCSFAlert

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    status TEXT NOT NULL DEFAULT 'open',
    title TEXT NOT NULL,
    triage_decision TEXT NOT NULL DEFAULT 'pending',
    severity TEXT NOT NULL DEFAULT 'medium',
    confidence REAL NOT NULL DEFAULT 0.0,
    rationale TEXT NOT NULL DEFAULT '',
    mitre_json TEXT NOT NULL DEFAULT '[]',
    entity_keys_json TEXT NOT NULL DEFAULT '[]',
    response_plan TEXT NOT NULL DEFAULT '',
    human_approved INTEGER DEFAULT NULL,
    containment_status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    class_uid INTEGER NOT NULL,
    source_siem TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    entity_keys_json TEXT NOT NULL,
    ocsf_json TEXT NOT NULL,
    received_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    query TEXT NOT NULL,
    output TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE INDEX IF NOT EXISTS idx_cases_status_updated ON cases(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_alerts_case_id ON alerts(case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_case_id ON evidence(case_id);
"""


def compute_evidence_hash(tool_name: str, query: str, output: str) -> str:
    """Compute a deterministic SHA-256 provenance digest for a tool observation."""
    canonical = f"{tool_name}|{query}|{output}".encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class CaseStore:
    """Persistent SQLite Case & Evidence Provenance Store for Agentic SOC."""

    def __init__(self, db_path: str | Path = "agentic_soc.db") -> None:
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA_SQL)
        # Backward-compatible migration for existing SQLite databases lacking tenant_id
        cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(cases)").fetchall()
        }
        if "tenant_id" not in cols:
            self._conn.execute("ALTER TABLE cases ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'")
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def create_case(
        self,
        title: str,
        *,
        tenant_id: str = "default",
        severity: str = "medium",
        triage_decision: str = "pending",
        confidence: float = 0.0,
        rationale: str = "",
        mitre_techniques: Optional[List[Dict[str, str]]] = None,
        entity_keys: Optional[List[str]] = None,
        response_plan: str = "",
        containment_status: str = "pending",
        now: Optional[datetime] = None,
    ) -> str:
        ts = (now or datetime.now(timezone.utc)).isoformat()
        case_id = f"CASE-{uuid.uuid4().hex[:8].upper()}"
        self._conn.execute(
            """
            INSERT INTO cases (
                case_id, tenant_id, status, title, triage_decision, severity, confidence,
                rationale, mitre_json, entity_keys_json, response_plan,
                containment_status, created_at, updated_at
            ) VALUES (?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                tenant_id.strip().lower() or "default",
                title,
                triage_decision,
                severity,
                confidence,
                rationale,
                json.dumps(mitre_techniques or []),
                json.dumps(list(dict.fromkeys(entity_keys or []))),
                response_plan,
                containment_status,
                ts,
                ts,
            ),
        )
        self._conn.commit()
        return case_id

    def attach_alert(
        self,
        case_id: str,
        alert: OCSFAlert,
        *,
        now: Optional[datetime] = None,
    ) -> None:
        ts = (now or datetime.now(timezone.utc)).isoformat()
        entity_keys = alert.entities.entity_keys()
        self._conn.execute(
            """
            INSERT INTO alerts (
                alert_id, case_id, class_uid, source_siem, severity,
                title, message, entity_keys_json, ocsf_json, received_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.alert_id,
                case_id,
                alert.class_uid,
                alert.source_siem,
                alert.severity,
                alert.title,
                alert.message,
                json.dumps(entity_keys),
                alert.to_json(),
                ts,
            ),
        )
        # Merge entity keys into parent case
        row = self._conn.execute(
            "SELECT entity_keys_json FROM cases WHERE case_id = ?", (case_id,)
        ).fetchone()
        if row:
            merged = list(dict.fromkeys(json.loads(row["entity_keys_json"]) + entity_keys))
            self._conn.execute(
                "UPDATE cases SET entity_keys_json = ?, updated_at = ? WHERE case_id = ?",
                (json.dumps(merged), ts, case_id),
            )
        self._conn.commit()

    def update_case(
        self,
        case_id: str,
        *,
        status: Optional[str] = None,
        triage_decision: Optional[str] = None,
        severity: Optional[str] = None,
        confidence: Optional[float] = None,
        rationale: Optional[str] = None,
        mitre_techniques: Optional[List[Dict[str, str]]] = None,
        response_plan: Optional[str] = None,
        containment_status: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> None:
        fields: List[str] = []
        values: List[Any] = []
        mapping = {
            "status": status,
            "triage_decision": triage_decision,
            "severity": severity,
            "confidence": confidence,
            "rationale": rationale,
            "mitre_json": json.dumps(mitre_techniques) if mitre_techniques is not None else None,
            "response_plan": response_plan,
            "containment_status": containment_status,
        }
        for col, val in mapping.items():
            if val is not None:
                fields.append(f"{col} = ?")
                values.append(val)
        if not fields:
            return
        ts = (now or datetime.now(timezone.utc)).isoformat()
        fields.append("updated_at = ?")
        values.extend([ts, case_id])
        self._conn.execute(
            f"UPDATE cases SET {', '.join(fields)} WHERE case_id = ?",
            values,
        )
        self._conn.commit()

    def record_evidence(
        self,
        case_id: str,
        tool_name: str,
        query: str,
        output: str,
        *,
        now: Optional[datetime] = None,
    ) -> Dict[str, str]:
        ts = (now or datetime.now(timezone.utc)).isoformat()
        evidence_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
        digest = compute_evidence_hash(tool_name, query, output)
        self._conn.execute(
            """
            INSERT INTO evidence (evidence_id, case_id, tool_name, query, output, sha256_hash, recorded_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (evidence_id, case_id, tool_name, query, output, digest, ts),
        )
        self._conn.execute(
            "UPDATE cases SET updated_at = ? WHERE case_id = ?", (ts, case_id)
        )
        self._conn.commit()
        return {
            "evidence_id": evidence_id,
            "case_id": case_id,
            "tool_name": tool_name,
            "sha256_hash": digest,
            "recorded_at": ts,
        }

    def record_hitl_decision(
        self,
        case_id: str,
        *,
        approved: bool,
        analyst: str = "soc-analyst",
        note: str = "",
        now: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        if not self.get_case(case_id):
            return None
        ts = (now or datetime.now(timezone.utc)).isoformat()
        containment = "approved" if approved else "rejected"
        new_status = "contained" if approved else "closed"
        self._conn.execute(
            """
            UPDATE cases
            SET human_approved = ?, containment_status = ?, status = ?, updated_at = ?
            WHERE case_id = ?
            """,
            (1 if approved else 0, containment, new_status, ts, case_id),
        )
        self._conn.commit()
        self.record_evidence(
            case_id,
            "hitl_approval_gate",
            f"analyst={analyst}",
            f"decision={containment}; note={note or 'n/a'}",
            now=now,
        )
        return self.get_case(case_id)

    def _hydrate_case(self, row: sqlite3.Row, include_children: bool = True) -> Dict[str, Any]:
        case_id = row["case_id"]
        data: Dict[str, Any] = {
            "case_id": case_id,
            "tenant_id": row["tenant_id"],
            "status": row["status"],
            "title": row["title"],
            "triage_decision": row["triage_decision"],
            "severity": row["severity"],
            "confidence": row["confidence"],
            "rationale": row["rationale"],
            "mitre_techniques": json.loads(row["mitre_json"]),
            "entity_keys": json.loads(row["entity_keys_json"]),
            "response_plan": row["response_plan"],
            "human_approved": None if row["human_approved"] is None else bool(row["human_approved"]),
            "containment_status": row["containment_status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if include_children:
            alert_rows = self._conn.execute(
                "SELECT * FROM alerts WHERE case_id = ? ORDER BY received_at ASC", (case_id,)
            ).fetchall()
            ev_rows = self._conn.execute(
                "SELECT * FROM evidence WHERE case_id = ? ORDER BY recorded_at ASC", (case_id,)
            ).fetchall()
            data["alerts"] = [
                {
                    "alert_id": r["alert_id"],
                    "class_uid": r["class_uid"],
                    "source_siem": r["source_siem"],
                    "severity": r["severity"],
                    "title": r["title"],
                    "message": r["message"],
                    "entity_keys": json.loads(r["entity_keys_json"]),
                    "received_at": r["received_at"],
                }
                for r in alert_rows
            ]
            data["evidence"] = [dict(r) for r in ev_rows]
            data["alert_count"] = len(alert_rows)
        else:
            count_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM alerts WHERE case_id = ?", (case_id,)
            ).fetchone()
            data["alert_count"] = int(count_row["cnt"]) if count_row else 0
        return data

    def get_case(self, case_id: str, *, tenant_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if tenant_id is not None:
            row = self._conn.execute(
                "SELECT * FROM cases WHERE case_id = ? AND tenant_id = ?",
                (case_id, tenant_id.strip().lower() or "default"),
            ).fetchone()
        else:
            row = self._conn.execute(
                "SELECT * FROM cases WHERE case_id = ?", (case_id,)
            ).fetchone()
        return self._hydrate_case(row, include_children=True) if row else None

    def list_cases(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        *,
        tenant_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id.strip().lower() or "default")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = self._conn.execute(
            f"SELECT * FROM cases {where} ORDER BY updated_at DESC LIMIT ?",
            params,
        ).fetchall()
        return [self._hydrate_case(r, include_children=False) for r in rows]

    def find_open_cases_since(
        self, since: datetime, *, tenant_id: str = "default"
    ) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM cases WHERE status = 'open' AND tenant_id = ? AND updated_at >= ? ORDER BY updated_at DESC",
            (tenant_id.strip().lower() or "default", since.isoformat()),
        ).fetchall()
        return [self._hydrate_case(r, include_children=False) for r in rows]

    def verify_evidence_integrity(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Recompute SHA-256 digests on stored evidence to detect any tampering."""
        if tenant_id is not None:
            rows = self._conn.execute(
                """
                SELECT e.evidence_id, e.tool_name, e.query, e.output, e.sha256_hash
                FROM evidence e JOIN cases c ON e.case_id = c.case_id
                WHERE c.tenant_id = ?
                """,
                (tenant_id.strip().lower() or "default",),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT evidence_id, tool_name, query, output, sha256_hash FROM evidence"
            ).fetchall()

        tampered: List[str] = []
        for r in rows:
            expected = compute_evidence_hash(r["tool_name"], r["query"], r["output"])
            if expected != r["sha256_hash"]:
                tampered.append(r["evidence_id"])
        return {
            "total_records": len(rows),
            "tampered_records": tampered,
            "integrity_verified": len(tampered) == 0,
        }
