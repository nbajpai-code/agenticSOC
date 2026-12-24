"""
Idempotent Alert Event Bus & Dead-Letter Queue (DLQ) for agenticSOC v2.0.

Provides:
- Idempotency-Key deduplication so retried SIEM webhooks never double-ingest.
- Batch alert ingestion with per-item error isolation into a tenant-scoped DLQ.
- Pluggable QueueAdapter protocol for Redis Streams / Kafka drop-in workers.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple
import uuid


@dataclass
class DeadLetterRecord:
    dlq_id: str
    tenant_id: str
    error: str
    payload: Any
    idempotency_key: Optional[str]
    failed_at: str


class QueueAdapter(Protocol):
    """Protocol for external queue brokers (Redis Streams, Kafka, SQS)."""

    def enqueue(self, topic: str, message: Dict[str, Any]) -> str: ...
    def size(self, topic: str) -> int: ...


class InMemoryQueueAdapter:
    """Zero-dependency in-process queue adapter."""

    def __init__(self) -> None:
        self._topics: Dict[str, List[Dict[str, Any]]] = {}

    def enqueue(self, topic: str, message: Dict[str, Any]) -> str:
        msg_id = f"MSG-{uuid.uuid4().hex[:10].upper()}"
        self._topics.setdefault(topic, []).append({"id": msg_id, **message})
        return msg_id

    def size(self, topic: str) -> int:
        return len(self._topics.get(topic, []))


class AlertEventBus:
    """Idempotent alert ingestion bus with Dead-Letter Queue support."""

    def __init__(self, adapter: Optional[QueueAdapter] = None) -> None:
        self.adapter: QueueAdapter = adapter or InMemoryQueueAdapter()
        self._idempotency_cache: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._dlq: List[DeadLetterRecord] = []

    def publish_one(
        self,
        raw_alert: Any,
        *,
        tenant_id: str,
        handler: Callable[[Any, str], Dict[str, Any]],
        idempotency_key: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], bool]:
        """Process one alert with optional Idempotency-Key deduplication.

        Returns (result_dict, was_deduplicated).
        """
        if idempotency_key:
            cache_key = (tenant_id, idempotency_key)
            if cache_key in self._idempotency_cache:
                return dict(self._idempotency_cache[cache_key]), True

        if not raw_alert or not isinstance(raw_alert, (dict, str)):
            raise ValueError("Alert item must be a non-empty JSON object or string.")

        self.adapter.enqueue("soc.alerts.inbound", {"tenant_id": tenant_id, "alert": raw_alert})
        result = handler(raw_alert, tenant_id)
        if idempotency_key:
            self._idempotency_cache[(tenant_id, idempotency_key)] = dict(result)
        return result, False

    def publish_batch(
        self,
        alerts: List[Any],
        *,
        tenant_id: str,
        handler: Callable[[Any, str], Dict[str, Any]],
        batch_idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest a batch of alerts; route invalid/failed items to DLQ without aborting."""
        ingested: List[Dict[str, Any]] = []
        deduplicated = 0
        dlq_entries: List[Dict[str, Any]] = []

        for idx, item in enumerate(alerts):
            item_key = f"{batch_idempotency_key}:{idx}" if batch_idempotency_key else None
            try:
                res, was_dup = self.publish_one(
                    item,
                    tenant_id=tenant_id,
                    handler=handler,
                    idempotency_key=item_key,
                )
                if was_dup:
                    deduplicated += 1
                ingested.append(res)
            except Exception as exc:  # noqa: BLE001
                rec = DeadLetterRecord(
                    dlq_id=f"DLQ-{uuid.uuid4().hex[:8].upper()}",
                    tenant_id=tenant_id,
                    error=str(exc),
                    payload=item,
                    idempotency_key=item_key,
                    failed_at=datetime.now(timezone.utc).isoformat(),
                )
                self._dlq.append(rec)
                dlq_entries.append(asdict(rec))

        return {
            "total": len(alerts),
            "ingested": len(ingested),
            "deduplicated": deduplicated,
            "failed_to_dlq": len(dlq_entries),
            "results": ingested,
            "dlq_records": dlq_entries,
        }

    def list_dlq(self, *, tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        records = self._dlq
        if tenant_id:
            records = [r for r in records if r.tenant_id == tenant_id]
        return [asdict(r) for r in records]
