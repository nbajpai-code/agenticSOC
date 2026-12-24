"""
Resilient SOAR Delivery Outbox with Exponential Backoff Retry for agenticSOC v2.1.0.

Ensures outbound notifications (Slack, Jira, ServiceNow, SOAR webhooks) are
durably queued, retried with exponential backoff on transient failures, and
moved to dead_letter after max_attempts without blocking alert ingestion.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import time
from typing import Any, Callable, Dict, List, Optional
import uuid


@dataclass
class OutboxItem:
    delivery_id: str
    tenant_id: str
    event_type: str
    target: str
    payload: Dict[str, Any]
    status: str = "pending"  # pending | retrying | delivered | dead_letter
    attempts: int = 0
    max_attempts: int = 3
    next_attempt_at: float = 0.0
    last_error: Optional[str] = None
    created_at: str = ""
    delivered_at: Optional[str] = None


class DeliveryOutbox:
    """In-memory transactional outbox with exponential backoff retry scheduling."""

    def __init__(self, *, max_attempts: int = 3, base_backoff_seconds: float = 1.0) -> None:
        self.max_attempts = max(1, int(max_attempts))
        self.base_backoff_seconds = max(0.0, float(base_backoff_seconds))
        self._items: List[OutboxItem] = []

    def enqueue(
        self,
        *,
        tenant_id: str,
        event_type: str,
        target: str,
        payload: Dict[str, Any],
        now: Optional[float] = None,
    ) -> OutboxItem:
        ts = time.time() if now is None else float(now)
        item = OutboxItem(
            delivery_id=f"OUT-{uuid.uuid4().hex[:8].upper()}",
            tenant_id=tenant_id,
            event_type=event_type,
            target=target,
            payload=dict(payload),
            status="pending",
            attempts=0,
            max_attempts=self.max_attempts,
            next_attempt_at=ts,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self._items.append(item)
        return item

    def flush(
        self,
        transport: Optional[Callable[[OutboxItem], None]] = None,
        *,
        tenant_id: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Attempt delivery of all due pending/retrying items."""
        current = time.time() if now is None else float(now)
        delivered = 0
        retrying = 0
        dead_lettered = 0
        skipped_backoff = 0

        for item in self._items:
            if tenant_id and item.tenant_id != tenant_id:
                continue
            if item.status not in ("pending", "retrying"):
                continue
            if item.next_attempt_at > current:
                skipped_backoff += 1
                continue

            item.attempts += 1
            try:
                if transport is not None:
                    transport(item)
                item.status = "delivered"
                item.last_error = None
                item.delivered_at = datetime.now(timezone.utc).isoformat()
                delivered += 1
            except Exception as exc:  # noqa: BLE001
                item.last_error = str(exc)
                if item.attempts >= item.max_attempts:
                    item.status = "dead_letter"
                    dead_lettered += 1
                else:
                    delay = self.base_backoff_seconds * (2 ** (item.attempts - 1))
                    item.status = "retrying"
                    item.next_attempt_at = current + delay
                    retrying += 1

        return {
            "delivered": delivered,
            "retrying": retrying,
            "dead_lettered": dead_lettered,
            "skipped_backoff": skipped_backoff,
        }

    def list_items(
        self, *, tenant_id: Optional[str] = None, status: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        out = self._items
        if tenant_id:
            out = [i for i in out if i.tenant_id == tenant_id]
        if status:
            out = [i for i in out if i.status == status]
        return [asdict(i) for i in out]
