"""Canary / Honeytoken Tripwire & Lateral-Movement Deception Engine (v3.4).

Zero-dependency (Python 3.9+ stdlib) cyber deception engine:
- Registers decoy credentials, canary API keys, decoy S3 buckets, and fake SSH keys
- Evaluates access events against active decoys with zero false-positive tripwire alerting
- Emits OCSF-aligned critical deception alerts mapped to MITRE ATT&CK T1078 / T1021 / T1552
- Produces canonical SHA-256 chain-of-custody alert digests
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Sequence


@dataclass(frozen=True)
class CanaryToken:
    token_id: str
    kind: str  # aws_key | ssh_key | s3_bucket | db_cred | api_token
    identifier: str
    location: str
    mitre_technique: str = "T1078"
    severity: str = "critical"


@dataclass(frozen=True)
class AccessEvent:
    event_id: str
    actor: str
    source_ip: str
    resource_identifier: str
    timestamp_iso: str
    action: str = "read"


class DeceptionRegistry:
    """In-memory canary/honeytoken registry and tripwire evaluator."""

    def __init__(self, tokens: Sequence[CanaryToken] = ()) -> None:
        self._by_identifier: Dict[str, CanaryToken] = {}
        for tok in tokens:
            self.register(tok)

    def register(self, token: CanaryToken) -> None:
        if not token.identifier.strip():
            raise ValueError("Canary token identifier must not be empty")
        self._by_identifier[token.identifier] = token

    def evaluate_events(self, events: Sequence[AccessEvent]) -> Dict[str, Any]:
        """Evaluate telemetry events against registered honeytokens."""
        alerts: List[Dict[str, Any]] = []
        for ev in events:
            tok = self._by_identifier.get(ev.resource_identifier)
            if tok is None:
                continue
            alerts.append(
                {
                    "ocsf_class": "Detection Finding (2004)",
                    "severity": tok.severity,
                    "confidence": 1.0,  # Honeytokens have zero legitimate traffic
                    "event_id": ev.event_id,
                    "token_id": tok.token_id,
                    "token_kind": tok.kind,
                    "location": tok.location,
                    "actor": ev.actor,
                    "source_ip": ev.source_ip,
                    "action": ev.action,
                    "timestamp_iso": ev.timestamp_iso,
                    "mitre_technique": tok.mitre_technique,
                    "recommended_action": "ISOLATE_HOST_AND_REVOKE_SESSION",
                }
            )

        core = {
            "registered_canaries": len(self._by_identifier),
            "events_inspected": len(events),
            "tripwire_hits": len(alerts),
            "compromise_detected": len(alerts) > 0,
            "alerts": alerts,
            "canaries": [asdict(t) for t in self._by_identifier.values()],
        }
        canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return {**core, "attestation_sha256": hashlib.sha256(canonical).hexdigest()}


def default_deception_registry() -> DeceptionRegistry:
    return DeceptionRegistry(
        [
            CanaryToken("CNY-001", "aws_key", "AKIAIOSFODNN7DECOY01", "/etc/app/.env.bak", "T1552.001"),
            CanaryToken("CNY-002", "s3_bucket", "s3://corp-mna-board-2026-canary", "us-east-1", "T1530"),
            CanaryToken("CNY-003", "db_cred", "svc_payroll_readonly_decoy", "bastion-01", "T1078"),
        ]
    )
