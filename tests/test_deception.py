"""Tests for agenticSOC v3.4 canary/honeytoken deception engine."""

from __future__ import annotations

import pytest

from soc.deception import (
    AccessEvent,
    CanaryToken,
    DeceptionRegistry,
    default_deception_registry,
)


def test_honeytoken_tripwire_detects_lateral_movement_and_attests() -> None:
    reg = default_deception_registry()
    events = [
        AccessEvent("E-1", "bob", "10.0.0.12", "s3://prod-app-logs", "2026-12-25T10:00:00Z"),
        AccessEvent("E-2", "svc-ci", "198.51.100.44", "AKIAIOSFODNN7DECOY01", "2026-12-25T10:01:12Z", "sts:GetCallerIdentity"),
    ]
    report = reg.evaluate_events(events)
    assert report["registered_canaries"] == 3
    assert report["tripwire_hits"] == 1
    assert report["compromise_detected"] is True
    assert report["alerts"][0]["confidence"] == 1.0
    assert report["alerts"][0]["mitre_technique"] == "T1552.001"
    assert len(report["attestation_sha256"]) == 64


def test_empty_identifier_rejected() -> None:
    with pytest.raises(ValueError):
        DeceptionRegistry([CanaryToken("C-BAD", "api_token", "   ", "vault")])
