"""Tests for agenticSOC v3.4 SOC KPI & MTTD/MTTR scorecard engine."""

from __future__ import annotations

import pytest

from soc.kpi import ClosedIncident, compute_soc_kpi_scorecard


def test_soc_kpi_scorecard_calculations_and_attestation() -> None:
    incidents = [
        ClosedIncident("INC-1", "critical", 2.0, 10.0, False, True),
        ClosedIncident("INC-2", "high", 5.0, 35.0, False, True),
        ClosedIncident("INC-3", "medium", 8.0, 90.0, True, False),
        ClosedIncident("INC-4", "critical", 3.0, 22.0, False, False),
    ]
    card = compute_soc_kpi_scorecard(incidents)
    assert card["total_incidents"] == 4
    assert card["mttd_minutes"] == 4.5
    assert card["sla_attainment_pct"] == 75.0
    assert card["false_positive_rate_pct"] == 25.0
    assert card["autonomous_containment_rate_pct"] == 50.0
    assert len(card["attestation_sha256"]) == 64


def test_empty_incidents_rejected() -> None:
    with pytest.raises(ValueError):
        compute_soc_kpi_scorecard([])
