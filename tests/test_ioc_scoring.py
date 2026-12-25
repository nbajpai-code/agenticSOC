"""Unit tests for soc.ioc_scoring."""

import pytest

from soc.ioc_scoring import IocObservation, score_ioc


def test_score_ioc_fresh_consensus_vs_stale_ip() -> None:
    fresh = score_ioc(
        "198.51.100.42",
        "ip",
        [
            IocObservation("alienvault", 0.8, age_days=1.0),
            IocObservation("crowdstrike", 0.9, age_days=2.0),
        ],
    )
    assert fresh.recommended_action == "BLOCK_AND_ALERT"
    assert fresh.expired is False
    assert fresh.consensus_confidence > 0.90

    stale = score_ioc("198.51.100.99", "ip", [IocObservation("feed-a", 0.8, age_days=90.0)])
    assert stale.expired is True
    assert stale.recommended_action == "EXPIRE_FROM_BLOCKLIST"


def test_score_ioc_validation() -> None:
    with pytest.raises(ValueError):
        score_ioc("abc", "unknown", [])
    with pytest.raises(ValueError):
        score_ioc("1.2.3.4", "ip", [IocObservation("f", 1.5, 1.0)])
