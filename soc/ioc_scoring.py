"""Threat-Intel IOC exponential half-life decay and multi-feed consensus scoring engine."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Dict, Sequence

# Default half-life in days per indicator type (IPs rotate fast, file hashes persist longer)
HALF_LIFE_DAYS: Dict[str, float] = {
    "ip": 14.0,
    "url": 21.0,
    "domain": 45.0,
    "sha256": 180.0,
}


@dataclass(frozen=True)
class IocObservation:
    """Single threat-intelligence feed observation of an indicator."""

    feed_name: str
    feed_reliability: float  # 0.0..1.0
    age_days: float
    tlp: str = "TLP:AMBER"


@dataclass(frozen=True)
class IocScoreReport:
    """Decayed consensus confidence score and enforcement action for an IOC."""

    indicator: str
    ioc_type: str
    consensus_confidence: float
    effective_observations: int
    expired: bool
    recommended_action: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def score_ioc(
    indicator: str,
    ioc_type: str,
    observations: Sequence[IocObservation],
    expiry_threshold: float = 0.15,
) -> IocScoreReport:
    """Compute decayed multi-feed consensus confidence using exponential half-life decay."""
    kind = ioc_type.strip().lower()
    if kind not in HALF_LIFE_DAYS:
        raise ValueError(f"Unsupported ioc_type '{ioc_type}'. Choose from {sorted(HALF_LIFE_DAYS)}.")
    if not indicator.strip():
        raise ValueError("indicator cannot be empty.")

    half_life = HALF_LIFE_DAYS[kind]
    survival = 1.0
    valid_obs = 0

    for obs in observations:
        if not (0.0 <= obs.feed_reliability <= 1.0):
            raise ValueError("feed_reliability must be in [0.0, 1.0].")
        if obs.age_days < 0.0:
            raise ValueError("age_days must be non-negative.")
        decayed = obs.feed_reliability * (0.5 ** (obs.age_days / half_life))
        survival *= (1.0 - decayed)
        if decayed >= 0.05:
            valid_obs += 1

    confidence = round(1.0 - survival, 4) if observations else 0.0
    expired = confidence < expiry_threshold
    if confidence >= 0.75:
        action = "BLOCK_AND_ALERT"
    elif confidence >= 0.40:
        action = "ALERT_AND_ENRICH"
    elif not expired:
        action = "WATCHLIST_ONLY"
    else:
        action = "EXPIRE_FROM_BLOCKLIST"

    return IocScoreReport(
        indicator=indicator.strip(),
        ioc_type=kind,
        consensus_confidence=confidence,
        effective_observations=valid_obs,
        expired=expired,
        recommended_action=action,
    )
