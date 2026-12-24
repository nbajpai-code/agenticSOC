"""
Production Webhook & API Security controls for agenticSOC (v1.1.0):
- HMAC-SHA256 inbound webhook signature signing & verification with replay guard
- Per-tenant token-bucket rate limiter
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import time
from typing import Dict, Optional, Tuple


def sign_webhook_payload(
    raw_body: bytes, secret: str, *, timestamp: Optional[int] = None
) -> Tuple[str, str]:
    """Produce (X-SOC-Signature-256, X-SOC-Timestamp) headers for a webhook body."""
    ts = str(int(time.time()) if timestamp is None else int(timestamp))
    signing_input = ts.encode("utf-8") + b"." + raw_body
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"sha256={digest}", ts


def verify_webhook_signature(
    raw_body: bytes,
    signature_header: Optional[str],
    secret: str,
    *,
    timestamp_header: Optional[str] = None,
    max_skew_seconds: int = 300,
    now_epoch: Optional[int] = None,
) -> Tuple[bool, str]:
    """Verify HMAC-SHA256 signature and optional replay timestamp window."""
    if not signature_header:
        return False, "Missing X-SOC-Signature-256 header."
    if not signature_header.startswith("sha256="):
        return False, "Invalid signature format (expected 'sha256=<hex>')."

    if timestamp_header is not None:
        try:
            ts_val = int(timestamp_header)
        except ValueError:
            return False, "Invalid X-SOC-Timestamp header."
        now = int(time.time()) if now_epoch is None else int(now_epoch)
        if abs(now - ts_val) > max_skew_seconds:
            return False, f"Webhook timestamp outside {max_skew_seconds}s replay window."
        signing_input = f"{ts_val}.".encode("utf-8") + raw_body
    else:
        signing_input = raw_body

    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"), signing_input, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature_header.strip()):
        return False, "HMAC-SHA256 webhook signature mismatch."
    return True, "ok"


@dataclass
class _Bucket:
    tokens: float
    last_refill: float


class TokenBucketRateLimiter:
    """Deterministic per-tenant token bucket rate limiter."""

    def __init__(self, rate_per_sec: float = 50.0, burst: int = 100) -> None:
        self.rate_per_sec = max(0.01, float(rate_per_sec))
        self.burst = max(1, int(burst))
        self._buckets: Dict[str, _Bucket] = {}

    def allow(self, key: str, *, now: Optional[float] = None) -> Tuple[bool, float]:
        ts = time.monotonic() if now is None else float(now)
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _Bucket(tokens=float(self.burst), last_refill=ts)
            self._buckets[key] = bucket
        else:
            elapsed = max(0.0, ts - bucket.last_refill)
            bucket.tokens = min(float(self.burst), bucket.tokens + elapsed * self.rate_per_sec)
            bucket.last_refill = ts

        if bucket.tokens >= 1.0:
            bucket.tokens -= 1.0
            return True, 0.0

        retry_after = (1.0 - bucket.tokens) / self.rate_per_sec
        return False, round(retry_after, 3)


@dataclass
class SecurityConfig:
    webhook_secret: Optional[str] = None
    require_api_key: bool = False
    max_signature_skew_seconds: int = 300
    rate_limit_rps: float = 50.0
    rate_limit_burst: int = 100
