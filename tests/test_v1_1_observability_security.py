from __future__ import annotations

import json
import time

from api.server import AgenticSOCApp
from soc.security import SecurityConfig, sign_webhook_payload, verify_webhook_signature


def test_hmac_signing_verification_and_replay_protection():
    body = b'{"title":"SSH Brute Force","src_ip":"192.168.1.50"}'
    secret = "super-secret-webhook-key"
    sig, ts = sign_webhook_payload(body, secret, timestamp=1_700_000_000)

    ok, reason = verify_webhook_signature(
        body, sig, secret, timestamp_header=ts, now_epoch=1_700_000_060
    )
    assert ok is True
    assert reason == "ok"

    # Tampered body fails
    ok_bad, _ = verify_webhook_signature(
        body + b" ", sig, secret, timestamp_header=ts, now_epoch=1_700_000_060
    )
    assert ok_bad is False

    # Stale timestamp outside replay window fails
    ok_old, msg = verify_webhook_signature(
        body, sig, secret, timestamp_header=ts, max_skew_seconds=300, now_epoch=1_700_001_000
    )
    assert ok_old is False
    assert "replay" in msg.lower()


def test_api_hmac_enforcement_api_key_and_rate_limiting():
    cfg = SecurityConfig(
        webhook_secret="whsec_test_123",
        require_api_key=True,
        rate_limit_rps=0.1,
        rate_limit_burst=2,
    )
    app = AgenticSOCApp(db_path=":memory:", security=cfg)
    try:
        api_key = "sk_acme_secret_123"
        app.tenants.register_tenant("acme", "Acme Corp", api_key=api_key)
        payload = {
            "title": "SSH Brute Force",
            "message": "15 failed logins from 192.168.1.50",
            "src_ip": "192.168.1.50",
        }
        raw = json.dumps(payload).encode("utf-8")

        # 1. Missing API key -> 401
        st, _, _ = app.dispatch("POST", "/api/v1/alerts", payload, raw_body=raw)
        assert st == 401

        # 2. Valid API key but missing HMAC -> 401
        st, _, _ = app.dispatch(
            "POST",
            "/api/v1/alerts",
            payload,
            headers={"X-API-Key": api_key},
            raw_body=raw,
        )
        assert st == 401

        # 3. Valid API key + valid HMAC -> 201
        sig, ts = sign_webhook_payload(raw, "whsec_test_123", timestamp=int(time.time()))
        st, _, res = app.dispatch(
            "POST",
            "/api/v1/alerts",
            payload,
            headers={
                "X-API-Key": api_key,
                "X-SOC-Signature-256": sig,
                "X-SOC-Timestamp": ts,
            },
            raw_body=raw,
        )
        assert st == 201
        assert res["case_id"]

        # 4. Burst=2 already consumed by step 2 & step 3 -> 429 Too Many Requests
        st_429, _, body_429 = app.dispatch(
            "GET",
            "/api/v1/cases",
            headers={"X-API-Key": api_key},
        )
        assert st_429 == 429
        assert "retry_after" in body_429

        # 5. Prometheus /metrics reports security counters and build info
        st_m, ctype_m, prom = app.dispatch("GET", "/metrics")
        assert st_m == 200
        assert "text/plain" in ctype_m
        assert "agenticsoc_build_info" in prom
        assert "agenticsoc_rate_limited_total 1" in prom
        assert "agenticsoc_webhook_sig_failures_total 1" in prom
        assert "agenticsoc_auth_failures_total 1" in prom
    finally:
        app.close()


def test_otlp_traces_and_openapi_3_1_schema():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        app.dispatch(
            "POST",
            "/api/v1/alerts",
            {"title": "C2 Beacon", "message": "Outbound c2 beacon to 192.168.1.50", "src_ip": "192.168.1.50"},
            tenant_id="soc-alpha",
        )
        st_t, _, otlp = app.dispatch("GET", "/api/v1/traces", tenant_id="soc-alpha")
        assert st_t == 200
        spans = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
        assert len(spans) == 1
        assert spans[0]["name"] == "soc.ingest_alert"

        st_o, _, spec = app.dispatch("GET", "/api/v1/openapi.json")
        assert st_o == 200
        assert spec["openapi"] == "3.1.0"
        assert "/api/v1/alerts" in spec["paths"]
        assert "/metrics" in spec["paths"]
    finally:
        app.close()
