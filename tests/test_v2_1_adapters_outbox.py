from __future__ import annotations

from api.server import AgenticSOCApp
from soc.outbox import DeliveryOutbox


def test_native_vendor_webhook_adapters_and_auto_detection():
    app = AgenticSOCApp(db_path=":memory:")
    try:
        samples = [
            (
                "splunk",
                {
                    "search_name": "SSH Brute Force",
                    "sid": "1700001",
                    "result": {
                        "_raw": "15 failed ssh logins from 192.168.1.50",
                        "src_ip": "192.168.1.50",
                        "host": "web-03",
                        "user": "admin",
                        "severity": "high",
                    },
                },
            ),
            (
                "sentinel",
                {
                    "object": {
                        "name": "inc-101",
                        "properties": {
                            "title": "Risky Sign-in Detected",
                            "description": "Impossible travel login for admin from 192.168.1.50",
                            "severity": "High",
                            "entities": [
                                {"kind": "Ip", "properties": {"address": "192.168.1.50"}},
                                {"kind": "Account", "properties": {"accountName": "admin"}},
                            ],
                        },
                    }
                },
            ),
            (
                "elastic",
                {
                    "rule": {"name": "Encoded PowerShell"},
                    "alert": {"id": "el-99"},
                    "context": {
                        "message": "Suspicious powershell command on web-03",
                        "severity": "critical",
                        "host": "web-03",
                    },
                },
            ),
            (
                "crowdstrike",
                {
                    "event": {
                        "DetectId": "ldt:123",
                        "DetectName": "C2 Beacon",
                        "DetectDescription": "Outbound C2 beacon from web-03",
                        "SeverityName": "Critical",
                        "Hostname": "web-03",
                        "LocalIP": "10.0.0.5",
                        "UserName": "admin",
                    }
                },
            ),
            (
                "wazuh",
                {
                    "rule": {"id": "5712", "level": 10, "description": "SSHD brute force trying to get access"},
                    "agent": {"name": "web-03"},
                    "data": {"srcip": "192.168.1.50", "dstuser": "admin"},
                    "full_log": "Failed password for admin from 192.168.1.50",
                },
            ),
        ]

        for vendor, payload in samples:
            st, _, res = app.dispatch(
                "POST",
                f"/api/v2/webhooks/{vendor}",
                payload,
                tenant_id="siem-hub",
            )
            assert st in (200, 201)
            assert res["api_version"] == "2.0"
            assert res["meta"]["adapter"] == vendor
            assert res["data"]["case_id"]

        # Auto-detection resolves Splunk without specifying vendor name
        st_auto, _, res_auto = app.dispatch(
            "POST",
            "/api/v2/webhooks/auto",
            samples[0][1],
            tenant_id="siem-hub",
        )
        assert st_auto in (200, 201)
        assert res_auto["meta"]["adapter"] == "splunk"

        # Invalid vendor returns 400 with supported list
        st_bad, _, err = app.dispatch("POST", "/api/v2/webhooks/unknownsiem", {"x": 1})
        assert st_bad == 400
        assert "supported_vendors" in err
    finally:
        app.close()


def test_resilient_outbox_exponential_backoff_and_api_integration():
    outbox = DeliveryOutbox(max_attempts=3, base_backoff_seconds=2.0)
    outbox.enqueue(
        tenant_id="t1", event_type="containment", target="slack", payload={"case_id": "C-1"}, now=100.0
    )

    def always_fail(_item):
        raise RuntimeError("HTTP 503 Service Unavailable")

    # Attempt 1 fails -> retrying with next_attempt_at = 102.0
    s1 = outbox.flush(always_fail, tenant_id="t1", now=100.0)
    assert s1["retrying"] == 1
    # Too early at t=101.0 -> skipped_backoff
    s_wait = outbox.flush(always_fail, tenant_id="t1", now=101.0)
    assert s_wait["skipped_backoff"] == 1
    # Attempt 2 fails at t=102.5 -> retrying with next_attempt_at = 106.5
    s2 = outbox.flush(always_fail, tenant_id="t1", now=102.5)
    assert s2["retrying"] == 1
    # Attempt 3 fails at t=107.0 -> dead_letter
    s3 = outbox.flush(always_fail, tenant_id="t1", now=107.0)
    assert s3["dead_lettered"] == 1
    assert len(outbox.list_items(tenant_id="t1", status="dead_letter")) == 1

    # End-to-end API outbox integration on HITL approval
    app = AgenticSOCApp(db_path=":memory:")
    try:
        _, _, c = app.dispatch(
            "POST", "/api/v1/alerts", {"title": "Test", "message": "SSH brute force from 10.0.0.1"}, tenant_id="ops"
        )
        app.dispatch("POST", f"/api/v1/cases/{c['case_id']}/approve", {"approved": True}, tenant_id="ops")
        st_o, _, o_list = app.dispatch("GET", "/api/v2/outbox", tenant_id="ops")
        assert st_o == 200
        assert o_list["meta"]["count"] == 1
        assert o_list["data"][0]["status"] == "pending"

        st_f, _, flushed = app.dispatch("POST", "/api/v2/outbox/flush", {}, tenant_id="ops")
        assert st_f == 200
        assert flushed["data"]["delivered"] == 1
    finally:
        app.close()
