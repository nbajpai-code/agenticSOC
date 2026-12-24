from __future__ import annotations

from datetime import datetime, timedelta, timezone

from soc.correlator import IncidentCorrelator
from soc.ocsf import normalize_alert
from soc.store import CaseStore, compute_evidence_hash


def test_normalize_ocsf_authentication_payload():
    payload = {
        "class_uid": 3002,
        "severity_id": 4,
        "finding_info": {"title": "Repeated SSH Failures"},
        "message": "15 failed login attempts targeting admin from 192.168.1.50",
        "src_endpoint": {"ip": "192.168.1.50", "hostname": "scanner-01"},
        "actor": {"user": {"name": "admin"}},
        "metadata": {"product": {"name": "Microsoft Sentinel"}},
    }
    alert = normalize_alert(payload)
    assert alert.class_uid == 3002
    assert alert.class_name == "Authentication"
    assert alert.severity == "high"
    assert alert.source_siem == "Microsoft Sentinel"
    keys = alert.entities.entity_keys()
    assert "ip:192.168.1.50" in keys
    assert "user:admin" in keys
    assert "host:scanner-01" in keys


def test_normalize_raw_text_extracts_entities_and_severity():
    alert = normalize_alert(
        "Outbound C2 beacon from host web-03 to 203.0.113.77 with hash "
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert alert.severity == "critical"
    keys = alert.entities.entity_keys()
    assert "ip:203.0.113.77" in keys
    assert "host:web-03" in keys
    assert "hash:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in keys


def test_correlator_clusters_multi_alert_attack_chain_and_escalates():
    store = CaseStore(":memory:")
    correlator = IncidentCorrelator(store, window_minutes=60)
    t0 = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)

    r1 = correlator.ingest(
        {
            "title": "Port scan detected",
            "message": "High-rate nmap port scan from 192.168.1.50",
            "src_ip": "192.168.1.50",
            "severity": "medium",
        },
        now=t0,
    )
    assert r1.is_new_case is True
    assert r1.alert_count == 1
    assert r1.severity == "medium"

    r2 = correlator.ingest(
        {
            "title": "Brute force followed by C2 beacon",
            "message": "Failed login brute force and outbound C2 beacon from 192.168.1.50 targeting admin",
            "src_ip": "192.168.1.50",
            "severity": "critical",
        },
        now=t0 + timedelta(minutes=10),
    )
    assert r2.is_new_case is False
    assert r2.case_id == r1.case_id
    assert r2.alert_count == 2
    assert r2.severity == "critical"
    assert "ip:192.168.1.50" in r2.matched_entities

    mitre_ids = {t["id"] for t in r2.mitre_techniques}
    assert {"T1046", "T1110", "T1071"}.issubset(mitre_ids)

    case = store.get_case(r1.case_id)
    assert case is not None
    assert len(case["alerts"]) == 2
    assert len(case["evidence"]) >= 2
    store.close()


def test_correlator_opens_new_case_after_window_expires():
    store = CaseStore(":memory:")
    correlator = IncidentCorrelator(store, window_minutes=30)
    t0 = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)

    r1 = correlator.ingest("Failed login brute force from 10.1.2.3", now=t0)
    r2 = correlator.ingest("Failed login brute force from 10.1.2.3", now=t0 + timedelta(minutes=45))
    assert r1.case_id != r2.case_id
    assert r2.is_new_case is True
    store.close()


def test_case_store_evidence_sha256_and_hitl_audit():
    store = CaseStore(":memory:")
    case_id = store.create_case("LSASS Dump", severity="critical", triage_decision="incident")
    ev = store.record_evidence(case_id, "virustotal_lookup", "192.168.1.50", "Malicious 85/100")
    assert ev["sha256_hash"] == compute_evidence_hash("virustotal_lookup", "192.168.1.50", "Malicious 85/100")

    updated = store.record_hitl_decision(case_id, approved=True, analyst="niraj", note="Block IP at perimeter")
    assert updated is not None
    assert updated["human_approved"] is True
    assert updated["containment_status"] == "approved"
    assert updated["status"] == "contained"
    assert len(updated["evidence"]) == 2
    store.close()
