from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
from langchain_core.messages import AIMessage
from langgraph.graph import END
from pydantic import ValidationError

import soc.graph as soc_graph
from soc.llm import get_llm
from soc.mitre import format_mitre_mappings, map_text_to_mitre
from soc.state import TriageResult
from soc.tools.mock_tools import abuseipdb_lookup, search_sim_logs, virustotal_lookup
from soc.tools.threat_intel import detect_indicator_type, query_abuseipdb, query_virustotal_v3


# --- TriageResult Pydantic Model Tests ---


def test_triage_result_valid():
    res = TriageResult(
        decision="incident",
        severity="high",
        confidence=0.92,
        rationale="Multiple failed admin logins followed by success from malicious IP.",
    )
    assert res.decision == "incident"
    assert res.severity == "high"
    assert res.confidence == 0.92


def test_triage_result_rejects_invalid_values():
    with pytest.raises(ValidationError):
        TriageResult(
            decision="maybe",  # type: ignore[arg-type]
            severity="high",
            confidence=0.5,
            rationale="Invalid decision",
        )
    with pytest.raises(ValidationError):
        TriageResult(
            decision="incident",
            severity="high",
            confidence=1.5,
            rationale="Confidence out of bounds",
        )


# --- Graph Routing & HITL Tests ---


def test_triage_routing_branches():
    assert soc_graph.triage_routing({"triage_decision": "incident"}) == "investigation"
    assert soc_graph.triage_routing({"triage_decision": "false_positive"}) == END
    assert soc_graph.triage_routing({}) == END


def test_graph_false_positive_short_circuits(monkeypatch):
    called = []

    def fake_triage(state):
        called.append("triage")
        return {
            "triage_decision": "false_positive",
            "triage_severity": "low",
            "triage_confidence": 0.95,
            "triage_rationale": "Benign scheduled health check.",
            "messages": [AIMessage(content="false_positive")],
        }

    def fake_invest(state):
        called.append("investigation")
        return {"investigation_findings": "should not run"}

    def fake_response(state):
        called.append("response")
        return {"response_plan": "should not run"}

    monkeypatch.setattr(soc_graph, "triage_agent", fake_triage)
    monkeypatch.setattr(soc_graph, "investigation_agent", fake_invest)
    monkeypatch.setattr(soc_graph, "response_agent", fake_response)

    app = soc_graph.build_graph()
    result = app.invoke({"alert_data": {"raw": "Benign check"}, "messages": []})

    assert called == ["triage"]
    assert result["triage_decision"] == "false_positive"
    assert "response_plan" not in result


def test_graph_incident_full_pipeline_and_hitl(monkeypatch):
    called = []

    def fake_triage(state):
        called.append("triage")
        return {
            "triage_decision": "incident",
            "triage_severity": "high",
            "triage_confidence": 0.9,
            "triage_rationale": "Brute force login followed by success.",
            "messages": [AIMessage(content="incident")],
        }

    def fake_invest(state):
        called.append("investigation")
        return {
            "investigation_findings": "15 failed logins from 192.168.1.50.",
            "mitre_techniques": map_text_to_mitre("failed login admin port scanning"),
            "messages": [AIMessage(content="findings")],
        }

    def fake_response(state):
        called.append("response")
        return {
            "response_plan": "Block 192.168.1.50 and rotate admin password.",
            "containment_status": "approved" if state.get("human_approved") else "proposed",
            "messages": [AIMessage(content="plan")],
        }

    monkeypatch.setattr(soc_graph, "triage_agent", fake_triage)
    monkeypatch.setattr(soc_graph, "investigation_agent", fake_invest)
    monkeypatch.setattr(soc_graph, "response_agent", fake_response)

    app = soc_graph.build_graph(enable_hitl=True)
    config = {"configurable": {"thread_id": "test-hitl-thread"}}

    paused_state = app.invoke({"alert_data": {"raw": "Brute force"}, "messages": []}, config=config)
    snapshot = app.get_state(config)

    assert called == ["triage", "investigation"]
    assert snapshot.next == ("response",)
    assert "response_plan" not in paused_state

    app.update_state(config, {"human_approved": True, "containment_status": "approved"})
    final_state = app.invoke(None, config=config)

    assert called == ["triage", "investigation", "response"]
    assert final_state["containment_status"] == "approved"
    assert "Block 192.168.1.50" in final_state["response_plan"]


# --- LLM Factory Tests ---


def test_get_llm_unsupported_provider():
    with pytest.raises(ValueError, match="Unsupported LLM_PROVIDER"):
        get_llm(provider="unknown_provider")


# --- Threat Intel & Mock Tool Tests ---


def test_detect_indicator_type():
    assert detect_indicator_type("192.168.1.50") == "ip"
    assert detect_indicator_type("2001:db8::1") == "ip"
    assert detect_indicator_type("44d88612fea8a8f36de82e1278abb02f") == "file"
    assert detect_indicator_type("evil.example.com") == "domain"


def test_mock_tools_fallback(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)

    assert "15 failed login attempts" in search_sim_logs.invoke("admin failed")
    assert "Malicious" in virustotal_lookup.invoke("192.168.1.50")
    assert "92%" in abuseipdb_lookup.invoke("192.168.1.50")
    assert "0%" in abuseipdb_lookup.invoke("8.8.8.8")


def test_live_threat_intel_parsers(monkeypatch):
    vt_payload = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 7,
                    "suspicious": 1,
                    "harmless": 60,
                    "undetected": 10,
                },
                "reputation": -42,
            }
        }
    }
    abuse_payload = {
        "data": {
            "abuseConfidenceScore": 88,
            "totalReports": 19,
            "countryCode": "US",
            "isp": "Example Hosting",
        }
    }

    def make_mock_urlopen(payload_dict):
        raw = json.dumps(payload_dict).encode("utf-8")
        resp = MagicMock()
        resp.read.return_value = raw
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        return lambda req, timeout=15: resp

    monkeypatch.setattr("urllib.request.urlopen", make_mock_urlopen(vt_payload))
    vt_out = query_virustotal_v3("192.168.1.50", api_key="test-key")
    assert "[VirusTotal Live]" in vt_out
    assert "Verdict: Malicious" in vt_out
    assert "7 malicious" in vt_out

    monkeypatch.setattr("urllib.request.urlopen", make_mock_urlopen(abuse_payload))
    abuse_out = query_abuseipdb("192.168.1.50", api_key="test-key")
    assert "[AbuseIPDB Live]" in abuse_out
    assert "Abuse Confidence: 88%" in abuse_out
    assert "Example Hosting" in abuse_out


# --- MITRE ATT&CK Mapping Tests ---


def test_mitre_mapping():
    techniques = map_text_to_mitre(
        "Multiple failures followed by a success for admin; firewall saw port scanning and ransomware hash"
    )
    ids = {t["id"] for t in techniques}
    assert {"T1110", "T1078", "T1046", "T1486"}.issubset(ids)
    formatted = format_mitre_mappings(techniques)
    assert "T1110 Brute Force" in formatted
    assert format_mitre_mappings([]) == "None identified"
