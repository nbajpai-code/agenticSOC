"""Unit tests for autonomous detection-rule drift and alert-fatigue noise optimizer."""

from __future__ import annotations

import pytest

from soc.noise_tuner import RuleTelemetry, analyze_alert_noise


def test_noise_tuner_classifies_rules_and_estimates_analyst_savings() -> None:
    metrics = [
        RuleTelemetry(
            rule_id="SIGMA-001",
            rule_name="Broad PowerShell EncodedCommand",
            total_alerts=120,
            true_positives=0,
            false_positives=120,
            avg_triage_minutes=6.0,
        ),
        RuleTelemetry(
            rule_id="SIGMA-002",
            rule_name="Internal Port Scan Detection",
            total_alerts=80,
            true_positives=16,
            false_positives=64,
            avg_triage_minutes=5.0,
            top_noisy_entities=("qualys-scanner-01", "nessus-prod"),
        ),
        RuleTelemetry(
            rule_id="SIGMA-003",
            rule_name="LSASS Memory Access",
            total_alerts=25,
            true_positives=22,
            false_positives=3,
            avg_triage_minutes=8.0,
        ),
        RuleTelemetry(
            rule_id="SIGMA-004",
            rule_name="Suspicious Outbound DNS Burst",
            total_alerts=40,
            true_positives=10,
            false_positives=30,
            avg_triage_minutes=4.0,
        ),
    ]

    report = analyze_alert_noise(metrics, max_fpr=0.50, min_alerts_for_tuning=10)
    assert report.total_rules == 4
    assert report.noisy_rules == 3
    assert report.total_fp_alerts == 217
    assert report.recoverable_analyst_hours > 15.0
    assert len(report.digest_sha256) == 64

    by_id = {r.rule_id: r for r in report.recommendations}
    assert by_id["SIGMA-001"].action == "DISABLE_OR_REWRITE"
    assert by_id["SIGMA-002"].action == "ADD_ENTITY_EXCLUSION"
    assert by_id["SIGMA-002"].suppression_candidates == ["qualys-scanner-01", "nessus-prod"]
    assert by_id["SIGMA-003"].action == "KEEP"
    assert by_id["SIGMA-004"].action == "TUNE_THRESHOLD"
    assert report.to_dict()["noisy_rules"] == 3


def test_noise_tuner_validation_errors() -> None:
    with pytest.raises(ValueError):
        analyze_alert_noise([], max_fpr=1.0)
    with pytest.raises(ValueError):
        analyze_alert_noise([RuleTelemetry(rule_id="", rule_name="x", total_alerts=1, true_positives=1, false_positives=0)])
    with pytest.raises(ValueError):
        analyze_alert_noise(
            [RuleTelemetry(rule_id="R1", rule_name="x", total_alerts=5, true_positives=4, false_positives=3)]
        )
