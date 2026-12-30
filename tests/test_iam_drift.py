"""Unit tests for Cloud IAM & Non-Human Identity (NHI) privilege-escalation analyzer."""

from __future__ import annotations

import pytest

from soc.iam_drift import IdentityPrincipal, audit_iam_principals


def test_audit_detects_toxic_privesc_wildcard_and_stale_nhi() -> None:
    principals = [
        IdentityPrincipal(
            principal_id="svc-ci-deployer",
            principal_type="service_account",
            permissions=("iam:PassRole", "lambda:CreateFunction", "sts:AssumeRole"),
            key_age_days=145,
            external_trust=True,
            last_used_days=2,
        ),
        IdentityPrincipal(
            principal_id="admin-legacy",
            principal_type="human",
            permissions=("*:*",),
            key_age_days=20,
            mfa_enabled=False,
            last_used_days=90,
        ),
        IdentityPrincipal(
            principal_id="svc-metrics-reader",
            principal_type="service_account",
            permissions=("cloudwatch:GetMetricData",),
            key_age_days=15,
            last_used_days=1,
        ),
    ]

    report = audit_iam_principals(principals)
    assert report.total_principals == 3
    assert report.high_risk_count == 2
    assert len(report.digest_sha256) == 64

    by_id = {f.principal_id: f for f in report.findings}
    assert "LAMBDA_PASSROLE_PRIVESC" in by_id["svc-ci-deployer"].toxic_combinations
    assert "CROSS_ACCOUNT_EXTERNAL_TRUST" in by_id["svc-ci-deployer"].toxic_combinations
    assert by_id["svc-ci-deployer"].stale_or_overaged is True
    assert "T1098" in by_id["svc-ci-deployer"].mitre_techniques

    assert "WILDCARD_ADMIN" in by_id["admin-legacy"].toxic_combinations
    assert by_id["admin-legacy"].severity == "critical"

    assert by_id["svc-metrics-reader"].risk_score == 0.0
    assert by_id["svc-metrics-reader"].severity == "low"
    assert report.to_dict()["total_principals"] == 3


def test_audit_iam_validation_errors() -> None:
    with pytest.raises(ValueError):
        audit_iam_principals([], max_key_age_days=0)
    with pytest.raises(ValueError):
        audit_iam_principals([IdentityPrincipal(principal_id="")])
    with pytest.raises(ValueError):
        audit_iam_principals([IdentityPrincipal(principal_id="svc-1", key_age_days=-5)])
