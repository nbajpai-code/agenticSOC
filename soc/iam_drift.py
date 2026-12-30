"""Cloud IAM & Non-Human Identity (NHI) privilege-escalation and toxic-permission analyzer."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Dict, List, Sequence, Tuple

# Classic cloud IAM privilege-escalation / exfiltration toxic permission combinations
TOXIC_COMBINATIONS: Tuple[Tuple[str, Tuple[str, ...], str, int], ...] = (
    (
        "LAMBDA_PASSROLE_PRIVESC",
        ("iam:passrole", "lambda:createfunction"),
        "T1098",
        35,
    ),
    (
        "EC2_PASSROLE_PRIVESC",
        ("iam:passrole", "ec2:runinstances"),
        "T1098",
        30,
    ),
    (
        "POLICY_SELF_ESCALATION",
        ("iam:attachrolepolicy",),
        "T1548",
        35,
    ),
    (
        "POLICY_VERSION_BACKDOOR",
        ("iam:createpolicyversion",),
        "T1098",
        35,
    ),
    (
        "SECRETS_EXFIL_SURFACE",
        ("secretsmanager:getsecretvalue", "s3:putobject"),
        "T1552",
        25,
    ),
)

_WILDCARD_ADMIN_PERMS = frozenset({"*:*", "*", "iam:*"})


@dataclass(frozen=True)
class IdentityPrincipal:
    """Human or non-human (service account / workload) cloud identity."""

    principal_id: str
    principal_type: str = "service_account"  # "human", "service_account", "role"
    permissions: Tuple[str, ...] = ()
    key_age_days: int = 0
    mfa_enabled: bool = True
    external_trust: bool = False
    last_used_days: int = 0


@dataclass(frozen=True)
class IamRiskFinding:
    """Risk assessment and least-privilege remediation actions for a single principal."""

    principal_id: str
    principal_type: str
    risk_score: float
    severity: str
    toxic_combinations: List[str]
    stale_or_overaged: bool
    mitre_techniques: List[str]
    least_privilege_actions: List[str]

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class IamAuditReport:
    """Aggregate Cloud IAM / NHI privilege-escalation audit report with SHA-256 attestation."""

    total_principals: int
    high_risk_count: int
    avg_risk_score: float
    findings: List[IamRiskFinding]
    digest_sha256: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "total_principals": self.total_principals,
            "high_risk_count": self.high_risk_count,
            "avg_risk_score": self.avg_risk_score,
            "findings": [f.to_dict() for f in self.findings],
            "digest_sha256": self.digest_sha256,
        }


def _severity_from_score(score: float) -> str:
    if score >= 80.0:
        return "critical"
    if score >= 55.0:
        return "high"
    if score >= 25.0:
        return "medium"
    return "low"


def audit_iam_principals(
    principals: Sequence[IdentityPrincipal],
    *,
    max_key_age_days: int = 90,
    stale_days: int = 60,
) -> IamAuditReport:
    """Analyze human and non-human cloud identities for privilege escalation and IAM drift."""
    if max_key_age_days <= 0 or stale_days <= 0:
        raise ValueError("max_key_age_days and stale_days must be positive.")

    findings: List[IamRiskFinding] = []
    for p in principals:
        if not p.principal_id.strip():
            raise ValueError("principal_id cannot be empty.")
        if p.key_age_days < 0 or p.last_used_days < 0:
            raise ValueError("key_age_days and last_used_days must be non-negative.")

        perms = {perm.strip().lower() for perm in p.permissions if perm.strip()}
        score = 0.0
        toxic: List[str] = []
        mitre: List[str] = []
        actions: List[str] = []

        if perms.intersection(_WILDCARD_ADMIN_PERMS):
            score += 45.0
            toxic.append("WILDCARD_ADMIN")
            mitre.append("T1078.004")
            actions.append("Replace wildcard (*:* / iam:*) with scoped resource-level permissions.")

        for combo_name, required, tech_id, weight in TOXIC_COMBINATIONS:
            if all(req in perms for req in required):
                score += weight
                toxic.append(combo_name)
                if tech_id not in mitre:
                    mitre.append(tech_id)
                actions.append(f"Break toxic permission pair '{combo_name}' via permission boundary or role split.")

        if p.external_trust and (toxic or "sts:assumerole" in perms):
            score += 20.0
            toxic.append("CROSS_ACCOUNT_EXTERNAL_TRUST")
            if "T1078.004" not in mitre:
                mitre.append("T1078.004")
            actions.append("Enforce ExternalId condition and restrict AssumeRole trust policy to pinned ARNs.")

        if p.principal_type == "human" and not p.mfa_enabled:
            score += 25.0
            if "T1078.004" not in mitre:
                mitre.append("T1078.004")
            actions.append("Enforce phishing-resistant FIDO2/WebAuthn MFA for human identity.")

        stale_or_overaged = False
        if p.key_age_days > max_key_age_days:
            score += 15.0
            stale_or_overaged = True
            if "T1552" not in mitre:
                mitre.append("T1552")
            actions.append(
                f"Rotate static credential (age {p.key_age_days}d > {max_key_age_days}d) or migrate to OIDC workload identity."
            )

        if p.last_used_days >= stale_days:
            score += 15.0
            stale_or_overaged = True
            actions.append(
                f"Revoke or archive dormant identity inactive for {p.last_used_days}d (>= {stale_days}d threshold)."
            )

        capped = round(min(100.0, score), 2)
        if not actions:
            actions.append("No immediate drift detected; retain periodic access review.")

        findings.append(
            IamRiskFinding(
                principal_id=p.principal_id.strip(),
                principal_type=p.principal_type,
                risk_score=capped,
                severity=_severity_from_score(capped),
                toxic_combinations=toxic,
                stale_or_overaged=stale_or_overaged,
                mitre_techniques=sorted(set(mitre)),
                least_privilege_actions=actions,
            )
        )

    findings.sort(key=lambda item: (-item.risk_score, item.principal_id))
    high_risk = sum(1 for f in findings if f.severity in {"high", "critical"})
    avg_score = round(sum(f.risk_score for f in findings) / len(findings), 2) if findings else 0.0

    sig = json.dumps(
        {
            "total": len(findings),
            "high_risk": high_risk,
            "findings": [
                {"id": f.principal_id, "score": f.risk_score, "toxic": f.toxic_combinations}
                for f in findings
            ],
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(sig.encode("utf-8")).hexdigest()

    return IamAuditReport(
        total_principals=len(findings),
        high_risk_count=high_risk,
        avg_risk_score=avg_score,
        findings=findings,
        digest_sha256=digest,
    )
