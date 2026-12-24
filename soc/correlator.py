from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union

from .mitre import map_text_to_mitre
from .ocsf import OCSFAlert, max_severity, normalize_alert
from .policy import inspect_untrusted_input
from .store import CaseStore


@dataclass(frozen=True)
class CorrelationResult:
    case_id: str
    alert_id: str
    is_new_case: bool
    matched_entities: List[str]
    alert_count: int
    severity: str
    mitre_techniques: List[Dict[str, str]]


class IncidentCorrelator:
    """
    Correlates incoming OCSF/SIEM alerts into unified multi-alert Cases
    based on shared entities (IP, user, host, file hash) within a rolling window.
    """

    def __init__(self, store: CaseStore, window_minutes: int = 60) -> None:
        self.store = store
        self.window_minutes = window_minutes

    def ingest(
        self,
        raw_alert: Union[str, Dict[str, Any], OCSFAlert],
        *,
        tenant_id: str = "default",
        now: Optional[datetime] = None,
    ) -> CorrelationResult:
        ts = now or datetime.now(timezone.utc)
        clean_tenant = tenant_id.strip().lower() or "default"
        alert = raw_alert if isinstance(raw_alert, OCSFAlert) else normalize_alert(raw_alert)
        alert_keys = set(alert.entities.entity_keys())
        full_text = f"{alert.title} {alert.message}"
        mitre = map_text_to_mitre(full_text)
        injection = inspect_untrusted_input(full_text)
        effective_severity = (
            max_severity(alert.severity, "high")
            if injection.injection_detected
            else alert.severity
        )

        cutoff = ts - timedelta(minutes=self.window_minutes)
        open_cases = self.store.find_open_cases_since(cutoff, tenant_id=clean_tenant)

        best_case: Optional[Dict[str, Any]] = None
        best_overlap: List[str] = []

        if alert_keys:
            for candidate in open_cases:
                cand_keys = set(candidate.get("entity_keys") or [])
                overlap = sorted(alert_keys & cand_keys)
                if len(overlap) > len(best_overlap):
                    best_overlap = overlap
                    best_case = candidate

        if best_case is not None:
            case_id = best_case["case_id"]
            self.store.attach_alert(case_id, alert, now=ts)

            escalated_sev = max_severity(best_case["severity"], effective_severity)  # type: ignore[arg-type]
            existing_mitre = best_case.get("mitre_techniques") or []
            seen_ids = {t["id"] for t in existing_mitre}
            merged_mitre = list(existing_mitre)
            for tech in mitre:
                if tech["id"] not in seen_ids:
                    seen_ids.add(tech["id"])
                    merged_mitre.append(tech)

            self.store.update_case(
                case_id,
                severity=escalated_sev,
                triage_decision="incident" if (mitre or injection.injection_detected) else None,
                mitre_techniques=merged_mitre,
                now=ts,
            )
            self.store.record_evidence(
                case_id,
                "incident_correlator",
                f"alert_id={alert.alert_id}",
                f"Correlated into existing case on shared entities: {', '.join(best_overlap)}",
                now=ts,
            )
            if injection.injection_detected:
                self.store.record_evidence(
                    case_id,
                    "owasp_asi01_guard",
                    f"alert_id={alert.alert_id}",
                    f"Detected log-borne prompt injection ({', '.join(injection.matched_rules)}); prevented benign downgrade.",
                    now=ts,
                )
            updated = self.store.get_case(case_id)
            return CorrelationResult(
                case_id=case_id,
                alert_id=alert.alert_id,
                is_new_case=False,
                matched_entities=best_overlap,
                alert_count=updated["alert_count"] if updated else 1,
                severity=escalated_sev,
                mitre_techniques=merged_mitre,
            )

        is_incident = bool(mitre or injection.injection_detected)
        decision = "incident" if is_incident else "false_positive"
        confidence = 0.90 if injection.injection_detected else (0.85 if mitre else 0.70)
        if injection.injection_detected:
            rationale = (
                f"OWASP ASI01 alert: log-borne prompt injection detected ({', '.join(injection.matched_rules)})."
            )
        elif mitre:
            rationale = f"Matched MITRE ATT&CK indicators: {', '.join(t['id'] for t in mitre)}"
        else:
            rationale = "No high-risk MITRE ATT&CK indicators detected during initial intake."

        case_id = self.store.create_case(
            title=alert.title,
            tenant_id=clean_tenant,
            severity=effective_severity,
            triage_decision=decision,
            confidence=confidence,
            rationale=rationale,
            mitre_techniques=mitre,
            entity_keys=alert.entities.entity_keys(),
            containment_status="pending" if decision == "incident" else "not_required",
            now=ts,
        )
        self.store.attach_alert(case_id, alert, now=ts)
        self.store.record_evidence(
            case_id,
            "ocsf_intake",
            f"source={alert.source_siem}; class_uid={alert.class_uid}",
            f"Normalized alert {alert.alert_id} (entities={alert.entities.entity_keys()})",
            now=ts,
        )
        if injection.injection_detected:
            self.store.record_evidence(
                case_id,
                "owasp_asi01_guard",
                f"alert_id={alert.alert_id}",
                f"Detected log-borne prompt injection ({', '.join(injection.matched_rules)}); escalated severity to {effective_severity}.",
                now=ts,
            )
        return CorrelationResult(
            case_id=case_id,
            alert_id=alert.alert_id,
            is_new_case=True,
            matched_entities=[],
            alert_count=1,
            severity=effective_severity,
            mitre_techniques=mitre,
        )
