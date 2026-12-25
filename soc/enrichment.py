"""
Threat Intelligence IOC Enrichment & Reputation Aggregator for agenticSOC (v3.3.0).

Aggregates local STIX 2.1 threat intelligence, deterministic offline heuristics
(IPv4 classification, DGA Shannon entropy, suspicious TLDs, privileged account
patterns, hash recognition), and cross-case tenant prevalence into a composite
0-100 risk score per indicator.

Zero extra dependencies (Python stdlib only).
"""

from __future__ import annotations

from collections import Counter
import ipaddress
import math
import re
from typing import Any, Dict, List, Optional

_HIGH_RISK_TLDS = {".tk", ".top", ".xyz", ".ru", ".cn", ".pw", ".cc", ".su", ".zip"}
_PRIVILEGED_USER_TOKENS = ("admin", "root", "svc-", "svc_", "krbtgt", "domain", "backup", "system")
_KNOWN_SIM_MALICIOUS_IPS = {
    "185.220.101.42",
    "198.51.100.42",
    "198.51.100.77",
    "203.0.113.66",
    "45.155.205.233",
}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for DGA / random-token detection."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((c / length) * math.log2(c / length) for c in counts.values()),
        3,
    )


def _parse_indicator(raw: str) -> tuple[str, str]:
    cleaned = raw.strip()
    if ":" in cleaned:
        prefix, _, rest = cleaned.partition(":")
        if prefix.lower() in ("ip", "host", "user", "hash", "domain"):
            return prefix.lower(), rest.strip()
    if _IPV4_RE.match(cleaned):
        return "ip", cleaned
    if _HEX_RE.match(cleaned) and len(cleaned) in (32, 40, 64):
        return "hash", cleaned.lower()
    if "." in cleaned and " " not in cleaned:
        return "domain", cleaned.lower()
    return "entity", cleaned


def _cross_case_prevalence(
    store: Any, indicator_key: str, *, tenant_id: str = "default", limit: int = 300
) -> Dict[str, Any]:
    if store is None:
        return {"case_count": 0, "case_ids": []}
    cases = store.list_cases(limit=limit, tenant_id=tenant_id)
    matched: List[str] = []
    lowered = indicator_key.lower()
    for c in cases:
        keys = [str(k).lower() for k in (c.get("entity_keys") or [])]
        if lowered in keys or any(k.endswith(f":{lowered}") for k in keys):
            matched.append(c["case_id"])
    return {"case_count": len(matched), "case_ids": matched[:20]}


def enrich_indicator(
    indicator: str,
    *,
    store: Any = None,
    stix_intel: Any = None,
    tenant_id: str = "default",
) -> Dict[str, Any]:
    """Enrich a single indicator (typed like 'ip:1.2.3.4' or untyped) and compute risk score."""
    kind, value = _parse_indicator(indicator)
    canonical_key = f"{kind}:{value.lower()}" if kind != "entity" else value.lower()

    signals: List[str] = []
    score = 10

    # 1. Check imported STIX 2.1 indicator store
    stix_matches: List[Dict[str, Any]] = []
    if stix_intel is not None:
        try:
            stix_matches = stix_intel.match_case({"entity_keys": [canonical_key]})
        except Exception:
            stix_matches = []
    if stix_matches:
        score += 65
        signals.append(f"Matched {len(stix_matches)} imported STIX 2.1 indicator(s)")

    # 2. Type-specific offline threat-intel classification
    classification = "general"
    entropy_val: Optional[float] = None

    if kind == "ip":
        try:
            ip_obj = ipaddress.ip_address(value)
            if value in _KNOWN_SIM_MALICIOUS_IPS:
                score += 60
                classification = "known_malicious_feed"
                signals.append("Listed in offline C2/Tor threat-intel watchlist")
            elif ip_obj.is_loopback or ip_obj.is_private:
                classification = "internal_rfc1918"
                signals.append("Internal RFC1918 / loopback address space")
            else:
                classification = "external_routable"
                score += 20
                signals.append("Externally routable public IP address")
        except ValueError:
            classification = "invalid_ip"

    elif kind in ("domain", "host"):
        lowered_val = value.lower()
        base_label = lowered_val.split(".")[0]
        entropy_val = shannon_entropy(base_label)
        if any(lowered_val.endswith(tld) for tld in _HIGH_RISK_TLDS):
            score += 30
            signals.append("Uses high-abuse TLD")
        if len(base_label) >= 12 and entropy_val >= 3.5:
            score += 35
            classification = "suspected_dga"
            signals.append(f"High subdomain Shannon entropy ({entropy_val}) consistent with DGA")
        else:
            classification = "host_or_domain"

    elif kind == "user":
        lowered_val = value.lower()
        if any(tok in lowered_val for tok in _PRIVILEGED_USER_TOKENS):
            score += 30
            classification = "privileged_account"
            signals.append("Matches high-value / privileged identity naming pattern")
        else:
            classification = "standard_account"

    elif kind == "hash":
        algo = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}.get(len(value), "unknown")
        classification = f"file_hash_{algo.lower()}"
        score += 15
        signals.append(f"Recognized {algo} file artifact digest")

    # 3. Cross-case prevalence across tenant
    prevalence = _cross_case_prevalence(store, canonical_key, tenant_id=tenant_id)
    if prevalence["case_count"] >= 3:
        score += 25
        signals.append(f"Recurring across {prevalence['case_count']} tenant cases (possible campaign)")
    elif prevalence["case_count"] == 2:
        score += 15
        signals.append("Observed across 2 distinct tenant cases")

    score = max(0, min(100, score))
    if score >= 70:
        verdict = "malicious"
    elif score >= 40:
        verdict = "suspicious"
    elif classification == "internal_rfc1918":
        verdict = "internal"
    else:
        verdict = "benign"

    return {
        "indicator": canonical_key,
        "type": kind,
        "value": value,
        "classification": classification,
        "risk_score": score,
        "verdict": verdict,
        "entropy": entropy_val,
        "stix_hits": len(stix_matches),
        "prevalence": prevalence,
        "signals": signals,
    }


def enrich_case_iocs(
    store: Any,
    case_id: str,
    *,
    stix_intel: Any = None,
    tenant_id: str = "default",
) -> Optional[Dict[str, Any]]:
    """Enrich all extracted entities for a correlated case and return a unified report."""
    case = store.get_case(case_id, tenant_id=tenant_id)
    if not case:
        return None

    entities = list(dict.fromkeys(str(k) for k in (case.get("entity_keys") or [])))
    enriched = [
        enrich_indicator(ek, store=store, stix_intel=stix_intel, tenant_id=tenant_id)
        for ek in entities
    ]
    enriched.sort(key=lambda item: (-item["risk_score"], item["indicator"]))

    max_risk = max((e["risk_score"] for e in enriched), default=0)
    malicious_count = sum(1 for e in enriched if e["verdict"] == "malicious")
    suspicious_count = sum(1 for e in enriched if e["verdict"] == "suspicious")

    return {
        "case_id": case_id,
        "tenant_id": tenant_id,
        "indicators_enriched": len(enriched),
        "max_risk_score": max_risk,
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "indicators": enriched,
    }
