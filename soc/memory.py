"""
Zero-Dependency Historical Incident Memory (TF-IDF Cosine Similarity) for agenticSOC v2.0.

Indexes resolved and historical cases within the same tenant so investigators
automatically see the top-K most similar prior incidents, verdicts, and containment
outcomes without requiring external vector database infrastructure.
"""

from __future__ import annotations

from collections import Counter
import math
import re
from typing import Any, Dict, List

_TOKEN_RE = re.compile(r"[a-z0-9_.:/-]{2,}")
_STOPWORDS = frozenset(
    {"the", "and", "for", "from", "with", "that", "this", "into", "detected", "alert", "case"}
)


def _tokenize_case(case_dict: Dict[str, Any]) -> List[str]:
    parts: List[str] = [
        str(case_dict.get("title", "")),
        str(case_dict.get("rationale", "")),
        str(case_dict.get("severity", "")),
    ]
    for key in case_dict.get("entity_keys") or []:
        parts.append(str(key))
    for tech in case_dict.get("mitre_techniques") or []:
        if isinstance(tech, dict):
            parts.append(str(tech.get("technique_id", "")))
            parts.append(str(tech.get("name", "")))
        else:
            parts.append(str(tech))
    for alert in case_dict.get("alerts") or []:
        parts.append(str(alert.get("title", "")))
        parts.append(str(alert.get("message", "")))

    text = " ".join(parts).lower()
    return [tok for tok in _TOKEN_RE.findall(text) if tok not in _STOPWORDS]


def _cosine_similarity(vec_a: Dict[str, float], vec_b: Dict[str, float]) -> float:
    if not vec_a or not vec_b:
        return 0.0
    common = set(vec_a.keys()) & set(vec_b.keys())
    if not common:
        return 0.0
    dot = sum(vec_a[t] * vec_b[t] for t in common)
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class IncidentMemoryIndex:
    """Computes TF-IDF similarity across tenant-scoped cases."""

    def find_similar_cases(
        self,
        store: Any,
        target_case_id: str,
        *,
        tenant_id: str = "default",
        top_k: int = 3,
        min_score: float = 0.05,
    ) -> List[Dict[str, Any]]:
        target = store.get_case(target_case_id, tenant_id=tenant_id)
        if not target:
            return []

        summaries = store.list_cases(limit=500, tenant_id=tenant_id)
        full_cases: List[Dict[str, Any]] = []
        for summary in summaries:
            hydrated = store.get_case(summary["case_id"], tenant_id=tenant_id)
            if hydrated:
                full_cases.append(hydrated)

        if len(full_cases) <= 1:
            return []

        docs: Dict[str, List[str]] = {c["case_id"]: _tokenize_case(c) for c in full_cases}
        num_docs = len(docs)
        df: Counter[str] = Counter()
        for tokens in docs.values():
            for term in set(tokens):
                df[term] += 1

        def _tfidf(tokens: List[str]) -> Dict[str, float]:
            tf = Counter(tokens)
            total = max(1, len(tokens))
            return {
                term: (count / total) * (math.log((num_docs + 1) / (df[term] + 1)) + 1.0)
                for term, count in tf.items()
            }

        target_tokens = docs.get(target_case_id, [])
        target_vec = _tfidf(target_tokens)
        target_set = set(target_tokens)

        scored: List[Dict[str, Any]] = []
        for c in full_cases:
            cid = c["case_id"]
            if cid == target_case_id:
                continue
            cand_tokens = docs[cid]
            sim = _cosine_similarity(target_vec, _tfidf(cand_tokens))
            if sim < min_score:
                continue
            shared = sorted(target_set & set(cand_tokens))[:8]
            scored.append(
                {
                    "case_id": cid,
                    "title": c["title"],
                    "similarity": round(sim, 4),
                    "severity": c["severity"],
                    "status": c["status"],
                    "triage_decision": c["triage_decision"],
                    "containment_status": c["containment_status"],
                    "shared_signals": shared,
                }
            )

        scored.sort(key=lambda item: item["similarity"], reverse=True)
        return scored[: max(1, top_k)]
