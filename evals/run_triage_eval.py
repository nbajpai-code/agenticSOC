#!/usr/bin/env python3
"""
Triage Evaluation Benchmark Suite for agenticSOC.

Evaluates triage classification precision, recall, F1, false-positive rate, and
MITRE ATT&CK technique recall against a labeled corpus of realistic SIEM alerts.

Modes:
  - heuristic (default): Deterministic zero-API-key baseline using soc.mitre + benign
    allowlist heuristics. Runs in <1s for CI and regression checks.
  - llm: Runs the live LangGraph Triage Agent (uses configured LLM_PROVIDER / model).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
import time
from typing import Any, Callable, Dict, List, Sequence

# Ensure repository root is importable when invoked as `python evals/run_triage_eval.py`
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from soc.mitre import map_text_to_mitre  # noqa: E402

DEFAULT_CORPUS_PATH = Path(__file__).resolve().parent / "alert_corpus.json"

BENIGN_ALLOWLIST_PHRASES = (
    "scheduled nightly backup",
    "approved maintenance window",
    "authorized weekly vulnerability scan",
    "change ticket",
    "load balancer health check",
    "ci/cd runner deployed",
    "verified it helpdesk ticket",
    "scheduled analytics etl",
)


@dataclass(frozen=True)
class EvalMetrics:
    total_alerts: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    mitre_technique_recall: float
    avg_latency_ms: float


def load_corpus(path: Path = DEFAULT_CORPUS_PATH) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list) or not data:
        raise ValueError(f"Alert corpus at {path} must be a non-empty JSON list.")
    return data


def heuristic_triage_classifier(alert_text: str) -> Dict[str, Any]:
    """Deterministic zero-API-key baseline classifier for CI benchmarking."""
    lowered = alert_text.lower()
    if any(phrase in lowered for phrase in BENIGN_ALLOWLIST_PHRASES):
        return {"decision": "false_positive", "mitre_ids": []}

    techniques = map_text_to_mitre(alert_text)
    mitre_ids = [t["id"] for t in techniques]
    decision = "incident" if mitre_ids else "false_positive"
    return {"decision": decision, "mitre_ids": mitre_ids}


def llm_triage_classifier(alert_text: str) -> Dict[str, Any]:
    """Live LLM Triage Agent classifier backed by soc.agents.triage_agent."""
    from soc.agents.triage_agent import triage_agent

    result = triage_agent({"alert_data": {"raw": alert_text}, "messages": []})
    techniques = map_text_to_mitre(alert_text)
    return {
        "decision": result["triage_decision"],
        "mitre_ids": [t["id"] for t in techniques],
    }


def run_benchmark(
    corpus: Sequence[Dict[str, Any]],
    classifier: Callable[[str], Dict[str, Any]] = heuristic_triage_classifier,
) -> tuple[EvalMetrics, List[Dict[str, Any]]]:
    """Run a classifier across the alert corpus and compute evaluation metrics."""
    tp = fp = tn = fn = 0
    expected_mitre_total = 0
    matched_mitre_total = 0
    latencies_ms: List[float] = []
    details: List[Dict[str, Any]] = []

    for item in corpus:
        start = time.perf_counter()
        pred = classifier(item["alert_text"])
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        latencies_ms.append(elapsed_ms)

        expected_dec = item["expected_decision"]
        pred_dec = pred["decision"]

        if expected_dec == "incident" and pred_dec == "incident":
            tp += 1
        elif expected_dec == "false_positive" and pred_dec == "incident":
            fp += 1
        elif expected_dec == "false_positive" and pred_dec == "false_positive":
            tn += 1
        else:
            fn += 1

        exp_mitre = set(item.get("expected_mitre") or [])
        pred_mitre = set(pred.get("mitre_ids") or [])
        expected_mitre_total += len(exp_mitre)
        matched_mitre_total += len(exp_mitre & pred_mitre)

        details.append(
            {
                "id": item["id"],
                "expected": expected_dec,
                "predicted": pred_dec,
                "correct": expected_dec == pred_dec,
                "expected_mitre": sorted(exp_mitre),
                "predicted_mitre": sorted(pred_mitre),
                "latency_ms": round(elapsed_ms, 3),
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    mitre_recall = (
        matched_mitre_total / expected_mitre_total if expected_mitre_total else 1.0
    )
    avg_latency = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0

    metrics = EvalMetrics(
        total_alerts=len(corpus),
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        mitre_technique_recall=round(mitre_recall, 4),
        avg_latency_ms=round(avg_latency, 3),
    )
    return metrics, details


def format_report(metrics: EvalMetrics, mode: str) -> str:
    return (
        f"=== agenticSOC Triage Benchmark ({mode}) ===\n"
        f"Alerts Evaluated : {metrics.total_alerts} "
        f"(TP={metrics.true_positives}, FP={metrics.false_positives}, "
        f"TN={metrics.true_negatives}, FN={metrics.false_negatives})\n"
        f"Precision        : {metrics.precision:.2%}\n"
        f"Recall           : {metrics.recall:.2%}\n"
        f"F1 Score         : {metrics.f1:.2%}\n"
        f"False Positive % : {metrics.false_positive_rate:.2%}\n"
        f"MITRE Recall     : {metrics.mitre_technique_recall:.2%}\n"
        f"Avg Latency      : {metrics.avg_latency_ms:.3f} ms"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run agenticSOC triage evaluation benchmark.")
    parser.add_argument(
        "--mode",
        choices=["heuristic", "llm"],
        default="heuristic",
        help="Evaluation backend: 'heuristic' (offline, zero API key) or 'llm' (live Triage Agent).",
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=DEFAULT_CORPUS_PATH,
        help="Path to labeled JSON alert corpus.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON metrics.",
    )
    parser.add_argument(
        "--min-f1",
        type=float,
        default=0.85,
        help="Minimum F1 score gate for CI exit code (default: 0.85).",
    )
    args = parser.parse_args()

    corpus = load_corpus(args.corpus)
    classifier = heuristic_triage_classifier if args.mode == "heuristic" else llm_triage_classifier
    metrics, details = run_benchmark(corpus, classifier)

    if args.json:
        print(json.dumps({"mode": args.mode, "metrics": metrics.__dict__, "results": details}, indent=2))
    else:
        print(format_report(metrics, args.mode))

    if metrics.f1 < args.min_f1:
        raise SystemExit(f"Benchmark gate failed: F1 {metrics.f1:.2%} < {args.min_f1:.2%}")


if __name__ == "__main__":
    main()
