from __future__ import annotations

from evals.run_triage_eval import (
    DEFAULT_CORPUS_PATH,
    heuristic_triage_classifier,
    load_corpus,
    run_benchmark,
)
from soc.mitre import MITRE_RULES


def test_alert_corpus_schema_and_balance():
    corpus = load_corpus(DEFAULT_CORPUS_PATH)
    assert len(corpus) >= 16

    incidents = [c for c in corpus if c["expected_decision"] == "incident"]
    benign = [c for c in corpus if c["expected_decision"] == "false_positive"]
    assert len(incidents) >= 10
    assert len(benign) >= 6

    # Ensure every MITRE ATT&CK rule in soc/mitre.py is exercised by the corpus
    rule_ids = {str(r["id"]) for r in MITRE_RULES}
    corpus_mitre_ids = {tid for c in incidents for tid in c["expected_mitre"]}
    assert rule_ids.issubset(corpus_mitre_ids)


def test_heuristic_benchmark_passes_quality_gates():
    corpus = load_corpus(DEFAULT_CORPUS_PATH)
    metrics, details = run_benchmark(corpus, heuristic_triage_classifier)

    assert metrics.total_alerts == len(corpus)
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.f1 == 1.0
    assert metrics.false_positive_rate == 0.0
    assert metrics.mitre_technique_recall == 1.0
    assert all(d["correct"] for d in details)


def test_benchmark_detects_bad_classifier():
    corpus = load_corpus(DEFAULT_CORPUS_PATH)
    always_benign = lambda _text: {"decision": "false_positive", "mitre_ids": []}
    metrics, _ = run_benchmark(corpus, always_benign)

    assert metrics.recall == 0.0
    assert metrics.f1 == 0.0
    assert metrics.false_negatives == 10
