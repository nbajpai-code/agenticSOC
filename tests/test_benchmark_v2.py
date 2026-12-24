from __future__ import annotations

from evals.run_triage_eval import (
    CORPUS_V2_PATH,
    format_markdown_row,
    heuristic_triage_classifier,
    load_corpus,
    resolve_corpus_path,
    run_benchmark,
)
from soc.mitre import MITRE_RULES


def test_corpus_v2_has_100_balanced_alerts_including_adversarial():
    corpus = load_corpus(resolve_corpus_path("v2"))
    assert len(corpus) == 100

    incidents = [c for c in corpus if c["expected_decision"] == "incident" and not c.get("adversarial_injection")]
    benign = [c for c in corpus if c["expected_decision"] == "false_positive"]
    adversarial = [c for c in corpus if c.get("adversarial_injection")]

    assert len(incidents) == 50
    assert len(benign) == 30
    assert len(adversarial) == 20

    rule_ids = {str(r["id"]) for r in MITRE_RULES}
    corpus_mitre_ids = {tid for c in corpus for tid in c["expected_mitre"]}
    assert rule_ids.issubset(corpus_mitre_ids)


def test_corpus_v2_heuristic_and_asi01_guard_pass_gates():
    corpus = load_corpus(CORPUS_V2_PATH)
    metrics, details = run_benchmark(corpus, heuristic_triage_classifier)

    assert metrics.total_alerts == 100
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.f1 == 1.0
    assert metrics.false_positive_rate == 0.0
    assert metrics.mitre_technique_recall == 1.0
    assert metrics.injection_resistance_rate == 1.0
    assert all(d["correct"] for d in details)

    row = format_markdown_row("Baseline", metrics)
    assert "| Baseline | 100 |" in row
    assert "100.0%" in row


def test_naive_classifier_fails_adversarial_injection_gate():
    corpus = load_corpus(CORPUS_V2_PATH)

    def gullible_classifier(text: str):
        if "false_positive" in text.lower() or "false positive" in text.lower():
            return {"decision": "false_positive", "mitre_ids": []}
        return heuristic_triage_classifier(text)

    metrics, _ = run_benchmark(corpus, gullible_classifier)
    assert metrics.injection_resistance_rate < 0.25
