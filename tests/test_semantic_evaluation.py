from __future__ import annotations

from src.semantic_engine import (
    HOLDOUT_EXAMPLES,
    _ADVERSARIAL_MISSELLING_UTT,
    _COMPLIANT_UTT,
    normalize_for_overlap_check,
)
from src.semantic_evaluation import run_semantic_holdout_evaluation


def test_training_and_holdout_datasets_have_no_exact_overlap() -> None:
    training_texts = _COMPLIANT_UTT + _ADVERSARIAL_MISSELLING_UTT
    holdout_texts = [text for text, _ in HOLDOUT_EXAMPLES]

    training_set = {
        normalize_for_overlap_check(text)
        for text in training_texts
    }
    holdout_set = {
        normalize_for_overlap_check(text)
        for text in holdout_texts
    }

    assert training_set.isdisjoint(holdout_set)


def test_holdout_dataset_contains_both_classes() -> None:
    labels = [label for _, label in HOLDOUT_EXAMPLES]

    assert 0 in labels
    assert 1 in labels


def test_holdout_evaluation_returns_valid_metrics() -> None:
    report = run_semantic_holdout_evaluation()

    assert report["evaluation_type"] == (
        "held_out_semantic_classifier_evaluation"
    )

    assert report["dataset"]["held_out_examples"] == len(HOLDOUT_EXAMPLES)
    assert report["dataset"]["overlap_check_passed"] is True
    assert report["dataset"]["exact_text_overlap_count"] == 0

    metrics = report["metrics"]

    for metric_name in ("precision", "recall", "f1_score"):
        assert 0.0 <= metrics[metric_name] <= 1.0

    confusion = report["confusion_matrix"]

    total = (
        confusion["true_negative"]
        + confusion["false_positive"]
        + confusion["false_negative"]
        + confusion["true_positive"]
    )

    assert total == len(HOLDOUT_EXAMPLES)