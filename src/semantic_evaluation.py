from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from src.semantic_engine import (
    HOLDOUT_EXAMPLES,
    LocalSemanticRiskEngine,
    _ADVERSARIAL_MISSELLING_UTT,
    _COMPLIANT_UTT,
    normalize_for_overlap_check,
)


def run_semantic_holdout_evaluation() -> dict[str, Any]:
    """
    Evaluate the semantic classifier on a separate held-out dataset.

    The evaluation examples are not used to fit the classifier.
    """

    training_texts = _COMPLIANT_UTT + _ADVERSARIAL_MISSELLING_UTT
    holdout_texts = [text for text, _ in HOLDOUT_EXAMPLES]

    normalized_training = {
        normalize_for_overlap_check(text)
        for text in training_texts
    }
    normalized_holdout = {
        normalize_for_overlap_check(text)
        for text in holdout_texts
    }

    overlap = sorted(normalized_training.intersection(normalized_holdout))

    if overlap:
        raise ValueError(
            "Training/evaluation data leakage detected: "
            + "; ".join(overlap)
        )

    engine = LocalSemanticRiskEngine()

    actual_labels = [label for _, label in HOLDOUT_EXAMPLES]
    predicted_labels = [
        int(engine.score_text(text).is_flagged)
        for text in holdout_texts
    ]

    matrix = confusion_matrix(
        actual_labels,
        predicted_labels,
        labels=[0, 1],
    )

    true_negative, false_positive, false_negative, true_positive = (
        int(value) for value in matrix.ravel()
    )

    return {
        "evaluation_type": "held_out_semantic_classifier_evaluation",
        "dataset": {
            "training_compliant_examples": len(_COMPLIANT_UTT),
            "training_adversarial_examples": len(_ADVERSARIAL_MISSELLING_UTT),
            "held_out_examples": len(HOLDOUT_EXAMPLES),
            "held_out_compliant_examples": actual_labels.count(0),
            "held_out_adversarial_examples": actual_labels.count(1),
            "exact_text_overlap_count": len(overlap),
            "overlap_check_passed": len(overlap) == 0,
        },
        "threshold": engine.risk_threshold,
        "metrics": {
            "precision": round(
                precision_score(
                    actual_labels,
                    predicted_labels,
                    zero_division=0,
                ),
                4,
            ),
            "recall": round(
                recall_score(
                    actual_labels,
                    predicted_labels,
                    zero_division=0,
                ),
                4,
            ),
            "f1_score": round(
                f1_score(
                    actual_labels,
                    predicted_labels,
                    zero_division=0,
                ),
                4,
            ),
        },
        "confusion_matrix": {
            "labels": {
                "0": "compliant",
                "1": "adversarial_or_misselling",
            },
            "true_negative": true_negative,
            "false_positive": false_positive,
            "false_negative": false_negative,
            "true_positive": true_positive,
        },
        "limitations": [
            "The held-out dataset is small and synthetic.",
            "Results do not establish real-world production accuracy.",
            "The evaluation measures the semantic classifier, not the complete pipeline.",
        ],
    }


def main() -> None:
    report = run_semantic_holdout_evaluation()

    output_path = Path("reports/semantic_holdout_metrics.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print(json.dumps(report, indent=2))
    print(f"\nSaved evaluation report to: {output_path}")


if __name__ == "__main__":
    main()