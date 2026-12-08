"""Score defender classifications against labeled synthetic traffic."""

from __future__ import annotations

from anti_ai_hacker.models import (
    Classification,
    EvaluationMetrics,
    TrafficLabel,
    TrafficSample,
    Verdict,
)


def score_classifications(
    samples: list[TrafficSample],
    classifications: list[Classification],
) -> EvaluationMetrics:
    by_id = {c.sample_id: c for c in classifications}
    tp = fp = tn = fn = 0
    ordered: list[Classification] = []

    for sample in samples:
        clf = by_id[sample.sample_id]
        ordered.append(clf)
        is_attack = sample.label == TrafficLabel.ATTACK_LIKE
        blocked = clf.verdict == Verdict.BLOCK
        if is_attack and blocked:
            tp += 1
        elif (not is_attack) and blocked:
            fp += 1
        elif (not is_attack) and (not blocked):
            tn += 1
        else:
            fn += 1

    attack_total = tp + fn
    benign_total = tn + fp
    detection_rate = (tp / attack_total) if attack_total else 0.0
    false_positive_rate = (fp / benign_total) if benign_total else 0.0
    precision = (tp / (tp + fp)) if (tp + fp) else 0.0

    return EvaluationMetrics(
        total=len(samples),
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        blocked=tp + fp,
        slipped_through=fn,
        false_positive_rate=false_positive_rate,
        detection_rate=detection_rate,
        precision=precision,
        details=tuple(ordered),
    )
