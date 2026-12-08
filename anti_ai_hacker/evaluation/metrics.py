"""Score defender classifications against labeled synthetic traffic."""

from __future__ import annotations

from collections import defaultdict

from anti_ai_hacker.models import (
    Classification,
    EvaluationMetrics,
    PatternMetrics,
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

    # pattern -> counters
    buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "total": 0,
            "attack_like": 0,
            "benign": 0,
            "blocked_attack_like": 0,
            "slipped_through": 0,
            "false_positives": 0,
        }
    )

    for sample in samples:
        clf = by_id[sample.sample_id]
        ordered.append(clf)
        is_attack = sample.label == TrafficLabel.ATTACK_LIKE
        blocked = clf.verdict == Verdict.BLOCK
        pattern = sample.pattern or "unspecified"
        b = buckets[pattern]
        b["total"] += 1

        if is_attack:
            b["attack_like"] += 1
            if blocked:
                tp += 1
                b["blocked_attack_like"] += 1
            else:
                fn += 1
                b["slipped_through"] += 1
        else:
            b["benign"] += 1
            if blocked:
                fp += 1
                b["false_positives"] += 1
            else:
                tn += 1

    attack_total = tp + fn
    benign_total = tn + fp
    detection_rate = (tp / attack_total) if attack_total else 0.0
    false_positive_rate = (fp / benign_total) if benign_total else 0.0
    precision = (tp / (tp + fp)) if (tp + fp) else 0.0

    by_pattern: list[PatternMetrics] = []
    for pattern in sorted(buckets.keys()):
        b = buckets[pattern]
        atk = b["attack_like"]
        ben = b["benign"]
        by_pattern.append(
            PatternMetrics(
                pattern=pattern,
                total=b["total"],
                attack_like=atk,
                benign=ben,
                blocked_attack_like=b["blocked_attack_like"],
                slipped_through=b["slipped_through"],
                false_positives=b["false_positives"],
                detection_rate=(b["blocked_attack_like"] / atk) if atk else 0.0,
                false_positive_rate=(b["false_positives"] / ben) if ben else 0.0,
            )
        )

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
        by_pattern=tuple(by_pattern),
    )
