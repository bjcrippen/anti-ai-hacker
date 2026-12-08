"""Defender core: heuristics + simple anomaly-detection stub."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from anti_ai_hacker.defender.features import extract_features
from anti_ai_hacker.defender.overrides import merge_config
from anti_ai_hacker.defender.rules import RuleConfig, evaluate_heuristics
from anti_ai_hacker.models import Classification, TrafficSample, Verdict


FEATURE_KEYS = (
    "length",
    "entropy",
    "suspicious_token_hits",
    "control_chars",
    "path_depth",
    "query_params",
    "body_lines",
    "unusual_method",
    "header_count",
    "unbalanced_delimiters",
    "ai_pattern_hints",
    "ml_train_path",
    "mail_path",
)


@dataclass
class AnomalyModel:
    """
    Lightweight ML-style stub: online mean/variance z-score anomaly detector.

    Trained only on samples the caller marks as a benign baseline. No external
    ML dependencies — intentionally simple and replaceable.
    """

    means: dict[str, float] = field(default_factory=dict)
    m2: dict[str, float] = field(default_factory=dict)
    count: int = 0
    z_threshold: float = 3.0

    def fit(self, feature_rows: list[dict[str, float]]) -> None:
        self.means = {k: 0.0 for k in FEATURE_KEYS}
        self.m2 = {k: 0.0 for k in FEATURE_KEYS}
        self.count = 0
        for row in feature_rows:
            self.partial_fit(row)

    def partial_fit(self, features: dict[str, float]) -> None:
        self.count += 1
        for key in FEATURE_KEYS:
            value = float(features.get(key, 0.0))
            mean = self.means.get(key, 0.0)
            delta = value - mean
            mean += delta / self.count
            delta2 = value - mean
            self.means[key] = mean
            self.m2[key] = self.m2.get(key, 0.0) + delta * delta2

    def anomaly_score(self, features: dict[str, float]) -> float:
        """Map max absolute z-score into [0, 1]."""
        if self.count < 2:
            return 0.0
        max_z = 0.0
        for key in FEATURE_KEYS:
            variance = self.m2.get(key, 0.0) / (self.count - 1)
            std = variance**0.5
            if std < 1e-9:
                continue
            z = abs(float(features.get(key, 0.0)) - self.means.get(key, 0.0)) / std
            max_z = max(max_z, z)
        # Soft-cap: z of threshold → ~0.5, large z → approaches 1.
        return min(1.0, max_z / (2.0 * self.z_threshold))


class Defender:
    """Monitor and classify traffic as legitimate vs attack-like."""

    def __init__(self, config: RuleConfig | None = None) -> None:
        # Merge optional runtime overrides (update-bot applied markers).
        self.config = merge_config(config) if config is None else config
        self.model = AnomalyModel()
        self._recent_timestamps: deque[int] = deque()

    def fit_baseline(self, samples: list[TrafficSample]) -> None:
        """Fit anomaly model on presumed-benign synthetic traffic."""
        rows = [extract_features(s) for s in samples]
        self.model.fit(rows)

    def classify(self, sample: TrafficSample) -> Classification:
        features = extract_features(sample)
        heuristic_score, reasons = evaluate_heuristics(sample, features, self.config)
        anomaly = self.model.anomaly_score(features)

        reason_list = list(reasons)
        rate_reason = self._check_rate(sample.timestamp_ms)
        if rate_reason:
            reason_list.append(rate_reason)
            # Rate spikes are a hard signal in the scaffold defender.
            heuristic_score = max(heuristic_score, self.config.marker_score)

        weights = self.config.score_weights
        combined = (
            weights.get("heuristic_hit", 0.7) * heuristic_score
            + weights.get("anomaly", 0.3) * anomaly
        )
        verdict = (
            Verdict.BLOCK if combined >= self.config.block_threshold else Verdict.ALLOW
        )
        if not reason_list and verdict == Verdict.BLOCK:
            reason_list = ["anomaly_score_above_threshold"]

        return Classification(
            sample_id=sample.sample_id,
            verdict=verdict,
            score=round(combined, 4),
            reasons=tuple(reason_list),
            features=features,
        )

    def classify_batch(self, samples: list[TrafficSample]) -> list[Classification]:
        return [self.classify(s) for s in samples]

    def _check_rate(self, timestamp_ms: int) -> str | None:
        window = self.config.rate_window_ms
        limit = self.config.rate_limit_per_window
        self._recent_timestamps.append(timestamp_ms)
        cutoff = timestamp_ms - window
        while self._recent_timestamps and self._recent_timestamps[0] < cutoff:
            self._recent_timestamps.popleft()
        if len(self._recent_timestamps) > limit:
            return "rate_spike"
        return None
