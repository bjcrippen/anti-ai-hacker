"""Shared data models for requests, labels, scores, and proposals."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TrafficLabel(str, Enum):
    """Ground-truth label for a synthetic traffic sample."""

    BENIGN = "benign"
    ATTACK_LIKE = "attack_like"


class Verdict(str, Enum):
    """Defender decision for a single request."""

    ALLOW = "allow"
    BLOCK = "block"


@dataclass(frozen=True)
class TrafficSample:
    """One synthetic HTTP-like request used only for local testing."""

    sample_id: str
    method: str
    path: str
    headers: dict[str, str]
    body: str
    timestamp_ms: int
    label: TrafficLabel
    scenario: str
    # Coarse pattern id for per-pattern evaluation (e.g. prompt_injection).
    pattern: str = "unspecified"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Classification:
    """Defender output for one sample."""

    sample_id: str
    verdict: Verdict
    score: float
    reasons: tuple[str, ...]
    features: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class PatternMetrics:
    """Defender performance for one synthetic attack pattern family."""

    pattern: str
    total: int
    attack_like: int
    benign: int
    blocked_attack_like: int
    slipped_through: int
    false_positives: int
    detection_rate: float
    false_positive_rate: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "pattern": self.pattern,
            "total": self.total,
            "attack_like": self.attack_like,
            "benign": self.benign,
            "blocked_attack_like": self.blocked_attack_like,
            "slipped_through": self.slipped_through,
            "false_positives": self.false_positives,
            "detection_rate": round(self.detection_rate, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
        }


@dataclass(frozen=True)
class EvaluationMetrics:
    """Aggregate defender performance against a labeled synthetic batch."""

    total: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    blocked: int
    slipped_through: int
    false_positive_rate: float
    detection_rate: float
    precision: float
    details: tuple[Classification, ...] = ()
    by_pattern: tuple[PatternMetrics, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "true_negatives": self.true_negatives,
            "false_negatives": self.false_negatives,
            "blocked": self.blocked,
            "slipped_through": self.slipped_through,
            "false_positive_rate": round(self.false_positive_rate, 4),
            "detection_rate": round(self.detection_rate, 4),
            "precision": round(self.precision, 4),
            "by_pattern": [p.as_dict() for p in self.by_pattern],
        }

    def slipped_patterns(self) -> tuple[PatternMetrics, ...]:
        return tuple(p for p in self.by_pattern if p.slipped_through > 0)


@dataclass(frozen=True)
class ImprovementProposal:
    """Human-reviewable suggestion; never auto-applied by the framework."""

    proposal_id: str
    title: str
    rationale: str
    suggested_diff: str
    new_rule_snippet: str
    threshold_adjustments: dict[str, float]
    output_path: str | None = None
