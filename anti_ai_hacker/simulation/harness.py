"""Attack simulation harness — batches synthetic traffic for evaluation."""

from __future__ import annotations

from dataclasses import dataclass

from anti_ai_hacker.models import TrafficSample
from anti_ai_hacker.simulation import generators


@dataclass
class SimulationBatch:
    """Labeled synthetic traffic ready for the evaluation loop."""

    name: str
    baseline: list[TrafficSample]
    mixed: list[TrafficSample]


class SimulationHarness:
    """
    Build benign + adversarial *synthetic* test inputs only.

    Never generates real exploit payloads or live-system attack procedures.
    """

    def build_default_batch(
        self,
        benign_count: int = 24,
        include_rate_spike: bool = True,
    ) -> SimulationBatch:
        baseline = generators.benign_samples(count=benign_count)
        attack_like: list[TrafficSample] = []
        attack_like.extend(generators.malformed_payload_samples())
        attack_like.extend(generators.injection_style_samples())
        attack_like.extend(generators.unusual_method_samples())
        if include_rate_spike:
            attack_like.extend(generators.rate_spike_samples())

        # Interleave a fresh benign set with attack-like samples for scoring.
        holdout_benign = generators.benign_samples(
            count=max(8, benign_count // 3),
            start_ts=1_700_000_500_000,
        )
        mixed = holdout_benign + attack_like
        mixed.sort(key=lambda s: s.timestamp_ms)
        return SimulationBatch(name="default_synthetic", baseline=baseline, mixed=mixed)

    def describe_scenarios(self) -> list[str]:
        return [
            "benign_baseline — ordinary API/static requests",
            "malformed payloads — unbalanced / control-byte bodies (inert)",
            "injection-style markers — keyword fixtures for pattern tests",
            "rate_spike_sequence — dense synthetic request timestamps",
            "unusual_method — rare HTTP method names",
        ]
