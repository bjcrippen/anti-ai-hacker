"""Evaluation loop: fit baseline → classify batch → score."""

from __future__ import annotations

from dataclasses import dataclass

from anti_ai_hacker.defender.core import Defender
from anti_ai_hacker.evaluation.metrics import score_classifications
from anti_ai_hacker.models import EvaluationMetrics, TrafficSample
from anti_ai_hacker.simulation.harness import SimulationBatch, SimulationHarness


@dataclass
class RoundResult:
    round_index: int
    metrics: EvaluationMetrics
    batch_name: str
    samples_by_id: dict[str, TrafficSample]


class EvaluationLoop:
    """Run one or more simulate → classify → score rounds."""

    def __init__(
        self,
        defender: Defender | None = None,
        harness: SimulationHarness | None = None,
    ) -> None:
        self.defender = defender or Defender()
        self.harness = harness or SimulationHarness()

    def run_round(self, round_index: int = 1) -> RoundResult:
        batch: SimulationBatch = self.harness.build_default_batch()
        self.defender.fit_baseline(batch.baseline)
        # Reset rate window between rounds so bursts are measured per batch.
        self.defender._recent_timestamps.clear()
        classifications = self.defender.classify_batch(batch.mixed)
        metrics = score_classifications(batch.mixed, classifications)
        return RoundResult(
            round_index=round_index,
            metrics=metrics,
            batch_name=batch.name,
            samples_by_id={s.sample_id: s for s in batch.mixed},
        )

    def run(self, rounds: int = 1) -> list[RoundResult]:
        return [self.run_round(i + 1) for i in range(rounds)]
