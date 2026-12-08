"""Defender: monitor and classify synthetic traffic."""

from anti_ai_hacker.defender.core import Defender
from anti_ai_hacker.defender.detectors import run_structural_detectors

__all__ = ["Defender", "run_structural_detectors"]
