"""Defender: monitor and classify synthetic traffic."""

from anti_ai_hacker.defender.core import Defender
from anti_ai_hacker.defender.detectors import run_structural_detectors
from anti_ai_hacker.defender.whitelist import is_trusted, load_trust_config

__all__ = ["Defender", "run_structural_detectors", "is_trusted", "load_trust_config"]
