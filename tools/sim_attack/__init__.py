"""Simulated attack testing harness (synthetic canary markers only).

Emits inert fixtures shaped like ``anti_ai_hacker/data/live_signatures``
markers and feeds them into ``LiveThreatMonitor`` inject hooks. Never
generates real exploits, malware, reverse shells, or live C2 traffic.
"""

from __future__ import annotations

from tools.sim_attack.canary_fixtures import (
    SimAttackBatch,
    build_canary_batch,
)
from tools.sim_attack.runner import run_sim_attack

__all__ = [
    "SimAttackBatch",
    "build_canary_batch",
    "run_sim_attack",
]
