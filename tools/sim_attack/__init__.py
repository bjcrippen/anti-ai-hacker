"""Simulated attack testing harness (synthetic canary markers only).

Emits inert fixtures shaped like ``anti_ai_hacker/data/live_signatures``
markers, framed as probes against the Anti AI Hacker live app under test,
and feeds them into ``LiveThreatMonitor`` inject hooks. Writes a
defense-team JSON/JSONL feed under ``tools/sim_attack/feed/``. Never
generates real exploits, malware, reverse shells, or live C2 traffic.
"""

from __future__ import annotations

from tools.sim_attack.canary_fixtures import (
    TARGET_PRODUCT,
    TARGET_TAG,
    SimAttackBatch,
    build_canary_batch,
)
from tools.sim_attack.defense_feed import build_defense_feed, write_defense_feed
from tools.sim_attack.runner import run_sim_attack

__all__ = [
    "SimAttackBatch",
    "TARGET_PRODUCT",
    "TARGET_TAG",
    "build_canary_batch",
    "build_defense_feed",
    "run_sim_attack",
    "write_defense_feed",
]
