"""Coordinated research + auto-update bots (synthetic patterns only)."""

from anti_ai_hacker.bots.research_bot import run_research_once
from anti_ai_hacker.bots.update_bot import run_update_once

__all__ = ["run_research_once", "run_update_once"]
