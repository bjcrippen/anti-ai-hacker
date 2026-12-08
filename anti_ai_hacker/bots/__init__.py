"""Coordinated research + auto-update bots (synthetic patterns only)."""

__all__ = ["run_research_once", "run_update_once"]


def __getattr__(name: str):
    if name == "run_research_once":
        from anti_ai_hacker.bots.research_bot import run_research_once

        return run_research_once
    if name == "run_update_once":
        from anti_ai_hacker.bots.update_bot import run_update_once

        return run_update_once
    raise AttributeError(name)
