"""Optional xAI Grok API intelligence layer (secret-backed; never hardcode keys)."""

from anti_ai_hacker.intelligence.grok_client import (
    DEFAULT_MODEL,
    GrokClient,
    GrokError,
    grok_available,
)

__all__ = [
    "DEFAULT_MODEL",
    "GrokClient",
    "GrokError",
    "grok_available",
]
