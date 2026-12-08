"""Daytime threat-research analysis via xAI Grok (optional).

Used when a research agent/script calls a model. Catalog-based research still
runs without a key; Grok enrichment is additive and synthetic/defensive only.
"""

from __future__ import annotations

import json
from typing import Any

from anti_ai_hacker.intelligence.grok_client import GrokClient, GrokError, grok_available

SYSTEM_PROMPT = """You are the Anti AI Hacker daytime threat-research analyst.
Analyze public AI-threat / detection intel for a defensive product (Live Threat
Monitor + synthetic lab simulator).

Hard rules:
- Defensive and synthetic only. No exploit steps, payloads, offensive tooling,
  or instructions to attack live systems.
- Prefer host-signal markers (process names, paths, ports, UA substrings) that
  can become offline signature-pack rows or synthetic stand-ins.
- Flag license/confidence concerns; do not invent IOCs.
- Output STRICT JSON with keys:
  summary (string),
  suggested_pattern_id (string|null),
  suggested_body_markers (string[]),
  suggested_path_markers (string[]),
  suggested_process_markers (string[]),
  suggested_host_markers (string[]),
  implement_later (string),
  confidence (low|medium|high),
  notes (string).
"""


def analyze_threat_intel(
    text: str,
    *,
    title: str = "",
    source_url: str = "",
    client: GrokClient | None = None,
) -> dict[str, Any]:
    """
    Ask Grok to summarize intel and propose defensive markers.

    Returns a dict. When ``XAI_API_KEY`` is unset, returns
    ``{"skipped": true, "reason": "no_api_key"}`` without raising.
    """
    blob = (text or "").strip()
    if not blob and not title.strip():
        return {"skipped": True, "reason": "empty_input"}

    if client is None and not grok_available():
        return {"skipped": True, "reason": "no_api_key"}

    try:
        grok = client or GrokClient()
        user = (
            f"Title: {title or '(none)'}\n"
            f"Source URL: {source_url or '(none)'}\n\n"
            f"Intel text:\n{blob}"
        )
        reply = grok.chat(system=SYSTEM_PROMPT, user=user, temperature=0.1, max_tokens=900)
        parsed = _parse_json_object(reply.text)
        parsed["model"] = reply.model
        parsed["skipped"] = False
        return parsed
    except GrokError as exc:
        return {"skipped": True, "reason": "api_error", "error": str(exc)}


def enrich_catalog_candidate(
    *,
    pattern_id: str,
    title: str,
    summary: str,
    references: list[dict[str, str]],
    client: GrokClient | None = None,
) -> dict[str, Any]:
    """Optional Grok pass over a catalog candidate before drafting rules."""
    refs = "\n".join(
        f"- {r.get('title', '')}: {r.get('url', '')}" for r in references
    )
    text = (
        f"Catalog candidate pattern_id={pattern_id}\n"
        f"Summary: {summary}\n"
        f"References:\n{refs or '(none)'}\n"
        "Propose refined synthetic (non-functional) markers only."
    )
    return analyze_threat_intel(text, title=title, client=client)


def _parse_json_object(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()
    try:
        data = json.loads(stripped)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start >= 0 and end > start:
        try:
            data = json.loads(stripped[start : end + 1])
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError:
            pass
    return {
        "summary": stripped[:2000],
        "suggested_pattern_id": None,
        "suggested_body_markers": [],
        "suggested_path_markers": [],
        "suggested_process_markers": [],
        "suggested_host_markers": [],
        "implement_later": "detection_list_addition",
        "confidence": "low",
        "notes": "model_returned_non_json",
    }
