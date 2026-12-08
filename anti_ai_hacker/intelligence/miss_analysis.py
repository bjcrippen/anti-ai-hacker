"""Grok analysis for approved miss / FP / FN telemetry rows.

Only research-eligible (install-consent approved) rows should be passed in.
Output is advisory for daytime research → viability → build PR (auto-merge).
"""

from __future__ import annotations

import json
from typing import Any

from anti_ai_hacker.intelligence.grok_client import GrokClient, GrokError, grok_available

SYSTEM_PROMPT = """You are analyzing user-labeled Live Threat Monitor miss / FP / FN
telemetry for Anti AI Hacker (defensive product).

Hard rules:
- Defensive only. Suggest offline signature markers or heuristic tweaks.
- Never invent malware payloads or attack procedures.
- Respect major vs minor severity already on each row.
- Output STRICT JSON:
  {
    "analyses": [
      {
        "event_id": string,
        "verdict": "actionable"|"noise"|"needs_more_info",
        "summary": string,
        "suggested_markers": {
          "process": string[],
          "hosts": string[],
          "file_names": string[],
          "ports": number[]
        },
        "build_track_confirm": "immediate_out_of_cycle"|"daily_5pm"|null,
        "notes": string
      }
    ],
    "batch_notes": string
  }
"""


def analyze_miss_rows(
    rows: list[dict[str, Any]],
    *,
    client: GrokClient | None = None,
) -> dict[str, Any]:
    """
    Analyze a batch of approved miss telemetry rows with Grok.

    Skips cleanly when ``XAI_API_KEY`` is unset.
    """
    if not rows:
        return {"skipped": True, "reason": "empty_rows", "analyses": []}

    eligible = [r for r in rows if r.get("research_eligible")]
    if not eligible:
        return {
            "skipped": True,
            "reason": "no_research_eligible_rows",
            "analyses": [],
        }

    if client is None and not grok_available():
        return {"skipped": True, "reason": "no_api_key", "analyses": []}

    compact = [
        {
            "event_id": r.get("event_id"),
            "label": r.get("label"),
            "severity": r.get("severity"),
            "build_track": r.get("build_track"),
            "severity_reasons": r.get("severity_reasons"),
            "category": r.get("category"),
            "detail": r.get("detail"),
            "source": r.get("source"),
            "notes": r.get("notes"),
            "event_kind": r.get("event_kind"),
            "app_version": r.get("app_version"),
        }
        for r in eligible
    ]

    try:
        grok = client or GrokClient()
        user = (
            "Analyze these research-eligible miss/FP/FN rows. "
            "Return JSON only.\n\n"
            + json.dumps(compact, indent=2)
        )
        reply = grok.chat(system=SYSTEM_PROMPT, user=user, temperature=0.1, max_tokens=1600)
        parsed = _parse_json_object(reply.text)
        parsed["model"] = reply.model
        parsed["skipped"] = False
        parsed["input_count"] = len(eligible)
        return parsed
    except GrokError as exc:
        return {
            "skipped": True,
            "reason": "api_error",
            "error": str(exc),
            "analyses": [],
        }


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
        "analyses": [],
        "batch_notes": stripped[:2000],
        "parse_error": "model_returned_non_json",
    }
