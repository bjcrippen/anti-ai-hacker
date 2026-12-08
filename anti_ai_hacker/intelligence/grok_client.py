"""
Minimal xAI Grok Chat Completions client (stdlib only).

Auth: read ``XAI_API_KEY`` from the environment (GitHub Actions secret or
Project/Environment secret). Never hardcode or log the key value.

API: ``POST {XAI_API_BASE}/chat/completions`` (OpenAI-compatible).
Default base: ``https://api.x.ai/v1``; default model: ``grok-4.7``.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_BASE_URL = "https://api.x.ai/v1"
DEFAULT_MODEL = "grok-4.7"
ENV_API_KEY = "XAI_API_KEY"
ENV_BASE_URL = "XAI_API_BASE"
ENV_MODEL = "XAI_MODEL"


class GrokError(RuntimeError):
    """Raised when the Grok API call fails or is misconfigured."""


@dataclass(frozen=True)
class GrokReply:
    text: str
    model: str
    raw: dict[str, Any]


def grok_available() -> bool:
    """True when an API key is present in the environment (value never logged)."""
    return bool(os.environ.get(ENV_API_KEY, "").strip())


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out = dict(headers)
    auth = out.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        out["Authorization"] = "Bearer ***"
    return out


class GrokClient:
    """Thin Chat Completions wrapper. Construct only when a key is configured."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_sec: float = 60.0,
    ) -> None:
        key = (api_key if api_key is not None else os.environ.get(ENV_API_KEY, "")).strip()
        if not key:
            raise GrokError(
                f"{ENV_API_KEY} is not set. Add it as a GitHub Actions / Environment secret "
                "(never commit the value). Create a key at https://console.x.ai with prepaid credits."
            )
        self._api_key = key
        self.base_url = (
            base_url
            or os.environ.get(ENV_BASE_URL, "").strip()
            or DEFAULT_BASE_URL
        ).rstrip("/")
        self.model = (
            model or os.environ.get(ENV_MODEL, "").strip() or DEFAULT_MODEL
        )
        self.timeout_sec = timeout_sec

    def chat(
        self,
        *,
        system: str,
        user: str,
        temperature: float = 0.2,
        max_tokens: int = 1200,
    ) -> GrokReply:
        """One-shot chat completion. Returns assistant text."""
        payload = {
            "model": self.model,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
            "User-Agent": "anti-ai-hacker-grok-client/0.1",
            "Accept": "application/json",
        }
        url = f"{self.base_url}/chat/completions"
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                raw_text = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            # Never include Authorization in error text.
            raise GrokError(
                f"Grok API HTTP {exc.code} at {url} "
                f"(headers={_redact_headers(headers)}): {detail[:500]}"
            ) from exc
        except urllib.error.URLError as exc:
            raise GrokError(f"Grok API network error: {exc}") from exc

        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise GrokError("Grok API returned non-JSON body") from exc

        text = _extract_assistant_text(data)
        if not text:
            raise GrokError("Grok API response had empty assistant content")
        model_used = str(data.get("model") or self.model)
        return GrokReply(text=text.strip(), model=model_used, raw=data)


def _extract_assistant_text(data: dict[str, Any]) -> str:
    choices = data.get("choices") or []
    if not choices:
        return ""
    message = choices[0].get("message") or {}
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text") or ""))
        return "".join(parts)
    return str(content or "")
