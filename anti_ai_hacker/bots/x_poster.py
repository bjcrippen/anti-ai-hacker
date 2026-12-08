"""
Optional X (Twitter) posting for successful defense updates.

Credentials are read from a user-provided config file only — never hardcoded.
Failures are logged and swallowed so the update bot continues.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from anti_ai_hacker.bots.paths import x_credentials_path

logger = logging.getLogger(__name__)

API_URL = "https://api.twitter.com/2/tweets"


def load_credentials(path: Path | None = None) -> dict[str, str]:
    target = path or x_credentials_path()
    if not target.is_file():
        return {}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.error("X credentials unreadable: %s", exc)
        return {}
    return {str(k): str(v) for k, v in raw.items() if v}


def format_defense_post(
    *,
    pattern_id: str,
    defense_summary: str,
    before_detection: float,
    after_detection: float,
) -> str:
    """Summary-only post text — no code, payloads, or secrets."""
    return (
        f"Anti AI Hacker update: patterned defense for `{pattern_id}`. "
        f"Added: {defense_summary}. "
        f"Detection {before_detection:.0%} → {after_detection:.0%}. "
        f"Synthetic lab traffic only."
    )


def maybe_post_defense_update(
    *,
    pattern_id: str,
    before_detection: float,
    after_detection: float,
    defense_summary: str,
    credentials_path: Path | None = None,
) -> dict[str, Any]:
    text = format_defense_post(
        pattern_id=pattern_id,
        defense_summary=defense_summary,
        before_detection=before_detection,
        after_detection=after_detection,
    )
    creds = load_credentials(credentials_path)
    if not creds:
        return {
            "ok": False,
            "skipped": True,
            "error": f"No credentials at {credentials_path or x_credentials_path()}",
            "text": text,
        }
    try:
        result = post_tweet(text, creds)
        return {"ok": True, "skipped": False, "text": text, "response": result}
    except Exception as exc:  # noqa: BLE001 — never crash update bot
        logger.error("X post failed: %s", exc)
        return {"ok": False, "skipped": False, "error": str(exc), "text": text}


def post_tweet(text: str, creds: dict[str, str]) -> dict[str, Any]:
    """Post via X API v2 using bearer token or OAuth 1.0a user context."""
    body = json.dumps({"text": text}).encode("utf-8")
    if creds.get("bearer_token"):
        headers = {
            "Authorization": f"Bearer {creds['bearer_token']}",
            "Content-Type": "application/json",
        }
        return _http_post(API_URL, body, headers)

    required = ("api_key", "api_secret", "access_token", "access_token_secret")
    missing = [k for k in required if not creds.get(k)]
    if missing:
        raise ValueError(
            "X credentials need bearer_token or OAuth1 keys "
            f"(missing: {', '.join(missing)})"
        )
    headers = {
        "Authorization": _oauth1_header(
            "POST",
            API_URL,
            api_key=creds["api_key"],
            api_secret=creds["api_secret"],
            access_token=creds["access_token"],
            access_token_secret=creds["access_token_secret"],
        ),
        "Content-Type": "application/json",
    }
    return _http_post(API_URL, body, headers)


def _http_post(url: str, body: bytes, headers: dict[str, str]) -> dict[str, Any]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc


def _oauth1_header(
    method: str,
    url: str,
    *,
    api_key: str,
    api_secret: str,
    access_token: str,
    access_token_secret: str,
) -> str:
    oauth = {
        "oauth_consumer_key": api_key,
        "oauth_nonce": secrets.token_hex(16),
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp": str(int(time.time())),
        "oauth_token": access_token,
        "oauth_version": "1.0",
    }
    params = "&".join(
        f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
        for k, v in sorted(oauth.items())
    )
    base = "&".join(
        [
            method.upper(),
            urllib.parse.quote(url, safe=""),
            urllib.parse.quote(params, safe=""),
        ]
    )
    signing_key = (
        f"{urllib.parse.quote(api_secret, safe='')}&"
        f"{urllib.parse.quote(access_token_secret, safe='')}"
    )
    digest = hmac.new(
        signing_key.encode("utf-8"), base.encode("utf-8"), hashlib.sha1
    ).digest()
    oauth["oauth_signature"] = base64.b64encode(digest).decode("ascii")
    header = ", ".join(
        f'{urllib.parse.quote(k, safe="")}="{urllib.parse.quote(v, safe="")}"'
        for k, v in sorted(oauth.items())
    )
    return f"OAuth {header}"


def write_credentials_template(path: Path | None = None) -> Path:
    target = path or x_credentials_path()
    if target.is_file():
        return target
    template = {
        "bearer_token": "",
        "api_key": "",
        "api_secret": "",
        "access_token": "",
        "access_token_secret": "",
        "_comment": "Paste user credentials here. Leave unused fields empty.",
    }
    target.write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
    return target
