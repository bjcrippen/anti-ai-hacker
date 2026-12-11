"""
Daily announcement posts for the Status about strip.

Source of truth (prefer existing AppData + package-data pattern):
1. Runtime file ``%LOCALAPPDATA%\\AntiAIHacker\\daily_posts.json`` (owner /
   update writes; live-refreshed by Status).
2. Packaged seed ``anti_ai_hacker/data/daily_posts.json`` (ships with EXE).
3. Built-in fallback matching the seeded about phrase (no local-mirror line).

Status shows **only the latest post** (by ``posted_at``, then ``id``). Each new
post replaces the previous about text. Optional per-post ``url`` opens on click;
missing URLs fall back to GitHub Releases (announcement destination).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from anti_ai_hacker.bots.paths import app_data_dir

DAILY_POSTS_FILENAME = "daily_posts.json"

# Mirror-stripped Status about phrase seeded as post #1 (first-run mission).
SEED_ABOUT_TEXT = (
    "Identify AI hacking threats and send them to your AI team to address, "
    "solve, and update — more installs → more real threat data → shared "
    "security. Live Threat Monitor (default ON) watches processes, sensitive "
    "dirs, ports, cmdline/UA/canaries and surfaces Status (reactionary; "
    "Allow/Deny on slips; quarantine/delete only after confirm). Miss "
    "telemetry: install-time consent only. Synthetic lab eval is separate."
)

# Natural click target when a post has no URL: product announcement releases.
DEFAULT_POST_URL = "https://github.com/bjcrippen/anti-ai-hacker/releases"

PACKAGE_DAILY_POSTS_PATH = (
    Path(__file__).resolve().parents[1] / "data" / DAILY_POSTS_FILENAME
)


@dataclass(frozen=True)
class DailyPost:
    id: int
    text: str
    url: str
    posted_at: str = ""


def runtime_daily_posts_path() -> Path:
    """Writable daily-posts file under AppData (created on ensure)."""
    return app_data_dir() / DAILY_POSTS_FILENAME


def package_daily_posts_path() -> Path:
    return PACKAGE_DAILY_POSTS_PATH


def _builtin_seed_payload() -> dict[str, Any]:
    return {
        "schema": 1,
        "posts": [
            {
                "id": 1,
                "posted_at": "2026-12-10T06:00:00-08:00",
                "text": SEED_ABOUT_TEXT,
                "url": DEFAULT_POST_URL,
            }
        ],
    }


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        if not path.is_file():
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
        return None
    return raw if isinstance(raw, dict) else None


def _parse_posts(payload: dict[str, Any] | None) -> list[DailyPost]:
    if not payload:
        return []
    rows = payload.get("posts")
    if not isinstance(rows, list):
        return []
    out: list[DailyPost] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        text = str(row.get("text") or "").strip()
        if not text:
            continue
        try:
            post_id = int(row.get("id") or 0)
        except (TypeError, ValueError):
            post_id = 0
        url = str(row.get("url") or "").strip() or DEFAULT_POST_URL
        posted_at = str(row.get("posted_at") or "").strip()
        out.append(
            DailyPost(id=post_id, text=text, url=url, posted_at=posted_at)
        )
    return out


def _merge_by_id(sources: Iterable[Iterable[DailyPost]]) -> list[DailyPost]:
    """Later sources win on the same ``id`` (runtime overlays package)."""
    by_id: dict[int, DailyPost] = {}
    orphan: list[DailyPost] = []
    for batch in sources:
        for post in batch:
            if post.id > 0:
                by_id[post.id] = post
            else:
                orphan.append(post)
    return list(by_id.values()) + orphan


def _sort_key(post: DailyPost) -> tuple[str, int]:
    return (post.posted_at or "", post.id)


def ensure_runtime_daily_posts() -> Path:
    """
    Ensure the AppData daily-posts file exists (seeded from package / builtin).

    Does not overwrite an existing runtime file — owner/update writers own it.
    Package posts with new ids are merged in on read via ``load_daily_posts``.
    """
    path = runtime_daily_posts_path()
    if path.is_file():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    packaged = _read_json(package_daily_posts_path()) or _builtin_seed_payload()
    path.write_text(
        json.dumps(packaged, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def load_daily_posts() -> list[DailyPost]:
    """
    Load merged daily posts: package seed + runtime overlay (runtime wins).

    Always includes at least the builtin seed post when both files are missing
    or empty.
    """
    ensure_runtime_daily_posts()
    packaged = _parse_posts(_read_json(package_daily_posts_path()))
    runtime = _parse_posts(_read_json(runtime_daily_posts_path()))
    merged = _merge_by_id((packaged, runtime))
    if not merged:
        merged = _parse_posts(_builtin_seed_payload())
    return sorted(merged, key=_sort_key)


def latest_daily_post() -> DailyPost:
    """Single most current post for the Status about strip."""
    posts = load_daily_posts()
    return max(posts, key=_sort_key)


def append_daily_post(
    text: str,
    *,
    url: str | None = None,
    posted_at: str | None = None,
    post_id: int | None = None,
) -> DailyPost:
    """
    Append a new announcement to the runtime file (test / owner helper).

    New posts become the about-strip text on the next Status poll.
    """
    text = (text or "").strip()
    if not text:
        raise ValueError("daily post text is required")
    ensure_runtime_daily_posts()
    path = runtime_daily_posts_path()
    payload = _read_json(path) or _builtin_seed_payload()
    posts = list(payload.get("posts") or [])
    if not isinstance(posts, list):
        posts = []
    existing_ids = []
    for row in posts:
        if isinstance(row, dict):
            try:
                existing_ids.append(int(row.get("id") or 0))
            except (TypeError, ValueError):
                pass
    next_id = post_id if post_id is not None else (max(existing_ids, default=0) + 1)
    if posted_at is None:
        # Local wall time string without importing zoneinfo (Windows-friendly).
        from datetime import datetime, timezone

        posted_at = datetime.now(timezone.utc).astimezone().isoformat(
            timespec="seconds"
        )
    row = {
        "id": int(next_id),
        "posted_at": posted_at,
        "text": text,
        "url": (url or DEFAULT_POST_URL).strip() or DEFAULT_POST_URL,
    }
    posts.append(row)
    payload["schema"] = int(payload.get("schema") or 1)
    payload["posts"] = posts
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return DailyPost(
        id=int(row["id"]),
        text=row["text"],
        url=row["url"],
        posted_at=row["posted_at"],
    )


def _reset_for_tests(tmp_root: Path | None = None) -> None:
    """Test helper: point AppData at ``tmp_root`` via env when provided."""
    if tmp_root is not None:
        os.environ["LOCALAPPDATA"] = str(tmp_root)
