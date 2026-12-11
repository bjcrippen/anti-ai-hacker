"""Daily announcement posts for Status about strip."""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.ui.daily_posts import (
    DEFAULT_POST_URL,
    SEED_ABOUT_TEXT,
    append_daily_post,
    latest_daily_post,
    load_daily_posts,
    package_daily_posts_path,
)


def test_package_seed_has_mirror_free_about_phrase() -> None:
    path = package_daily_posts_path()
    assert path.is_file()
    payload = json.loads(path.read_text(encoding="utf-8"))
    posts = payload["posts"]
    assert posts[0]["id"] == 1
    text = posts[0]["text"]
    assert text == SEED_ABOUT_TEXT
    assert "local mirror" not in text.lower()
    assert "mirror" not in text.lower()
    assert "quarantine/delete only after confirm" in text
    assert "reactionary" in text.lower()
    assert "Identify AI hacking threats" in text
    assert "install-time consent" in text
    assert "shared security" in text
    assert posts[0]["url"] == DEFAULT_POST_URL


def test_latest_is_seed_when_runtime_empty(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    post = latest_daily_post()
    assert post.id == 1
    assert post.text == SEED_ABOUT_TEXT
    assert post.url == DEFAULT_POST_URL
    runtime = tmp_path / "AntiAIHacker" / "daily_posts.json"
    assert runtime.is_file()


def test_new_post_replaces_about_latest(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    first = latest_daily_post()
    assert first.id == 1
    second = append_daily_post(
        "Day-two announcement for testers.",
        url="https://github.com/bjcrippen/anti-ai-hacker/issues/1",
        posted_at="2026-12-10T12:00:00-08:00",
    )
    assert second.id == 2
    latest = latest_daily_post()
    assert latest.id == 2
    assert latest.text == "Day-two announcement for testers."
    assert latest.url.endswith("/issues/1")
    # History remains on disk but Status only consumes latest.
    assert len(load_daily_posts()) >= 2


def test_runtime_overlay_wins_same_id(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    root = tmp_path / "AntiAIHacker"
    root.mkdir(parents=True, exist_ok=True)
    (root / "daily_posts.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "posts": [
                    {
                        "id": 1,
                        "posted_at": "2026-12-10T09:00:00-08:00",
                        "text": "Runtime override of seed post.",
                        "url": "https://example.com/announcement",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    post = latest_daily_post()
    assert post.text == "Runtime override of seed post."
    assert post.url == "https://example.com/announcement"


def test_status_window_wires_daily_posts() -> None:
    source = Path("anti_ai_hacker/ui/status_window.py").read_text(encoding="utf-8")
    assert "from anti_ai_hacker.ui.daily_posts import latest_daily_post" in source
    assert "webbrowser.open" in source
    assert 'cursor="hand2"' in source
