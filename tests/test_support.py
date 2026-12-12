"""In-app Get Help URL builders and public-post helpers."""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

from anti_ai_hacker import __version__
from anti_ai_hacker.ui import support


def test_issues_url_is_public_repo() -> None:
    assert support.ISSUES_URL == "https://github.com/bjcrippen/anti-ai-hacker/issues"
    assert "publicly" in support.PUBLIC_POST_NOTICE.lower()
    assert "bjcrippen/anti-ai-hacker" in support.PUBLIC_POST_NOTICE


def test_bug_create_url_includes_template_version_and_windows(monkeypatch) -> None:
    monkeypatch.delenv("ANTI_AI_HACKER_PERSONAL", raising=False)
    monkeypatch.setenv("ANTI_AI_HACKER_DEMO", "1")
    monkeypatch.setattr(support, "windows_version", lambda: "10 / 10.0.19045")

    choice = support.choice_by_key("bug")
    url = support.issue_create_url(choice, demo_mode=True)
    parsed = urlparse(url)
    assert parsed.scheme == "https"
    assert parsed.netloc == "github.com"
    assert parsed.path == "/bjcrippen/anti-ai-hacker/issues/new"
    qs = parse_qs(parsed.query)
    assert qs["template"] == ["bug_report.md"]
    assert qs["title"] == ["Bug: "]
    body = qs["body"][0]
    assert f"App version: v{__version__}-demo-windows" in body
    assert "Windows version: 10 / 10.0.19045" in body
    assert "App data (consent / logs):" in body
    assert "Install / EXE path:" in body
    assert "What happened?" in body


def test_personal_env_uses_plain_version_in_body(monkeypatch) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_PERSONAL", "1")
    monkeypatch.setattr(support, "windows_version", lambda: "11 / 10.0.22631")
    choice = support.choice_by_key("feature")
    body = support.issue_body(choice, demo_mode=True)
    assert f"App version: v{__version__}" in body
    assert "demo-windows" not in body


def test_question_and_feature_templates() -> None:
    assert support.choice_by_key("question").template == "question.md"
    assert support.choice_by_key("feature").template == "feature_request.md"
    assert len(support.SUPPORT_CHOICES) == 3


def test_open_support_issue_uses_opener(monkeypatch) -> None:
    monkeypatch.setattr(support, "windows_version", lambda: "test-os")
    seen: list[str] = []

    def fake_open(url: str) -> bool:
        seen.append(url)
        return True

    ok, url = support.open_support_issue(
        "question", demo_mode=False, opener=fake_open
    )
    assert ok is True
    assert seen == [url]
    assert "template=question.md" in url
    assert "title=Question" in url


def test_open_issues_list(monkeypatch) -> None:
    seen: list[str] = []
    assert support.open_issues_list(opener=lambda u: seen.append(u) or True)
    assert seen == [support.ISSUES_URL]


def test_after_open_note_explains_browser_tab() -> None:
    note = support.AFTER_OPEN_NOTE.lower()
    assert "browser" in note
    assert "public" in note
