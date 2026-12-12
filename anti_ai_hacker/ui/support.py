"""In-app Get Help → public GitHub issue create URLs (demo + personal)."""

from __future__ import annotations

import platform
import sys
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlencode

from anti_ai_hacker.ui.build_version import display_version

REPO_OWNER = "bjcrippen"
REPO_NAME = "anti-ai-hacker"
ISSUES_URL = f"https://github.com/{REPO_OWNER}/{REPO_NAME}/issues"
NEW_ISSUE_URL = f"{ISSUES_URL}/new"

PUBLIC_POST_NOTICE = (
    "Bug reports, questions, and feature ideas are posted publicly on "
    f"github.com/{REPO_OWNER}/{REPO_NAME}. Anyone on the internet can read them."
)

AFTER_OPEN_NOTE = (
    "Your web browser opened a public post page. Finish writing there, then submit. "
    "That browser tab is your public post — this app cannot see the exact new link "
    "after you submit. Open the list of public posts to find yours."
)


@dataclass(frozen=True)
class SupportChoice:
    key: str
    button_label: str
    template: str
    title: str
    body_intro: str


SUPPORT_CHOICES: tuple[SupportChoice, ...] = (
    SupportChoice(
        key="bug",
        button_label="Bug Report / Issue",
        template="bug_report.md",
        title="Bug: ",
        body_intro=(
            "## What happened?\n\n"
            "<!-- Describe what went wrong. -->\n\n"
            "## What did you expect?\n\n"
            "<!-- What should have happened instead? -->\n\n"
            "## Steps to reproduce\n\n"
            "1. \n"
            "2. \n"
            "3. \n"
        ),
    ),
    SupportChoice(
        key="question",
        button_label="Question",
        template="question.md",
        title="Question: ",
        body_intro=(
            "## Question\n\n"
            "<!-- What would you like to know? -->\n\n"
            "## Context\n\n"
            "<!-- Optional: what you already tried. -->\n"
        ),
    ),
    SupportChoice(
        key="feature",
        button_label="Feature Request",
        template="feature_request.md",
        title="Feature: ",
        body_intro=(
            "## Idea\n\n"
            "<!-- What would you like the app to do? -->\n\n"
            "## Why it helps\n\n"
            "<!-- Optional: how this would help you. -->\n"
        ),
    ),
)


def windows_version() -> str:
    """Best-effort Windows (or host) version string for issue prefills."""
    if sys.platform == "win32":
        try:
            ver = platform.win32_ver()
            parts = [p for p in ver if p]
            if parts:
                return " / ".join(parts)
        except Exception:  # noqa: BLE001
            pass
    return f"{platform.system()} {platform.release()} ({platform.version()})"


def install_path_lines() -> str:
    """Install / EXE + AppData lines for Get Help issue prefills."""
    from anti_ai_hacker.bots.paths import app_data_dir

    data = app_data_dir()
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable).resolve()
        return (
            f"- Install / EXE path: {exe}\n"
            f"- Install folder: {exe.parent}\n"
            f"- App data (consent / logs): {data}\n"
        )
    return (
        f"- Install / EXE path: (dev run — not a frozen Setup install)\n"
        f"- App data (consent / logs): {data}\n"
    )


def environment_block(*, demo_mode: bool = False) -> str:
    version = display_version(demo_mode=demo_mode)
    return (
        "## Environment\n\n"
        f"- App version: {version}\n"
        f"- Windows version: {windows_version()}\n"
        f"{install_path_lines()}"
    )


def issue_body(choice: SupportChoice, *, demo_mode: bool = False) -> str:
    return f"{choice.body_intro}\n{environment_block(demo_mode=demo_mode)}"


def issue_create_url(choice: SupportChoice, *, demo_mode: bool = False) -> str:
    query = urlencode(
        {
            "template": choice.template,
            "title": choice.title,
            "body": issue_body(choice, demo_mode=demo_mode),
        }
    )
    return f"{NEW_ISSUE_URL}?{query}"


def choice_by_key(key: str) -> SupportChoice:
    for choice in SUPPORT_CHOICES:
        if choice.key == key:
            return choice
    raise KeyError(key)


def open_in_browser(url: str, opener: Callable[[str], bool] | None = None) -> bool:
    """Open URL in the default browser. Returns True if the opener reported success."""
    open_fn = opener or webbrowser.open
    try:
        return bool(open_fn(url))
    except Exception:  # noqa: BLE001
        return False


def open_issues_list(*, opener: Callable[[str], bool] | None = None) -> bool:
    return open_in_browser(ISSUES_URL, opener=opener)


def open_support_issue(
    key: str,
    *,
    demo_mode: bool = False,
    opener: Callable[[str], bool] | None = None,
) -> tuple[bool, str]:
    """Open the GitHub create-issue page for a support choice.

    Returns ``(opened_ok, create_url)``. The create URL is the form page, not a
    submitted issue URL — GitHub only issues a permanent link after the user
    submits in the browser.
    """
    choice = choice_by_key(key)
    url = issue_create_url(choice, demo_mode=demo_mode)
    return open_in_browser(url, opener=opener), url
