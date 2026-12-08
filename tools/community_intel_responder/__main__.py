"""CLI entry for Community Intel Responder GitHub Actions host.

Reads GitHub Actions event JSON, classifies, comments, labels, notifies owner inbox.
Hard rules: never merge PRs; never push commits; skip pull_request issues.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import (
    LABEL_HANDLED,
    LABEL_OWNER_CONTACT,
    LABEL_OWNER_INBOX,
    LABEL_RESEARCH_QUEUE,
    OWNER_INBOX_TITLE,
)
from .classify import Intent, classify, is_bot_actor
from .respond import (
    build_reply,
    desired_labels,
    owner_inbox_alert_body,
    owner_notification_text,
)


API_ROOT = "https://api.github.com"
OWNER_LOGIN = os.environ.get("CIR_OWNER_LOGIN", "bjcrippen")

LABEL_COLORS = {
    LABEL_OWNER_CONTACT: ("0E8A16", "Ask the project owner for a human reply (public)"),
    LABEL_OWNER_INBOX: ("5319E7", "Internal inbox issue for owner-contact bot alerts"),
    LABEL_RESEARCH_QUEUE: ("B60205", "Threat/intel submission for daytime research tagging"),
    LABEL_HANDLED: ("C5DEF5", "CIR Actions host already replied"),
}


def _token() -> str:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        raise SystemExit("GITHUB_TOKEN (or GH_TOKEN) is required")
    return token


def _api(method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    url = path if path.startswith("http") else f"{API_ROOT}{path}"
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {_token()}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "community-intel-responder-actions",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"GitHub API {method} {url} failed: {exc.code} {detail}") from exc


def _load_event() -> dict[str, Any]:
    path = os.environ.get("GITHUB_EVENT_PATH")
    if not path or not Path(path).is_file():
        raise SystemExit("GITHUB_EVENT_PATH missing")
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _repo_slug() -> tuple[str, str]:
    slug = os.environ.get("GITHUB_REPOSITORY", "")
    if "/" not in slug:
        raise SystemExit("GITHUB_REPOSITORY missing")
    owner, repo = slug.split("/", 1)
    return owner, repo


def _ensure_labels(owner: str, repo: str, names: list[str]) -> None:
    for name in names:
        color, desc = LABEL_COLORS.get(name, ("C5DEF5", f"CIR: {name}"))
        try:
            _api(
                "POST",
                f"/repos/{owner}/{repo}/labels",
                {"name": name, "color": color, "description": desc},
            )
        except SystemExit as exc:
            if "already_exists" in str(exc) or "422" in str(exc):
                continue
            print(f"label ensure skipped for {name}: {exc}", file=sys.stderr)


def _post_issue_comment(owner: str, repo: str, number: int, body: str) -> None:
    _api("POST", f"/repos/{owner}/{repo}/issues/{number}/comments", {"body": body})


def _set_labels(owner: str, repo: str, number: int, labels: list[str]) -> None:
    issue = _api("GET", f"/repos/{owner}/{repo}/issues/{number}")
    existing = [lbl["name"] for lbl in (issue or {}).get("labels", [])]
    merged = sorted(set(existing) | set(labels))
    _api("PUT", f"/repos/{owner}/{repo}/issues/{number}/labels", {"labels": merged})


def _assign_owner(owner: str, repo: str, number: int) -> None:
    try:
        _api(
            "POST",
            f"/repos/{owner}/{repo}/issues/{number}/assignees",
            {"assignees": [OWNER_LOGIN]},
        )
    except SystemExit as exc:
        print(f"owner assign skipped: {exc}", file=sys.stderr)


def _find_or_create_owner_inbox(owner: str, repo: str) -> int:
    """Return issue number for the internal owner-contact inbox."""
    _ensure_labels(owner, repo, [LABEL_OWNER_INBOX])
    listed = _api(
        "GET",
        f"/repos/{owner}/{repo}/issues?labels={LABEL_OWNER_INBOX}&state=open&per_page=10",
    )
    for item in listed or []:
        if item.get("title") == OWNER_INBOX_TITLE and not item.get("pull_request"):
            return int(item["number"])
    created = _api(
        "POST",
        f"/repos/{owner}/{repo}/issues",
        {
            "title": OWNER_INBOX_TITLE,
            "body": (
                "Internal inbox for Community Intel Responder owner-contact alerts.\n\n"
                "Comments here are **internal routing** (no public AI disclosure required).\n"
                "Do not use this issue for product merges."
            ),
            "labels": [LABEL_OWNER_INBOX],
        },
    )
    return int(created["number"])


def _notify_owner_inbox(
    owner: str,
    repo: str,
    *,
    user_message: str,
    source_url: str,
    source_author: str,
) -> None:
    inbox_number = _find_or_create_owner_inbox(owner, repo)
    body = owner_inbox_alert_body(
        user_message=user_message,
        source_url=source_url,
        source_author=source_author,
        mention_login=OWNER_LOGIN,
    )
    _post_issue_comment(owner, repo, inbox_number, body)
    _assign_owner(owner, repo, inbox_number)


def _maybe_webhook(payload: str) -> None:
    url = os.environ.get("CIR_OWNER_NOTIFY_WEBHOOK", "").strip()
    if not url:
        return
    req = urllib.request.Request(
        url,
        data=payload.encode("utf-8"),
        method="POST",
        headers={"Content-Type": "text/plain", "User-Agent": "community-intel-responder-actions"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
    except Exception as exc:  # noqa: BLE001 — notify is best-effort
        print(f"owner webhook failed: {exc}", file=sys.stderr)


def _write_job_summary(text: str) -> None:
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("## Community Intel Responder (Actions host)\n\n")
            fh.write("```\n")
            fh.write(text)
            fh.write("\n```\n")


def _extract_issue_context(event: dict[str, Any], event_name: str) -> dict[str, Any] | None:
    if event_name == "issues":
        issue = event.get("issue") or {}
        if issue.get("pull_request"):
            return None
        return {
            "number": issue.get("number"),
            "title": issue.get("title") or "",
            "body": issue.get("body") or "",
            "html_url": issue.get("html_url") or "",
            "labels": [l.get("name", "") for l in issue.get("labels", [])],
            "actor": (event.get("sender") or {}).get("login"),
            "association": None,
            "is_pull_request": False,
        }

    if event_name == "issue_comment":
        issue = event.get("issue") or {}
        comment = event.get("comment") or {}
        if issue.get("pull_request"):
            return None
        return {
            "number": issue.get("number"),
            "title": issue.get("title") or "",
            "body": comment.get("body") or "",
            "html_url": issue.get("html_url") or "",
            "labels": [l.get("name", "") for l in issue.get("labels", [])],
            "actor": (comment.get("user") or {}).get("login"),
            "association": comment.get("author_association"),
            "is_pull_request": False,
        }

    if event_name == "discussion":
        discussion = event.get("discussion") or {}
        return {
            "number": discussion.get("number"),
            "title": discussion.get("title") or "",
            "body": discussion.get("body") or "",
            "html_url": discussion.get("html_url") or "",
            "labels": [],
            "actor": (event.get("sender") or {}).get("login"),
            "association": None,
            "is_pull_request": False,
            "discussion": True,
        }

    if event_name == "discussion_comment":
        discussion = event.get("discussion") or {}
        comment = event.get("comment") or {}
        return {
            "number": discussion.get("number"),
            "title": discussion.get("title") or "",
            "body": comment.get("body") or "",
            "html_url": discussion.get("html_url") or "",
            "labels": [],
            "actor": (comment.get("user") or {}).get("login"),
            "association": comment.get("author_association"),
            "is_pull_request": False,
            "discussion": True,
        }

    return None


def _post_discussion_comment(owner: str, repo: str, discussion_number: int, body: str) -> None:
    _api(
        "POST",
        f"/repos/{owner}/{repo}/discussions/{discussion_number}/comments",
        {"body": body},
    )


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if argv and argv[0] == "self-check":
        from .classify import Intent as _Intent
        from .respond import build_reply as _br

        sample = classify(title="Question: how to install?", body="How do I run the tray app?")
        reply = _br(sample, use_grok=False)
        assert sample.intent == _Intent.QUESTION
        assert reply and "automated AI" in reply
        threat = classify(title="Threat report: ARTEX sighting", body="Saw artx_ payload")
        assert threat.flag_daytime_research
        assert "research-queue" in desired_labels(threat)
        assert classify(title="x", body="y", is_pull_request=True).intent == _Intent.IGNORE
        print("self-check ok")
        return 0

    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    if event_name in {"pull_request", "pull_request_review", "push"}:
        print(f"refusing event {event_name}: CIR never handles product merge events")
        return 0

    event = _load_event()
    ctx = _extract_issue_context(event, event_name)
    if not ctx or not ctx.get("number"):
        print("nothing to handle")
        return 0

    if is_bot_actor(ctx.get("actor"), ctx.get("association")):
        print("skip bot actor")
        return 0

    classification = classify(
        title=ctx["title"],
        body=ctx["body"],
        labels=ctx.get("labels") or [],
        is_pull_request=bool(ctx.get("is_pull_request")),
        actor_login=ctx.get("actor"),
        actor_association=ctx.get("association"),
    )
    print(f"intent={classification.intent.value} reasons={classification.reasons}")

    if classification.intent == Intent.IGNORE:
        return 0

    reply = build_reply(
        classification,
        issue_url=ctx.get("html_url") or "",
        title=ctx.get("title") or "",
        body=ctx.get("body") or "",
        use_grok=True,
    )
    if not reply:
        return 0

    owner, repo = _repo_slug()
    labels = desired_labels(classification)
    _ensure_labels(owner, repo, labels)

    if ctx.get("discussion"):
        _post_discussion_comment(owner, repo, int(ctx["number"]), reply)
    else:
        number = int(ctx["number"])
        _post_issue_comment(owner, repo, number, reply)
        _set_labels(owner, repo, number, labels)
        if classification.notify_owner:
            _assign_owner(owner, repo, number)
            _notify_owner_inbox(
                owner,
                repo,
                user_message=f"{ctx['title']}\n\n{ctx['body']}",
                source_url=ctx.get("html_url") or "",
                source_author=str(ctx.get("actor") or ""),
            )

    notify = owner_notification_text(
        classification,
        issue_title=ctx["title"],
        issue_url=ctx.get("html_url") or "",
        actor=str(ctx.get("actor") or ""),
    )
    _write_job_summary(notify)
    if classification.notify_owner:
        _maybe_webhook(notify)

    print("handled")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
