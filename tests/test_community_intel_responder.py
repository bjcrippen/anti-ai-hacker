"""Tests for Community Intel Responder Actions host helpers."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.community_intel_responder import DISCLOSURE_LINE, DISPLAY_NAME, LABEL_RESEARCH_QUEUE
from tools.community_intel_responder.classify import Intent, classify, is_bot_actor
from tools.community_intel_responder.respond import (
    build_reply,
    desired_labels,
    owner_inbox_alert_body,
)


def test_display_name_and_disclosure():
    assert DISPLAY_NAME == "Community Intel Responder"
    assert "automated AI" in DISCLOSURE_LINE
    assert "not a human" in DISCLOSURE_LINE


def test_question_reply_discloses_ai():
    c = classify(title="Question: install?", body="How do I install the demo?")
    reply = build_reply(c)
    assert c.intent == Intent.QUESTION
    assert reply is not None
    assert "automated AI" in reply
    assert "<!-- cir:bot -->" in reply


def test_threat_report_flags_research_queue():
    c = classify(
        title="Threat report: ARTEX console",
        body="Observed artex-enrich UA and artx_ temp files.",
    )
    assert c.intent == Intent.THREAT_REPORT
    assert c.flag_daytime_research is True
    assert c.notify_owner is True
    labels = desired_labels(c)
    assert LABEL_RESEARCH_QUEUE in labels
    reply = build_reply(c)
    assert reply and "<!-- cir:research-queue -->" in reply
    assert "daytime research" in reply.lower()


def test_research_queue_label_path():
    c = classify(title="Sighting", body="details", labels=["research-queue"])
    assert c.flag_daytime_research is True


def test_owner_contact_path():
    c = classify(title="Help", body="Please contact the owner / talk to a human.")
    assert c.intent == Intent.OWNER_CONTACT
    assert c.notify_owner is True
    labels = desired_labels(c)
    assert "owner-contact" in labels
    reply = build_reply(c)
    assert reply and "owner-contact" in reply
    assert "<!-- cir:owner-contact -->" in reply


def test_owner_inbox_alert_has_no_ai_disclosure():
    body = owner_inbox_alert_body(
        user_message="Need a human",
        source_url="https://github.com/bjcrippen/anti-ai-hacker/issues/1",
        source_author="alice",
    )
    assert "Automated AI" not in body
    assert "@bjcrippen" in body
    assert "Need a human" in body


def test_ignores_pull_requests_and_bots():
    assert classify(title="x", body="y", is_pull_request=True).intent == Intent.IGNORE
    assert is_bot_actor("github-actions[bot]")
    assert classify(title="x", body="y", actor_login="dependabot[bot]").intent == Intent.IGNORE


def test_never_pretends_to_merge():
    # Template path only — Grok enrichment (when XAI_API_KEY is set) is
    # advisory wording and must not gate this deterministic safety assert.
    reply = build_reply(
        classify(title="Threat report IOC", body="IOC: malicious agent artex"),
        use_grok=False,
    )
    assert reply
    assert "does **not** merge" in reply


def test_skips_repeat_questions_on_handled_threads():
    c = classify(
        title="Question: install?",
        body="Also, where is the README?",
        labels=["cir-handled"],
    )
    assert c.intent == Intent.IGNORE


def test_followup_owner_contact_still_fires():
    c = classify(
        title="Question: install?",
        body="Please talk to a human now.",
        labels=["cir-handled"],
    )
    assert c.intent == Intent.OWNER_CONTACT
