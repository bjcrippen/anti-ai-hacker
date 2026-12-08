"""Tests for optional xAI Grok intelligence layer (no live network)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from anti_ai_hacker.intelligence import grok_client as grok_mod
from anti_ai_hacker.intelligence.grok_client import GrokClient, GrokError, grok_available
from anti_ai_hacker.intelligence.miss_analysis import analyze_miss_rows
from anti_ai_hacker.intelligence.research_analysis import analyze_threat_intel
from tools.community_intel_responder.classify import Intent, classify
from tools.community_intel_responder.grok_reply import ensure_disclosure, generate_grok_reply
from tools.community_intel_responder.respond import build_reply, build_template_reply


def test_grok_available_false_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    assert grok_available() is False


def test_grok_client_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    with pytest.raises(GrokError, match="XAI_API_KEY"):
        GrokClient()


def test_grok_client_chat_parses_openai_shape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XAI_API_KEY", "test-key-not-real")

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return json.dumps(
                {
                    "model": "grok-4.7",
                    "choices": [
                        {"message": {"role": "assistant", "content": "hello from grok"}}
                    ],
                }
            ).encode("utf-8")

    def fake_urlopen(req, timeout=60):  # noqa: ARG001
        assert "api.x.ai" in req.full_url
        assert req.get_header("Authorization") == "Bearer test-key-not-real"
        return _Resp()

    monkeypatch.setattr(grok_mod.urllib.request, "urlopen", fake_urlopen)
    client = GrokClient()
    reply = client.chat(system="sys", user="hi")
    assert reply.text == "hello from grok"
    assert reply.model == "grok-4.7"


def test_analyze_threat_intel_skips_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    out = analyze_threat_intel("some intel")
    assert out["skipped"] is True
    assert out["reason"] == "no_api_key"


def test_analyze_miss_rows_skips_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    out = analyze_miss_rows(
        [{"event_id": "abc", "research_eligible": True, "label": "miss"}]
    )
    assert out["skipped"] is True
    assert out["reason"] == "no_api_key"


def test_analyze_miss_rows_rejects_non_eligible(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XAI_API_KEY", "x")
    out = analyze_miss_rows(
        [{"event_id": "abc", "research_eligible": False, "label": "miss"}]
    )
    assert out["skipped"] is True
    assert out["reason"] == "no_research_eligible_rows"


def test_ensure_disclosure_prepends() -> None:
    body = ensure_disclosure("Thanks for asking about the tray app.")
    assert "automated ai" in body.lower()
    assert "<!-- cir:handled -->" in body
    assert "<!-- cir:bot -->" in body


def test_build_reply_falls_back_to_template_without_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    c = classify(title="Question: install?", body="How do I install the demo?")
    reply = build_reply(c, title="Question: install?", body="How do I install the demo?")
    assert reply
    assert "automated AI" in reply
    assert "Quick pointers" in reply


def test_generate_grok_reply_none_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    c = classify(title="Question?", body="How does Live Threat Monitor work?")
    assert generate_grok_reply(c, title="Question?", body="how?") is None


def test_owner_contact_never_uses_grok_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XAI_API_KEY", "would-call-if-used")

    def boom(*_a: Any, **_k: Any) -> str:
        raise AssertionError("owner-contact must stay on template path")

    monkeypatch.setattr(
        "tools.community_intel_responder.grok_reply.generate_grok_reply",
        boom,
    )
    c = classify(title="Help", body="Please contact the owner")
    assert c.intent == Intent.OWNER_CONTACT
    reply = build_reply(c, title="Help", body="Please contact the owner", use_grok=True)
    assert reply
    assert "owner-contact" in reply
    assert build_template_reply(c) == reply


def test_research_once_works_without_grok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from anti_ai_hacker.bots import paths as bot_paths
    from anti_ai_hacker.bots.research_bot import run_research_once

    monkeypatch.delenv("XAI_API_KEY", raising=False)
    monkeypatch.setattr(bot_paths, "app_data_dir", lambda: tmp_path / "app")
    record = run_research_once(
        proposals_dir=tmp_path / "proposals",
        log_path=bot_paths.research_log_path(),
        use_grok=True,
    )
    assert record["new_pattern_added"] is True
    assert record["grok_analysis"] is not None
    assert record["grok_analysis"]["skipped"] is True
