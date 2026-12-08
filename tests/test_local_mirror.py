"""Local mirror authority gate (local wins vs GitHub)."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker.ui.local_mirror import (
    authority_allows_remote_apply,
    authority_path,
    load_authority,
    record_local_asset,
)


def test_no_local_record_blocks_without_approval(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    decision = authority_allows_remote_apply(
        remote_tag="v0.2.0",
        remote_name="AntiAIHacker-Demo.exe",
        remote_digest="sha256:abc",
        user_approved=False,
    )
    assert decision.allowed is False
    assert decision.matches_local is False
    assert decision.requires_explicit_approval is True


def test_no_local_record_allows_with_explicit_approval(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    decision = authority_allows_remote_apply(
        remote_tag="v0.2.0",
        remote_name="AntiAIHacker-Demo.exe",
        remote_digest="sha256:abc",
        user_approved=True,
    )
    assert decision.allowed is True
    assert decision.matches_local is False


def test_matching_local_record_allows_without_override(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest="sha256:deadbeef",
        size=42,
    )
    decision = authority_allows_remote_apply(
        remote_tag="v0.2.0",
        remote_name="AntiAIHacker-Demo.exe",
        remote_digest="sha256:deadbeef",
        remote_size=42,
        user_approved=False,
    )
    assert decision.allowed is True
    assert decision.matches_local is True
    assert decision.requires_explicit_approval is False
    assert authority_path().is_file()
    assert "AntiAIHacker-Demo.exe" in load_authority()["assets"]


def test_digest_mismatch_requires_explicit_approval(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest="sha256:localhash",
        size=42,
    )
    blocked = authority_allows_remote_apply(
        remote_tag="v0.2.0",
        remote_name="AntiAIHacker-Demo.exe",
        remote_digest="sha256:remotehash",
        remote_size=42,
        user_approved=False,
    )
    assert blocked.allowed is False
    assert blocked.matches_local is False

    approved = authority_allows_remote_apply(
        remote_tag="v0.2.0",
        remote_name="AntiAIHacker-Demo.exe",
        remote_digest="sha256:remotehash",
        remote_size=42,
        user_approved=True,
    )
    assert approved.allowed is True
    assert approved.matches_local is False
