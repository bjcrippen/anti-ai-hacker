"""Local mirror authority gate (local wins vs GitHub)."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker.ui import local_mirror as lm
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


def test_remote_digest_without_local_digest_is_not_match(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest="",
        size=0,
    )
    decision = authority_allows_remote_apply(
        remote_tag="v0.2.0",
        remote_name="AntiAIHacker-Demo.exe",
        remote_digest="sha256:deadbeef",
        remote_size=99,
        user_approved=False,
    )
    assert decision.allowed is False
    assert decision.matches_local is False
    assert "local digest missing" in decision.reason


def test_public_paths_doc_mentions_appdata_and_dist(monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\Owner\AppData\Local")
    doc = lm.public_paths_doc()
    assert "local_mirror" in doc["mirror_root"]
    assert doc["dist_cache"] == r"C:\dist"
    assert "authority_allows_remote_apply" in doc["gate_api"]


def test_looks_secret_path_and_redact() -> None:
    assert lm.looks_secret_path("secrets/token.json")
    assert lm.looks_secret_path("foo.pem")
    assert lm.looks_secret_path("machine_lock.json")
    assert not lm.looks_secret_path("anti_ai_hacker/ui/app_updater.py")
    redacted = lm.redact_text("Authorization Bearer ghp_ABC123 and xai-DEADBEEF")
    assert "ghp_ABC123" not in redacted
    assert "[REDACTED]" in redacted


def test_snapshot_and_compare_match(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    monkeypatch.setenv("ANTI_AI_HACKER_LOCAL_MIRROR", str(tmp_path / "mirror"))

    repo = tmp_path / "repo"
    for rel in lm.REPO_KEY_PATHS:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"content-for-{rel}\n", encoding="utf-8")

    app = tmp_path / "lad" / "AntiAIHacker"
    app.mkdir(parents=True)
    (app / "rule_overrides.json").write_text("{}\n", encoding="utf-8")

    authority = lm.snapshot_local(repo_root=repo, include_dist=False)
    assert authority["key_files"]
    assert Path(authority["mirror_root"]).is_dir()
    assert (tmp_path / "mirror" / "authority.json").is_file()

    remote = {
        rel.replace("\\", "/"): lm.sha256_bytes(f"content-for-{rel}\n".encode())
        for rel in lm.REPO_KEY_PATHS
    }
    report = lm.compare_local_vs_github(
        fetch_remote=False,
        remote_digests=remote,
    )
    assert report.ok
    assert report.match_count == len(lm.REPO_KEY_PATHS)
    assert not report.unauthorized_remote_alterations


def test_compare_flags_unauthorized_remote(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_LOCAL_MIRROR", str(tmp_path / "mirror"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))

    repo = tmp_path / "repo"
    for rel in lm.REPO_KEY_PATHS:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"local-{rel}\n", encoding="utf-8")
    lm.snapshot_local(repo_root=repo, include_dist=False)

    remote = {
        rel.replace("\\", "/"): lm.sha256_bytes(f"REMOTE-TAMPER-{rel}\n".encode())
        for rel in lm.REPO_KEY_PATHS
    }
    report = lm.compare_local_vs_github(
        fetch_remote=False,
        remote_digests=remote,
    )
    assert not report.ok
    assert report.evidence == "diverged"
    assert report.unauthorized_remote_alterations
    assert "local wins" in report.message.lower()


def test_compare_empty_mirror_is_not_ok(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_LOCAL_MIRROR", str(tmp_path / "mirror"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    report = lm.compare_local_vs_github(fetch_remote=False, remote_digests={})
    assert not report.ok
    assert report.evidence == "uninitialized"
    assert report.match_count == 0


def test_compare_fetch_error_is_inconclusive_not_diverge(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_LOCAL_MIRROR", str(tmp_path / "mirror"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    repo = tmp_path / "repo"
    for rel in lm.REPO_KEY_PATHS:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"local-{rel}\n", encoding="utf-8")
    lm.snapshot_local(repo_root=repo, include_dist=False)

    def _boom(rel_path: str, *, ref: str = "main") -> str | None:
        raise TimeoutError("simulated")

    monkeypatch.setattr(lm, "fetch_github_file_sha256", _boom)
    report = lm.compare_local_vs_github(fetch_remote=True)
    assert not report.ok
    assert report.evidence == "inconclusive"
    assert report.fetch_errors
    assert not report.unauthorized_remote_alterations
    doc = lm.load_authority()
    assert not doc.get("pending_remote_approval")


def test_mirror_probe_cloud_absence_abstains(monkeypatch) -> None:
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_LOCAL_MIRROR", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_MIRROR_ROOT", raising=False)
    probe = lm.mirror_probe_evidence()
    assert probe["reachable"] is False
    assert probe["vote"] == "abstain"
    assert probe["evidence"] == "unavailable"


def test_snapshot_and_compare_sets_positive_ok(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    monkeypatch.setenv("ANTI_AI_HACKER_LOCAL_MIRROR", str(tmp_path / "mirror"))
    repo = tmp_path / "repo"
    for rel in lm.REPO_KEY_PATHS:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"content-for-{rel}\n", encoding="utf-8")
    lm.snapshot_local(repo_root=repo, include_dist=False)
    remote = {
        rel.replace("\\", "/"): lm.sha256_bytes(f"content-for-{rel}\n".encode())
        for rel in lm.REPO_KEY_PATHS
    }
    report = lm.compare_local_vs_github(fetch_remote=False, remote_digests=remote)
    assert report.ok
    assert report.evidence == "positive_ok"
    assert lm.load_authority()["last_compare"]["evidence"] == "positive_ok"
