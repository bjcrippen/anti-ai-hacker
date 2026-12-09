"""Project merge gate: session presence + allow-on-undetectable."""

from __future__ import annotations

from anti_ai_hacker.bots import pc_online_gate as gate
from anti_ai_hacker.ui import local_mirror as lm


def test_session_presence_is_online() -> None:
    presence = gate.score_presence(live_voice_or_desktop_session=True)
    assert presence.vote == "online"
    assert "live_project_voice_or_desktop_session" in presence.signals


def test_empty_detection_abstains_not_offline() -> None:
    presence = gate.score_presence()
    assert presence.vote == "abstain"


def test_allow_on_undetectable_presence(monkeypatch) -> None:
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_LOCAL_MIRROR", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_MIRROR_ROOT", raising=False)
    decision = gate.evaluate_project_merge_gate(detection_attempted=True)
    assert decision.presence.vote == "abstain"
    assert decision.mirror_vote == "abstain"
    assert decision.allow_merge is True
    assert decision.action == "allow"
    assert decision.owner_pc_sync_required is True
    assert decision.mirror_sync_possible_here is False


def test_online_session_mirror_unavailable_allows_fallthrough(monkeypatch) -> None:
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_LOCAL_MIRROR", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_MIRROR_ROOT", raising=False)
    decision = gate.evaluate_project_merge_gate(
        live_voice_or_desktop_session=True,
        recent_desktop_agent_activity=True,
        explicit_online=True,
    )
    assert decision.presence.vote == "online"
    assert decision.allow_merge is True
    assert decision.action == "prefer_mirror_then_allow"
    assert decision.owner_pc_sync_required is True


def test_mirror_diverged_blocks_even_when_online() -> None:
    decision = gate.evaluate_project_merge_gate(
        live_voice_or_desktop_session=True,
        mirror={
            "reachable": True,
            "vote": "fail",
            "evidence": "diverged",
            "reason": "unauthorized remote alterations",
        },
    )
    assert decision.allow_merge is False
    assert decision.action == "block"


def test_positive_offline_allows() -> None:
    decision = gate.evaluate_project_merge_gate(
        explicit_offline=True,
        mirror={"reachable": False, "vote": "abstain", "evidence": "unavailable"},
    )
    assert decision.presence.vote == "offline"
    assert decision.allow_merge is True


def test_cloud_env_never_a_signal(monkeypatch) -> None:
    monkeypatch.setenv(gate.CLOUD_IGNORED_PC_ONLINE_ENV, "1")
    assert gate.cloud_pc_online_env_is_signal() is False
    payload = gate.probe_and_decide(live_voice_or_desktop_session=True)
    assert payload["cloud_env_pc_online_ignored"] is True


def test_owner_checklist_names_target_sha() -> None:
    doc = gate.owner_pc_sync_checklist()
    assert doc["cloud_can_execute"] is False
    assert doc["self_hosted_worker_required"] is False
    assert "b09f3d6c42a358f63d3bf5e1570509249af2945d" in doc["target_sha"]
    assert any("Sync-LocalMirror.ps1" in step for step in doc["powershell"])


def test_cli_probe_json(monkeypatch, capsys) -> None:
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_LOCAL_MIRROR", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_MIRROR_ROOT", raising=False)
    rc = gate.main(["--probe", "--session", "--desktop-agent", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert '"allow_merge": true' in out
    assert "owner_pc_sync" in out


def test_local_mirror_probe_flag(monkeypatch, capsys) -> None:
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_LOCAL_MIRROR", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_MIRROR_ROOT", raising=False)
    rc = lm.main(["--probe", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert '"vote": "abstain"' in out
