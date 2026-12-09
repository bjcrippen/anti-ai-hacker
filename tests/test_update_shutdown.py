"""Graceful pre-update shutdown helpers + confirm-before-update policy."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

from anti_ai_hacker.ui.status_store import StatusStore
from anti_ai_hacker.ui.update_shutdown import (
    KNOWN_EXE_NAMES,
    candidate_app_data_dirs,
    clear_shutdown_signal,
    is_shutdown_requested,
    prepare_for_update_install,
    request_graceful_shutdown,
    save_pre_update_state,
    snapshot_status_store,
    stop_running_instances,
)
from anti_ai_hacker.ui.app_updater import (
    CHECK_RESULT_TITLE_FAIL,
    CHECK_RESULT_TITLE_OK,
    USER_PC_ONLINE_ENV,
    AppUpdateScheduler,
    ReleaseAsset,
    UpdateCheckResult,
    build_flavor,
    check_user_pc_online_for_confirm,
    clear_declined_update,
    is_newer,
    load_update_state,
    parse_version,
    preferred_asset_name,
    prompt_update_check_result,
    record_update_declined,
    save_update_state,
    user_may_apply_remote,
)
from anti_ai_hacker import __version__
from anti_ai_hacker.ui.local_mirror import record_local_asset


def _force_user_pc_online(monkeypatch) -> None:
    """Existing confirm-path tests cover the online branch."""
    monkeypatch.setenv(USER_PC_ONLINE_ENV, "1")


def _force_user_pc_offline(monkeypatch) -> None:
    monkeypatch.setenv(USER_PC_ONLINE_ENV, "0")


def test_known_exe_names_cover_demo_and_personal() -> None:
    assert "antiaihacker-demo.exe" in KNOWN_EXE_NAMES
    assert "antiaihacker-personal.exe" in KNOWN_EXE_NAMES
    assert "antiaihacker.exe" in KNOWN_EXE_NAMES


def test_parse_version_and_is_newer() -> None:
    assert parse_version("v0.1.7-demo-windows") == (0, 1, 7)
    assert is_newer("v0.1.8", "0.1.7")
    assert not is_newer("v0.1.7", "0.1.7")


def test_preferred_asset_names() -> None:
    assert preferred_asset_name("demo") == "AntiAIHacker-Demo.exe"
    assert preferred_asset_name("personal") == "AntiAIHacker-Personal.exe"


def test_build_flavor_env(monkeypatch) -> None:
    monkeypatch.delenv("ANTI_AI_HACKER_PERSONAL", raising=False)
    monkeypatch.setenv("ANTI_AI_HACKER_DEMO", "1")
    assert build_flavor() == "demo"
    monkeypatch.setenv("ANTI_AI_HACKER_PERSONAL", "1")
    assert build_flavor() == "personal"


def test_request_and_clear_shutdown_signal(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    written = request_graceful_shutdown(reason="unit-test")
    assert written
    assert all(p.is_file() for p in written)
    # Own request ignored for in-process watch.
    assert is_shutdown_requested(ignore_own_request=True) is False
    # Raw presence still counts when not ignoring own.
    assert is_shutdown_requested(ignore_own_request=False) is True
    clear_shutdown_signal()
    assert is_shutdown_requested(ignore_own_request=False) is False


def test_save_pre_update_state_persists_status(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    store = StatusStore()
    store.add_event("info", "hello")
    path = save_pre_update_state(snapshot_status_store(store))
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["status"]["recent_events"]
    assert raw["status"]["recent_events"][0]["detail"] == "hello"
    assert "version" in raw


def test_prepare_for_update_install_runs_hook(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    called: list[str] = []

    def hook() -> None:
        called.append("ok")

    store = StatusStore()
    store.add_event("info", "pre")
    result = prepare_for_update_install(
        status_store=store,
        shutdown_hook=hook,
        graceful_wait_sec=0.1,
        reason="unit-test",
    )
    assert called == ["ok"]
    assert result["ok"] is True
    assert Path(result["pre_update_state"]).is_file()
    assert candidate_app_data_dirs()


def test_stop_running_instances_no_procs(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(
        "anti_ai_hacker.ui.update_shutdown.list_running_antiaihacker_pids",
        lambda exclude_pid=None: [],
    )
    result = stop_running_instances(graceful_wait_sec=0.05)
    assert result["detected_pids"] == []
    assert result["ok"] is True


def test_load_update_state_never_honors_silent_install(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    from anti_ai_hacker.ui.app_updater import update_state_path

    path = update_state_path()
    path.write_text(
        json.dumps(
            {
                "check_enabled": True,
                "silent_install": True,
                "last_check_epoch": 0,
                "interval_sec": 86400,
                "declined_tag": "v9.9.9",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    state = load_update_state()
    assert state["silent_install"] is False
    assert state["declined_tag"] == "v9.9.9"


def test_record_and_clear_declined_update(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    record_update_declined("v0.2.0-demo-windows")
    assert load_update_state()["declined_tag"] == "v0.2.0-demo-windows"
    clear_declined_update()
    assert load_update_state()["declined_tag"] == ""


def test_scheduled_check_skips_declined_tag_without_install(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    record_update_declined("v0.2.0")
    asset = ReleaseAsset(
        tag="v0.2.0",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/AntiAIHacker-Demo.exe",
        size=100,
        digest=None,
    )
    newer = UpdateCheckResult(
        ok=True, message="Update available", newer=True, asset=asset
    )
    prompts: list[tuple] = []

    def on_update_available(result, staged):
        prompts.append((result, staged))

    sched = AppUpdateScheduler(
        on_message=lambda *_: None,
        on_update_available=on_update_available,
        flavor="demo",
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.check_for_update",
        lambda flavor=None: newer,
    )
    stage = MagicMock(side_effect=AssertionError("must not stage declined tag"))
    monkeypatch.setattr("anti_ai_hacker.ui.app_updater.stage_update", stage)

    out = sched.check_now(force_prompt=False)
    assert out.newer is True
    assert prompts == []
    stage.assert_not_called()


def test_manual_check_prompts_even_after_decline(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    record_update_declined("v0.2.0")
    asset = ReleaseAsset(
        tag="v0.2.0",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/AntiAIHacker-Demo.exe",
        size=100,
        digest=None,
    )
    newer = UpdateCheckResult(
        ok=True, message="Update available", newer=True, asset=asset
    )
    prompts: list[object] = []
    check_results: list[UpdateCheckResult] = []
    staged_path = tmp_path / "AntiAIHacker" / "updates" / "AntiAIHacker-Demo.exe"

    def on_update_available(result, staged):
        prompts.append(staged)

    sched = AppUpdateScheduler(
        on_message=lambda *_: None,
        on_update_available=on_update_available,
        on_check_result=check_results.append,
        flavor="demo",
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.check_for_update",
        lambda flavor=None: newer,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.stage_update",
        lambda _asset, **_kwargs: staged_path,
    )

    out = sched.check_now(force_prompt=True)
    assert out.newer is True
    assert prompts == [staged_path]
    # Update-available path uses install prompts, not the check-result dialog.
    assert check_results == []


def test_force_prompt_up_to_date_invokes_visible_check_result(
    tmp_path: Path, monkeypatch
) -> None:
    """Manual Check for updates must call the UI callback when already up to date."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    asset = ReleaseAsset(
        tag="v0.1.12-demo-windows",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/AntiAIHacker-Demo.exe",
        size=100,
        digest=None,
    )
    up_to_date = UpdateCheckResult(
        ok=True,
        newer=False,
        asset=asset,
        message=f"Up to date (local v{__version__}, remote {asset.tag}).",
    )
    check_results: list[UpdateCheckResult] = []

    sched = AppUpdateScheduler(
        on_message=lambda *_: None,
        on_update_available=lambda *_: None,
        on_check_result=check_results.append,
        flavor="demo",
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.check_for_update",
        lambda flavor=None: up_to_date,
    )

    out = sched.check_now(force_prompt=True)
    assert out.newer is False
    assert out.ok is True
    assert len(check_results) == 1
    assert check_results[0] is up_to_date
    assert check_results[0].message.startswith("Up to date (local v")


def test_scheduled_up_to_date_skips_visible_check_result(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    up_to_date = UpdateCheckResult(
        ok=True,
        newer=False,
        message=f"Up to date (local v{__version__}, remote v0.1.0).",
    )
    check_results: list[UpdateCheckResult] = []
    sched = AppUpdateScheduler(
        on_message=lambda *_: None,
        on_check_result=check_results.append,
        flavor="demo",
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.check_for_update",
        lambda flavor=None: up_to_date,
    )
    out = sched.check_now(force_prompt=False)
    assert out.newer is False
    assert check_results == []


def test_force_prompt_failure_and_soft_miss_invoke_check_result(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    cases = [
        UpdateCheckResult(
            ok=False,
            message="GitHub release check failed (403). "
            "Private repos need ANTI_AI_HACKER_GH_TOKEN.",
        ),
        UpdateCheckResult(
            ok=True,
            newer=False,
            message=(
                "No AntiAIHacker-Demo.exe asset on GitHub releases "
                "for bjcrippen/anti-ai-hacker."
            ),
        ),
    ]
    for result in cases:
        check_results: list[UpdateCheckResult] = []
        sched = AppUpdateScheduler(
            on_message=lambda *_: None,
            on_check_result=check_results.append,
            flavor="demo",
        )
        monkeypatch.setattr(
            "anti_ai_hacker.ui.app_updater.check_for_update",
            lambda flavor=None, r=result: r,
        )
        out = sched.check_now(force_prompt=True)
        assert out is result
        assert check_results == [result]


def test_force_prompt_download_failure_invokes_check_result(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    asset = ReleaseAsset(
        tag="v9.9.9",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/AntiAIHacker-Demo.exe",
        size=100,
        digest=None,
    )
    newer = UpdateCheckResult(
        ok=True, message="Update available", newer=True, asset=asset
    )
    check_results: list[UpdateCheckResult] = []
    sched = AppUpdateScheduler(
        on_message=lambda *_: None,
        on_update_available=lambda *_: None,
        on_check_result=check_results.append,
        flavor="demo",
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.check_for_update",
        lambda flavor=None: newer,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.stage_update",
        lambda _asset, **_kwargs: (_ for _ in ()).throw(
            ValueError("size mismatch")
        ),
    )
    out = sched.check_now(force_prompt=True)
    assert out.newer is True
    assert len(check_results) == 1
    assert check_results[0].ok is False
    assert check_results[0].message == "Download/verify failed: size mismatch"


def test_prompt_update_check_result_uses_visible_messagebox(monkeypatch) -> None:
    """UI callback showsinfo/showerror with the exact check result strings."""
    import sys
    import types

    shown: list[tuple[str, str, str]] = []

    class _FakeRoot:
        def destroy(self) -> None:
            return None

    mb_mod = types.ModuleType("tkinter.messagebox")

    def fake_showinfo(title, message, parent=None):
        shown.append(("info", title, message))

    def fake_showerror(title, message, parent=None):
        shown.append(("error", title, message))

    mb_mod.showinfo = fake_showinfo  # type: ignore[attr-defined]
    mb_mod.showerror = fake_showerror  # type: ignore[attr-defined]
    tk_mod = types.ModuleType("tkinter")
    tk_mod.TclError = type("TclError", (Exception,), {})  # type: ignore[attr-defined]
    tk_mod.messagebox = mb_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "tkinter", tk_mod)
    monkeypatch.setitem(sys.modules, "tkinter.messagebox", mb_mod)
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater._tk_dialog_root",
        lambda: _FakeRoot(),
    )

    ok = UpdateCheckResult(
        ok=True,
        newer=False,
        message=f"Up to date (local v{__version__}, remote v0.1.12-demo-windows).",
    )
    prompt_update_check_result(ok)
    fail = UpdateCheckResult(ok=False, message="Update check failed: boom")
    prompt_update_check_result(fail)

    assert shown == [
        (
            "info",
            CHECK_RESULT_TITLE_OK,
            f"Up to date (local v{__version__}, remote v0.1.12-demo-windows).",
        ),
        ("error", CHECK_RESULT_TITLE_FAIL, "Update check failed: boom"),
    ]


def test_scheduler_default_check_result_callback_is_visible_prompt() -> None:
    """Default UI callback for force_prompt outcomes is the visible messagebox helper."""
    sched = AppUpdateScheduler(on_message=lambda *_: None, flavor="demo")
    assert sched.on_check_result is prompt_update_check_result


def test_tray_wires_check_result_to_visible_prompt() -> None:
    """Tray binds on_check_result to a method that calls prompt_update_check_result."""
    tray_path = Path(__file__).resolve().parents[1] / "anti_ai_hacker" / "ui" / "tray_app.py"
    source = tray_path.read_text(encoding="utf-8")
    assert "on_check_result=self._updater_check_result" in source
    assert "def _updater_check_result(self, result: UpdateCheckResult) -> None:" in source
    assert "prompt_update_check_result(result)" in source


def test_user_may_apply_remote_blocks_mismatch_without_yes(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    _force_user_pc_online(monkeypatch)
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest="sha256:local",
        size=10,
    )
    asset = ReleaseAsset(
        tag="v0.2.0",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/x",
        size=10,
        digest="sha256:remote",
    )
    result = UpdateCheckResult(
        ok=True, message="newer", newer=True, asset=asset
    )
    staged = tmp_path / "staged.exe"
    staged.write_bytes(b"MZ")
    rebuild_calls: list[bool] = []

    def _rebuild(*_a, **_k):
        rebuild_calls.append(True)
        return True

    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_install_restart",
        lambda *a, **k: False,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_rebuild_now",
        _rebuild,
    )
    apply, decision = user_may_apply_remote(result, staged)
    assert apply is False
    assert decision is not None
    assert decision.matches_local is False
    assert rebuild_calls == []


def test_user_may_apply_remote_match_path_on_yes(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    _force_user_pc_online(monkeypatch)
    digest = "sha256:" + ("ab" * 32)
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest=digest,
        size=2,
    )
    asset = ReleaseAsset(
        tag="v0.2.0",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/x",
        size=2,
        digest=digest,
    )
    result = UpdateCheckResult(
        ok=True, message="newer", newer=True, asset=asset
    )
    staged = tmp_path / "AntiAIHacker-Demo.exe"
    staged.write_bytes(b"MZ")
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_install_restart",
        lambda *a, **k: True,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_rebuild_now",
        lambda *a, **k: True,
    )
    apply, decision = user_may_apply_remote(result, staged)
    assert apply is True
    assert decision is not None
    assert decision.matches_local is True
    assert decision.allowed is True


def test_user_may_apply_remote_blocks_without_rebuild_yes(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    _force_user_pc_online(monkeypatch)
    digest = "sha256:" + ("cd" * 32)
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest=digest,
        size=2,
    )
    asset = ReleaseAsset(
        tag="v0.2.0",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/x",
        size=2,
        digest=digest,
    )
    result = UpdateCheckResult(
        ok=True, message="newer", newer=True, asset=asset
    )
    staged = tmp_path / "AntiAIHacker-Demo.exe"
    staged.write_bytes(b"MZ")
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_install_restart",
        lambda *a, **k: True,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_rebuild_now",
        lambda *a, **k: False,
    )
    apply, decision = user_may_apply_remote(result, staged)
    assert apply is False
    assert decision is not None
    assert decision.matches_local is True
    assert decision.allowed is True


def test_user_may_apply_remote_mismatch_needs_both_yes(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    _force_user_pc_online(monkeypatch)
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest="sha256:local",
        size=10,
    )
    asset = ReleaseAsset(
        tag="v0.2.0",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/x",
        size=10,
        digest="sha256:remote",
    )
    result = UpdateCheckResult(
        ok=True, message="newer", newer=True, asset=asset
    )
    staged = tmp_path / "AntiAIHacker-Demo.exe"
    staged.write_bytes(b"MZ")
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_install_restart",
        lambda *a, **k: True,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_rebuild_now",
        lambda *a, **k: True,
    )
    apply, decision = user_may_apply_remote(result, staged)
    assert apply is True
    assert decision is not None
    assert decision.matches_local is False
    assert decision.allowed is True


def test_check_user_pc_online_for_confirm_rechecks_env(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    _force_user_pc_offline(monkeypatch)
    first = check_user_pc_online_for_confirm()
    assert first.online is False
    assert "offline" in first.reason
    state = load_update_state()
    assert state["last_user_pc_online"] is False

    _force_user_pc_online(monkeypatch)
    second = check_user_pc_online_for_confirm()
    assert second.online is True
    assert "online" in second.reason
    state = load_update_state()
    assert state["last_user_pc_online"] is True
    assert state["last_user_pc_online_check_epoch"] >= first.checked_at


def test_offline_match_allows_without_interactive_prompts(
    tmp_path: Path, monkeypatch
) -> None:
    """Offline → allow when local mirror matches; do not wait on dialogs."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    _force_user_pc_offline(monkeypatch)
    digest = "sha256:" + ("ef" * 32)
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest=digest,
        size=2,
    )
    asset = ReleaseAsset(
        tag="v0.2.0",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/x",
        size=2,
        digest=digest,
    )
    result = UpdateCheckResult(
        ok=True, message="newer", newer=True, asset=asset
    )
    staged = tmp_path / "AntiAIHacker-Demo.exe"
    staged.write_bytes(b"MZ")
    prompt_calls: list[str] = []

    def _install(*_a, **_k):
        prompt_calls.append("install")
        return True

    def _rebuild(*_a, **_k):
        prompt_calls.append("rebuild")
        return True

    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_install_restart",
        _install,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_rebuild_now",
        _rebuild,
    )
    apply, decision = user_may_apply_remote(result, staged)
    assert apply is True
    assert decision is not None
    assert decision.matches_local is True
    assert decision.allowed is True
    assert prompt_calls == []


def test_offline_mismatch_blocked_until_online_confirm(
    tmp_path: Path, monkeypatch
) -> None:
    """Offline mismatch cannot get explicit approval — wait for online confirm."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    _force_user_pc_offline(monkeypatch)
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest="sha256:local",
        size=10,
    )
    asset = ReleaseAsset(
        tag="v0.2.0",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/x",
        size=10,
        digest="sha256:remote",
    )
    result = UpdateCheckResult(
        ok=True, message="newer", newer=True, asset=asset
    )
    staged = tmp_path / "AntiAIHacker-Demo.exe"
    staged.write_bytes(b"MZ")
    prompt_calls: list[str] = []

    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_install_restart",
        lambda *a, **k: prompt_calls.append("install") or True,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_rebuild_now",
        lambda *a, **k: prompt_calls.append("rebuild") or True,
    )
    apply, decision = user_may_apply_remote(result, staged)
    assert apply is False
    assert decision is not None
    assert decision.matches_local is False
    assert prompt_calls == []


def test_online_after_offline_requires_user_confirmation(
    tmp_path: Path, monkeypatch
) -> None:
    """Next update run re-checks: online → verify with user before proceed."""
    import hashlib

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    payload = b"MZ"
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    record_local_asset(
        name="AntiAIHacker-Demo.exe",
        tag="v0.2.0",
        digest=digest,
        size=len(payload),
    )
    asset = ReleaseAsset(
        tag="v0.2.0",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/x",
        size=len(payload),
        digest=digest,
    )
    result = UpdateCheckResult(
        ok=True, message="newer", newer=True, asset=asset
    )
    staged = tmp_path / "AntiAIHacker-Demo.exe"
    staged.write_bytes(payload)

    # First run: offline → allow without prompts.
    _force_user_pc_offline(monkeypatch)
    apply_offline, _ = user_may_apply_remote(result, staged)
    assert apply_offline is True
    assert load_update_state()["last_user_pc_online"] is False

    prompt_calls: list[str] = []

    def _install(*_a, **_k):
        prompt_calls.append("install")
        return False  # user declines when asked

    def _rebuild(*_a, **_k):
        prompt_calls.append("rebuild")
        return True

    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_install_restart",
        _install,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.prompt_rebuild_now",
        _rebuild,
    )

    # Second run: PC back online → must verify with user (decline → no apply).
    _force_user_pc_online(monkeypatch)
    apply_online, decision = user_may_apply_remote(result, staged)
    assert apply_online is False
    assert decision is not None
    assert decision.matches_local is True
    assert prompt_calls == ["install"]
    assert load_update_state()["last_user_pc_online"] is True
