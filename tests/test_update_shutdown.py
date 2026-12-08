"""Graceful pre-update shutdown helpers (shared demo/personal)."""

from __future__ import annotations

import json
from pathlib import Path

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
    build_flavor,
    is_newer,
    parse_version,
    preferred_asset_name,
)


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
