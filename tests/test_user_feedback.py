"""Visible click-outcome feedback helpers and wiring."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from anti_ai_hacker.ui.containment import (
    Action,
    ContainmentCandidate,
    PermissionRequired,
)
from anti_ai_hacker.ui.containment_prompt import (
    OfferDecision,
    run_containment_offer,
)
from anti_ai_hacker.ui import user_feedback
from anti_ai_hacker.ui.status_store import StatusStore
from anti_ai_hacker.ui.status_window import StatusWindow
from anti_ai_hacker.ui.tray_app import TrayApplication


def test_show_outcome_info_and_error(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str, str]] = []

    class FakeMessageBox:
        @staticmethod
        def showinfo(title, message, parent=None):
            calls.append(("info", title, message))

        @staticmethod
        def showerror(title, message, parent=None):
            calls.append(("error", title, message))

        @staticmethod
        def showwarning(title, message, parent=None):
            calls.append(("warning", title, message))

    monkeypatch.setattr(
        user_feedback,
        "tk_dialog_root",
        lambda: MagicMock(destroy=MagicMock()),
    )
    import tkinter

    monkeypatch.setattr(tkinter, "messagebox", FakeMessageBox, raising=False)
    monkeypatch.setitem(
        __import__("sys").modules,
        "tkinter.messagebox",
        FakeMessageBox,
    )

    user_feedback.show_info("T-info", "ok body")
    user_feedback.show_error("T-err", "fail body")
    user_feedback.show_warning("T-warn", "warn body")

    assert ("info", "T-info", "ok body") in calls
    assert ("error", "T-err", "fail body") in calls
    assert ("warning", "T-warn", "warn body") in calls


def test_show_outcome_still_shows_when_root_creation_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Visible outcome must not be swallowed if transient Tk root fails."""
    calls: list[tuple[str, str, str]] = []

    class FakeMessageBox:
        @staticmethod
        def showinfo(title, message, parent=None):
            calls.append(("info", title, message))

        @staticmethod
        def showerror(title, message, parent=None):
            calls.append(("error", title, message))

    def boom():
        raise RuntimeError("no display")

    monkeypatch.setattr(user_feedback, "tk_dialog_root", boom)
    import tkinter

    monkeypatch.setattr(tkinter, "messagebox", FakeMessageBox, raising=False)
    monkeypatch.setitem(
        __import__("sys").modules,
        "tkinter.messagebox",
        FakeMessageBox,
    )

    user_feedback.show_info("Still visible", "ok despite root failure")
    user_feedback.show_error("Still visible", "err despite root failure")

    assert calls == [
        ("info", "Still visible", "ok despite root failure"),
        ("error", "Still visible", "err despite root failure"),
    ]


def test_run_containment_offer_shows_success_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_QUARANTINE", str(tmp_path / "q"))
    target = tmp_path / "payload.bin"
    target.write_bytes(b"evil")
    candidate = ContainmentCandidate(
        candidate_id="c1",
        threat_id="t1",
        path=str(target),
        description="test",
        finding_category="file",
        finding_detail=f"AI-malware file IOC appeared: {target}",
    )
    shown: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "anti_ai_hacker.ui.containment_prompt.show_info",
        lambda title, message, **_k: shown.append((title, message)),
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.containment_prompt.show_error",
        lambda title, message, **_k: shown.append((title, message)),
    )

    def prompt(_cand: ContainmentCandidate) -> OfferDecision:
        return OfferDecision(choice="quarantine", quarantine_confirmed=True)

    result = run_containment_offer(candidate, prompt=prompt, show_result=True)
    assert result.ok
    assert result.action is Action.QUARANTINE
    assert shown
    assert "Quarantined" in shown[0][1]
    assert not target.exists()


def test_run_containment_offer_shows_cancel_on_permission_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_QUARANTINE", str(tmp_path / "q"))
    target = tmp_path / "payload.bin"
    target.write_bytes(b"evil")
    candidate = ContainmentCandidate(
        candidate_id="c1",
        threat_id="t1",
        path=str(target),
        description="test",
        finding_category="file",
        finding_detail=f"AI-malware file IOC appeared: {target}",
    )
    shown: list[str] = []
    monkeypatch.setattr(
        "anti_ai_hacker.ui.containment_prompt.show_info",
        lambda title, message, **_k: shown.append(message),
    )

    def prompt(_cand: ContainmentCandidate) -> OfferDecision:
        return OfferDecision(choice="quarantine", quarantine_confirmed=False)

    with pytest.raises(PermissionRequired):
        run_containment_offer(candidate, prompt=prompt, show_result=True)
    assert shown
    assert "Cancelled" in shown[0]
    assert target.is_file()


def test_status_refresh_shows_outcome(monkeypatch: pytest.MonkeyPatch) -> None:
    import time

    store = StatusStore()
    ran = {"n": 0}

    def refresh() -> None:
        ran["n"] += 1

    win = StatusWindow(store, on_refresh_request=refresh)
    root = MagicMock()
    root.after.side_effect = lambda _ms, fn: fn()
    win.root = root
    shown: list[tuple[str, str]] = []

    import anti_ai_hacker.ui.status_window as sw

    monkeypatch.setattr(
        sw.messagebox,
        "showinfo",
        lambda title, message, parent=None: shown.append((title, message)),
    )
    monkeypatch.setattr(
        sw.messagebox,
        "showerror",
        lambda title, message, parent=None: shown.append((title, message)),
    )
    monkeypatch.setattr(win, "_render", lambda: None)

    win._refresh_clicked()
    deadline = time.time() + 2.0
    while (ran["n"] == 0 or not shown) and time.time() < deadline:
        time.sleep(0.01)
    assert ran["n"] == 1
    assert shown
    assert shown[0][0] == "Refreshed"


def test_tray_safe_eval_shows_success(monkeypatch: pytest.MonkeyPatch) -> None:
    app = TrayApplication.__new__(TrayApplication)
    app.store = StatusStore()
    app.monitor = MagicMock()
    app.monitor.run_once = MagicMock()
    app.live_monitor = MagicMock()
    app.live_monitor.run_once = MagicMock(return_value=[])
    shown: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.is_live_monitor_enabled",
        lambda: True,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.show_info",
        lambda title, message, **_k: shown.append((title, message)),
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.show_error",
        lambda title, message, **_k: shown.append((title, message)),
    )
    app._safe_eval()
    app.monitor.run_once.assert_called_once()
    app.live_monitor.run_once.assert_called_once()
    assert shown
    assert "Eval complete" in shown[0][0]
    assert "Live Threat Monitor" in shown[0][1]


def test_tray_toggle_live_shows_outcome(monkeypatch: pytest.MonkeyPatch) -> None:
    app = TrayApplication.__new__(TrayApplication)
    app.expired = False
    app.store = StatusStore()
    app.live_monitor = MagicMock()
    shown: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.toggle_live_monitor",
        lambda: False,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.show_info",
        lambda title, message, **_k: shown.append((title, message)),
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.show_error",
        lambda title, message, **_k: shown.append((title, message)),
    )
    # Worker path (menu handler only offloads to a thread).
    app._toggle_live_worker()
    app.live_monitor.set_enabled.assert_called_once_with(False)
    assert shown
    assert "disabled" in shown[0][1].lower()


def test_tray_toggle_autostart_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    app = TrayApplication.__new__(TrayApplication)
    app.expired = False
    app.store = StatusStore()
    shown: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.autostart.is_windows",
        lambda: False,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.show_info",
        lambda title, message, **_k: shown.append((title, message)),
    )
    app._toggle_autostart_worker()
    assert shown
    assert "Windows" in shown[0][1]
