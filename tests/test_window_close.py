"""Close-path helpers: chrome X must stay responsive."""

from __future__ import annotations

import time
from unittest.mock import MagicMock

from anti_ai_hacker.ui import window_close
from anti_ai_hacker.ui.status_store import StatusStore
from anti_ai_hacker.ui.status_window import StatusWindow
from anti_ai_hacker.ui.tray_app import TrayApplication


def test_safe_destroy_releases_grab_quits_and_destroys() -> None:
    root = MagicMock()
    grabber = MagicMock()
    root.grab_current.return_value = grabber

    window_close.safe_destroy(root, quit_mainloop=True)

    grabber.grab_release.assert_called()
    root.grab_release.assert_called()
    root.quit.assert_called_once()
    root.destroy.assert_called_once()


def test_safe_destroy_never_raises() -> None:
    root = MagicMock()
    root.grab_current.side_effect = RuntimeError("boom")
    root.quit.side_effect = RuntimeError("quit boom")
    root.destroy.side_effect = RuntimeError("destroy boom")
    window_close.safe_destroy(root)  # must not raise


def test_schedule_safe_destroy_uses_after() -> None:
    root = MagicMock()
    scheduled: list = []

    def capture(ms, fn):
        scheduled.append((ms, fn))

    root.after.side_effect = capture
    window_close.schedule_safe_destroy(root, quit_mainloop=True)
    assert scheduled
    assert scheduled[0][0] == 0
    scheduled[0][1]()
    root.destroy.assert_called_once()


def test_status_close_marshals_destroy_via_after() -> None:
    store = StatusStore()
    win = StatusWindow(store)
    root = MagicMock()
    scheduled: list = []

    def capture(ms, fn):
        scheduled.append((ms, fn))

    root.after.side_effect = capture
    win.root = root
    win.close()
    assert win._closing is True
    assert win.root is None
    assert scheduled
    scheduled[0][1]()
    root.destroy.assert_called_once()
    root.quit.assert_called_once()


def test_status_close_is_idempotent() -> None:
    win = StatusWindow(StatusStore())
    win.root = None
    win._closing = True
    win.close()  # no root — must not raise


def test_status_open_busy_schedules_lift_without_new_tk(monkeypatch) -> None:
    """Concurrent tray Open Status must not create a second Tk root."""
    import anti_ai_hacker.ui.status_window as sw

    win = StatusWindow(StatusStore())
    assert win._ui_lock.acquire(blocking=False)
    try:
        root = MagicMock()
        win.root = root
        scheduled: list = []
        root.after.side_effect = lambda _ms, fn: scheduled.append(fn)
        monkeypatch.setattr(
            sw.tk,
            "Tk",
            lambda: (_ for _ in ()).throw(AssertionError("must not create Tk")),
        )
        win.open()
        assert scheduled
        scheduled[0]()
        root.lift.assert_called()
        root.focus_force.assert_called()
    finally:
        win._ui_lock.release()


def test_status_open_lifts_existing_root(monkeypatch) -> None:
    import anti_ai_hacker.ui.status_window as sw

    win = StatusWindow(StatusStore())
    root = MagicMock()
    win.root = root
    monkeypatch.setattr(
        sw.tk,
        "Tk",
        lambda: (_ for _ in ()).throw(AssertionError("must not create Tk")),
    )
    win.open()
    root.lift.assert_called_once()
    root.focus_force.assert_called_once()


def test_status_close_during_open_busy_sets_closing_flag() -> None:
    """Illegal transition: Close while open() holds the serialize lock."""
    win = StatusWindow(StatusStore())
    assert win._ui_lock.acquire(blocking=False)
    try:
        root = MagicMock()
        scheduled: list = []
        root.after.side_effect = lambda _ms, fn: scheduled.append(fn)
        win.root = root
        win.close()
        assert win._closing is True
        assert win.root is None
        assert scheduled
        scheduled[0]()
        root.destroy.assert_called_once()
    finally:
        win._ui_lock.release()


def test_status_open_aborts_when_closing_flag_set(monkeypatch) -> None:
    """Close-first race: open must not mainloop after concurrent close."""
    import anti_ai_hacker.ui.status_window as sw

    win = StatusWindow(StatusStore())
    win._closing = True
    created: list = []

    class FakeTk:
        def __init__(self):
            created.append(self)
            raise AssertionError("must not create Tk when closing")

    monkeypatch.setattr(sw.tk, "Tk", FakeTk)
    win.open()
    assert created == []
    assert win.root is None


def test_parallel_status_open_storm_lifts_not_dual_tk(monkeypatch) -> None:
    """V6/V3 red-team: rapid dual open must not spawn a second Tk root."""
    import anti_ai_hacker.ui.status_window as sw
    import threading

    win = StatusWindow(StatusStore())
    root = MagicMock()
    win.root = root
    lifts: list[str] = []
    root.lift.side_effect = lambda: lifts.append("lift")
    root.focus_force.side_effect = lambda: lifts.append("focus")
    root.after.side_effect = lambda _ms, fn: fn()
    monkeypatch.setattr(
        sw.tk,
        "Tk",
        lambda: (_ for _ in ()).throw(AssertionError("no second Tk")),
    )

    def opener() -> None:
        win.open()

    threads = [threading.Thread(target=opener) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=2.0)
    assert lifts
    assert win.root is root


def test_status_tick_stops_when_closing() -> None:
    win = StatusWindow(StatusStore())
    root = MagicMock()
    win.root = root
    win._closing = True
    win._tick()
    root.after.assert_not_called()


def test_status_refresh_runs_off_ui_thread(monkeypatch) -> None:
    import anti_ai_hacker.ui.status_window as sw

    store = StatusStore()
    ran = {"n": 0}

    def refresh() -> None:
        ran["n"] += 1

    win = StatusWindow(store, on_refresh_request=refresh)
    root = MagicMock()
    root.after.side_effect = lambda _ms, fn: fn()
    win.root = root
    shown: list[tuple[str, str]] = []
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
    while ran["n"] == 0 and time.time() < deadline:
        time.sleep(0.01)
    assert ran["n"] == 1
    deadline = time.time() + 2.0
    while not shown and time.time() < deadline:
        time.sleep(0.01)
    assert shown
    assert shown[0][0] == "Refreshed"


def test_tray_toggle_autostart_offloads_to_worker(monkeypatch) -> None:
    app = TrayApplication.__new__(TrayApplication)
    app.expired = False
    started: list[str] = []

    class FakeThread:
        def __init__(self, target=None, name=None, daemon=None):
            started.append(name or "")

        def start(self) -> None:
            return None

    monkeypatch.setattr("anti_ai_hacker.ui.tray_app.threading.Thread", FakeThread)
    app._on_toggle_autostart()
    assert started == ["aah-toggle-autostart"]


def test_tray_toggle_live_offloads_to_worker(monkeypatch) -> None:
    app = TrayApplication.__new__(TrayApplication)
    app.expired = False
    started: list[str] = []

    class FakeThread:
        def __init__(self, target=None, name=None, daemon=None):
            started.append(name or "")

        def start(self) -> None:
            return None

    monkeypatch.setattr("anti_ai_hacker.ui.tray_app.threading.Thread", FakeThread)
    app._on_toggle_live()
    assert started == ["aah-toggle-live"]


def test_tray_exit_confirm_default_no_keeps_process(monkeypatch) -> None:
    """Close-under-tray-Enter: Exit prompt defaults to No → tray stays up."""
    from anti_ai_hacker.ui.status_store import StatusStore

    app = TrayApplication.__new__(TrayApplication)
    app._shutting_down = False
    app._exit_force = False
    app._exit_prompt_busy = False
    app._icon = MagicMock()
    app.store = StatusStore()
    app.status_window = MagicMock()
    performed: list[str] = []

    def fake_thread(target=None, name=None, daemon=None, args=()):
        class T:
            def start(self_inner) -> None:
                if target is not None:
                    target(*args)

        return T()

    monkeypatch.setattr("anti_ai_hacker.ui.tray_app.threading.Thread", fake_thread)
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.ask_yes_no",
        lambda *a, **k: False,  # Enter / default No
    )
    app._perform_exit = lambda icon=None: performed.append("exit")  # type: ignore[method-assign]

    app._on_exit(app._icon)
    assert performed == []
    assert app._exit_prompt_busy is False
    app._icon.stop.assert_not_called()
    events = [e.detail for e in app.store.snapshot().recent_events]
    assert any("Exit cancelled" in d for d in events)


def test_tray_exit_confirm_yes_performs_exit(monkeypatch) -> None:
    app = TrayApplication.__new__(TrayApplication)
    app._shutting_down = False
    app._exit_force = False
    app._exit_prompt_busy = False
    app._icon = MagicMock()
    app.store = StatusStore()
    performed: list[str] = []

    def fake_thread(target=None, name=None, daemon=None, args=()):
        class T:
            def start(self_inner) -> None:
                if target is not None:
                    target(*args)

        return T()

    monkeypatch.setattr("anti_ai_hacker.ui.tray_app.threading.Thread", fake_thread)
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.ask_yes_no",
        lambda *a, **k: True,
    )
    app._perform_exit = lambda icon=None: performed.append("exit")  # type: ignore[method-assign]

    app._on_exit(app._icon)
    assert performed == ["exit"]


def test_tray_exit_force_skips_confirm(monkeypatch) -> None:
    """Updater / newer-instance shutdown must not show the Exit prompt."""
    app = TrayApplication.__new__(TrayApplication)
    app._shutting_down = False
    app._exit_force = True
    app._exit_prompt_busy = False
    app._icon = MagicMock()
    performed: list[str] = []

    def boom(*_a, **_k):
        raise AssertionError("must not prompt on forced exit")

    monkeypatch.setattr("anti_ai_hacker.ui.tray_app.ask_yes_no", boom)
    monkeypatch.setattr(
        "anti_ai_hacker.ui.tray_app.threading.Thread",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no thread")),
    )
    app._perform_exit = lambda icon=None: performed.append("exit")  # type: ignore[method-assign]

    app._on_exit(app._icon)
    assert performed == ["exit"]


def test_tray_exit_prompt_busy_dedupes(monkeypatch) -> None:
    app = TrayApplication.__new__(TrayApplication)
    app._shutting_down = False
    app._exit_force = False
    app._exit_prompt_busy = True
    started: list[str] = []

    class FakeThread:
        def __init__(self, target=None, name=None, daemon=None, args=()):
            started.append(name or "")

        def start(self) -> None:
            return None

    monkeypatch.setattr("anti_ai_hacker.ui.tray_app.threading.Thread", FakeThread)
    app._on_exit(MagicMock())
    assert started == []


def test_ask_yes_no_defaults_to_no(monkeypatch) -> None:
    from anti_ai_hacker.ui import user_feedback

    seen: dict = {}

    def fake_askyesno(title, message, parent=None, default=None):
        seen["default"] = default
        return False

    class FakeMB:
        YES = "yes"
        NO = "no"
        askyesno = staticmethod(fake_askyesno)

    import types
    import sys

    tk_mod = types.ModuleType("tkinter")
    tk_mod.messagebox = FakeMB  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "tkinter", tk_mod)
    monkeypatch.setitem(sys.modules, "tkinter.messagebox", FakeMB)
    monkeypatch.setattr(
        user_feedback,
        "tk_dialog_root",
        lambda: (_ for _ in ()).throw(RuntimeError("no root")),
    )

    assert user_feedback.ask_yes_no("t", "m") is False
    assert seen["default"] == FakeMB.NO


def test_status_close_without_root_clears_closing_flag() -> None:
    win = StatusWindow(StatusStore())
    win.root = None
    win._closing = False
    win.close()
    assert win._closing is False


def test_autostart_shortcut_uses_subprocess_timeout(monkeypatch, tmp_path) -> None:
    import anti_ai_hacker.ui.autostart as autostart

    calls: list[dict] = []

    def fake_run(*args, **kwargs):
        calls.append({"args": args, "kwargs": kwargs})
        completed = MagicMock()
        completed.returncode = 0
        completed.stderr = ""
        completed.stdout = ""
        return completed

    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setattr(autostart.subprocess, "run", fake_run)
    monkeypatch.setattr(autostart.sys, "platform", "win32")
    monkeypatch.setattr(autostart.sys, "executable", str(tmp_path / "python"))
    # Ensure getattr(sys, "frozen", False) is False.
    if hasattr(autostart.sys, "frozen"):
        monkeypatch.delattr(autostart.sys, "frozen", raising=False)

    autostart._write_startup_shortcut("ignored")
    assert calls
    assert calls[0]["kwargs"]["timeout"] == 30
    cmd = calls[0]["args"][0]
    assert cmd[0] == "powershell"
    assert "-NonInteractive" in cmd
    assert "-NoProfile" in cmd


def test_update_progress_binds_wm_delete(monkeypatch) -> None:
    import sys
    import types

    from anti_ai_hacker.ui.update_progress import UpdateProgressPopup

    created: dict = {"win": None}

    class FakeTk:
        def __init__(self):
            created["win"] = self
            self._protocols: dict = {}

        def title(self, *_a, **_k):
            return None

        def geometry(self, *_a, **_k):
            return None

        def minsize(self, *_a, **_k):
            return None

        def resizable(self, *_a, **_k):
            return None

        def attributes(self, *_a, **_k):
            return None

        def deiconify(self):
            return None

        def lift(self):
            return None

        def focus_force(self):
            return None

        def update_idletasks(self):
            return None

        def update(self):
            return None

        def protocol(self, name, handler):
            self._protocols[name] = handler

        def destroy(self):
            return None

        def quit(self):
            return None

        def grab_current(self):
            return None

        def grab_release(self):
            return None

        def after(self, *_a, **_k):
            return None

        def configure(self, **_k):
            return None

    class FakeFrame:
        def __init__(self, *a, **k):
            pass

        def pack(self, **k):
            return None

    class FakeLabel:
        def __init__(self, *a, **k):
            pass

        def pack(self, **k):
            return None

        def configure(self, **k):
            return None

    class FakeProgressbar:
        def __init__(self, *a, **k):
            pass

        def pack(self, **k):
            return None

        def stop(self):
            return None

        def start(self, *_a):
            return None

        def configure(self, **k):
            return None

        def __setitem__(self, k, v):
            return None

    class FakeStyle:
        def __init__(self, *_a, **_k):
            pass

        def configure(self, *_a, **_k):
            return None

    tk_mod = types.ModuleType("tkinter")
    tk_mod.Tk = FakeTk
    tk_mod.Toplevel = FakeTk
    tk_mod.TclError = type("TclError", (Exception,), {})
    tk_mod.BOTH = "both"
    tk_mod.X = "x"
    tk_mod.W = "w"
    tk_mod.HORIZONTAL = "horizontal"
    ttk_mod = types.ModuleType("tkinter.ttk")
    ttk_mod.Frame = FakeFrame
    ttk_mod.Label = FakeLabel
    ttk_mod.Progressbar = FakeProgressbar
    ttk_mod.Style = FakeStyle
    tk_mod.ttk = ttk_mod
    monkeypatch.setitem(sys.modules, "tkinter", tk_mod)
    monkeypatch.setitem(sys.modules, "tkinter.ttk", ttk_mod)
    monkeypatch.setattr(
        "anti_ai_hacker.ui.update_progress.apply_window_theme",
        lambda *_a, **_k: None,
    )

    popup = UpdateProgressPopup()
    popup.open(title="Downloading", subtitle="test")
    assert created["win"] is not None
    assert "WM_DELETE_WINDOW" in created["win"]._protocols
