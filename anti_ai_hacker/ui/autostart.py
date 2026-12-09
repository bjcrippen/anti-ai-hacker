"""
Enable/disable start-on-login for Windows.

Default is OFF until the user opts in from the tray menu.

Uses HKCU Run key when available; falls back to a Startup-folder shortcut.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

APP_RUN_VALUE = "AntiAIHacker"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_SHORTCUT_TIMEOUT_SEC = 30


def executable_path() -> str:
    """Path to the frozen exe or current Python entry for development."""
    if getattr(sys, "frozen", False):
        return sys.executable
    # Dev: launch tray module via python -m
    return f'"{sys.executable}" -m anti_ai_hacker.win_app'


def is_windows() -> bool:
    return sys.platform == "win32"


def is_enabled() -> bool:
    if not is_windows():
        return False
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            value, _ = winreg.QueryValueEx(key, APP_RUN_VALUE)
            return bool(value)
    except OSError:
        return _startup_shortcut_path().is_file()


def enable() -> None:
    if not is_windows():
        raise RuntimeError("Auto-boot is only supported on Windows.")
    command = executable_path()
    try:
        import winreg  # type: ignore

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.SetValueEx(key, APP_RUN_VALUE, 0, winreg.REG_SZ, command)
    except OSError:
        _write_startup_shortcut(command)


def disable() -> None:
    if not is_windows():
        return
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.DeleteValue(key, APP_RUN_VALUE)
    except OSError:
        pass
    shortcut = _startup_shortcut_path()
    if shortcut.is_file():
        try:
            shortcut.unlink()
        except OSError:
            pass


def toggle() -> bool:
    """Flip auto-boot; return the new enabled state."""
    if is_enabled():
        disable()
        return False
    enable()
    return True


def _startup_dir() -> Path:
    appdata = os.environ.get("APPDATA")
    if not appdata:
        raise RuntimeError("APPDATA is not set.")
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def _startup_shortcut_path() -> Path:
    return _startup_dir() / "AntiAIHacker.lnk"


def _write_startup_shortcut(command: str) -> None:
    """Best-effort Startup folder shortcut via PowerShell (no pywin32 required)."""
    _ = command  # Target/args derived from frozen vs. dev below.
    startup = _startup_dir()
    startup.mkdir(parents=True, exist_ok=True)
    shortcut = _startup_shortcut_path()
    # Prefer frozen exe path for TargetPath when possible.
    if getattr(sys, "frozen", False):
        target = sys.executable
        args = ""
    else:
        target = sys.executable
        args = "-m anti_ai_hacker.win_app"
    ps = (
        f'$ws = New-Object -ComObject WScript.Shell; '
        f'$s = $ws.CreateShortcut("{shortcut}"); '
        f'$s.TargetPath = "{target}"; '
        f'$s.Arguments = "{args}"; '
        f'$s.WorkingDirectory = "{Path(target).parent}"; '
        f'$s.Save()'
    )
    # Never use os.system here: a hung PowerShell left the tray/UI thread
    # blocked so chrome Close looked dead around Start-on-Login.
    creationflags = 0
    if sys.platform == "win32":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=_SHORTCUT_TIMEOUT_SEC,
            check=False,
            creationflags=creationflags,
        )
    except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Failed to write Startup shortcut: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise RuntimeError(
            f"Failed to write Startup shortcut (exit {completed.returncode})"
            + (f": {detail}" if detail else "")
        )
