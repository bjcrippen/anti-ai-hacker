"""
Steam client + installed-game discovery for the trusted-app whitelist.

Default Steam process names are always included. On Windows we also scan
common Steam library roots (libraryfolders.vdf + steamapps/common) and
collect .exe basenames so installed games bypass the classifier without
manual entry.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

# Always-on Steam client / overlay helpers (exe basenames).
DEFAULT_STEAM_APPS: tuple[str, ...] = (
    "steam.exe",
    "steamwebhelper.exe",
    "steamservice.exe",
    "steamerrorreporter.exe",
    "gameoverlayui.exe",
    "gameoverlayui64.exe",
    "streaming_client.exe",
    "steamvr_desktop_launcher.exe",
)


def _program_files_candidates() -> list[Path]:
    roots: list[Path] = []
    for key in ("ProgramFiles(x86)", "ProgramFiles", "PROGRAMFILES(X86)", "PROGRAMFILES"):
        val = os.environ.get(key)
        if val:
            roots.append(Path(val))
    # Fallbacks when env is sparse (tests / non-Windows).
    for p in (
        Path(r"C:\Program Files (x86)"),
        Path(r"C:\Program Files"),
    ):
        if p not in roots:
            roots.append(p)
    return roots


def steam_install_roots() -> list[Path]:
    roots: list[Path] = []
    for pf in _program_files_candidates():
        candidate = pf / "Steam"
        if candidate.is_dir():
            roots.append(candidate)
    # User-relocated Steam via registry is out of scope offline; also check
    # STEAM_PATH / SteamPath env if present.
    for key in ("STEAM_PATH", "SteamPath", "SteamAppPath"):
        val = os.environ.get(key)
        if val:
            p = Path(val)
            if p.is_dir() and p not in roots:
                roots.append(p)
    return roots


def _parse_library_folders(vdf_path: Path) -> list[Path]:
    """Best-effort parse of libraryfolders.vdf for path\"...\" entries."""
    try:
        text = vdf_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    paths: list[Path] = []
    for match in re.finditer(r'"path"\s*"([^"]+)"', text, flags=re.IGNORECASE):
        raw = match.group(1).replace("\\\\", "\\")
        p = Path(raw)
        if p.is_dir():
            paths.append(p)
    return paths


def steam_library_roots() -> list[Path]:
    libs: list[Path] = []
    for install in steam_install_roots():
        if install not in libs:
            libs.append(install)
        vdf = install / "steamapps" / "libraryfolders.vdf"
        for lib in _parse_library_folders(vdf):
            if lib not in libs:
                libs.append(lib)
    return libs


def discover_steam_game_exes(max_exes: int = 400) -> list[str]:
    """
    Collect .exe basenames under steamapps/common for each library.

    Caps the scan to avoid huge libraries blocking tray startup.
    """
    found: set[str] = set()
    for lib in steam_library_roots():
        common = lib / "steamapps" / "common"
        if not common.is_dir():
            continue
        try:
            for game_dir in common.iterdir():
                if not game_dir.is_dir():
                    continue
                try:
                    for exe in game_dir.rglob("*.exe"):
                        found.add(exe.name.lower())
                        if len(found) >= max_exes:
                            return sorted(found)
                except OSError:
                    continue
        except OSError:
            continue
    return sorted(found)


def steam_whitelist_entries() -> list[str]:
    """Steam client defaults + discovered installed game exes."""
    entries = {a.lower() for a in DEFAULT_STEAM_APPS}
    try:
        entries.update(discover_steam_game_exes())
    except Exception:  # noqa: BLE001 — discovery must never break tray
        pass
    return sorted(entries)
