"""
Background LIVE host-signal monitor (surface hits; no silent remediation).

Distinct from EvalMonitor's synthetic lab loop. Watches pragmatic signals
relevant to AI-driven tooling: suspicious process names / agent CLIs,
mtime changes under a few sensitive directories, named file IOC markers,
and local LLM / API network indicators. Markers load from offline
``data/live_signatures`` packs plus a built-in baseline. Installed-payload
hits are block-first gated (Allow/Deny access prompt showing what is trying
to get in) and may enqueue a quarantine/delete offer (with threat-intel
cross-ref); actions never run without explicit user confirmation.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from anti_ai_hacker.ui.access_prompt import AccessGate, default_access_gate
from anti_ai_hacker.ui.containment_candidates import (
    ContainmentOfferQueue,
    default_containment_queue,
)
from anti_ai_hacker.ui.live_settings import is_live_monitor_enabled
from anti_ai_hacker.ui.live_signatures import (
    LiveSignatureSet,
    clear_live_signature_cache,
    default_live_signatures,
    process_marker_matches,
)
from anti_ai_hacker.ui.status_store import StatusStore

# Back-compat aliases for tests / importers (resolved from offline packs).
def _sigs() -> LiveSignatureSet:
    return default_live_signatures()


def _process_markers() -> tuple[str, ...]:
    return _sigs().all_process_markers


SUSPICIOUS_PROCESS_MARKERS: tuple[str, ...] = ()  # populated at import via refresh
SELF_PROCESS_MARKERS: tuple[str, ...] = (
    "antiaihacker",
    "anti_ai_hacker",
    "anti-ai-hacker",
)
SUSPICIOUS_LISTEN_PORTS: frozenset[int] = frozenset()
LLM_API_HOST_MARKERS: tuple[str, ...] = ()


def refresh_marker_aliases() -> LiveSignatureSet:
    """Reload packs and refresh module-level alias tuples."""
    clear_live_signature_cache()
    sigs = default_live_signatures()
    global SUSPICIOUS_PROCESS_MARKERS, SUSPICIOUS_LISTEN_PORTS, LLM_API_HOST_MARKERS
    SUSPICIOUS_PROCESS_MARKERS = sigs.all_process_markers
    SUSPICIOUS_LISTEN_PORTS = frozenset(
        sigs.ports_ai
        | sigs.ports_noisy_require_process
        | sigs.ports_malicious_require_process
    )
    LLM_API_HOST_MARKERS = tuple(
        dict.fromkeys((*sigs.hosts_malicious_agent, *sigs.hosts_inventory))
    )
    return sigs


refresh_marker_aliases()


@dataclass(frozen=True)
class LiveFinding:
    category: str  # process | file | network
    detail: str
    source: str = ""


# Windowed (console=False) builds would otherwise flash a console for every
# tasklist/netstat call.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

ProcessLister = Callable[[], list[str]]
FileSnapshotter = Callable[[], dict[str, float]]
NetworkScanner = Callable[[], list[LiveFinding]]


def default_sensitive_dirs() -> list[Path]:
    home = Path.home()
    dirs = [
        home / ".ssh",
        home / ".aws",
        home / ".azure",
        home / ".config" / "gcloud",
    ]
    if sys.platform.startswith("win"):
        local = os.environ.get("LOCALAPPDATA")
        roaming = os.environ.get("APPDATA")
        if local:
            dirs.append(Path(local) / "Microsoft" / "Credentials")
        if roaming:
            dirs.append(Path(roaming) / "Microsoft" / "Credentials")
            dirs.append(Path(roaming) / "gnupg")
            dirs.append(
                Path(roaming)
                / "Microsoft"
                / "Windows"
                / "Start Menu"
                / "Programs"
                / "Startup"
            )
        program_data = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        dirs.append(Path(program_data) / "info")
    else:
        dirs.append(home / ".gnupg")
        dirs.append(home / ".config" / "autostart")
    return dirs


def _ioc_candidate_dirs() -> list[Path]:
    home = Path.home()
    candidates_dirs: list[Path] = []
    if sys.platform.startswith("win"):
        temp = os.environ.get("TEMP") or os.environ.get("TMP")
        if temp:
            candidates_dirs.append(Path(temp))
        win_temp = Path(r"C:\Windows\Temp")
        if win_temp not in candidates_dirs:
            candidates_dirs.append(win_temp)
        public = Path(os.environ.get("PUBLIC", r"C:\Users\Public"))
        candidates_dirs.append(public)
        roaming = os.environ.get("APPDATA")
        if roaming:
            candidates_dirs.append(
                Path(roaming)
                / "Microsoft"
                / "Windows"
                / "Start Menu"
                / "Programs"
                / "Startup"
            )
        program_data = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        candidates_dirs.append(Path(program_data) / "info")
        candidates_dirs.append(Path(program_data))
    else:
        candidates_dirs.extend([Path("/tmp"), home / ".config" / "autostart", home])
    return candidates_dirs


def _matches_file_prefix(name: str, sigs: LiveSignatureSet) -> bool:
    lowered = name.lower()
    prefix_hit = any(lowered.startswith(prefix) for prefix in sigs.file_prefix_markers)
    if not prefix_hit:
        prefix_hit = any(rx.search(lowered) for rx in sigs.file_prefix_regexes())
    if not prefix_hit:
        return False
    exts = sigs.file_prefix_markers_extensions
    if not exts:
        return True
    return any(lowered.endswith(ext) for ext in exts)


def _matches_file_name_regex(name: str, sigs: LiveSignatureSet) -> bool:
    return any(rx.search(name) for rx in sigs.file_name_regexes())


def default_ioc_file_paths(
    signatures: LiveSignatureSet | None = None,
) -> list[Path]:
    """Concrete file paths to poll for named AI-malware IOCs (not whole TEMP trees)."""
    sigs = signatures or _sigs()
    names = list(sigs.file_name_markers) + list(sigs.file_name_markers_medium)
    paths: list[Path] = []
    home = Path.home()
    candidates_dirs = _ioc_candidate_dirs()
    needs_shallow = bool(
        sigs.file_prefix_markers
        or sigs.file_prefix_regex_markers
        or sigs.file_name_regex_markers
    )
    for directory in candidates_dirs:
        for name in names:
            paths.append(directory / name)
        # Shallow prefix/regex scan for ARTEX-style artx_/zzN*/iNNNN_*.ps1 names.
        if needs_shallow:
            try:
                if directory.is_dir():
                    for child in list(directory.iterdir())[:120]:
                        if not child.is_file():
                            continue
                        child_name = child.name
                        if _matches_file_prefix(child_name, sigs) or _matches_file_name_regex(
                            child_name, sigs
                        ):
                            paths.append(child)
            except OSError:
                pass
    # Path-substr watches: malware IOC + shadow MCP/agent inventory configs.
    for substr in (
        *sigs.file_path_substr_markers,
        *sigs.file_path_substr_markers_inventory,
    ):
        rel = substr.replace("/", os.sep).lstrip(os.sep)
        paths.append(home / rel)
        if not rel.startswith(".cursor"):
            paths.append(home / ".cursor" / rel)
        if sys.platform.startswith("win"):
            roaming = os.environ.get("APPDATA")
            if roaming:
                paths.append(Path(roaming) / rel)
    return paths


def snapshot_ioc_files(
    paths: Iterable[Path] | None = None,
    *,
    signatures: LiveSignatureSet | None = None,
) -> dict[str, float]:
    out: dict[str, float] = {}
    for path in paths if paths is not None else default_ioc_file_paths(signatures):
        try:
            if path.is_file():
                out[str(path)] = path.stat().st_mtime
        except OSError:
            continue
    return out


def list_process_commands() -> list[str]:
    """Best-effort process listing (stdlib). Returns lowercased command lines."""
    if sys.platform.startswith("win"):
        return _list_processes_windows()
    return _list_processes_posix()


def _append_windows_cmdlines(lines: list[str]) -> bool:
    """Prefer Get-CimInstance; fall back to deprecated WMIC. True if any added."""
    added = False
    # Modern Windows: CIM (WMIC is removed on some Win11 images).
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_Process | "
                "Select-Object -ExpandProperty CommandLine",
            ],
            capture_output=True,
            text=True,
            timeout=12,
            check=False,
            creationflags=_NO_WINDOW,
        )
        if completed.returncode == 0:
            for raw in completed.stdout.splitlines():
                value = raw.strip().lower()
                if value:
                    lines.append(value)
                    added = True
            if added:
                return True
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        completed = subprocess.run(
            [
                "wmic",
                "process",
                "get",
                "CommandLine",
                "/format:list",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            creationflags=_NO_WINDOW,
        )
        for raw in completed.stdout.splitlines():
            if raw.lower().startswith("commandline="):
                value = raw.split("=", 1)[1].strip().lower()
                if value:
                    lines.append(value)
                    added = True
    except (OSError, subprocess.SubprocessError):
        pass
    return added


def _list_processes_windows() -> list[str]:
    try:
        completed = subprocess.run(
            ["tasklist", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
            creationflags=_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    lines: list[str] = []
    for raw in completed.stdout.splitlines():
        # CSV: "Image Name","PID","Session Name","Session#","Mem Usage"
        parts = [p.strip().strip('"') for p in raw.split(",")]
        if parts:
            lines.append(parts[0].lower())
    _append_windows_cmdlines(lines)
    return lines


def _list_processes_posix() -> list[str]:
    proc = Path("/proc")
    if not proc.is_dir():
        return []
    lines: list[str] = []
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        cmdline_path = entry / "cmdline"
        try:
            raw = cmdline_path.read_bytes()
        except OSError:
            continue
        text = raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
        if not text:
            try:
                text = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                continue
        if text:
            lines.append(text.lower())
    return lines


def scan_suspicious_processes(
    commands: Iterable[str] | None = None,
    *,
    signatures: LiveSignatureSet | None = None,
) -> list[LiveFinding]:
    sigs = signatures or _sigs()
    cmds = list(commands if commands is not None else list_process_commands())
    findings: list[LiveFinding] = []
    seen: set[str] = set()
    for cmd in cmds:
        lowered = cmd.lower()
        if any(self_m in lowered for self_m in SELF_PROCESS_MARKERS):
            continue
        for marker in sigs.all_process_markers:
            if process_marker_matches(marker, lowered):
                key = f"process:{marker}"
                if key in seen:
                    break
                seen.add(key)
                severity = sigs.process_severity(marker)
                short = cmd if len(cmd) <= 120 else cmd[:117] + "..."
                findings.append(
                    LiveFinding(
                        category="process",
                        detail=(
                            f"{severity} process match '{marker}': {short}"
                        ),
                        source=marker,
                    )
                )
                break
        findings.extend(_scan_script_host_llm_combo(lowered, sigs, seen))
        findings.extend(_scan_user_agent_markers(lowered, sigs, seen))
        findings.extend(_scan_cmdline_canaries(lowered, sigs, seen))
        findings.extend(_scan_intent_id_combo(lowered, sigs, seen))
        findings.extend(_scan_settings_tamper_combo(lowered, sigs, seen))
        findings.extend(_scan_nemesiis_machinekey_combo(lowered, seen))
        findings.extend(_scan_openclaw_node_exec_combo(lowered, seen))
        findings.extend(_scan_winmm_zoom_temp_combo(lowered, seen))
    return findings


def _scan_script_host_llm_combo(
    lowered: str,
    sigs: LiveSignatureSet,
    seen: set[str],
) -> list[LiveFinding]:
    if not any(host in lowered for host in sigs.script_host_markers):
        return []
    for host in sigs.script_host_llm_hosts:
        if host in lowered:
            key = f"combo:script_host_llm:{host}"
            if key in seen:
                return []
            seen.add(key)
            return [
                LiveFinding(
                    category="process",
                    detail=(
                        "script-host process references LLM API host "
                        f"{host} (runtime AI-malware heuristic)"
                    ),
                    source=f"script_host+{host}",
                )
            ]
    return []


def _scan_user_agent_markers(
    lowered: str,
    sigs: LiveSignatureSet,
    seen: set[str],
) -> list[LiveFinding]:
    findings: list[LiveFinding] = []
    for ua in sigs.user_agent_markers:
        if ua in lowered:
            key = f"ua:{ua}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                LiveFinding(
                    category="process",
                    detail=f"malicious_agent user-agent/marker '{ua}' in cmdline",
                    source=ua,
                )
            )
    return findings


def _scan_cmdline_canaries(
    lowered: str,
    sigs: LiveSignatureSet,
    seen: set[str],
) -> list[LiveFinding]:
    findings: list[LiveFinding] = []
    for canary in sigs.cmdline_canary_markers:
        if canary in lowered:
            key = f"canary:{canary}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                LiveFinding(
                    category="process",
                    detail=(
                        f"malicious_agent ARTEX/AOF canary '{canary}' in cmdline"
                    ),
                    source=canary,
                )
            )
    return findings


def _scan_intent_id_combo(
    lowered: str,
    sigs: LiveSignatureSet,
    seen: set[str],
) -> list[LiveFinding]:
    """Anchor∩intent-id shape (Wiz/Huntress) — avoids bare ``iNNNN`` false positives."""
    anchors = sigs.intent_id_anchors
    if not anchors:
        return []
    hit_anchor = next((a for a in anchors if a in lowered), None)
    if not hit_anchor:
        return []
    match = sigs.intent_id_re().search(lowered)
    if not match:
        return []
    intent = match.group(0).lower()
    key = f"combo:intent_id:{hit_anchor}:{intent}"
    if key in seen:
        return []
    seen.add(key)
    return [
        LiveFinding(
            category="process",
            detail=(
                f"malicious_agent intent-id combo '{hit_anchor}'+'{intent}' "
                "in cmdline (ARTEX/AOF heuristic)"
            ),
            source=f"intent:{hit_anchor}+{intent}",
        )
    ]


# ThreatDefence AI settings-tampering Sigma (#117): path write by non-editor.
# Paths already inventory via CREDENZO/AGUARA; value is writer≠assistant combo.
SETTINGS_TAMPER_PATH_MARKERS: tuple[str, ...] = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".vscode/settings.json",
    ".vscode/tasks.json",
)

# Image basenames allowed to own those writes (Sigma Image endswith allow-list).
SETTINGS_TAMPER_ALLOWED_WRITERS: tuple[str, ...] = (
    "claude",
    "claude.exe",
    "code",
    "code.exe",
    "code - insiders",
    "code - insiders.exe",
    "cursor",
    "cursor.exe",
    "windsurf",
    "windsurf.exe",
)


def _cmdline_image_basename(lowered: str) -> str:
    """Best-effort executable basename from a lowered cmdline string."""
    text = lowered.strip().strip("\"'")
    if not text:
        return ""
    # Drop Windows drive / posix path prefixes; keep first token.
    first = text.split(None, 1)[0].strip("\"'")
    first = first.replace("\\", "/")
    return Path(first).name.lower()


def _is_allowed_settings_writer(lowered: str) -> bool:
    image = _cmdline_image_basename(lowered)
    if not image:
        return False
    allowed = {w.lower() for w in SETTINGS_TAMPER_ALLOWED_WRITERS}
    if image in allowed:
        return True
    # Tolerate "Code - Insiders.exe" spacing variants already lowercased.
    compact = image.replace(" ", "")
    return compact in {w.replace(" ", "") for w in allowed}


def _settings_path_hit(lowered: str) -> str | None:
    normalized = lowered.replace("\\", "/")
    for marker in SETTINGS_TAMPER_PATH_MARKERS:
        if marker in normalized:
            return marker
    return None


def _cmdline_has_aof_cosignal(lowered: str, sigs: LiveSignatureSet) -> bool:
    if any(
        process_marker_matches(marker, lowered)
        for marker in sigs.process_malicious_agent
    ):
        return True
    if any(ua in lowered for ua in sigs.user_agent_markers):
        return True
    if any(canary in lowered for canary in sigs.cmdline_canary_markers):
        return True
    return False


def _scan_settings_tamper_combo(
    lowered: str,
    sigs: LiveSignatureSet,
    seen: set[str],
) -> list[LiveFinding]:
    """Non-editor process referencing AI assistant settings/MCP paths.

    Status/elevated by default (high FP from installers/dotfile managers).
    Elevates to malicious_agent only when the same cmdline also carries an
    AOF/UA/canary co-signal — keeps Access/Deny gate slip-class only.
    """
    if any(self_m in lowered for self_m in SELF_PROCESS_MARKERS):
        return []
    path_hit = _settings_path_hit(lowered)
    if not path_hit:
        return []
    if _is_allowed_settings_writer(lowered):
        return []
    key = f"combo:settings_tamper:{path_hit}"
    if key in seen:
        return []
    seen.add(key)
    aof = _cmdline_has_aof_cosignal(lowered, sigs)
    if aof:
        detail = (
            "malicious_agent settings-tamper combo: non-editor process "
            f"references '{path_hit}' with AOF/UA/canary co-signal "
            "(ThreatDefence AI settings-tampering heuristic)"
        )
    else:
        detail = (
            "elevated shadow_ai_inventory settings-tamper: non-editor "
            f"process references '{path_hit}' "
            "(writer≠assistant; Status-only unless AOF co-signal)"
        )
    return [
        LiveFinding(
            category="process",
            detail=detail,
            source=f"settings_tamper:{path_hit}",
        )
    ]


# NemesIIS / Sophos / Elastic: machine-key hunt under IIS workers.
_NEMESIIS_MACHINEKEY_TOOLS = ("findstr", "find.exe", "find ")
_NEMESIIS_MACHINEKEY_NEEDLES = (
    "machinekey",
    "validationkey",
    "decryptionkey",
)

# Elastic OpenClaw exec: node parent cmdline ∩ agent name ∩ shell/LOLBin.
_OPENCLAW_AGENT_TOKENS = ("openclaw", "moltbot", "clawdbot")
_OPENCLAW_SHELL_LOLBIN = (
    "bash",
    "zsh",
    "/bin/sh",
    "cmd.exe",
    "cmd /c",
    "powershell",
    "pwsh",
    "curl ",
    "curl.exe",
    "base64",
    "xattr",
    "osascript",
    "chmod ",
    "certutil",
    "rundll32",
    "python ",
    "python.exe",
    "python3",
)


def _scan_nemesiis_machinekey_combo(
    lowered: str,
    seen: set[str],
) -> list[LiveFinding]:
    """findstr/find ∩ machineKey|validationKey|decryptionKey (NemesIIS post-ex)."""
    if not any(tool in lowered for tool in _NEMESIIS_MACHINEKEY_TOOLS):
        return []
    needle = next((n for n in _NEMESIIS_MACHINEKEY_NEEDLES if n in lowered), None)
    if not needle:
        return []
    key = f"combo:nemesiis_machinekey:{needle}"
    if key in seen:
        return []
    seen.add(key)
    return [
        LiveFinding(
            category="process",
            detail=(
                "malicious_agent NemesIIS machine-key hunt combo: "
                f"find/findstr ∩ '{needle}' "
                "(Sophos/Elastic/Infrawatch heuristic)"
            ),
            source=f"nemesiis_machinekey:{needle}",
        )
    ]


def _scan_openclaw_node_exec_combo(
    lowered: str,
    seen: set[str],
) -> list[LiveFinding]:
    """node ∩ openclaw|moltbot|clawdbot ∩ shell/LOLBin (Elastic OpenClaw exec)."""
    if "node" not in lowered and "node.exe" not in lowered:
        return []
    # Require node as image/token — process_marker_matches style boundary.
    if not process_marker_matches("node", lowered) and not process_marker_matches(
        "node.exe", lowered
    ):
        return []
    agent = next((a for a in _OPENCLAW_AGENT_TOKENS if a in lowered), None)
    if not agent:
        return []
    shell = next((s for s in _OPENCLAW_SHELL_LOLBIN if s in lowered), None)
    if not shell:
        return []
    key = f"combo:openclaw_node_exec:{agent}:{shell.strip()}"
    if key in seen:
        return []
    seen.add(key)
    return [
        LiveFinding(
            category="process",
            detail=(
                "malicious_agent OpenClaw exec combo: node∩"
                f"'{agent}'∩'{shell.strip()}' "
                "(Elastic execution-via-openclaw heuristic)"
            ),
            source=f"openclaw_node_exec:{agent}",
        )
    ]


def _scan_winmm_zoom_temp_combo(
    lowered: str,
    seen: set[str],
) -> list[LiveFinding]:
    """WINMM.dll ∩ zoom.exe under TEMP\\W* (eSentire FleetAgent side-load)."""
    normalized = lowered.replace("\\", "/")
    if "winmm.dll" not in normalized:
        return []
    if "zoom.exe" not in normalized:
        return []
    # Require a TEMP (or /tmp) path co-signal — never sole zoom.exe.
    tempish = (
        "/temp/" in normalized
        or "/tmp/" in normalized
        or "%temp%" in normalized
        or "appdata/local/temp" in normalized
    )
    if not tempish:
        return []
    key = "combo:winmm_zoom_temp"
    if key in seen:
        return []
    seen.add(key)
    return [
        LiveFinding(
            category="process",
            detail=(
                "malicious_agent FleetAgent side-load combo: "
                "WINMM.dll∩zoom.exe under TEMP "
                "(eSentire/Acronis NemesIIS post-ex heuristic)"
            ),
            source="winmm_zoom_temp",
        )
    ]


def snapshot_sensitive_dirs(dirs: Iterable[Path] | None = None) -> dict[str, float]:
    """Map path -> mtime for existing sensitive dirs (and shallow children)."""
    out: dict[str, float] = {}
    for directory in dirs if dirs is not None else default_sensitive_dirs():
        try:
            if not directory.exists():
                continue
        except OSError:
            continue
        paths = [directory]
        try:
            if directory.is_dir():
                # Shallow only — pragmatic, not antivirus-scale.
                paths.extend(list(directory.iterdir())[:80])
        except OSError:
            pass
        for path in paths:
            try:
                out[str(path)] = path.stat().st_mtime
            except OSError:
                continue
    return out


def _path_basename(path: str) -> str:
    """Basename that tolerates Windows paths when running tests on POSIX."""
    normalized = path.replace("\\", "/")
    return Path(normalized).name.lower()


def _is_high_file_ioc(path: str, name: str, sigs: LiveSignatureSet) -> bool:
    if name in {n.lower() for n in sigs.file_name_markers}:
        return True
    if _matches_file_prefix(name, sigs):
        return True
    if _matches_file_name_regex(name, sigs):
        return True
    lowered_path = path.lower().replace("\\", "/")
    return any(substr in lowered_path for substr in sigs.file_path_substr_markers)


def _is_inventory_file_path(path: str, sigs: LiveSignatureSet) -> bool:
    lowered_path = path.lower().replace("\\", "/")
    return any(
        substr in lowered_path for substr in sigs.file_path_substr_markers_inventory
    )


def diff_file_snapshots(
    previous: dict[str, float],
    current: dict[str, float],
    *,
    signatures: LiveSignatureSet | None = None,
) -> list[LiveFinding]:
    sigs = signatures or _sigs()
    medium = {name.lower() for name in sigs.file_name_markers_medium}
    findings: list[LiveFinding] = []
    for path, mtime in current.items():
        name = _path_basename(path)
        if path not in previous:
            if _is_high_file_ioc(path, name, sigs):
                findings.append(
                    LiveFinding(
                        category="file",
                        detail=f"AI-malware file IOC appeared: {path}",
                        source=name,
                    )
                )
            elif _is_inventory_file_path(path, sigs):
                findings.append(
                    LiveFinding(
                        category="file",
                        detail=(
                            "shadow_ai_inventory MCP/agent config path appeared: "
                            f"{path}"
                        ),
                        source=name,
                    )
                )
            elif name in medium and "programdata" in path.lower().replace("/", "\\"):
                findings.append(
                    LiveFinding(
                        category="file",
                        detail=f"medium file IOC under ProgramData watch: {path}",
                        source=name,
                    )
                )
            else:
                findings.append(
                    LiveFinding(
                        category="file",
                        detail=f"new path under sensitive watch: {path}",
                        source=path,
                    )
                )
        elif mtime > previous[path] + 0.01:
            if _is_high_file_ioc(path, name, sigs):
                findings.append(
                    LiveFinding(
                        category="file",
                        detail=f"AI-malware file IOC mtime change: {path}",
                        source=name,
                    )
                )
            elif _is_inventory_file_path(path, sigs):
                findings.append(
                    LiveFinding(
                        category="file",
                        detail=(
                            "shadow_ai_inventory MCP/agent config path mtime change: "
                            f"{path}"
                        ),
                        source=name,
                    )
                )
            else:
                findings.append(
                    LiveFinding(
                        category="file",
                        detail=f"mtime change under sensitive watch: {path}",
                        source=path,
                    )
                )
    return findings


def _run_quiet(args: list[str]) -> str:
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
            creationflags=_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout if completed.returncode == 0 else ""


def scan_network_indicators(
    *,
    signatures: LiveSignatureSet | None = None,
    process_commands: Iterable[str] | None = None,
) -> list[LiveFinding]:
    """Pragmatic network signals: local listen ports + cmdline API host markers."""
    sigs = signatures or _sigs()
    findings: list[LiveFinding] = []
    cmds = list(process_commands) if process_commands is not None else list_process_commands()
    process_hit = _commands_match_process_markers(cmds, sigs)
    malicious_process_hit = _commands_match_malicious_process(cmds, sigs)
    findings.extend(
        _scan_listen_ports(
            sigs=sigs,
            process_hit=process_hit,
            malicious_process_hit=malicious_process_hit,
        )
    )
    seen_hosts: set[str] = set()
    for cmd in cmds:
        lowered = cmd.lower()
        for host in (*sigs.hosts_malicious_agent, *sigs.hosts_inventory):
            if host in lowered:
                if host in seen_hosts:
                    break
                seen_hosts.add(host)
                severity = sigs.host_severity(host)
                findings.append(
                    LiveFinding(
                        category="network",
                        detail=(
                            f"process cmdline references {severity} host {host}"
                        ),
                        source=host,
                    )
                )
                break
    return findings


def _commands_match_process_markers(
    commands: Iterable[str],
    sigs: LiveSignatureSet,
) -> bool:
    for cmd in commands:
        lowered = cmd.lower()
        if any(self_m in lowered for self_m in SELF_PROCESS_MARKERS):
            continue
        if any(
            process_marker_matches(marker, lowered)
            for marker in sigs.all_process_markers
        ):
            return True
    return False


def _commands_match_malicious_process(
    commands: Iterable[str],
    sigs: LiveSignatureSet,
) -> bool:
    for cmd in commands:
        lowered = cmd.lower()
        if any(self_m in lowered for self_m in SELF_PROCESS_MARKERS):
            continue
        if any(
            process_marker_matches(marker, lowered)
            for marker in sigs.process_malicious_agent
        ):
            return True
        if any(ua in lowered for ua in sigs.user_agent_markers):
            return True
        if any(canary in lowered for canary in sigs.cmdline_canary_markers):
            return True
    return False


def _scan_listen_ports(
    *,
    sigs: LiveSignatureSet,
    process_hit: bool,
    malicious_process_hit: bool,
) -> list[LiveFinding]:
    if sys.platform.startswith("win"):
        text = _run_quiet(["netstat", "-an"])
    else:
        # FileNotFoundError / empty / non-zero → fall back to netstat.
        text = _run_quiet(["ss", "-lntu"]) or _run_quiet(["netstat", "-lntu"])
    return parse_listen_ports(
        text,
        signatures=sigs,
        process_hit=process_hit,
        malicious_process_hit=malicious_process_hit,
    )


def parse_listen_ports(
    text: str,
    *,
    signatures: LiveSignatureSet | None = None,
    process_hit: bool = False,
    malicious_process_hit: bool = False,
) -> list[LiveFinding]:
    """Flag suspicious ports in the *local* address column of LISTEN sockets."""
    sigs = signatures or _sigs()
    findings: list[LiveFinding] = []
    seen_ports: set[int] = set()
    for line in text.splitlines():
        cols = line.split()
        if not {"LISTEN", "LISTENING"} & {c.upper() for c in cols}:
            continue
        # First host:port column is the local address in ss, netstat -an
        # (Windows) and netstat -lnt (Linux); the peer column follows it.
        local = next((c for c in cols if ":" in c), "")
        port_text = local.rsplit(":", 1)[-1]
        if not port_text.isdigit():
            continue
        port = int(port_text)
        if port in seen_ports:
            continue
        finding = _port_finding(
            port, local.rsplit(":", 1)[0].strip("[]").lower(),
            sigs, process_hit, malicious_process_hit,
        )
        if finding:
            seen_ports.add(port)
            findings.append(finding)
    return findings


def _is_non_loopback(addr: str) -> bool:
    if not addr:
        return False
    if addr in {"127.0.0.1", "::1", "localhost"}:
        return False
    if addr in {"0.0.0.0", "::", "*"}:
        return True
    if addr.startswith("127."):
        return False
    return True


def _port_finding(
    port: int,
    addr: str,
    sigs: LiveSignatureSet,
    process_hit: bool,
    malicious_process_hit: bool,
) -> LiveFinding | None:
    if port in sigs.ports_ai:
        exposed = _is_non_loopback(addr)
        detail = f"listening on AI-tooling port {port}"
        if exposed:
            detail += f" (non-loopback bind {addr or 'unknown'} — elevated exposure)"
        return LiveFinding(category="network", detail=detail, source=str(port))
    if port in sigs.ports_malicious_require_process:
        if not malicious_process_hit:
            return None
        return LiveFinding(
            category="network",
            detail=(
                f"malicious_agent ARTEX/AOF console port {port} with "
                "malicious process/UA co-signal"
            ),
            source=str(port),
        )
    if port in sigs.ports_noisy_require_process:
        if not process_hit:
            return None
        return LiveFinding(
            category="network",
            detail=(
                f"listening on noisy port {port} with concurrent AI/agent process"
            ),
            source=str(port),
        )
    return None


class LiveThreatMonitor:
    """Poll host signals and publish hits into StatusStore (not EvalMonitor)."""

    def __init__(
        self,
        store: StatusStore,
        interval_sec: float = 15.0,
        *,
        process_lister: ProcessLister | None = None,
        file_snapshotter: FileSnapshotter | None = None,
        network_scanner: NetworkScanner | None = None,
        enabled_getter: Callable[[], bool] | None = None,
        signatures: LiveSignatureSet | None = None,
        containment_queue: ContainmentOfferQueue | None = None,
        access_gate: AccessGate | None = None,
    ) -> None:
        self.store = store
        self.interval_sec = interval_sec
        self._process_lister = process_lister or list_process_commands
        self._file_snapshotter = file_snapshotter or snapshot_sensitive_dirs
        self._network_scanner = network_scanner
        self._enabled_getter = enabled_getter or is_live_monitor_enabled
        self._signatures = signatures
        self._containment_queue = (
            containment_queue
            if containment_queue is not None
            else default_containment_queue()
        )
        self._access_gate = (
            access_gate if access_gate is not None else default_access_gate()
        )
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._prev_files: dict[str, float] | None = None
        self._reported: set[str] = set()

    def _active_signatures(self) -> LiveSignatureSet:
        return self._signatures or _sigs()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        enabled = self._enabled_getter()
        self.store.set_live_enabled(enabled)
        packs = ",".join(self._active_signatures().pack_ids)
        if enabled:
            self.store.add_event(
                "live_info",
                "Live Threat Monitor enabled (default ON) — host signals "
                "surface in Status; slip-class hits are held for Allow/Deny "
                "(in-app; no OS kill/firewall); installed-payload candidates "
                "may offer quarantine/delete only after explicit user confirm "
                f"(never silent); packs={packs}",
            )
        else:
            self.store.add_event("live_info", "Live Threat Monitor disabled")
        self._thread = threading.Thread(
            target=self._run, name="aah-live-monitor", daemon=True
        )
        self._thread.start()

    def stop(self, join_timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=join_timeout)

    def set_enabled(self, enabled: bool) -> None:
        self.store.set_live_enabled(enabled)
        if not enabled:
            self.store.add_event("live_info", "Live Threat Monitor paused")
        else:
            self.store.add_event("live_info", "Live Threat Monitor resumed")
            # Re-baseline files so enabling does not flood with historical diffs.
            self._prev_files = None
            self._reported.clear()

    def run_once(self) -> list[LiveFinding]:
        if not self._enabled_getter() or not self.store.is_live_enabled():
            self.store.set_live_enabled(False)
            return []
        self.store.set_live_enabled(True)
        sigs = self._active_signatures()
        findings: list[LiveFinding] = []
        commands: list[str] = []
        try:
            commands = list(self._process_lister())
            findings.extend(scan_suspicious_processes(commands, signatures=sigs))
        except Exception as exc:  # noqa: BLE001 — UI resilience
            self.store.add_event("error", f"live process scan failed: {exc}")
        try:
            current = self._file_snapshotter()
            # Named IOC paths (TEMP/Startup/ProgramData targets) without watching
            # entire temp trees.
            if self._file_snapshotter is snapshot_sensitive_dirs:
                current = {**current, **snapshot_ioc_files(signatures=sigs)}
            if self._prev_files is None:
                self._prev_files = current
            else:
                findings.extend(
                    diff_file_snapshots(
                        self._prev_files, current, signatures=sigs
                    )
                )
                self._prev_files = current
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"live file scan failed: {exc}")
        try:
            if self._network_scanner is not None:
                findings.extend(self._network_scanner())
            else:
                findings.extend(
                    scan_network_indicators(
                        signatures=sigs, process_commands=commands
                    )
                )
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"live network scan failed: {exc}")

        published: list[LiveFinding] = []
        for finding in findings:
            # File findings are already edge-triggered by the snapshot diff;
            # deduping them would hide every change after the first per path.
            if finding.category != "file":
                key = f"{finding.category}:{finding.source}:{finding.detail}"
                if key in self._reported:
                    continue
                self._reported.add(key)
            self.store.record_live_hit(
                category=finding.category,
                detail=finding.detail,
                source=finding.source,
            )
            published.append(finding)
        # Block-first access gate: slip-class findings only (not inventory).
        # Held in-app until Allow/Deny (deny / no answer = held). Soft gate —
        # does not dump marker names into the synthetic Blocked IPs pane.
        try:
            gated = self._access_gate.register_findings(published)
            for attempt in gated:
                # Event kind must match Access chrome (#92): soft in-app hold,
                # not OS block / firewall (user-facing Status list shows kind).
                self.store.add_event(
                    "access_hold",
                    (
                        f"Held for Allow/Deny — {attempt.subject} "
                        f"(id={attempt.attempt_id})"
                    ),
                )
        except Exception as exc:  # noqa: BLE001 — UI resilience
            self.store.add_event(
                "error", f"access gate register failed: {exc}"
            )
        # Installed-payload hits → containment offer queue (prompted; never auto).
        # Live NVD/KEV/advisory xref runs later in run_containment_offer,
        # immediately before the confirmation UI (offline pack fallback).
        try:
            offered = self._containment_queue.enqueue_from_findings(
                published, signatures=sigs
            )
            for candidate in offered:
                self.store.add_event(
                    "containment_offer",
                    (
                        f"Containment candidate queued (live intel xref + "
                        f"user permission next): "
                        f"{candidate.threat_id} @ {candidate.path}"
                    ),
                )
        except Exception as exc:  # noqa: BLE001 — UI resilience
            self.store.add_event(
                "error", f"containment candidate enqueue failed: {exc}"
            )
        self.store.note_live_scan()
        return published

    def _run(self) -> None:
        try:
            self.run_once()
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"live monitor failed: {exc}")
        while not self._stop.wait(self.interval_sec):
            if not self.store.is_running():
                break
            try:
                # Pick up tray toggle changes from disk each tick.
                enabled = self._enabled_getter()
                if enabled != self.store.is_live_enabled():
                    self.set_enabled(enabled)
                if enabled:
                    self.run_once()
            except Exception as exc:  # noqa: BLE001
                self.store.add_event("error", f"live monitor failed: {exc}")
