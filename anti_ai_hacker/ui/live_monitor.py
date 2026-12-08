"""
Background LIVE host-signal monitor (detection + surface only).

Distinct from EvalMonitor's synthetic lab loop. Watches pragmatic signals
relevant to AI-driven tooling: suspicious process names / agent CLIs,
mtime changes under a few sensitive directories, and local LLM / API
network indicators. No auto-remediation.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from anti_ai_hacker.ui.live_settings import is_live_monitor_enabled
from anti_ai_hacker.ui.status_store import StatusStore

# Agent / local-LLM CLI names (case-insensitive substrings). Avoid flagging
# generic IDE names like bare "cursor" — too noisy for this project's users.
SUSPICIOUS_PROCESS_MARKERS: tuple[str, ...] = (
    "ollama",
    "lmstudio",
    "lm-studio",
    "aider",
    "autogpt",
    "auto-gpt",
    "babyagi",
    "open-interpreter",
    "openinterpreter",
    "gpt4all",
    "text-generation-webui",
    "koboldcpp",
    "sillytavern",
    "litellm",
    "crewai",
    "langchain",
    "claude-code",
    "claude_code",
    "gemini-cli",
    "openai",
    "anthropic",
    "continue-server",
    "cursor-agent",
    "codex",
)

# Skip our own process tree labels.
SELF_PROCESS_MARKERS: tuple[str, ...] = (
    "antiaihacker",
    "anti_ai_hacker",
    "anti-ai-hacker",
)

# Local LLM / agent ports commonly bound by tooling.
SUSPICIOUS_LISTEN_PORTS: frozenset[int] = frozenset(
    {
        11434,  # ollama
        1234,  # LM Studio default
        7860,  # Gradio UIs
        5000,
        5001,
        8080,
    }
)

LLM_API_HOST_MARKERS: tuple[str, ...] = (
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.cohere.ai",
    "api.groq.com",
    "api.mistral.ai",
)


@dataclass(frozen=True)
class LiveFinding:
    category: str  # process | file | network
    detail: str
    source: str = ""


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
    else:
        dirs.append(home / ".gnupg")
    return dirs


def list_process_commands() -> list[str]:
    """Best-effort process listing (stdlib). Returns lowercased command lines."""
    if sys.platform.startswith("win"):
        return _list_processes_windows()
    return _list_processes_posix()


def _list_processes_windows() -> list[str]:
    try:
        completed = subprocess.run(
            ["tasklist", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    lines: list[str] = []
    for raw in completed.stdout.splitlines():
        # CSV: "Image Name","PID","Session Name","Session#","Mem Usage"
        parts = [p.strip().strip('"') for p in raw.split(",")]
        if parts:
            lines.append(parts[0].lower())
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
) -> list[LiveFinding]:
    cmds = list(commands if commands is not None else list_process_commands())
    findings: list[LiveFinding] = []
    seen: set[str] = set()
    for cmd in cmds:
        lowered = cmd.lower()
        if any(self_m in lowered for self_m in SELF_PROCESS_MARKERS):
            continue
        for marker in SUSPICIOUS_PROCESS_MARKERS:
            if marker in lowered:
                key = f"process:{marker}"
                if key in seen:
                    break
                seen.add(key)
                short = cmd if len(cmd) <= 120 else cmd[:117] + "..."
                findings.append(
                    LiveFinding(
                        category="process",
                        detail=f"suspicious AI/agent process match '{marker}': {short}",
                        source=marker,
                    )
                )
                break
    return findings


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


def diff_file_snapshots(
    previous: dict[str, float],
    current: dict[str, float],
) -> list[LiveFinding]:
    findings: list[LiveFinding] = []
    for path, mtime in current.items():
        if path not in previous:
            findings.append(
                LiveFinding(
                    category="file",
                    detail=f"new path under sensitive watch: {path}",
                    source=path,
                )
            )
        elif mtime > previous[path] + 0.01:
            findings.append(
                LiveFinding(
                    category="file",
                    detail=f"mtime change under sensitive watch: {path}",
                    source=path,
                )
            )
    return findings


_PORT_RE = re.compile(r":(\d+)\s")


def scan_network_indicators() -> list[LiveFinding]:
    """Pragmatic network signals: local listen ports + cmdline API host markers."""
    findings: list[LiveFinding] = []
    findings.extend(_scan_listen_ports())
    # Cmdline host markers piggy-back on process list (cheap, cross-platform).
    for cmd in list_process_commands():
        for host in LLM_API_HOST_MARKERS:
            if host in cmd:
                findings.append(
                    LiveFinding(
                        category="network",
                        detail=f"process cmdline references LLM API host {host}",
                        source=host,
                    )
                )
                break
    return findings


def _scan_listen_ports() -> list[LiveFinding]:
    findings: list[LiveFinding] = []
    try:
        if sys.platform.startswith("win"):
            completed = subprocess.run(
                ["netstat", "-an"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            text = completed.stdout
        else:
            # Prefer ss; fall back to netstat.
            completed = subprocess.run(
                ["ss", "-lntu"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if completed.returncode != 0 or not completed.stdout.strip():
                completed = subprocess.run(
                    ["netstat", "-lntu"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )
            text = completed.stdout
    except (OSError, subprocess.SubprocessError):
        return findings

    seen_ports: set[int] = set()
    for line in text.splitlines():
        lower = line.lower()
        if "listen" not in lower and "listening" not in lower:
            # ss output may omit the word; still parse :port near local address.
            if not sys.platform.startswith("win") and ":" not in line:
                continue
        for match in _PORT_RE.finditer(line + " "):
            port = int(match.group(1))
            if port in SUSPICIOUS_LISTEN_PORTS and port not in seen_ports:
                seen_ports.add(port)
                findings.append(
                    LiveFinding(
                        category="network",
                        detail=f"listening on AI-tooling port {port}",
                        source=str(port),
                    )
                )
    return findings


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
    ) -> None:
        self.store = store
        self.interval_sec = interval_sec
        self._process_lister = process_lister or list_process_commands
        self._file_snapshotter = file_snapshotter or snapshot_sensitive_dirs
        self._network_scanner = network_scanner or scan_network_indicators
        self._enabled_getter = enabled_getter or is_live_monitor_enabled
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._prev_files: dict[str, float] | None = None
        self._reported: set[str] = set()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        enabled = self._enabled_getter()
        self.store.set_live_enabled(enabled)
        if enabled:
            self.store.add_event(
                "live_info",
                "Live Threat Monitor enabled (default ON) — detection only, no auto-remediation",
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
        findings: list[LiveFinding] = []
        try:
            findings.extend(scan_suspicious_processes(self._process_lister()))
        except Exception as exc:  # noqa: BLE001 — UI resilience
            self.store.add_event("error", f"live process scan failed: {exc}")
        try:
            current = self._file_snapshotter()
            if self._prev_files is None:
                self._prev_files = current
            else:
                findings.extend(diff_file_snapshots(self._prev_files, current))
                self._prev_files = current
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"live file scan failed: {exc}")
        try:
            findings.extend(self._network_scanner())
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"live network scan failed: {exc}")

        published: list[LiveFinding] = []
        for finding in findings:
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
