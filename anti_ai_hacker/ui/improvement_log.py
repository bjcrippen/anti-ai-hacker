"""
Local improvement logging + anonymized daily upload.

Logs blocked / slipped / FP / allow-prompt / eval summaries locally (JSONL).
Daily upload sends *anonymized* aggregates to GitHub ``bjcrippen/anti-ai-hacker``
(Issues API) or ``ANTI_AI_HACKER_TELEMETRY_URL`` if set. Offline / auth failures
fail silently and retain local logs. Tray can view last upload and pause/disable.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from anti_ai_hacker import __version__
from anti_ai_hacker.bots.paths import app_data_dir, logs_dir

GITHUB_REPO = "bjcrippen/anti-ai-hacker"
DAY_SECONDS = 24 * 60 * 60


def improvement_log_path() -> Path:
    return logs_dir() / "improvement.jsonl"


def telemetry_state_path() -> Path:
    path = app_data_dir() / "telemetry_state.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_state() -> dict[str, Any]:
    return {
        "enabled": True,
        "paused": False,
        "install_id": str(uuid.uuid4()),
        "last_upload_at": None,
        "last_upload_ok": None,
        "last_upload_detail": "Never uploaded",
        "last_check_epoch": 0,
        "interval_sec": DAY_SECONDS,
        "pending_offset": 0,
    }


def load_telemetry_state() -> dict[str, Any]:
    path = telemetry_state_path()
    if not path.is_file():
        state = _default_state()
        save_telemetry_state(state)
        return state
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        state = _default_state()
        state.update({k: raw.get(k, state[k]) for k in state})
        if not state.get("install_id"):
            state["install_id"] = str(uuid.uuid4())
        return state
    except (OSError, json.JSONDecodeError, TypeError):
        state = _default_state()
        save_telemetry_state(state)
        return state


def save_telemetry_state(state: dict[str, Any] | None = None, **updates: Any) -> dict[str, Any]:
    current = state if state is not None else load_telemetry_state()
    current.update(updates)
    telemetry_state_path().write_text(
        json.dumps(current, indent=2) + "\n", encoding="utf-8"
    )
    return current


def set_upload_paused(paused: bool) -> dict[str, Any]:
    return save_telemetry_state(paused=bool(paused))


def set_upload_enabled(enabled: bool) -> dict[str, Any]:
    return save_telemetry_state(enabled=bool(enabled), paused=False if enabled else True)


def anonymize_process(name: str | None) -> str:
    """One-way token — never send raw exe / publisher strings."""
    if not name:
        return "unknown"
    base = Path(str(name)).name.lower().strip()
    digest = hashlib.sha256(base.encode("utf-8")).hexdigest()[:12]
    # Keep extension class only (e.g. .exe) for coarse analytics.
    suffix = Path(base).suffix[:8] if "." in base else ""
    return f"proc_{digest}{suffix}"


def anonymize_publisher(publisher: str | None) -> str:
    if not publisher:
        return "unknown"
    text = " ".join(str(publisher).lower().split())[:80]
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    return f"pub_{digest}"


_lock = threading.Lock()


def append_improvement_event(kind: str, payload: dict[str, Any]) -> None:
    """Append one local anonymized event. Never raises to callers."""
    try:
        record = {
            "ts": _utc_now(),
            "kind": kind,
            "version": __version__,
            "flavor": os.environ.get("ANTI_AI_HACKER_PERSONAL") == "1"
            and "personal"
            or (
                "demo"
                if os.environ.get("ANTI_AI_HACKER_DEMO") == "1"
                else "standard"
            ),
            **payload,
        }
        path = improvement_log_path()
        with _lock:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, separators=(",", ":")) + "\n")
    except Exception:  # noqa: BLE001
        return


def log_eval_result(
    *,
    total: int,
    blocked: int,
    slipped: int,
    false_positives: int,
    detection_rate: float,
    false_positive_rate: float,
    by_pattern: dict[str, dict[str, int]],
) -> None:
    # Strip to counts only — pattern ids are synthetic lab labels, OK to keep.
    patterns = {
        name: {
            "classified": int(s.get("classified", s.get("total", 0)) or 0),
            "blocked": int(s.get("blocked", 0) or 0),
            "slipped": int(s.get("slipped", 0) or 0),
        }
        for name, s in by_pattern.items()
    }
    append_improvement_event(
        "eval",
        {
            "total": total,
            "blocked": blocked,
            "slipped": slipped,
            "false_positives": false_positives,
            "detection_rate": round(float(detection_rate), 4),
            "false_positive_rate": round(float(false_positive_rate), 4),
            "by_pattern": patterns,
        },
    )


def log_allow_prompt(
    *,
    choice: str,
    process_name: str | None,
    publisher: str | None,
    score: float,
) -> None:
    append_improvement_event(
        "allow_prompt",
        {
            "choice": choice,
            "process": anonymize_process(process_name),
            "publisher": anonymize_publisher(publisher),
            "score": round(float(score), 4),
        },
    )


def _read_log_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []


def build_upload_payload(state: dict[str, Any] | None = None) -> dict[str, Any]:
    state = state or load_telemetry_state()
    lines = _read_log_lines(improvement_log_path())
    offset = int(state.get("pending_offset") or 0)
    pending = lines[offset:]
    events: list[dict[str, Any]] = []
    for line in pending[-500:]:  # cap batch
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    # Aggregate summary for the issue body (still anonymized).
    summary = {
        "evals": sum(1 for e in events if e.get("kind") == "eval"),
        "allow_prompts": sum(1 for e in events if e.get("kind") == "allow_prompt"),
        "blocked_sum": sum(int(e.get("blocked") or 0) for e in events if e.get("kind") == "eval"),
        "slipped_sum": sum(int(e.get("slipped") or 0) for e in events if e.get("kind") == "eval"),
        "fp_sum": sum(
            int(e.get("false_positives") or 0) for e in events if e.get("kind") == "eval"
        ),
    }
    anon_id = hashlib.sha256(str(state.get("install_id")).encode("utf-8")).hexdigest()[:16]
    return {
        "schema": "anti_ai_hacker.improvement.v1",
        "anon_install": anon_id,
        "uploaded_at": _utc_now(),
        "app_version": __version__,
        "event_count": len(events),
        "log_offset_start": offset,
        "summary": summary,
        "events": events,
    }


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"AntiAIHacker/{__version__}",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
    }
    token = os.environ.get("ANTI_AI_HACKER_GH_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _post_json(url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> None:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers=headers or {"Content-Type": "application/json", "User-Agent": f"AntiAIHacker/{__version__}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=45) as resp:
        resp.read()


def upload_improvement_batch(*, force: bool = False) -> dict[str, Any]:
    """
    Attempt anonymized upload. Never raises — returns status dict.
    On failure, leaves pending_offset unchanged so logs are retained.
    """
    state = load_telemetry_state()
    if not force and (not state.get("enabled", True) or state.get("paused")):
        return {
            "ok": False,
            "skipped": True,
            "detail": "Upload paused or disabled",
        }

    payload = build_upload_payload(state)
    if payload["event_count"] == 0:
        detail = "No new improvement events to upload"
        save_telemetry_state(
            last_upload_at=_utc_now(),
            last_upload_ok=True,
            last_upload_detail=detail,
            last_check_epoch=time.time(),
        )
        return {"ok": True, "skipped": True, "detail": detail}

    endpoint = os.environ.get("ANTI_AI_HACKER_TELEMETRY_URL", "").strip()
    try:
        if endpoint:
            _post_json(endpoint, payload)
            dest = endpoint
        else:
            # GitHub Issues as designated inbox for anonymized lab telemetry.
            headers = _github_headers()
            if "Authorization" not in headers:
                raise RuntimeError(
                    "No ANTI_AI_HACKER_GH_TOKEN/GH_TOKEN — cannot upload to private repo"
                )
            anon = payload["anon_install"]
            title = f"[improvement-telemetry] {payload['uploaded_at'][:10]} {anon}"
            body = (
                "Anonymized Anti AI Hacker improvement telemetry "
                "(synthetic/lab stats only; no hostnames, IPs, or raw process names).\n\n"
                f"```json\n{json.dumps(payload, indent=2)[:60000]}\n```\n"
            )
            _post_json(
                f"https://api.github.com/repos/{GITHUB_REPO}/issues",
                {"title": title, "body": body, "labels": ["improvement-telemetry"]},
                headers=headers,
            )
            dest = f"github:{GITHUB_REPO}/issues"

        lines = _read_log_lines(improvement_log_path())
        new_offset = len(lines)
        detail = f"Uploaded {payload['event_count']} events → {dest}"
        save_telemetry_state(
            pending_offset=new_offset,
            last_upload_at=_utc_now(),
            last_upload_ok=True,
            last_upload_detail=detail,
            last_check_epoch=time.time(),
        )
        return {"ok": True, "detail": detail, "count": payload["event_count"]}
    except Exception as exc:  # noqa: BLE001 — silent fail, retain logs
        detail = f"Upload failed (logs retained): {exc}"
        save_telemetry_state(
            last_upload_at=_utc_now(),
            last_upload_ok=False,
            last_upload_detail=detail,
            last_check_epoch=time.time(),
        )
        return {"ok": False, "detail": detail}


def last_upload_summary() -> str:
    state = load_telemetry_state()
    status = "ok" if state.get("last_upload_ok") else "failed/none"
    if state.get("last_upload_ok") is None:
        status = "never"
    paused = "paused" if state.get("paused") or not state.get("enabled", True) else "active"
    return (
        f"Improvement upload: {paused}\n"
        f"Last: {state.get('last_upload_at') or 'never'} ({status})\n"
        f"{state.get('last_upload_detail') or ''}"
    )


class ImprovementUploadScheduler:
    """Daily anonymized upload loop (always scheduled; respects pause/disable)."""

    def __init__(self, on_message: Any = None) -> None:
        self.on_message = on_message or (lambda _level, _msg: None)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop, name="aah-improvement-upload", daemon=True
        )
        self._thread.start()

    def stop(self, join_timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=join_timeout)

    def upload_now(self) -> dict[str, Any]:
        result = upload_improvement_batch(force=True)
        level = "info" if result.get("ok") or result.get("skipped") else "error"
        self.on_message(level, result.get("detail") or "upload finished")
        return result

    def _loop(self) -> None:
        if self._stop.wait(8.0):
            return
        while not self._stop.is_set():
            state = load_telemetry_state()
            interval = float(state.get("interval_sec") or DAY_SECONDS)
            last = float(state.get("last_check_epoch") or 0)
            due = (time.time() - last) >= interval or last <= 0
            if due and state.get("enabled", True) and not state.get("paused"):
                try:
                    result = upload_improvement_batch(force=False)
                    if not result.get("skipped"):
                        level = "info" if result.get("ok") else "error"
                        self.on_message(level, result.get("detail") or "")
                except Exception as exc:  # noqa: BLE001
                    self.on_message("error", f"Telemetry scheduler error: {exc}")
            if self._stop.wait(min(interval, 3600.0)):
                break
