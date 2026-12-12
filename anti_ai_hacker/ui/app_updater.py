"""
Daily GitHub release update checks for demo and personal Windows builds.

Both flavors query ``bjcrippen/anti-ai-hacker`` releases (built from ``main``).
Demo prefers ``AntiAIHacker-Demo.exe``; personal prefers
``AntiAIHacker-Personal.exe`` (skips if that asset is absent — personal remains
local-only by default).

**Online vs offline update gate (AAHP-76):** every update apply path
**re-checks** whether the user's computer is online / reachable for an
interactive confirm (``check_user_pc_online_for_confirm``). Prior presence is
never sticky for the next run.

- **Offline / not reachable for interactive confirm** → updates may proceed
  without waiting on dialogs (local-mirror match still required; mismatch
  cannot get explicit approval until the PC is online again).
- **Online / reachable** → verify with the user before proceeding (same
  two-dialog confirm-before-update flow as before).

**Confirm-before-update (when online):** when a newer release asset is found,
the tray prompts twice. First dialog: update available (approve the remote,
including explicit local-mirror override when needed). Second dialog:
install and restart (``Install and restart?``). Install runs only when both
Yes answers are given; Decline on either leaves the running build unchanged
and remembers the declined tag so scheduled checks do not re-nag until a newer
tag appears (manual “Check for updates…” still re-prompts).

**Manual check visibility:** tray **Check for updates…** always surfaces a
visible result dialog (messagebox) for up-to-date, missing-asset, check-failed,
and download/verify-failed paths — not only a Status event-log line. Scheduled
background checks still log quietly unless an update prompt is due.

**Progress pop-up:** when ``check_for_update`` / ``is_newer`` reports a newer
release asset, download and install run through a **dedicated** Tk progress
window (not Status/tray inline). Up-to-date checks never open that pop-up.
After install progress finishes, the same pop-up path closes the prior build
and relaunches via ``apply_update_and_restart``.

**Local mirror authority:** before applying a GitHub asset, the updater calls
``anti_ai_hacker.ui.local_mirror.authority_allows_remote_apply``. Remote apply
is allowed only when the asset **matches** the local authority mirror **or**
the user gives **explicit** approval on a mismatch / missing-local prompt
(online only). GitHub ``main``/releases are never silently trusted.

Before install+relaunch, shared ``update_shutdown.prepare_for_update_install``
stops older instances gracefully (save state → stop others). The apply helper
is armed next; tray self-exit (``shutdown_hook``) runs only after that.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from anti_ai_hacker import __version__
from anti_ai_hacker.bots.paths import app_data_dir
from anti_ai_hacker.ui.local_mirror import (
    AuthorityDecision,
    authority_allows_remote_apply,
    record_local_file,
)
from anti_ai_hacker.ui.update_shutdown import prepare_for_update_install
from anti_ai_hacker.ui.user_feedback import show_error, show_info, tk_dialog_root

GITHUB_REPO = "bjcrippen/anti-ai-hacker"
API_RELEASES = f"https://api.github.com/repos/{GITHUB_REPO}/releases"
USER_AGENT = f"AntiAIHacker/{__version__}"

DAY_SECONDS = 24 * 60 * 60

# Test / automation override for the online-vs-offline update gate.
# ``0``/``offline`` → treat PC as unreachable for interactive confirm.
# ``1``/``online`` → require user verification before apply.
USER_PC_ONLINE_ENV = "ANTI_AI_HACKER_USER_PC_ONLINE"


@dataclass(frozen=True)
class ReleaseAsset:
    tag: str
    name: str
    url: str
    size: int
    digest: str | None  # sha256:… when GitHub provides it


@dataclass(frozen=True)
class UpdateCheckResult:
    ok: bool
    message: str
    newer: bool = False
    asset: ReleaseAsset | None = None
    current_version: str = __version__


@dataclass(frozen=True)
class UserPcConfirmReachability:
    """Fresh result of an interactive-confirm reachability re-check."""

    online: bool
    reason: str
    checked_at: float


def build_flavor() -> str:
    """Resolve demo vs personal for GitHub asset selection.

    Prefer explicit env, then frozen EXE name. Shipping path is demo|personal
    only — bare ``AntiAIHacker.exe`` is not a supported update flavor.
    """
    if os.environ.get("ANTI_AI_HACKER_PERSONAL") == "1":
        return "personal"
    if os.environ.get("ANTI_AI_HACKER_DEMO") == "1":
        return "demo"
    try:
        import sys

        if getattr(sys, "frozen", False):
            name = Path(sys.executable).name.lower()
            if "personal" in name:
                return "personal"
            if "demo" in name:
                return "demo"
    except Exception:  # noqa: BLE001
        pass
    return "demo"


def preferred_asset_name(flavor: str | None = None) -> str:
    flavor = flavor or build_flavor()
    if flavor == "personal":
        return "AntiAIHacker-Personal.exe"
    return "AntiAIHacker-Demo.exe"


def parse_version(tag_or_version: str) -> tuple[int, ...]:
    text = tag_or_version.strip().lstrip("vV")
    match = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", text)
    if not match:
        return (0, 0, 0)
    parts = [int(p or 0) for p in match.groups()]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def is_newer(remote_tag: str, local_version: str = __version__) -> bool:
    return parse_version(remote_tag) > parse_version(local_version)


def update_state_path() -> Path:
    path = app_data_dir() / "app_update_state.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _default_update_state() -> dict[str, Any]:
    return {
        "check_enabled": True,
        # Legacy key kept so older state files still load; always ignored.
        "silent_install": False,
        "last_check_epoch": 0,
        "interval_sec": DAY_SECONDS,
        "declined_tag": "",
        # Observability only — every apply path re-checks; never trust these alone.
        "last_user_pc_online": None,
        "last_user_pc_online_check_epoch": 0,
        "last_user_pc_online_reason": "",
    }


def load_update_state() -> dict[str, Any]:
    """Load updater state. Update checks are always on (ignore saved off)."""
    path = update_state_path()
    if not path.is_file():
        return _default_update_state()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        last_online = raw.get("last_user_pc_online", None)
        if last_online is not None:
            last_online = bool(last_online)
        return {
            # Always-on: legacy check_enabled=false on disk is ignored.
            "check_enabled": True,
            "silent_install": False,  # never honor silent install
            "last_check_epoch": float(raw.get("last_check_epoch", 0) or 0),
            "interval_sec": float(raw.get("interval_sec", DAY_SECONDS) or DAY_SECONDS),
            "declined_tag": str(raw.get("declined_tag") or ""),
            "last_user_pc_online": last_online,
            "last_user_pc_online_check_epoch": float(
                raw.get("last_user_pc_online_check_epoch", 0) or 0
            ),
            "last_user_pc_online_reason": str(
                raw.get("last_user_pc_online_reason") or ""
            ),
        }
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return _default_update_state()


def _parse_user_pc_online_override(raw: str) -> bool | None:
    text = raw.strip().lower()
    if text in ("0", "false", "no", "offline", "off"):
        return False
    if text in ("1", "true", "yes", "online", "on"):
        return True
    return None


def _probe_interactive_confirm_reachable() -> tuple[bool, str]:
    """Best-effort: can this session surface an interactive Yes/No dialog?"""
    try:
        root = tk_dialog_root()
    except Exception as exc:  # noqa: BLE001
        return False, f"not reachable for interactive confirm ({exc})"
    try:
        root.destroy()
    except Exception:  # noqa: BLE001
        pass
    return True, "interactive session reachable"


def check_user_pc_online_for_confirm(*, persist: bool = True) -> UserPcConfirmReachability:
    """
    Re-check whether the user's computer is online / reachable for interactive
    update confirmation.

    Call this on **every** update apply attempt. Do not reuse a prior result as
    the live gate — offline runs may proceed without waiting; the next run must
    discover if the PC came back online and then verify with the user first.
    """
    checked_at = time.time()
    override = os.environ.get(USER_PC_ONLINE_ENV)
    online: bool
    reason: str
    if override is not None and override.strip() != "":
        parsed = _parse_user_pc_online_override(override)
        if parsed is None:
            online, reason = _probe_interactive_confirm_reachable()
            reason = f"env {USER_PC_ONLINE_ENV}={override!r} invalid; {reason}"
        else:
            online = parsed
            reason = (
                f"env {USER_PC_ONLINE_ENV}="
                f"{'online' if online else 'offline'}"
            )
    else:
        online, reason = _probe_interactive_confirm_reachable()

    result = UserPcConfirmReachability(
        online=online, reason=reason, checked_at=checked_at
    )
    if persist:
        save_update_state(
            last_user_pc_online=result.online,
            last_user_pc_online_check_epoch=result.checked_at,
            last_user_pc_online_reason=result.reason,
        )
    return result


def record_update_declined(tag: str) -> dict[str, Any]:
    """Remember a declined release tag so scheduled checks skip re-prompting it."""
    return save_update_state(declined_tag=str(tag or "").strip())


def clear_declined_update() -> dict[str, Any]:
    return save_update_state(declined_tag="")


def save_update_state(**updates: Any) -> dict[str, Any]:
    state = load_update_state()
    state.update(updates)
    # Update checks are always on — never persist an off switch.
    state["check_enabled"] = True
    state["silent_install"] = False
    update_state_path().write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return state


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("ANTI_AI_HACKER_GH_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _http_json(url: str) -> Any:
    req = urllib.request.Request(url, headers=_github_headers())
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_newest_asset(flavor: str | None = None) -> ReleaseAsset | None:
    flavor = flavor or build_flavor()
    want = preferred_asset_name(flavor).lower()
    releases = _http_json(API_RELEASES + "?per_page=20")
    if not isinstance(releases, list):
        return None
    best: ReleaseAsset | None = None
    for rel in releases:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        tag = str(rel.get("tag_name") or "")
        if not tag:
            continue
        for asset in rel.get("assets") or []:
            name = str(asset.get("name") or "")
            if name.lower() != want:
                continue
            url = str(
                asset.get("browser_download_url")
                or asset.get("url")
                or ""
            )
            digest = asset.get("digest")
            candidate = ReleaseAsset(
                tag=tag,
                name=name,
                url=url,
                size=int(asset.get("size") or 0),
                digest=str(digest) if digest else None,
            )
            if best is None or is_newer(candidate.tag, best.tag):
                best = candidate
    return best


def _record_updater_error(detail: str, *, source: str = "app_updater") -> None:
    """Local error telemetry only — respects install consent; no network send."""
    try:
        from anti_ai_hacker.ui.miss_telemetry import record_error_telemetry

        record_error_telemetry(
            detail=detail,
            source=source,
            event_kind="updater_error",
            category="error",
            extras={"component": "app_updater"},
        )
    except Exception:  # noqa: BLE001 — telemetry must never break updates
        pass


def _record_authority_mismatch(asset: ReleaseAsset, decision: AuthorityDecision) -> None:
    """Local version-mismatch row when GitHub asset ≠ local mirror authority."""
    try:
        from anti_ai_hacker.ui.miss_telemetry import record_version_mismatch

        record_version_mismatch(
            detail=(
                f"Local mirror vs GitHub asset mismatch for {asset.name}@{asset.tag}: "
                f"{decision.reason}"
            ),
            expected=decision.local_tag or f"v{__version__}",
            actual=asset.tag,
            source="local_mirror_authority",
            notes="Surfaced for owner confirmation before remote apply.",
            extras={
                "remote_tag": asset.tag,
                "remote_name": asset.name,
                "remote_digest": asset.digest,
                "remote_size": asset.size,
                "matches_local": decision.matches_local,
                "requires_explicit_approval": decision.requires_explicit_approval,
            },
        )
    except Exception:  # noqa: BLE001
        pass


def check_for_update(flavor: str | None = None) -> UpdateCheckResult:
    flavor = flavor or build_flavor()
    try:
        asset = fetch_newest_asset(flavor)
    except urllib.error.HTTPError as exc:
        msg = (
            f"GitHub release check failed ({exc.code}). "
            "Private repos need ANTI_AI_HACKER_GH_TOKEN."
        )
        _record_updater_error(msg)
        return UpdateCheckResult(ok=False, message=msg)
    except Exception as exc:  # noqa: BLE001
        msg = f"Update check failed: {exc}"
        _record_updater_error(msg)
        return UpdateCheckResult(ok=False, message=msg)

    save_update_state(last_check_epoch=time.time())
    if asset is None:
        return UpdateCheckResult(
            ok=True,
            newer=False,
            message=(
                f"No {preferred_asset_name(flavor)} asset on GitHub releases "
                f"for {GITHUB_REPO}."
            ),
        )
    if not is_newer(asset.tag):
        return UpdateCheckResult(
            ok=True,
            newer=False,
            asset=asset,
            message=f"Up to date (local v{__version__}, remote {asset.tag}).",
        )
    # Newer remote: if local authority already knows this asset name and
    # disagrees, log a version_mismatch for the feedback loop (consent-gated).
    try:
        preliminary = authority_allows_remote_apply(
            remote_tag=asset.tag,
            remote_name=asset.name,
            remote_digest=asset.digest,
            remote_size=asset.size,
            user_approved=False,
        )
        if not preliminary.matches_local:
            _record_authority_mismatch(asset, preliminary)
    except Exception:  # noqa: BLE001
        pass
    return UpdateCheckResult(
        ok=True,
        newer=True,
        asset=asset,
        message=f"Update available: {asset.tag} ({asset.name}).",
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def download_and_verify(
    asset: ReleaseAsset,
    dest: Path,
    *,
    on_progress: Callable[..., None] | None = None,
) -> Path:
    """
    Download a release asset and verify size / digest / PE magic.

    ``on_progress`` receives ``ProgressEvent`` ticks (from
    ``anti_ai_hacker.ui.update_progress``) when provided. Byte totals use
    ``asset.size`` when known so the dedicated progress pop-up can stay
    determinate; otherwise callers get indeterminate ticks.
    """
    # Local import keeps ProgressEvent out of the cold import path for tests
    # that only exercise check-for-updates / prompts.
    from anti_ai_hacker.ui.update_progress import ProgressEvent

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".partial")
    headers = _github_headers()
    # browser_download_url works for public; for private API asset URL needs Accept octet-stream
    url = asset.url
    if "api.github.com" in url and "/releases/assets/" in url:
        headers = dict(headers)
        headers["Accept"] = "application/octet-stream"
    req = urllib.request.Request(url, headers=headers)
    expected = int(asset.size or 0) or None
    done = 0
    if on_progress is not None:
        on_progress(
            ProgressEvent(
                phase="download",
                message=f"Downloading {asset.name}…",
                bytes_done=0,
                bytes_total=expected,
            )
        )
    with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            out.write(chunk)
            done += len(chunk)
            if on_progress is not None:
                on_progress(
                    ProgressEvent(
                        phase="download",
                        message=f"Downloading {asset.name}…",
                        bytes_done=done,
                        bytes_total=expected,
                    )
                )
    size = tmp.stat().st_size
    if asset.size and size != asset.size:
        tmp.unlink(missing_ok=True)
        raise ValueError(f"size mismatch: got {size}, expected {asset.size}")
    if on_progress is not None:
        on_progress(
            ProgressEvent(
                phase="verify",
                message="Verifying download…",
            )
        )
    if asset.digest and asset.digest.startswith("sha256:"):
        expect = asset.digest.split(":", 1)[1].lower()
        got = _sha256_file(tmp)
        if got != expect:
            tmp.unlink(missing_ok=True)
            raise ValueError("sha256 digest mismatch")
    # Minimal PE sanity: MZ header
    with tmp.open("rb") as handle:
        magic = handle.read(2)
    if magic != b"MZ":
        tmp.unlink(missing_ok=True)
        raise ValueError("downloaded file is not a Windows PE executable")
    # Drop any stale sibling partial left by a prior interrupted download.
    try:
        for stale in dest.parent.glob(dest.name + "*.partial"):
            if stale != tmp:
                stale.unlink(missing_ok=True)
    except OSError:
        pass
    tmp.replace(dest)
    if on_progress is not None:
        on_progress(
            ProgressEvent(
                phase="verify",
                message="Download verified.",
                bytes_done=size,
                bytes_total=expected or size,
            )
        )
    return dest


def current_exe_path() -> Path | None:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve()
    return None


def stage_update(
    asset: ReleaseAsset,
    *,
    on_progress: Callable[..., None] | None = None,
) -> Path:
    staging = app_data_dir() / "updates"
    staging.mkdir(parents=True, exist_ok=True)
    dest = staging / asset.name
    return download_and_verify(asset, dest, on_progress=on_progress)


def verify_staged_update(staged: Path) -> None:
    """
    Reject corrupt / partial / non-PE update artifacts before install.

    ``download_and_verify`` already checks size/digest/MZ on download; this
    re-check guards tampering or leftover ``*.partial`` files that a caller
    might pass into ``apply_update_and_restart``.
    """
    if not staged.is_file():
        raise ValueError(f"staged update missing: {staged}")
    # Never install a still-downloading partial suffix.
    if staged.suffix.lower() == ".partial" or staged.name.endswith(".partial"):
        raise ValueError(f"refusing partial update artifact: {staged.name}")
    size = staged.stat().st_size
    if size < 2:
        raise ValueError(f"staged update too small ({size} bytes): {staged}")
    with staged.open("rb") as handle:
        magic = handle.read(2)
    if magic != b"MZ":
        raise ValueError(
            f"staged update is not a Windows PE executable (bad header): {staged}"
        )


def apply_update_and_restart(
    staged: Path,
    *,
    shutdown_hook: Callable[[], None] | None = None,
    status_store: Any | None = None,
    prepare: bool = True,
) -> dict[str, Any]:
    """
    Gracefully stop older instances, replace frozen exe via a short-lived cmd
    script, then relaunch.

    When ``prepare`` is True (default), runs shared pre-update shutdown first
    (save state + stop *other* instances). The apply helper is armed next, and
    only then is ``shutdown_hook`` invoked so tray ``icon.stop()`` / self-exit
    cannot tear down this process before ``_apply_update.cmd`` is written and
    Popened.
    """
    target = current_exe_path()
    if target is None:
        raise RuntimeError("apply_update_and_restart only works for frozen builds")

    verify_staged_update(staged)

    # Stop other instances / save state first, but do NOT run shutdown_hook yet:
    # that hook typically stops the tray icon and ends the process. The detached
    # copy helper must already be running before we exit ourselves.
    prepare_result: dict[str, Any] = {}
    if prepare:
        prepare_result = prepare_for_update_install(
            status_store=status_store,
            shutdown_hook=None,
            exclude_self=True,
            reason="app-update-install",
        )

    bat = app_data_dir() / "updates" / "_apply_update.cmd"
    bat.parent.mkdir(parents=True, exist_ok=True)
    # Wait for process exit, copy, relaunch. Log copy success/failure so a
    # silent ``>nul`` cannot hide a failed placement (post-0.1.25 gap).
    log_path = bat.parent / "_apply_update.log"
    script = f"""@echo off
set "APPLY_LOG={log_path}"
>>"%APPLY_LOG%" echo [%DATE% %TIME%] apply start staged="{staged}" target="{target}"
ping 127.0.0.1 -n 4 >nul
copy /Y "{staged}" "{target}" >>"%APPLY_LOG%" 2>&1
if errorlevel 1 (
  >>"%APPLY_LOG%" echo [%DATE% %TIME%] COPY_FAILED errorlevel=%ERRORLEVEL%
  exit /b 1
)
>>"%APPLY_LOG%" echo [%DATE% %TIME%] COPY_OK
start "" "{target}"
>>"%APPLY_LOG%" echo [%DATE% %TIME%] relaunch issued
del "%~f0"
"""
    bat.write_text(script, encoding="utf-8")
    # GUI EXE launching ``cmd /c`` without CREATE_NO_WINDOW flashes a console
    # that closes when the short-lived apply script exits. Hide it — same
    # pattern as live_monitor / update_shutdown (not a Defender kill).
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.Popen(
        [os.environ.get("COMSPEC", "cmd.exe"), "/c", str(bat)],
        close_fds=True,
        creationflags=creationflags,
    )

    # Self-exit last — helper is already armed with its ping delay + copy.
    if shutdown_hook is not None:
        shutdown_hook()
    return prepare_result


# Back-compat alias for tests / callers that imported the private helper.
_tk_dialog_root = tk_dialog_root

CHECK_RESULT_TITLE_OK = "Anti AI Hacker — Check for updates"
CHECK_RESULT_TITLE_FAIL = "Anti AI Hacker — Update check failed"


def prompt_update_check_result(result: UpdateCheckResult) -> None:
    """
    Always-on-top messagebox for manual Check for updates outcomes that are
    not the update-available Yes/No flow (up to date, no asset, check failed,
    download/verify failed).

    Uses ``_tk_dialog_root`` (alias of shared ``tk_dialog_root``) so callers and
    tests that patch the updater helper still control the transient parent.
    If root creation fails, ``show_info`` / ``show_error`` still surface the
    messagebox (parent=None) rather than swallowing the visible outcome.
    """
    root = None
    try:
        root = _tk_dialog_root()
    except Exception:  # noqa: BLE001
        root = None
    try:
        if result.ok:
            show_info(CHECK_RESULT_TITLE_OK, result.message, parent=root)
        else:
            show_error(CHECK_RESULT_TITLE_FAIL, result.message, parent=root)
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:  # noqa: BLE001
                pass


class AppUpdateScheduler:
    """Startup + periodic GitHub update checks."""

    def __init__(
        self,
        on_message: Callable[[str, str], None] | None = None,
        on_update_available: Callable[[UpdateCheckResult, Path | None], None] | None = None,
        on_check_result: Callable[[UpdateCheckResult], None] | None = None,
        on_prepare_install: Callable[[], None] | None = None,
        status_store: Any | None = None,
        flavor: str | None = None,
        progress_ui_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.on_message = on_message or (lambda _level, _msg: None)
        self.on_update_available = on_update_available
        # Visible UI for manual check outcomes that are not the update-available flow.
        self.on_check_result = on_check_result or prompt_update_check_result
        self.on_prepare_install = on_prepare_install
        self.status_store = status_store
        self.flavor = flavor or build_flavor()
        # Optional factory for headless tests / alternate progress UIs.
        self.progress_ui_factory = progress_ui_factory
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop, name="aah-app-updater", daemon=True
        )
        self._thread.start()

    def stop(self, join_timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=join_timeout)

    def check_now(self, *, force_prompt: bool = True) -> UpdateCheckResult:
        state = load_update_state()
        result = check_for_update(self.flavor)
        self.on_message("info" if result.ok else "error", result.message)
        if not (result.newer and result.asset):
            # Manual Check for updates must always show a visible result —
            # Status event log alone is invisible when Status is closed.
            if force_prompt:
                self.on_check_result(result)
            return result

        declined = str(state.get("declined_tag") or "")
        if (
            not force_prompt
            and declined
            and declined == result.asset.tag
        ):
            self.on_message(
                "info",
                f"Update {result.asset.tag} previously declined — leaving current build unchanged.",
            )
            return result

        # New-version detection (result.newer + asset) is the only gate that
        # may open the dedicated progress pop-up. Up-to-date paths above never
        # reach here.
        staged: Path | None = None
        try:
            from anti_ai_hacker.ui.update_progress import (
                should_show_progress_popup,
                stage_update_with_progress,
            )

            if should_show_progress_popup(
                newer=True, asset_present=result.asset is not None
            ):
                staged = stage_update_with_progress(
                    result.asset,
                    ui_factory=self.progress_ui_factory,
                )
            else:
                # Defensive: this branch is only reached when result.newer and
                # result.asset are set; keep a non-UI fallback if the gate flips.
                staged = stage_update(result.asset)
            self.on_message("info", f"Downloaded update to {staged}")
        except Exception as exc:  # noqa: BLE001
            fail_msg = f"Download/verify failed: {exc}"
            self.on_message("error", fail_msg)
            if force_prompt:
                self.on_check_result(
                    UpdateCheckResult(
                        ok=False,
                        message=fail_msg,
                        newer=True,
                        asset=result.asset,
                    )
                )
            return result

        # Always prompt — never silent-install.
        if self.on_update_available:
            self.on_update_available(result, staged)
        return result

    def _loop(self) -> None:
        # Startup + daily checks are always on (no tray disable toggle).
        if self._stop.wait(3.0):
            return
        while not self._stop.is_set():
            state = load_update_state()
            interval = float(state.get("interval_sec") or DAY_SECONDS)
            last = float(state.get("last_check_epoch") or 0)
            due = (time.time() - last) >= interval or last <= 0
            if due:
                try:
                    # Scheduled path still prompts; skips only previously declined tags.
                    self.check_now(force_prompt=False)
                except Exception as exc:  # noqa: BLE001
                    self.on_message("error", f"Scheduled update check failed: {exc}")
            if self._stop.wait(min(interval, 3600.0)):
                break


def evaluate_remote_authority(
    asset: ReleaseAsset, *, user_approved: bool = False
) -> AuthorityDecision:
    """Cross-check GitHub asset against the local authority mirror."""
    return authority_allows_remote_apply(
        remote_tag=asset.tag,
        remote_name=asset.name,
        remote_digest=asset.digest,
        remote_size=asset.size,
        user_approved=user_approved,
    )


def prompt_install_restart(
    result: UpdateCheckResult,
    staged: Path,
    *,
    authority: AuthorityDecision | None = None,
) -> bool:
    """
    First Tk prompt: There's an update — would you like to update?

    When the local mirror does not match GitHub, wording requires explicit
    approval that local is being overridden. Yes continues to the rebuild
    confirmation; No = no change. Does not install by itself.
    """
    try:
        from tkinter import messagebox
    except Exception:  # noqa: BLE001
        return False
    root = _tk_dialog_root()
    try:
        tag = result.asset.tag if result.asset else "?"
        name = result.asset.name if result.asset else staged.name
        decision = authority
        if decision is None and result.asset is not None:
            decision = evaluate_remote_authority(result.asset, user_approved=False)

        if decision is not None and not decision.matches_local:
            title = "Anti AI Hacker — Local mirror vs GitHub"
            body = (
                f"There's an update available ({tag}).\n"
                f"Would you like to update?\n\n"
                f"LOCAL MIRROR IS AUTHORITATIVE.\n"
                f"{decision.reason}\n\n"
                f"Asset: {name}\n\n"
                "Yes — explicitly approve this GitHub asset "
                "(next step asks to install and restart).\n"
                "No — keep the current build unchanged (local wins)."
            )
        else:
            title = "Anti AI Hacker — Update available"
            match_line = (
                "Local authority mirror matches this GitHub asset.\n\n"
                if decision is not None and decision.matches_local
                else ""
            )
            body = (
                f"There's an update available ({tag}).\n"
                f"Would you like to update?\n\n"
                f"{match_line}"
                f"Asset: {name}\n"
                f"(Verified: size/PE"
                + (", sha256" if result.asset and result.asset.digest else "")
                + ")\n\n"
                "Yes — approve this update "
                "(next step asks to install and restart).\n"
                "No — keep the current build unchanged."
            )

        ok = messagebox.askyesno(title, body, parent=root)
        return bool(ok)
    finally:
        try:
            root.destroy()
        except Exception:  # noqa: BLE001
            pass


def prompt_rebuild_now(
    result: UpdateCheckResult,
    staged: Path,
) -> bool:
    """
    Second Tk prompt: Install and restart?

    Required after the update-available (or local-mirror explicit-approval)
    Yes path. No auto-install without this ask. (Function name kept for
    callers/tests; user-facing copy says install/restart, not rebuild.)
    """
    try:
        from tkinter import messagebox
    except Exception:  # noqa: BLE001
        return False
    root = _tk_dialog_root()
    try:
        tag = result.asset.tag if result.asset else "?"
        name = result.asset.name if result.asset else staged.name
        title = "Anti AI Hacker — Install and restart?"
        body = (
            "Install and restart?\n\n"
            f"Install update {tag} ({name}) and restart?\n"
            "This updates your installed copy in place "
            "(you do not need to re-run Setup).\n"
            "Running instances will stop first.\n\n"
            "Yes — install and restart now.\n"
            "No — keep the current build running (do not install yet)."
        )
        ok = messagebox.askyesno(title, body, parent=root)
        return bool(ok)
    finally:
        try:
            root.destroy()
        except Exception:  # noqa: BLE001
            pass


def _record_applied_local_authority(
    result: UpdateCheckResult,
    staged: Path,
    *,
    source: str,
) -> None:
    try:
        record_local_file(
            staged,
            tag=result.asset.tag if result.asset else "",
            name=result.asset.name if result.asset else staged.name,
            source=source,
        )
    except Exception:  # noqa: BLE001
        pass


def user_may_apply_remote(
    result: UpdateCheckResult, staged: Path
) -> tuple[bool, AuthorityDecision | None]:
    """
    Enforce local-mirror authority and the online-vs-offline confirm gate.

    Every call **re-checks** whether the user PC is online / reachable for
    interactive confirm:

    - Offline → may proceed without waiting on dialogs when the local mirror
      already allows the remote (match). Mismatch still blocked until the PC
      is online and the user can explicitly approve.
    - Online → verify with the user (update available, then rebuild now)
      before proceeding.

    Returns (apply, decision). Decline on either online prompt → no change.
    """
    if result.asset is None:
        return False, None

    # Always re-check — a prior offline allow must not skip confirm next time.
    presence = check_user_pc_online_for_confirm()
    preliminary = evaluate_remote_authority(result.asset, user_approved=False)

    if not presence.online:
        # Offline / not reachable: do not wait for interactive confirm.
        if not preliminary.allowed:
            return False, preliminary
        _record_applied_local_authority(
            result,
            staged,
            source="offline-matched-update",
        )
        return True, preliminary

    # Online: user confirmation required before proceed.
    confirmed = prompt_install_restart(result, staged, authority=preliminary)
    if not confirmed:
        return False, preliminary
    if preliminary.matches_local:
        decision = preliminary
    else:
        # Yes on a mismatch / missing-local prompt = explicit remote approval.
        decision = evaluate_remote_authority(result.asset, user_approved=True)
    if not decision.allowed:
        return False, decision
    # Second confirmation: never auto-rebuild after the update-available Yes.
    if not prompt_rebuild_now(result, staged):
        return False, decision
    _record_applied_local_authority(
        result,
        staged,
        source=(
            "matched-update" if decision.matches_local else "user-approved-update"
        ),
    )
    return True, decision
