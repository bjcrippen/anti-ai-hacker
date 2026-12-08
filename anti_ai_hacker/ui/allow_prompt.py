"""
Allow-on-prompt for unknown (non-whitelisted) programs.

When the classifier would block an unknown process, show a tray popup:
  Allow (session) / Block / Always Allow (permanent whitelist).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from enum import Enum


class PromptChoice(str, Enum):
    ALLOW = "allow"  # session-only
    BLOCK = "block"
    ALWAYS_ALLOW = "always_allow"


@dataclass(frozen=True)
class PromptRequest:
    process_name: str
    publisher: str
    detail: str
    score: float
    sample_id: str


class AllowPromptService:
    """
    Serializes allow/block prompts. If the UI cannot be shown (headless),
    defaults to BLOCK so defense fails closed.
    """

    def __init__(self, timeout_sec: float = 60.0) -> None:
        self.timeout_sec = timeout_sec
        self._lock = threading.Lock()
        self._decisions: dict[str, PromptChoice] = {}
        self._enabled = True

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled

    def decide(
        self,
        request: PromptRequest,
        *,
        show_ui: bool = True,
    ) -> PromptChoice:
        key = f"{request.process_name.lower()}|{request.publisher.lower()}"
        with self._lock:
            prior = self._decisions.get(key)
            if prior in (PromptChoice.ALWAYS_ALLOW, PromptChoice.ALLOW):
                return prior
            if prior == PromptChoice.BLOCK:
                # Still re-prompt block so user can change mind? Prefer remember block for session.
                return PromptChoice.BLOCK

        if not self._enabled or not show_ui:
            return PromptChoice.BLOCK

        choice = _show_prompt_dialog(request, self.timeout_sec)
        with self._lock:
            self._decisions[key] = choice
        return choice

    def remember(self, process_name: str, publisher: str, choice: PromptChoice) -> None:
        key = f"{process_name.lower()}|{publisher.lower()}"
        with self._lock:
            self._decisions[key] = choice


GLOBAL_ALLOW_PROMPT = AllowPromptService()


def _show_prompt_dialog(request: PromptRequest, timeout_sec: float) -> PromptChoice:
    result: list[PromptChoice] = [PromptChoice.BLOCK]
    done = threading.Event()

    def _run() -> None:
        try:
            import tkinter as tk
            from tkinter import ttk

            root = tk.Tk()
            root.title("Anti AI Hacker — Unknown program")
            root.attributes("-topmost", True)
            root.resizable(False, False)
            root.geometry("460x240")

            frame = ttk.Frame(root, padding=14)
            frame.pack(fill=tk.BOTH, expand=True)

            ttk.Label(
                frame,
                text="Unknown program flagged",
                font=("Segoe UI", 12, "bold"),
            ).pack(anchor=tk.W)

            name = request.process_name or "(unknown)"
            pub = request.publisher or "(publisher unknown)"
            ttk.Label(frame, text=f"Name: {name}", wraplength=420).pack(
                anchor=tk.W, pady=(10, 2)
            )
            ttk.Label(frame, text=f"Publisher: {pub}", wraplength=420).pack(
                anchor=tk.W, pady=(0, 2)
            )
            detail = request.detail or ""
            if detail:
                ttk.Label(
                    frame,
                    text=f"Reason: {detail[:180]}",
                    wraplength=420,
                    foreground="#555",
                ).pack(anchor=tk.W, pady=(0, 8))

            ttk.Label(
                frame,
                text="Allow = this session · Always Allow = permanent whitelist · Block = deny",
                wraplength=420,
                font=("Segoe UI", 8),
            ).pack(anchor=tk.W, pady=(0, 10))

            btns = ttk.Frame(frame)
            btns.pack(fill=tk.X)

            def choose(c: PromptChoice) -> None:
                result[0] = c
                done.set()
                root.destroy()

            ttk.Button(
                btns, text="Allow", command=lambda: choose(PromptChoice.ALLOW)
            ).pack(side=tk.LEFT, padx=(0, 6))
            ttk.Button(
                btns, text="Block", command=lambda: choose(PromptChoice.BLOCK)
            ).pack(side=tk.LEFT, padx=(0, 6))
            ttk.Button(
                btns,
                text="Always Allow",
                command=lambda: choose(PromptChoice.ALWAYS_ALLOW),
            ).pack(side=tk.LEFT)

            def on_close() -> None:
                result[0] = PromptChoice.BLOCK
                done.set()
                root.destroy()

            root.protocol("WM_DELETE_WINDOW", on_close)

            # Timeout → block
            def _tick(remaining: float = timeout_sec) -> None:
                if done.is_set():
                    return
                if remaining <= 0:
                    on_close()
                    return
                root.after(500, lambda: _tick(remaining - 0.5))

            root.after(500, lambda: _tick(timeout_sec))
            root.mainloop()
        except Exception:  # noqa: BLE001
            result[0] = PromptChoice.BLOCK
            done.set()

    # Tk must run on its own thread if caller isn't main; use join with timeout.
    t = threading.Thread(target=_run, name="aah-allow-prompt", daemon=True)
    t.start()
    # Wait slightly longer than dialog timeout.
    done.wait(timeout=timeout_sec + 5.0)
    return result[0]


def apply_prompt_choice(
    choice: PromptChoice,
    *,
    process_name: str,
    publisher: str,
    score: float = 0.0,
) -> None:
    from anti_ai_hacker.defender import whitelist as wl
    from anti_ai_hacker.ui.improvement_log import log_allow_prompt

    log_allow_prompt(
        choice=choice.value,
        process_name=process_name,
        publisher=publisher,
        score=score,
    )

    if choice == PromptChoice.ALWAYS_ALLOW:
        if process_name:
            wl.add_app(process_name)
        if publisher and publisher.lower() not in ("(publisher unknown)", "(unknown)"):
            # Store a short org-ish token for future publisher matches.
            wl.add_publisher(publisher)
        wl.allow_session_app(process_name)
    elif choice == PromptChoice.ALLOW:
        wl.allow_session_app(process_name)
        if publisher:
            wl.allow_session_publisher(publisher)
