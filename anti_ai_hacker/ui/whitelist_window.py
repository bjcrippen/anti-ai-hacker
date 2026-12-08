"""Tray UI: view / edit trusted apps and publisher patterns."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

from anti_ai_hacker.defender import whitelist as wl
from anti_ai_hacker.defender.publishers import PUBLISHER_SOURCES_DOC
from anti_ai_hacker.defender.steam_apps import steam_whitelist_entries


class WhitelistWindow:
    def __init__(self) -> None:
        self.root: tk.Tk | None = None

    def open(self) -> None:
        if self.root is not None:
            try:
                self.root.lift()
                self.root.focus_force()
                return
            except tk.TclError:
                self.root = None

        root = tk.Tk()
        root.title("Anti AI Hacker — Trusted Apps & Publishers")
        root.geometry("640x520")
        root.minsize(520, 400)
        self.root = root

        notebook = ttk.Notebook(root)
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        apps_frame = ttk.Frame(notebook, padding=8)
        pubs_frame = ttk.Frame(notebook, padding=8)
        notebook.add(apps_frame, text="Trusted apps")
        notebook.add(pubs_frame, text="Trusted publishers")

        # --- Apps tab ---
        ttk.Label(
            apps_frame,
            text="Exe names that bypass classifier / quarantine. Steam client + "
            "discovered games are included by default.",
            wraplength=580,
        ).pack(anchor=tk.W, pady=(0, 6))

        self.apps_list = tk.Listbox(apps_frame, selectmode=tk.EXTENDED)
        self.apps_list.pack(fill=tk.BOTH, expand=True)
        apps_btns = ttk.Frame(apps_frame)
        apps_btns.pack(fill=tk.X, pady=6)
        ttk.Button(apps_btns, text="Add…", command=self._add_app).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        ttk.Button(apps_btns, text="Remove", command=self._remove_apps).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        ttk.Button(
            apps_btns, text="Rescan Steam games", command=self._rescan_steam
        ).pack(side=tk.LEFT, padx=(0, 4))

        # --- Publishers tab ---
        ttk.Label(
            pubs_frame,
            text=f"Publisher / Authenticode Subject patterns (substring match).\n"
            f"Sources: {PUBLISHER_SOURCES_DOC}",
            wraplength=580,
        ).pack(anchor=tk.W, pady=(0, 6))

        self.pubs_list = tk.Listbox(pubs_frame, selectmode=tk.EXTENDED)
        self.pubs_list.pack(fill=tk.BOTH, expand=True)
        pubs_btns = ttk.Frame(pubs_frame)
        pubs_btns.pack(fill=tk.X, pady=6)
        ttk.Button(pubs_btns, text="Add…", command=self._add_pub).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        ttk.Button(pubs_btns, text="Remove", command=self._remove_pubs).pack(
            side=tk.LEFT, padx=(0, 4)
        )

        bottom = ttk.Frame(root, padding=(10, 0, 10, 10))
        bottom.pack(fill=tk.X)
        ttk.Button(bottom, text="Reset to defaults", command=self._reset).pack(
            side=tk.LEFT
        )
        ttk.Button(bottom, text="Close", command=self.close).pack(side=tk.RIGHT)

        path = wl.whitelist_path()
        ttk.Label(bottom, text=str(path), foreground="#666").pack(
            side=tk.LEFT, padx=12
        )

        self._reload()
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.mainloop()

    def _reload(self) -> None:
        cfg = wl.load_trust_config(refresh=True)
        self.apps_list.delete(0, tk.END)
        for a in cfg.apps:
            self.apps_list.insert(tk.END, a)
        self.pubs_list.delete(0, tk.END)
        for p in cfg.publishers:
            self.pubs_list.insert(tk.END, p)

    def _add_app(self) -> None:
        name = simpledialog.askstring(
            "Add trusted app", "Exe name (e.g. myapp.exe):", parent=self.root
        )
        if name:
            wl.add_app(name)
            self._reload()

    def _remove_apps(self) -> None:
        selected = [self.apps_list.get(i) for i in self.apps_list.curselection()]
        for name in selected:
            wl.remove_app(name)
        self._reload()

    def _add_pub(self) -> None:
        name = simpledialog.askstring(
            "Add trusted publisher",
            "Publisher pattern (substring, e.g. Contoso):",
            parent=self.root,
        )
        if name:
            wl.add_publisher(name)
            self._reload()

    def _remove_pubs(self) -> None:
        selected = [self.pubs_list.get(i) for i in self.pubs_list.curselection()]
        for name in selected:
            wl.remove_publisher(name)
        self._reload()

    def _rescan_steam(self) -> None:
        entries = steam_whitelist_entries()
        cfg = wl.load_trust_config(refresh=True)
        merged = set(cfg.apps)
        merged.update(entries)
        cfg.apps = sorted(merged)
        wl.save_trust_config(cfg)
        messagebox.showinfo(
            "Steam rescan",
            f"Merged {len(entries)} Steam/client/game exe names into whitelist.",
            parent=self.root,
        )
        self._reload()

    def _reset(self) -> None:
        if messagebox.askyesno(
            "Reset whitelist",
            "Replace apps and publishers with built-in defaults "
            "(system + common + Steam + vendor patterns)?",
            parent=self.root,
        ):
            wl.reset_to_defaults()
            self._reload()

    def close(self) -> None:
        if self.root is not None:
            try:
                self.root.destroy()
            except tk.TclError:
                pass
            self.root = None
