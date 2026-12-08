"""Load/apply mutable rule overrides without rewriting core rule defaults."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

from anti_ai_hacker.bots.paths import rule_overrides_path
from anti_ai_hacker.defender.rules import RuleConfig


def load_overrides(path: Path | None = None) -> dict:
    target = path or rule_overrides_path()
    if not target.is_file():
        return {
            "blocked_body_substrings": [],
            "blocked_path_substrings": [],
            "blocked_user_agent_substrings": [],
        }
    return json.loads(target.read_text(encoding="utf-8"))


def save_overrides(data: dict, path: Path | None = None) -> Path:
    target = path or rule_overrides_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return target


def merge_config(base: RuleConfig | None = None, path: Path | None = None) -> RuleConfig:
    cfg = deepcopy(base) if base is not None else RuleConfig()
    overrides = load_overrides(path)
    body = tuple(overrides.get("blocked_body_substrings") or ())
    paths = tuple(overrides.get("blocked_path_substrings") or ())
    uas = tuple(overrides.get("blocked_user_agent_substrings") or ())
    cfg.blocked_body_substrings = tuple(
        dict.fromkeys(cfg.blocked_body_substrings + body)
    )
    cfg.blocked_path_substrings = tuple(
        dict.fromkeys(cfg.blocked_path_substrings + paths)
    )
    cfg.blocked_user_agent_substrings = tuple(
        dict.fromkeys(cfg.blocked_user_agent_substrings + uas)
    )
    return cfg
