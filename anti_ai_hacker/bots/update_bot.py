"""
Auto-update bot: chain off research log → apply proposed rules → verify FPR.

Independent of the research bot toggle. Backs up overrides before apply and
reverts if benign false-positive rate increases.
"""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from anti_ai_hacker.bots.paths import backups_dir, rule_overrides_path, update_log_path
from anti_ai_hacker.bots.research_bot import mark_processed, pending_new_patterns
from anti_ai_hacker.bots.toggles import load_toggles
from anti_ai_hacker.bots.x_poster import maybe_post_defense_update
from anti_ai_hacker.defender import Defender
from anti_ai_hacker.defender.overrides import load_overrides, merge_config, save_overrides
from anti_ai_hacker.evaluation.metrics import score_classifications
from anti_ai_hacker.simulation.harness import SimulationHarness


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append_update_log(record: dict[str, Any], path: Path | None = None) -> None:
    target = path or update_log_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def _eval_snapshot(defender: Defender | None = None) -> dict[str, Any]:
    harness = SimulationHarness()
    batch = harness.build_default_batch()
    defender = defender or Defender()
    defender.fit_baseline(batch.baseline)
    defender._recent_timestamps.clear()
    classifications = defender.classify_batch(batch.mixed)
    metrics = score_classifications(batch.mixed, classifications)
    by_pattern = {p.pattern: p.as_dict() for p in metrics.by_pattern}
    return {
        "detection_rate": metrics.detection_rate,
        "false_positive_rate": metrics.false_positive_rate,
        "blocked": metrics.blocked,
        "slipped_through": metrics.slipped_through,
        "by_pattern": by_pattern,
    }


def _backup_overrides() -> Path | None:
    src = rule_overrides_path()
    if not src.is_file():
        # Create empty baseline so restore always has a file.
        save_overrides(load_overrides())
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = backups_dir() / f"rule_overrides-{stamp}.json"
    shutil.copy2(src, dest)
    # Also keep a pointer to the latest pre-apply backup.
    latest = backups_dir() / "rule_overrides-latest-before-apply.json"
    shutil.copy2(src, latest)
    return dest


def _apply_markers(body: list[str], paths: list[str]) -> dict:
    current = load_overrides()
    body_set = list(current.get("blocked_body_substrings") or [])
    path_set = list(current.get("blocked_path_substrings") or [])
    for marker in body:
        if marker not in body_set:
            body_set.append(marker)
    for marker in paths:
        if marker not in path_set:
            path_set.append(marker)
    current["blocked_body_substrings"] = body_set
    current["blocked_path_substrings"] = path_set
    save_overrides(current)
    return current


def _restore_backup(backup: Path) -> None:
    shutil.copy2(backup, rule_overrides_path())


def run_update_once(
    *,
    research_log: Path | None = None,
    update_log: Path | None = None,
    post_to_x: bool | None = None,
) -> list[dict[str, Any]]:
    """Process pending research log entries that added new patterns."""
    results: list[dict[str, Any]] = []
    pending = pending_new_patterns(research_log)
    if not pending:
        record = {
            "ts": _utc_now(),
            "bot": "update",
            "message": "No pending research patterns to apply",
            "applied": False,
        }
        _append_update_log(record, update_log)
        return [record]

    toggles = load_toggles()
    allow_x = toggles.x_posting if post_to_x is None else post_to_x

    for row in pending:
        pattern_id = row.get("pattern_id")
        proposed = row.get("proposed_rules") or {}
        body = list(proposed.get("suggested_body_markers") or [])
        paths = list(proposed.get("suggested_path_markers") or [])

        before = _eval_snapshot()
        before_pattern = (before["by_pattern"].get(pattern_id) or {}).get(
            "detection_rate", 0.0
        )
        before_fpr = before["false_positive_rate"]

        backup = _backup_overrides()
        _apply_markers(body, paths)

        # Fresh defender picks up overrides via merge_config.
        after = _eval_snapshot(Defender())
        after_pattern = (after["by_pattern"].get(pattern_id) or {}).get(
            "detection_rate", 0.0
        )
        after_fpr = after["false_positive_rate"]

        reverted = False
        flag = None
        if after_fpr > before_fpr + 1e-9:
            flag = "benign_fpr_increased"
            if backup:
                _restore_backup(backup)
            reverted = True

        record = {
            "ts": _utc_now(),
            "bot": "update",
            "pattern_id": pattern_id,
            "applied": not reverted,
            "reverted": reverted,
            "flag": flag,
            "backup": str(backup) if backup else None,
            "markers_body": body,
            "markers_path": paths,
            "before": {
                "detection_rate": before["detection_rate"],
                "false_positive_rate": before_fpr,
                "pattern_detection_rate": before_pattern,
            },
            "after": {
                "detection_rate": after["detection_rate"],
                "false_positive_rate": after_fpr,
                "pattern_detection_rate": after_pattern,
            },
            "message": (
                f"Reverted `{pattern_id}` — FPR rose {before_fpr:.2%} → {after_fpr:.2%}"
                if reverted
                else f"Applied defense markers for `{pattern_id}`"
            ),
        }

        if not reverted and allow_x:
            post_result = maybe_post_defense_update(
                pattern_id=str(pattern_id),
                before_detection=float(before_pattern),
                after_detection=float(after_pattern),
                defense_summary=", ".join(body[:3]) or "rule markers",
            )
            record["x_post"] = post_result

        _append_update_log(record, update_log)
        if row.get("ts"):
            mark_processed(str(row["ts"]), research_log)
        results.append(record)
    return results
