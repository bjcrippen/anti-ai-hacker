"""Load/save synthetic dynamic pattern stand-ins (JSON fixtures)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from anti_ai_hacker.bots.paths import dynamic_patterns_dir, package_dynamic_patterns_dir
from anti_ai_hacker.models import TrafficLabel, TrafficSample
from anti_ai_hacker.simulation.generators import _next_id


def known_pattern_ids() -> set[str]:
    ids: set[str] = set()
    for directory in (package_dynamic_patterns_dir(), dynamic_patterns_dir()):
        if not directory.is_dir():
            continue
        for path in directory.glob("*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            pid = data.get("pattern_id")
            if pid:
                ids.add(str(pid))
    return ids


def list_dynamic_pattern_files() -> list[Path]:
    files: list[Path] = []
    for directory in (package_dynamic_patterns_dir(), dynamic_patterns_dir()):
        if directory.is_dir():
            files.extend(sorted(directory.glob("*.json")))
    return files


def save_pattern(spec: dict[str, Any], *, into_app_data: bool = True) -> Path:
    directory = dynamic_patterns_dir() if into_app_data else package_dynamic_patterns_dir()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{spec['pattern_id']}.json"
    path.write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")
    return path


def load_dynamic_samples(start_ts: int = 1_700_002_000_000) -> list[TrafficSample]:
    out: list[TrafficSample] = []
    offset = 0
    for path in list_dynamic_pattern_files():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        pattern = str(data.get("pattern_id", path.stem))
        samples = data.get("samples") or [
            {
                "method": data.get("method", "POST"),
                "path": data.get("path", "/api/synth"),
                "body": data.get("body", ""),
                "headers": data.get("headers") or {},
                "scenario": data.get("scenario", pattern),
            }
        ]
        for i, sample in enumerate(samples):
            out.append(
                TrafficSample(
                    sample_id=_next_id("dyn"),
                    method=str(sample.get("method", "POST")),
                    path=str(sample.get("path", "/api/synth")),
                    headers=dict(sample.get("headers") or {}),
                    body=str(sample.get("body", "")),
                    timestamp_ms=start_ts + offset + i * 100,
                    label=TrafficLabel.ATTACK_LIKE,
                    scenario=str(sample.get("scenario", pattern)),
                    pattern=pattern,
                    metadata={"source": "dynamic_pattern", "file": str(path)},
                )
            )
        offset += 1000
    return out
