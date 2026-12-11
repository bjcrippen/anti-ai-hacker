"""
Offline LiveThreatMonitor signature packs.

Loads curated JSON under ``anti_ai_hacker/data/live_signatures/`` and merges
with built-in baseline markers. Packs are research-tagged community/vendor
derivatives — not a live TAXII client.

Optional ``intel_tags`` entries (CVE/KEV/advisory ids + marker) feed the
containment live-xref offline fallback when NVD/KEV/advisory lookups fail.
Research tagging should prefer attaching those formal ids when known; see
Project store ``docs/live-threat-db-xref.md``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable


PACKAGE_LIVE_SIGNATURES_DIR = (
    Path(__file__).resolve().parents[1] / "data" / "live_signatures"
)

# Built-in baseline kept for offline / missing-pack safety.
# Prefer concrete local-runtime image names over ultra-generic SDK tokens
# (openai/anthropic/codex) that match everyday AI tooling and flood inventory.
_BUILTIN_PROCESS = (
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
    "continue-server",
)

_BUILTIN_PORTS_AI = frozenset({11434, 1234, 7860})
_BUILTIN_PORTS_NOISY = frozenset({5000, 5001, 8080, 8000})
_BUILTIN_HOSTS_INVENTORY = (
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.cohere.ai",
    "api.groq.com",
    "api.mistral.ai",
)

_DEFAULT_INTENT_ID_PATTERN = r"i\d{2,}"


def process_marker_matches(marker: str, text: str) -> bool:
    """Match process markers on alphanumeric token boundaries.

    Prevents ``aider`` from matching ``raiderio`` while still hitting
    ``aider.exe`` / ``python -m aider``.
    """
    haystack = text.lower()
    needle = marker.lower().strip()
    if not needle:
        return False
    start = 0
    while True:
        idx = haystack.find(needle, start)
        if idx < 0:
            return False
        before_ok = idx == 0 or not haystack[idx - 1].isalnum()
        end = idx + len(needle)
        after_ok = end >= len(haystack) or not haystack[end].isalnum()
        if before_ok and after_ok:
            return True
        start = idx + 1


@dataclass(frozen=True)
class LiveSignatureSet:
    """Merged markers for the tray live monitor."""

    process_inventory: tuple[str, ...] = ()
    process_malicious_agent: tuple[str, ...] = ()
    ports_ai: frozenset[int] = field(default_factory=frozenset)
    ports_noisy_require_process: frozenset[int] = field(default_factory=frozenset)
    ports_malicious_require_process: frozenset[int] = field(default_factory=frozenset)
    hosts_inventory: tuple[str, ...] = ()
    hosts_malicious_agent: tuple[str, ...] = ()
    file_name_markers: tuple[str, ...] = ()
    file_name_markers_medium: tuple[str, ...] = ()
    file_prefix_markers: tuple[str, ...] = ()
    file_prefix_markers_extensions: tuple[str, ...] = ()
    file_prefix_regex_markers: tuple[str, ...] = ()
    file_name_regex_markers: tuple[str, ...] = ()
    file_path_substr_markers: tuple[str, ...] = ()
    file_path_substr_markers_inventory: tuple[str, ...] = ()
    script_host_markers: tuple[str, ...] = ()
    script_host_llm_hosts: tuple[str, ...] = ()
    user_agent_markers: tuple[str, ...] = ()
    cmdline_canary_markers: tuple[str, ...] = ()
    intent_id_anchors: tuple[str, ...] = ()
    intent_id_pattern: str = _DEFAULT_INTENT_ID_PATTERN
    pack_ids: tuple[str, ...] = ()
    # Offline formal-intel tags from packs (CVE/KEV/advisory) for xref fallback.
    intel_tags: tuple[dict[str, Any], ...] = ()

    @property
    def all_process_markers(self) -> tuple[str, ...]:
        # Malicious-agent markers first so a hit prefers that severity label.
        seen: set[str] = set()
        ordered: list[str] = []
        for marker in (*self.process_malicious_agent, *self.process_inventory):
            key = marker.lower()
            if key in seen:
                continue
            seen.add(key)
            ordered.append(key)
        return tuple(ordered)

    def process_severity(self, marker: str) -> str:
        lowered = marker.lower()
        malicious = {m.lower() for m in self.process_malicious_agent}
        if lowered in malicious:
            return "malicious_agent"
        return "shadow_ai_inventory"

    def host_severity(self, host: str) -> str:
        lowered = host.lower()
        if lowered in {h.lower() for h in self.hosts_malicious_agent}:
            return "malicious_agent"
        return "shadow_ai_inventory"

    def intent_id_re(self) -> re.Pattern[str]:
        try:
            return re.compile(self.intent_id_pattern, re.I)
        except re.error:
            return re.compile(_DEFAULT_INTENT_ID_PATTERN, re.I)

    def file_prefix_regexes(self) -> tuple[re.Pattern[str], ...]:
        compiled: list[re.Pattern[str]] = []
        for raw in self.file_prefix_regex_markers:
            try:
                compiled.append(re.compile(rf"^{raw}", re.I))
            except re.error:
                continue
        return tuple(compiled)

    def file_name_regexes(self) -> tuple[re.Pattern[str], ...]:
        compiled: list[re.Pattern[str]] = []
        for raw in self.file_name_regex_markers:
            try:
                compiled.append(re.compile(raw, re.I))
            except re.error:
                continue
        return tuple(compiled)


def _unique_str(items: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        text = str(item).strip().lower()
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
    return tuple(out)


def _unique_ports(items: Iterable[int | str]) -> frozenset[int]:
    ports: set[int] = set()
    for item in items:
        try:
            port = int(item)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            ports.add(port)
    return frozenset(ports)


def _load_pack_dict(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def iter_signature_pack_paths(
    extra_dirs: Iterable[Path] | None = None,
) -> list[Path]:
    dirs = [PACKAGE_LIVE_SIGNATURES_DIR]
    if extra_dirs:
        dirs.extend(extra_dirs)
    paths: list[Path] = []
    for directory in dirs:
        if not directory.is_dir():
            continue
        paths.extend(sorted(directory.glob("*.json")))
    return paths


def load_live_signatures(
    extra_dirs: Iterable[Path] | None = None,
) -> LiveSignatureSet:
    """Merge package JSON packs onto the built-in baseline."""
    process_inventory = list(_BUILTIN_PROCESS)
    process_malicious: list[str] = []
    ports_ai = set(_BUILTIN_PORTS_AI)
    ports_noisy = set(_BUILTIN_PORTS_NOISY)
    ports_malicious_req: set[int] = set()
    hosts_inventory = list(_BUILTIN_HOSTS_INVENTORY)
    hosts_malicious: list[str] = []
    file_markers: list[str] = []
    file_markers_medium: list[str] = []
    file_prefixes: list[str] = []
    file_prefix_exts: list[str] = []
    file_prefix_regexes: list[str] = []
    file_name_regexes: list[str] = []
    file_path_substrs: list[str] = []
    file_path_inventory: list[str] = []
    script_hosts = ["wscript", "cscript", "powershell", "pwsh", "mshta"]
    script_llm_hosts = [
        "generativelanguage.googleapis.com",
        "huggingface.co",
        "api.openai.com",
    ]
    user_agents: list[str] = []
    canaries: list[str] = []
    intent_anchors: list[str] = []
    intent_pattern = _DEFAULT_INTENT_ID_PATTERN
    pack_ids: list[str] = ["builtin_0_1_8"]
    intel_tags: list[dict[str, Any]] = []

    for path in iter_signature_pack_paths(extra_dirs):
        data = _load_pack_dict(path)
        if not data:
            continue
        pack_ids.append(str(data.get("pack_id") or path.stem))
        process_inventory.extend(data.get("process_inventory") or [])
        process_malicious.extend(data.get("process_malicious_agent") or [])
        ports_ai |= set(_unique_ports(data.get("ports_ai") or []))
        ports_noisy |= set(_unique_ports(data.get("ports_noisy_require_process") or []))
        ports_malicious_req |= set(
            _unique_ports(data.get("ports_malicious_require_process") or [])
        )
        hosts_inventory.extend(data.get("hosts_inventory") or [])
        hosts_malicious.extend(data.get("hosts_malicious_agent") or [])
        file_markers.extend(data.get("file_name_markers") or [])
        file_markers_medium.extend(data.get("file_name_markers_medium") or [])
        file_prefixes.extend(data.get("file_prefix_markers") or [])
        file_prefix_exts.extend(data.get("file_prefix_markers_extensions") or [])
        file_prefix_regexes.extend(data.get("file_prefix_regex_markers") or [])
        file_name_regexes.extend(data.get("file_name_regex_markers") or [])
        file_path_substrs.extend(data.get("file_path_substr_markers") or [])
        file_path_inventory.extend(
            data.get("file_path_substr_markers_inventory") or []
        )
        if data.get("script_host_markers"):
            script_hosts = list(data["script_host_markers"])
        if data.get("script_host_llm_hosts"):
            script_llm_hosts = list(data["script_host_llm_hosts"])
        user_agents.extend(data.get("user_agent_markers") or [])
        canaries.extend(data.get("cmdline_canary_markers") or [])
        intent_anchors.extend(data.get("intent_id_anchors") or [])
        if data.get("intent_id_pattern"):
            intent_pattern = str(data["intent_id_pattern"])
        for tag in data.get("intel_tags") or []:
            if isinstance(tag, dict) and tag.get("marker"):
                intel_tags.append(dict(tag))

    # Noisy / console-gated ports must not swallow dedicated AI ports.
    ports_noisy -= ports_ai
    ports_malicious_req -= ports_ai

    # Drop UA tokens that are too generic alone (pair via intent-id combo instead).
    ua_block = {"authorized", "security-scan"}
    filtered_uas = [ua for ua in _unique_str(user_agents) if ua not in ua_block]

    return LiveSignatureSet(
        process_inventory=_unique_str(process_inventory),
        process_malicious_agent=_unique_str(process_malicious),
        ports_ai=frozenset(ports_ai),
        ports_noisy_require_process=frozenset(ports_noisy),
        ports_malicious_require_process=frozenset(ports_malicious_req),
        hosts_inventory=_unique_str(hosts_inventory),
        hosts_malicious_agent=_unique_str(hosts_malicious),
        file_name_markers=_unique_str(file_markers),
        file_name_markers_medium=_unique_str(file_markers_medium),
        file_prefix_markers=_unique_str(file_prefixes),
        file_prefix_markers_extensions=_unique_str(file_prefix_exts),
        file_prefix_regex_markers=_unique_str(file_prefix_regexes),
        file_name_regex_markers=tuple(
            dict.fromkeys(str(p).strip() for p in file_name_regexes if str(p).strip())
        ),
        file_path_substr_markers=_unique_str(file_path_substrs),
        file_path_substr_markers_inventory=_unique_str(file_path_inventory),
        script_host_markers=_unique_str(script_hosts),
        script_host_llm_hosts=_unique_str(script_llm_hosts),
        user_agent_markers=tuple(filtered_uas),
        cmdline_canary_markers=_unique_str(canaries),
        intent_id_anchors=_unique_str(intent_anchors),
        intent_id_pattern=intent_pattern,
        pack_ids=tuple(pack_ids),
        intel_tags=tuple(intel_tags),
    )


@lru_cache(maxsize=1)
def default_live_signatures() -> LiveSignatureSet:
    return load_live_signatures()


def clear_live_signature_cache() -> None:
    default_live_signatures.cache_clear()
