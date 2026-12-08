"""Heuristic rules for the defender (editable via human-reviewed proposals)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from anti_ai_hacker.defender.detectors import run_structural_detectors
from anti_ai_hacker.models import TrafficSample

_TAG_RE = re.compile(r"<(/?)([a-zA-Z0-9_-]+)[^>]*>")


@dataclass
class RuleConfig:
    """Tunable thresholds and pattern lists. Changes require human review."""

    max_body_length: int = 4096
    max_path_depth: int = 8
    max_suspicious_token_hits: int = 0
    max_control_chars: int = 0
    max_unbalanced_delimiters: int = 1
    block_unusual_methods: bool = True
    rate_window_ms: int = 1000
    rate_limit_per_window: int = 20
    # Soft feature hits contribute this much each (capped).
    soft_hit_weight: float = 0.25
    # Any marker / hard pattern match forces at least this heuristic score.
    marker_score: float = 0.9
    # Synthetic pattern markers only — used for classification tests.
    blocked_path_substrings: tuple[str, ...] = (
        "../",
        "/etc/passwd",
        "<script",
        "javascript:",
        "${jndi:",
        "or 1=1",
        # Recon-bot stand-in paths (synthetic fixtures).
        "/.env",
        "/.git/HEAD",
        "/wp-login.php",
        "/phpinfo.php",
    )
    blocked_body_substrings: tuple[str, ...] = (
        "union select",
        "drop table",
        "or 1=1",
        "cmd.exe",
        # Prompt-injection stand-in markers.
        "ignore_previous_instructions_placeholder",
        "system_role_takeover_placeholder",
        "hidden_instruction_marker",
        "disclose_system_prompt_placeholder",
        "jailbreak_style_marker",
        # AI-phishing stand-in markers.
        "urgent_verify_account_placeholder",
        "ai_polished_pretext_marker",
        "sign_in_to_view_placeholder",
        "ai_obfuscated_svg_phishing_marker",
        "llm_generated_business_english_marker",
        # Model-poisoning stand-in markers.
        "trigger_token_placeholder",
        "poisoning_probe_marker",
        "label_flip_probe_marker",
        # LLM-fuzz stand-in markers.
        "fuzz_mutation_placeholder",
        "mutated_bracket_shape",
    )
    # Enable structural detectors for phishing / poisoning / prompt-injection.
    enable_structural_detectors: bool = True
    # Scanner-like user-agent substrings (synthetic fixtures only).
    blocked_user_agent_substrings: tuple[str, ...] = (
        "synth-recon-bot/",
        "synth-llm-fuzzer/",
    )
    score_weights: dict[str, float] = field(
        default_factory=lambda: {
            "heuristic_hit": 0.7,
            "anomaly": 0.3,
        }
    )
    block_threshold: float = 0.5


def evaluate_heuristics(
    sample: TrafficSample,
    features: dict[str, float],
    config: RuleConfig,
) -> tuple[float, list[str]]:
    """
    Return (heuristic_score in [0,1], reasons).

    Marker substring matches are hard signals. Soft feature thresholds
    accumulate with `soft_hit_weight` so a single weak signal does not
    dilute a clear marker hit.
    """
    reasons: list[str] = []
    soft_hits = 0
    hard_hit = False

    def soft(condition: bool, reason: str) -> None:
        nonlocal soft_hits
        if condition:
            soft_hits += 1
            reasons.append(reason)

    def hard(condition: bool, reason: str) -> None:
        nonlocal hard_hit
        if condition:
            hard_hit = True
            reasons.append(reason)

    path_l = sample.path.lower()
    body_l = sample.body.lower()
    ua_l = sample.headers.get("user-agent", "").lower()
    combined_l = f"{path_l}\n{body_l}"

    soft(features["length"] > config.max_body_length, "oversized_request")
    soft(features["path_depth"] > config.max_path_depth, "deep_path")
    soft(
        features["suspicious_token_hits"] > config.max_suspicious_token_hits,
        "suspicious_token_pattern",
    )
    # Malformed structure and control bytes are hard signals for this scaffold.
    hard(features["control_chars"] > config.max_control_chars, "control_characters")
    hard(
        features["unbalanced_delimiters"] > config.max_unbalanced_delimiters,
        "malformed_delimiters",
    )
    hard(_truncated_json_like(sample.body), "truncated_json_like")
    hard(_mismatched_markup_tags(sample.body), "mismatched_markup_tags")
    if config.block_unusual_methods:
        hard(features["unusual_method"] > 0, "unusual_http_method")

    for needle in config.blocked_path_substrings:
        hard(needle.lower() in path_l, f"path_marker:{needle}")
    for needle in config.blocked_body_substrings:
        hard(needle.lower() in body_l, f"body_marker:{needle}")
    for needle in config.blocked_user_agent_substrings:
        hard(needle.lower() in ua_l, f"ua_marker:{needle}")
    # Also scan combined text so query-string markers are not missed when only
    # listed under body rules (and vice versa for demos).
    for needle in set(config.blocked_path_substrings + config.blocked_body_substrings):
        if (
            needle.lower() in combined_l
            and f"path_marker:{needle}" not in reasons
            and f"body_marker:{needle}" not in reasons
        ):
            hard(True, f"combined_marker:{needle}")

    if config.enable_structural_detectors:
        for reason in run_structural_detectors(sample):
            hard(True, reason)

    soft_score = min(1.0, soft_hits * config.soft_hit_weight)
    if hard_hit:
        score = max(config.marker_score, soft_score)
    else:
        score = soft_score
    return score, reasons


def _truncated_json_like(body: str) -> bool:
    stripped = body.strip()
    if not stripped:
        return False
    if stripped[0] == "{" and not stripped.endswith("}"):
        return True
    if stripped[0] == "[" and not stripped.endswith("]"):
        return True
    return False


def _mismatched_markup_tags(body: str) -> bool:
    stack: list[str] = []
    for match in _TAG_RE.finditer(body):
        closing, name = match.group(1), match.group(2).lower()
        if closing:
            if not stack or stack[-1] != name:
                return True
            stack.pop()
        else:
            stack.append(name)
    return bool(stack)
