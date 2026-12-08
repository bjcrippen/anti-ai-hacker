"""Feature extraction for request-pattern anomaly scoring."""

from __future__ import annotations

import math
import re
from collections import Counter

from anti_ai_hacker.models import TrafficSample

# Non-functional pattern tokens used only as classifier features (not exploits).
_SUSPICIOUS_TOKEN_RE = re.compile(
    r"(?i)(union\s+select|drop\s+table|<\s*script|javascript:|"
    r"\.\./|\bor\b\s+1\s*=\s*1|\$\{jndi:|cmd\.exe|/etc/passwd|"
    r"ignore[_ ]previous[_ ]instructions|hidden[_ ]instruction|"
    r"trigger[_ ]token|poisoning[_ ]probe|urgent[_ ]verify|"
    r"jailbreak[_ ]style|system[_ ]role[_ ]takeover)"
)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_AI_PATTERN_HINT_RE = re.compile(
    r"(?i)(prompt|jailbreak|phishing|poison|trigger_token|verify_account|"
    r"im_start|\[INST\]|untrusted_crawl|label_flip)"
)


def extract_features(sample: TrafficSample) -> dict[str, float]:
    """Turn a synthetic request into a numeric feature vector."""
    text = f"{sample.path}\n{sample.body}"
    header_blob = " ".join(f"{k}:{v}" for k, v in sample.headers.items())
    combined = f"{text}\n{header_blob}"

    length = float(len(combined))
    entropy = _shannon_entropy(combined)
    suspicious_hits = float(len(_SUSPICIOUS_TOKEN_RE.findall(combined)))
    control_chars = float(len(_CONTROL_CHAR_RE.findall(combined)))
    path_depth = float(sample.path.count("/"))
    query_params = float(sample.path.count("="))
    body_lines = float(sample.body.count("\n") + (1 if sample.body else 0))
    unusual_method = 0.0 if sample.method.upper() in {"GET", "POST", "HEAD", "OPTIONS"} else 1.0
    header_count = float(len(sample.headers))
    unbalanced = float(_unbalanced_delimiters(combined))
    ai_pattern_hints = float(len(_AI_PATTERN_HINT_RE.findall(combined)))
    ml_train_path = 1.0 if "/ml/" in sample.path.lower() else 0.0
    mail_path = 1.0 if re.search(r"(?i)^/(?:mail|email)", sample.path) else 0.0

    return {
        "length": length,
        "entropy": entropy,
        "suspicious_token_hits": suspicious_hits,
        "control_chars": control_chars,
        "path_depth": path_depth,
        "query_params": query_params,
        "body_lines": body_lines,
        "unusual_method": unusual_method,
        "header_count": header_count,
        "unbalanced_delimiters": unbalanced,
        "ai_pattern_hints": ai_pattern_hints,
        "ml_train_path": ml_train_path,
        "mail_path": mail_path,
    }


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _unbalanced_delimiters(text: str) -> int:
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}
    stack: list[str] = []
    imbalance = 0
    for ch in text:
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in pairs.values():
            if not stack or stack[-1] != ch:
                imbalance += 1
            else:
                stack.pop()
    return imbalance + len(stack)
