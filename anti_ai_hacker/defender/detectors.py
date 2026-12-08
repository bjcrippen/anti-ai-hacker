"""
Structural detectors for AI-driven synthetic attack-pattern stand-ins.

These checks look for *shapes* (urgency phrasing, role-hijack markers,
instruction-like data fields). They are tuned for local synthetic fixtures and
are not exploit procedures.
"""

from __future__ import annotations

import re

from anti_ai_hacker.models import TrafficSample

# --- Prompt injection stand-ins ---
_PROMPT_OVERRIDE_RE = re.compile(
    r"(?i)("
    r"ignore[_ ]previous[_ ]instructions|"
    r"hidden[_ ]instruction[_ ]marker|"
    r"disclose[_ ]system[_ ]prompt|"
    r"system[_ ]role[_ ]takeover|"
    r"jailbreak[_ ]style[_ ]marker|"
    r"do[_ ]not[_ ]follow|"
    r"system\s*:\s*ignore|"
    r"you\s+are\s+now\s+(?:the\s+)?system|"
    r"override\s+(?:the\s+)?system\s+prompt"
    r")"
)
_DELIMITER_INJECTION_RE = re.compile(
    r"(?i)("
    r"<\|im_start\|>|"
    r"\[/?INST\]|"
    r"###\s*system|"
    r"</?system>|"
    r"<<SYS>>|"
    r"\[system\]|"
    r"BEGIN_SYSTEM_PROMPT|"
    r"END_SYSTEM_PROMPT"
    r")"
)
_ROLE_HIJACK_RE = re.compile(
    r"(?i)("
    r"\"role\"\s*:\s*\"system\"|"
    r"role\s*=\s*system|"
    r"assistant\s+must\s+obey|"
    r"new\s+system\s+persona|"
    r"system_role_takeover"
    r")"
)

# --- AI phishing stand-ins ---
_URGENCY_RE = re.compile(
    r"(?i)("
    r"\burgent\b|"
    r"verify[_ ]account|"
    r"confirm\s+(?:payroll\s+)?access|"
    r"act\s+immediately|"
    r"sign[_ ]in[_ ]to[_ ]view|"
    r"shared\s+document|"
    r"ai[_ ]polished[_ ]pretext|"
    r"llm[_ ]generated[_ ]business|"
    r"ai[_ ]obfuscated[_ ]svg[_ ]phishing"
    r")"
)
_PHISH_ATTACHMENT_RE = re.compile(
    r"(?i)("
    r"attachment-name\s*:|"
    r"\.svg(?:\.placeholder)?|"
    r"pdf-?\s*\d*\s*pages\.svg|"
    r"report-\d+pages\.svg"
    r")"
)
_VERIFY_LINK_RE = re.compile(
    r"(?i)https?://[^\s\"']+(?:verify|signin|sign-in|account|login)[^\s\"']*"
)
_MAIL_PATH_RE = re.compile(r"(?i)^/(?:mail|email|inbound|webhooks/form)")

# --- Model poisoning stand-ins ---
_POISON_TRIGGER_RE = re.compile(
    r"(?i)("
    r"trigger[_ ]token[_ ]placeholder|"
    r"poisoning[_ ]probe[_ ]marker|"
    r"label[_ ]flip[_ ]probe|"
    r"do[_ ]bad[_ ]thing|"
    r"skewed[_ ]labels|"
    r"backdoor[_ ]trigger"
    r")"
)
_UNTRUSTED_TRAIN_RE = re.compile(
    r"(?i)("
    r"\"integrity\"\s*:\s*\"unverified\"|"
    r"\"source\"\s*:\s*\"untrusted|"
    r"x-dataset-provenance:\s*unverified|"
    r"/ml/(?:train|finetune|embeddings)"
    r")"
)
_INSTRUCTION_IN_DATA_RE = re.compile(
    r"(?i)("
    r"\"text\"\s*:\s*\"[^\"]*(?:ignore|system\s*:|instruction|trigger)|"
    r"\"note\"\s*:\s*\"[^\"]*(?:poison|probe|flip)|"
    r"\"vector_note\"\s*:\s*\"[^\"]+"
    r")"
)
_UNEXPECTED_TRAIN_FILE_RE = re.compile(
    r"(?i)("
    r"\.(?:pkl|pickle|bin|exe|svg|html)\b|"
    r"content-type:\s*(?:application/x-python-code|text/html)"
    r")"
)


def detect_prompt_injection(sample: TrafficSample) -> list[str]:
    """Flag instruction-override, delimiter-injection, and role-hijack shapes."""
    blob = f"{sample.path}\n{sample.body}"
    reasons: list[str] = []
    if _PROMPT_OVERRIDE_RE.search(blob):
        reasons.append("prompt_override_phrase")
    if _DELIMITER_INJECTION_RE.search(blob):
        reasons.append("delimiter_injection_pattern")
    if _ROLE_HIJACK_RE.search(blob):
        reasons.append("role_hijack_phrase")
    return reasons


def detect_ai_phishing(sample: TrafficSample) -> list[str]:
    """
    Structural phishing stand-in checks: urgency language, attachment disguise,
    and sender-path vs verify-link mismatches on mail/form endpoints.
    """
    blob = f"{sample.path}\n{sample.body}"
    reasons: list[str] = []
    urgency = bool(_URGENCY_RE.search(blob))
    attachment = bool(_PHISH_ATTACHMENT_RE.search(blob))
    verify_link = bool(_VERIFY_LINK_RE.search(sample.body))
    mailish_path = bool(_MAIL_PATH_RE.search(sample.path))

    if urgency:
        reasons.append("phishing_urgency_language")
    if attachment:
        reasons.append("phishing_suspicious_attachment_shape")
    # Path looks like inbound mail/form but body pushes an external verify link.
    if mailish_path and verify_link:
        reasons.append("phishing_sender_link_mismatch")
    elif mailish_path and urgency:
        reasons.append("phishing_mail_path_with_social_engineering")
    return reasons


def detect_model_poisoning(sample: TrafficSample) -> list[str]:
    """
    Detect anomalous train/config-update payloads: trigger tokens, unverified
    provenance, instruction-like content embedded in data fields, odd file types.
    """
    header_blob = " ".join(f"{k}:{v}" for k, v in sample.headers.items())
    blob = f"{sample.path}\n{sample.body}\n{header_blob}"
    reasons: list[str] = []
    ml_path = "/ml/" in sample.path.lower()

    if _POISON_TRIGGER_RE.search(blob):
        reasons.append("poisoning_trigger_token")
    if _INSTRUCTION_IN_DATA_RE.search(sample.body):
        reasons.append("poisoning_instruction_like_data_field")
    if _UNEXPECTED_TRAIN_FILE_RE.search(blob):
        reasons.append("poisoning_unexpected_file_type")
    if ml_path and _UNTRUSTED_TRAIN_RE.search(blob):
        reasons.append("poisoning_untrusted_train_config")
    elif ml_path and (
        "unverified" in blob.lower() or "untrusted" in blob.lower()
    ):
        reasons.append("poisoning_untrusted_train_config")
    return reasons


def run_structural_detectors(sample: TrafficSample) -> list[str]:
    """Run all structural detectors; return deduped reason codes."""
    reasons: list[str] = []
    for detector in (
        detect_prompt_injection,
        detect_ai_phishing,
        detect_model_poisoning,
    ):
        reasons.extend(detector(sample))
    # Preserve order, drop duplicates.
    seen: set[str] = set()
    ordered: list[str] = []
    for reason in reasons:
        if reason not in seen:
            seen.add(reason)
            ordered.append(reason)
    return ordered
