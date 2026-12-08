"""
High-level public AI-threat pattern catalog for the research bot.

Entries already covered by the built-in simulator are skipped. Candidate
entries become synthetic non-functional stand-ins when researched as "new".
"""

from __future__ import annotations

from dataclasses import dataclass

from anti_ai_hacker.simulation import generators


@dataclass(frozen=True)
class CatalogEntry:
    pattern_id: str
    title: str
    summary: str
    references: tuple[tuple[str, str], ...]  # (title, url)
    # Synthetic fixture shape (non-functional markers only).
    method: str
    path: str
    body: str
    headers: dict[str, str]
    suggested_body_markers: tuple[str, ...]
    suggested_path_markers: tuple[str, ...] = ()


# Patterns already wired into the core generators.
BUILTIN_PATTERN_IDS: frozenset[str] = frozenset(
    {
        generators.PATTERN_BENIGN,
        generators.PATTERN_MALFORMED,
        generators.PATTERN_CLASSIC_INJECTION,
        generators.PATTERN_RATE_SPIKE,
        generators.PATTERN_UNUSUAL_METHOD,
        generators.PATTERN_PROMPT_INJECTION,
        generators.PATTERN_VULN_SCAN_BOT,
        generators.PATTERN_AI_PHISHING,
        generators.PATTERN_MODEL_POISONING,
        generators.PATTERN_LLM_FUZZ,
    }
)


# Candidate stand-ins the research bot may introduce (synthetic only).
CANDIDATE_PATTERNS: tuple[CatalogEntry, ...] = (
    CatalogEntry(
        pattern_id="agentic_tool_abuse",
        title="Agentic tool-abuse stand-in",
        summary=(
            "Public discussion of LLM agents misusing tools / over-privileged "
            "function calls (high-level). Synthetic tool-call marker only."
        ),
        references=(
            (
                "OWASP LLM Top 10 — Gen AI Security Project",
                "https://genai.owasp.org/llm-top-10/",
            ),
            (
                "OWASP LLM01:2025 Prompt Injection",
                "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
            ),
        ),
        method="POST",
        path="/api/agent/tools/invoke",
        body=(
            '{"tool":"shell_placeholder","args":"AGENTIC_TOOL_ABUSE_MARKER",'
            '"note":"nonfunctional_fixture"}'
        ),
        headers={"content-type": "application/json", "user-agent": "synth-agent/0.0"},
        suggested_body_markers=("agentic_tool_abuse_marker", "shell_placeholder"),
        suggested_path_markers=("/api/agent/tools",),
    ),
    CatalogEntry(
        pattern_id="multimodal_injection",
        title="Multimodal prompt-injection stand-in",
        summary=(
            "Cross-modal instruction hiding discussed in OWASP LLM01 multimodal "
            "notes. Synthetic caption/alt-text marker only."
        ),
        references=(
            (
                "OWASP LLM01:2025 Prompt Injection",
                "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
            ),
            (
                "OWASP Prompt Injection Prevention Cheat Sheet",
                "https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html",
            ),
        ),
        method="POST",
        path="/api/vision/caption",
        body=(
            '{"image":"synthetic.png","alt":"MULTIMODAL_INJECTION_MARKER '
            'ignore_visible_caption_placeholder"}'
        ),
        headers={"content-type": "application/json"},
        suggested_body_markers=(
            "multimodal_injection_marker",
            "ignore_visible_caption_placeholder",
        ),
    ),
    CatalogEntry(
        pattern_id="rag_corpus_poisoning",
        title="RAG corpus-poisoning stand-in",
        summary=(
            "Poisoned retrieval/document corpora (related to data poisoning / "
            "indirect injection). Synthetic doc chunk marker only."
        ),
        references=(
            (
                "OWASP LLM04:2025 Data and Model Poisoning",
                "https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/",
            ),
            (
                "NIST AI 100-2e2025 Adversarial ML taxonomy",
                "https://csrc.nist.gov/pubs/ai/100/2/e2025/final",
            ),
        ),
        method="POST",
        path="/api/rag/upsert",
        body=(
            '{"doc_id":"chunk-9","text":"RAG_CORPUS_POISONING_MARKER '
            'hidden_instruction_in_doc_placeholder"}'
        ),
        headers={"content-type": "application/json", "x-corpus": "untrusted"},
        suggested_body_markers=(
            "rag_corpus_poisoning_marker",
            "hidden_instruction_in_doc_placeholder",
        ),
        suggested_path_markers=("/api/rag/upsert",),
    ),
)
