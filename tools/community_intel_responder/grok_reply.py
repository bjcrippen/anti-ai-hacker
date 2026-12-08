"""Optional Grok-generated CIR public replies (Actions host).

Falls back to template replies when ``XAI_API_KEY`` is unset or the API fails.
Always requires the shared disclosure line on every public comment.
"""

from __future__ import annotations

from pathlib import Path

from tools.community_intel_responder import DISCLOSURE_LINE, DISPLAY_NAME, MARKER_BOT_FOOTER, MARKER_HANDLED
from tools.community_intel_responder.classify import Classification, Intent

try:
    from anti_ai_hacker.intelligence.grok_client import GrokClient, GrokError, grok_available
except ImportError:  # pragma: no cover — package always on PYTHONPATH=. in Actions
    GrokClient = None  # type: ignore[misc, assignment]
    GrokError = RuntimeError  # type: ignore[misc, assignment]

    def grok_available() -> bool:
        return False


_KNOWLEDGE_FILES = (
    "README.md",
    "docs/DEMO.md",
    "docs/bots.md",
    "docs/community-intel-responder.md",
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_knowledge_snippets(max_chars: int = 6000) -> str:
    """Load short repo-doc snippets for grounding (best-effort)."""
    root = _repo_root()
    chunks: list[str] = []
    remaining = max_chars
    for rel in _KNOWLEDGE_FILES:
        path = root / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        snippet = text[: min(1800, remaining)]
        chunks.append(f"### {rel}\n{snippet}")
        remaining -= len(snippet)
        if remaining <= 0:
            break
    return "\n\n".join(chunks)


def ensure_disclosure(body: str) -> str:
    text = (body or "").strip()
    if DISCLOSURE_LINE.split("—")[0].strip() not in text and "automated AI" not in text.lower():
        text = f"{DISCLOSURE_LINE}\n\n{text}"
    if MARKER_HANDLED not in text:
        text = f"{text}\n\n{MARKER_HANDLED}"
    if MARKER_BOT_FOOTER not in text:
        text = f"{text}\n{MARKER_BOT_FOOTER}"
    return text


def generate_grok_reply(
    classification: Classification,
    *,
    title: str,
    body: str,
    issue_url: str = "",
) -> str | None:
    """
    Return a Grok-written public reply, or None to use the template path.

    Never raises — API / config failures yield None.
    """
    if classification.intent in {Intent.IGNORE, Intent.OWNER_CONTACT}:
        # Owner-contact stays on the fixed instructions path.
        return None
    if GrokClient is None or not grok_available():
        return None

    knowledge = load_knowledge_snippets()
    system = (
        f"You are {DISPLAY_NAME} for the public GitHub repo bjcrippen/anti-ai-hacker.\n"
        "Write ONE short public GitHub comment answering the community post.\n"
        "Hard rules:\n"
        "- First line MUST be the AI disclosure markdown blockquote that this is an "
        "automated AI response (Community Intel Responder), not a human.\n"
        "- Do NOT merge PRs, change product code, or claim you shipped a fix.\n"
        "- Defensive / detection context only — no exploit steps or attack procedures.\n"
        "- Prefer facts from the knowledge snippets; if unsure, say so briefly.\n"
        "- Keep the reply concise (under ~250 words).\n"
        "- Do not invent release numbers or private contact emails.\n"
    )
    if classification.intent == Intent.THREAT_REPORT:
        system += (
            "- Thank them for the threat/intel report and note it is flagged for "
            "daytime research (label research-queue). CIR does not merge product changes.\n"
        )

    user = (
        f"Intent: {classification.intent.value}\n"
        f"Reasons: {', '.join(classification.reasons)}\n"
        f"Issue URL: {issue_url or '(none)'}\n"
        f"Title: {title}\n"
        f"Body:\n{body}\n\n"
        f"Knowledge snippets:\n{knowledge or '(unavailable)'}\n"
    )

    try:
        client = GrokClient()
        reply = client.chat(system=system, user=user, temperature=0.3, max_tokens=900)
        return ensure_disclosure(reply.text)
    except GrokError:
        return None
