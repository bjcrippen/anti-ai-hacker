# AI-driven attack pattern stand-ins

High-level **synthetic** traffic patterns used by the simulator. These are
structural/behavioral fixtures for defender testing — **not** exploit payloads
or attack procedures.

## Patterns

### 1. Prompt injection (stand-in)

Inert instruction-override *markers* in request bodies/paths that resemble
publicly discussed prompt-injection shapes (e.g. “ignore previous instructions”
placeholders). Used only to exercise classifiers.

References:

- [LLM01:2025 Prompt Injection — OWASP Gen AI Security Project](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
- [LLM Prompt Injection Prevention Cheat Sheet — OWASP](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)

### 2. Automated vulnerability-scanning bots

Dense sequences of reconnaissance-shaped HTTP requests (common path probes,
scanner-like user-agents). Synthetic path names only; no live scanning.

References:

- [CISA AA26-281A — Automated scanning and hands-on tools](https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-281a)
- [CISA AA26-231A — AI-assisted scripting / Internet scanning context](https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-231a)

### 3. AI-generated phishing (stand-in)

Synthetic inbound-mail / form posts with urgency and “verify account”
*placeholder* language. Non-deliverable; no real phishing content or links to
attacker infrastructure.

References:

- [Unit 42 — Fashionable Phishing Bait: GenAI on the Hook](https://unit42.paloaltonetworks.com/genai-phishing-bait/)
- [Microsoft Security — AI vs. AI: Detecting an AI-obfuscated phishing campaign](https://www.microsoft.com/en-us/security/blog/2025/09/24/ai-vs-ai-detecting-an-ai-obfuscated-phishing-campaign/)

### 4. Model-poisoning probes (stand-in)

Anomalous training-upload shaped requests with inert “trigger token”
placeholders and odd label mixes. Local classifier fixtures only.

References:

- [OWASP LLM04:2025 Data and Model Poisoning](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/)
- [NIST AI 100-2e2025 — Adversarial Machine Learning taxonomy](https://csrc.nist.gov/pubs/ai/100/2/e2025/final)

### 5. LLM-assisted fuzz / brute-force campaigns (stand-in)

Rapid-fire mutated query/body shapes (high churn, anomalous structure) to
simulate LLM-guided fuzzing *behavior* without functional payloads.

References:

- [Project Zero — From Naptime to Big Sleep](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html)
- [Google Security Blog — Leveling Up Fuzzing with AI](https://security.googleblog.com/2024/11/leveling-up-fuzzing-finding-more.html)

## Safety

All fixtures are synthetic, non-functional, and for local evaluation of the
defender. The improvement module may propose rules when a pattern slips; those
proposals are **review-only** and never auto-applied.
