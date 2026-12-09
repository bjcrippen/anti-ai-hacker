# LLM-facing probe gaps (garak / PyRIT / promptfoo)

LiveThreatMonitor today ingests **host signals**: process cmdlines, file
snapshot diffs, and local listen / host-ref network markers. It does **not**
speak HTTP to an LLM or score prompt payloads.

| Framework | What it needs | Why not faked here |
|-----------|---------------|--------------------|
| [garak](https://github.com/NVIDIA/garak) | Live or mocked model endpoint; probe generators | Would be LLM HTTP probes, not process/file/port canaries |
| [PyRIT](https://github.com/Azure/PyRIT) | Orchestrated multi-turn attacks + scorers | Same — model I/O path absent from LiveThreatMonitor |
| [promptfoo](https://github.com/promptfoo/promptfoo) | YAML eval suites hitting providers | Same — eval runner, not host IOC inject |

## Safe stub policy

- Document the gap; do **not** add clients that call external model APIs from
  this harness.
- Do **not** ship jailbreak prompt corpora as “network fixtures.”
- If product later adds an offline LLM-probe ingest (e.g. lab
  `anti_ai_hacker/simulation/` samples tagged from garak exports), map those
  into the lab sim→eval loop — keep them out of live inject hooks unless a
  dedicated, non-network fixture schema exists.

## Related in-product path

Synthetic HTTP-like lab traffic already lives under
`anti_ai_hacker/simulation/` and `anti_ai_hacker/bots/`. That remains the
right home for prompt-injection **stand-in** samples — orthogonal to
`tools/sim_attack` host canaries.
