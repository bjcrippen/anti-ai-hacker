import { defineTool } from "@grok/agent-sdk/tools";
import * as z from "zod/v4";
import { listKnowledgeFiles, searchKnowledge } from "../lib/knowledge.js";

export default defineTool({
  description:
    "Search bundled project knowledge (repo README/docs snapshot + research-note snapshot) for answering community questions. Read-only.",
  effect: "read",
  execution: "server",
  inputSchema: z.object({
    query: z.string().describe("Keywords or question to search for."),
    limit: z.number().int().min(1).max(8).optional(),
  }),
  async execute({ query, limit }) {
    const hits = await searchKnowledge(query, limit ?? 5);
    const files = await listKnowledgeFiles();
    return {
      query,
      hitCount: hits.length,
      hits,
      availableFiles: files.map((f) => f.split(/[/\\]/).pop()),
      accessNotes: {
        repoDocs:
          "Bundled under knowledge/ from repo README + docs/*.md at bot sync time. Prefer linking https://github.com/bjcrippen/anti-ai-hacker/blob/main/docs/… for canonical URLs.",
        storeNotes:
          "Project store research lives at /cursor/stores/bc-4c405f9b-74ca-48d6-b82a-11d58b52729a/docs/ (e.g. community-ai-threat-intel.md). Hosted runtime cannot read that store path; use knowledge/community-ai-threat-intel.snapshot.md and refresh it when store notes change.",
      },
    };
  },
});
