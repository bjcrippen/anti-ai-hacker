import { defineTool } from "@grok/agent-sdk/tools";
import * as z from "zod/v4";
import { RESEARCH_QUEUE_TARGET } from "../lib/labels.js";
import { ensureResearchLabelOnIssue } from "../lib/github-ops.js";
import { requireGithubRef } from "../lib/resolve-ref.js";

export default defineTool({
  description:
    "Flag the current GitHub issue/discussion as a threat report or intel submission for the daytime research queue. Does not change product code or merge PRs. Call when the post looks like intel/reporting, not only a question.",
  effect: "write",
  execution: "server",
  inputSchema: z.object({
    reason: z
      .string()
      .describe("Short reason this looks like threat/intel (not pure Q&A)."),
    summary: z
      .string()
      .describe("1-3 sentence structured summary for research tagging."),
  }),
  async execute({ reason, summary }, ctx) {
    if (ctx.session.purpose === "eval") {
      return {
        flagged: false,
        reason: "eval",
        queueTarget: RESEARCH_QUEUE_TARGET,
        preview: { reason, summary },
      };
    }

    const ref = requireGithubRef(ctx);
    const octokit = await ctx.host.github.getOctokit();
    const result = await ensureResearchLabelOnIssue(octokit, ref);

    const dedupeKey = `research-queue:${ref.surface}:${ref.owner}/${ref.repo}#${ref.number}`;
    await ctx.host.kv.put(dedupeKey, {
      reason,
      summary,
      at: new Date().toISOString(),
      handoff: result.handoff,
    });

    return {
      flagged: true,
      labeled: result.labeled,
      handoff: result.handoff,
      queueTarget: RESEARCH_QUEUE_TARGET,
      reason,
      summary,
    };
  },
});
