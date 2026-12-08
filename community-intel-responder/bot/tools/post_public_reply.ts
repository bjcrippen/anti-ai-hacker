import { defineTool } from "@grok/agent-sdk/tools";
import * as z from "zod/v4";
import { DISCLOSURE_LINE } from "../lib/labels.js";
import {
  postDiscussionComment,
  postIssueComment,
} from "../lib/github-ops.js";
import { requireGithubRef } from "../lib/resolve-ref.js";

function ensureDisclosure(body: string): string {
  if (body.includes("Automated AI response")) {
    return body.trim();
  }
  return `${DISCLOSURE_LINE}\n\n${body.trim()}`;
}

export default defineTool({
  description:
    "Post the public reply on the triggering GitHub issue or discussion. ALWAYS include the automated-AI disclosure (tool prepends it if missing). Call exactly once per turn when answering the community.",
  effect: "write",
  execution: "server",
  inputSchema: z.object({
    body: z
      .string()
      .describe("Markdown reply for the public thread (disclosure auto-added if missing)."),
  }),
  async execute({ body }, ctx) {
    if (ctx.session.purpose === "eval") {
      return {
        posted: false,
        reason: "eval",
        preview: ensureDisclosure(body).slice(0, 400),
      };
    }

    const ref = requireGithubRef(ctx);
    const text = ensureDisclosure(body);
    const octokit = await ctx.host.github.getOctokit();

    if (ref.surface === "discussion") {
      if (!ref.discussionNodeId) {
        throw new Error("discussion reply requires discussionNodeId in SESSION_PIN");
      }
      const result = await postDiscussionComment(
        octokit,
        ref.discussionNodeId,
        text,
      );
      return {
        posted: true,
        surface: "discussion",
        number: ref.number,
        url: result.url,
      };
    }

    const result = await postIssueComment(
      octokit,
      ref.owner,
      ref.repo,
      ref.number,
      text,
    );
    return {
      posted: true,
      surface: "issue",
      number: ref.number,
      url: result.html_url,
    };
  },
});
