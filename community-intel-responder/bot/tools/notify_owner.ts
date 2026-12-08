import { defineTool } from "@grok/agent-sdk/tools";
import * as z from "zod/v4";
import { LABEL_OWNER_CONTACT } from "../lib/labels.js";
import {
  addIssueLabels,
  notifyOwnerInternal,
} from "../lib/github-ops.js";
import { requireGithubRef } from "../lib/resolve-ref.js";

export default defineTool({
  description:
    "When the user genuinely wants to speak with the project owner (not general Q&A): label the public post owner-contact, send an INTERNAL owner alert (inbox issue comment with message + link; no AI disclosure on the internal alert), and return the public path to tell the user.",
  effect: "write",
  execution: "server",
  inputSchema: z.object({
    userMessage: z
      .string()
      .describe("The user's message (or concise quote) to include in the owner alert."),
    sourceUrl: z
      .string()
      .optional()
      .describe("Canonical URL of the issue/discussion if known."),
  }),
  async execute({ userMessage, sourceUrl }, ctx) {
    if (ctx.session.purpose === "eval") {
      return {
        notified: false,
        reason: "eval",
        publicPath:
          "Open/label a GitHub issue with `owner-contact` for a human reply from the project owner.",
        preview: { userMessage: userMessage.slice(0, 200) },
      };
    }

    const ref = requireGithubRef(ctx);
    const pin = ctx.session.continuationKey ?? "";
    const meta = (await ctx.host.kv.get(`meta:${pin}`)) as
      | { authorLogin?: string; url?: string }
      | undefined;

    const octokit = await ctx.host.github.getOctokit();
    const url =
      sourceUrl ||
      meta?.url ||
      ref.url ||
      (ref.surface === "issue"
        ? `https://github.com/${ref.owner}/${ref.repo}/issues/${ref.number}`
        : `https://github.com/${ref.owner}/${ref.repo}/discussions/${ref.number}`);

    if (ref.surface === "issue") {
      await addIssueLabels(octokit, ref, [LABEL_OWNER_CONTACT]);
    }

    const dedupeKey = `owner-notify:${ref.surface}:${ref.owner}/${ref.repo}#${ref.number}`;
    const prior = await ctx.host.kv.get(dedupeKey);
    if (prior) {
      return {
        notified: true,
        deduped: true,
        publicPath:
          "This thread is labeled/routed for the project owner via `owner-contact`. Public GitHub issues are the documented contact path (no separate private channel in-repo).",
        prior,
      };
    }

    const alert = await notifyOwnerInternal(octokit, {
      owner: ref.owner,
      repo: ref.repo,
      userMessage,
      sourceUrl: url,
      sourceAuthor: meta?.authorLogin ?? ref.authorLogin,
      mentionLogin: ref.owner,
    });

    await ctx.host.kv.put(dedupeKey, {
      at: new Date().toISOString(),
      alert,
      sourceUrl: url,
    });

    return {
      notified: true,
      deduped: false,
      internal: alert,
      publicLabel: LABEL_OWNER_CONTACT,
      publicPath:
        "Public path: keep/open a GitHub issue with the `owner-contact` label (template: Owner contact). The app’s Get Help flow also opens public GitHub issues — that is the documented contact channel. There is no separate private email/chat published in-repo.",
    };
  },
});
