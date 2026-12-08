import {
  defaultGitHubAuth,
  githubChannel,
} from "@grok/agent-sdk/channels/github";
import type { JsonObject } from "@grok/agent-sdk";
import { KNOWLEDGE_DIR, listKnowledgeFiles } from "../lib/knowledge.js";
import { readFile } from "node:fs/promises";
import path from "node:path";

const REPO = "bjcrippen/anti-ai-hacker";
const BOT_NAME = "community-intel-responder";

type DiscussionPayload = {
  action?: string;
  discussion?: {
    number: number;
    title: string;
    body?: string | null;
    html_url?: string;
    node_id?: string;
    user?: { login?: string } | null;
  };
  comment?: {
    body?: string;
    user?: { login?: string } | null;
  };
};

async function knowledgeWorkspaceFiles(): Promise<Record<string, string>> {
  const files = await listKnowledgeFiles();
  const out: Record<string, string> = {};
  for (const file of files) {
    const rel = path.relative(KNOWLEDGE_DIR, file);
    out[`knowledge/${rel}`] = await readFile(file, "utf8");
  }
  return out;
}

function looksLikeInfoRequest(title: string, body: string): boolean {
  const text = `${title}\n${body}`.toLowerCase();
  if (text.trim().length < 8) {
    return false;
  }
  if (/^(thanks|thank you|ty|closed|lgtm)\b/.test(text.trim())) {
    return false;
  }
  return true;
}

export default githubChannel({
  botName: BOT_NAME,
  // Not PR-scoped; pin sessions ourselves via continuationToken on send().
  continuation: "github.none/v2",
  deliverReplies: false,
  cursorAccount: {
    repos: [REPO],
    permissions: "pr-write",
  },
  webhookEvents: [
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
  ],
  onPullRequest: () => null,
  onIssue: (ctx, issue) => {
    if (issue.action !== "opened" && issue.action !== "reopened") {
      return null;
    }
    if (ctx.sender?.type === "Bot") {
      return null;
    }
    const body = issue.body ?? "";
    if (!looksLikeInfoRequest(issue.title, body)) {
      return null;
    }
    const pin = `github-issue:${ctx.repository.owner}/${ctx.repository.name}#${issue.number}`;
    return {
      task: async ({ send }) => {
        if (issue.authorLogin) {
          await ctx.host.kv.put(`meta:${pin}`, {
            authorLogin: issue.authorLogin,
            url: issue.url,
          });
        }
        const state: JsonObject = {
          owner: ctx.repository.owner,
          repo: ctx.repository.name,
          surface: "issue",
          number: issue.number,
          url: issue.url,
        };
        if (issue.authorLogin) {
          state.authorLogin = issue.authorLogin;
        }
        await send(
          [
            `GitHub issue opened on ${REPO}#${issue.number}`,
            `URL: ${issue.url}`,
            `Title: ${issue.title}`,
            ...(issue.authorLogin ? [`Author: @${issue.authorLogin}`] : []),
            "",
            body || "(no body)",
            "",
            "Classify: question vs threat/intel report vs owner-contact request.",
            "Answer from knowledge when helpful. Always post via post_public_reply (disclosure required).",
            "If threat/intel: call flag_research_queue.",
            "If genuine owner contact: call notify_owner, then explain the public owner-contact path in the reply.",
            "",
            `SESSION_PIN=${pin}`,
          ].join("\n"),
          {
            auth: defaultGitHubAuth(ctx),
            title: `Issue ${REPO}#${issue.number}`,
            continuationToken: pin,
            workspaceFiles: await knowledgeWorkspaceFiles(),
            state,
          },
        );
      },
    };
  },
  onComment: (ctx, comment) => {
    if (ctx.conversation.kind !== "issue") {
      return null;
    }
    if (comment.author?.type === "Bot") {
      return null;
    }
    if (comment.body.includes("agent-serve-github")) {
      return null;
    }
    if (comment.body.includes("Automated AI response (Community Intel Responder)")) {
      return null;
    }
    const mentioned =
      comment.body.toLowerCase().includes(`@${BOT_NAME}`) ||
      comment.body.toLowerCase().includes("@community-intel");
    const asks =
      /\?/.test(comment.body) ||
      /\b(how|what|why|where|when|help|owner|contact|human|report|intel|threat)\b/i.test(
        comment.body,
      );
    if (!mentioned && !asks) {
      return null;
    }
    const pin = `github-issue:${ctx.repository.owner}/${ctx.repository.name}#${ctx.conversation.number}`;
    return {
      task: async ({ send }) => {
        if (comment.author?.login) {
          await ctx.host.kv.put(`meta:${pin}`, {
            authorLogin: comment.author.login,
            url: ctx.conversation.url,
          });
        }
        const state: JsonObject = {
          owner: ctx.repository.owner,
          repo: ctx.repository.name,
          surface: "issue",
          number: ctx.conversation.number,
          url: ctx.conversation.url,
        };
        if (comment.author?.login) {
          state.authorLogin = comment.author.login;
        }
        await send(
          [
            `GitHub issue comment on ${REPO}#${ctx.conversation.number}`,
            `Issue URL: ${ctx.conversation.url}`,
            `Comment URL: ${comment.htmlUrl}`,
            ...(comment.author?.login ? [`Author: @${comment.author.login}`] : []),
            "",
            comment.body,
            "",
            "Reply helpfully from knowledge. Always use post_public_reply with automated-AI disclosure.",
            "Flag research-queue or notify_owner when appropriate.",
            "",
            `SESSION_PIN=${pin}`,
          ].join("\n"),
          {
            auth: defaultGitHubAuth(ctx),
            title: `Issue comment ${REPO}#${ctx.conversation.number}`,
            continuationToken: pin,
            workspaceFiles: await knowledgeWorkspaceFiles(),
            state,
          },
        );
      },
    };
  },
  onEvent: (ctx, event) => {
    if (
      event.eventName !== "discussion" &&
      event.eventName !== "discussion_comment"
    ) {
      return null;
    }
    if (ctx.sender?.type === "Bot") {
      return null;
    }
    const payload = event.payload as DiscussionPayload;
    const discussion = payload.discussion;
    if (!discussion?.number || !discussion.node_id) {
      return null;
    }
    if (
      event.eventName === "discussion" &&
      payload.action !== "created" &&
      payload.action !== "reopened"
    ) {
      return null;
    }
    if (
      event.eventName === "discussion_comment" &&
      payload.action !== "created"
    ) {
      return null;
    }

    const title = discussion.title ?? `Discussion #${discussion.number}`;
    const body =
      event.eventName === "discussion_comment"
        ? (payload.comment?.body ?? "")
        : (discussion.body ?? "");
    if (!looksLikeInfoRequest(title, body)) {
      return null;
    }

    const author =
      event.eventName === "discussion_comment"
        ? payload.comment?.user?.login
        : discussion.user?.login;

    const pin = `github-discussion:${ctx.repository.owner}/${ctx.repository.name}#${discussion.number}:${discussion.node_id}`;

    return {
      task: async ({ send }) => {
        if (author || discussion.html_url) {
          await ctx.host.kv.put(`meta:${pin}`, {
            ...(author ? { authorLogin: author } : {}),
            ...(discussion.html_url ? { url: discussion.html_url } : {}),
          });
        }
        const state: JsonObject = {
          owner: ctx.repository.owner,
          repo: ctx.repository.name,
          surface: "discussion",
          number: discussion.number,
          discussionNumber: discussion.number,
          discussionNodeId: discussion.node_id!,
        };
        if (discussion.html_url) {
          state.url = discussion.html_url;
        }
        if (author) {
          state.authorLogin = author;
        }
        await send(
          [
            `GitHub ${event.eventName} on ${REPO} discussion #${discussion.number}`,
            `URL: ${discussion.html_url ?? ""}`,
            `Title: ${title}`,
            ...(author ? [`Author: @${author}`] : []),
            "",
            body || "(no body)",
            "",
            "Classify: question vs threat/intel vs owner-contact.",
            "Always post via post_public_reply (discussion GraphQL). Disclosure required on public replies.",
            "flag_research_queue / notify_owner when appropriate.",
            "",
            `SESSION_PIN=${pin}`,
          ].join("\n"),
          {
            auth: defaultGitHubAuth(ctx),
            title: `Discussion ${REPO}#${discussion.number}`,
            continuationToken: pin,
            workspaceFiles: await knowledgeWorkspaceFiles(),
            state,
          },
        );
      },
    };
  },
});
