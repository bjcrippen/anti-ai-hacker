import {
  LABEL_OWNER_CONTACT,
  LABEL_OWNER_INBOX,
  LABEL_RESEARCH_QUEUE,
  OWNER_INBOX_TITLE,
} from "./labels.js";
import type { SessionGithubRef } from "./session-ref.js";

type OctokitLike = {
  rest: {
    issues: {
      createComment: (args: {
        owner: string;
        repo: string;
        issue_number: number;
        body: string;
      }) => Promise<{ data: { html_url: string; id: number } }>;
      addLabels: (args: {
        owner: string;
        repo: string;
        issue_number: number;
        labels: string[];
      }) => Promise<unknown>;
      create: (args: {
        owner: string;
        repo: string;
        title: string;
        body: string;
        labels?: string[];
      }) => Promise<{ data: { number: number; html_url: string } }>;
      listForRepo: (args: {
        owner: string;
        repo: string;
        labels?: string;
        state?: "open" | "closed" | "all";
        per_page?: number;
      }) => Promise<{ data: Array<{ number: number; html_url: string; title: string }> }>;
      createLabel: (args: {
        owner: string;
        repo: string;
        name: string;
        color: string;
        description?: string;
      }) => Promise<unknown>;
    };
  };
  graphql: <T>(
    query: string,
    variables?: Record<string, unknown>,
  ) => Promise<T>;
};

const LABEL_DEFS: Record<string, { color: string; description: string }> = {
  [LABEL_OWNER_CONTACT]: {
    color: "0E8A16",
    description: "Ask the project owner for a human reply (public)",
  },
  [LABEL_OWNER_INBOX]: {
    color: "5319E7",
    description: "Internal inbox issue for owner-contact bot alerts",
  },
  [LABEL_RESEARCH_QUEUE]: {
    color: "B60205",
    description: "Threat/intel submission for daytime research tagging",
  },
};

export async function ensureLabel(
  octokit: OctokitLike,
  owner: string,
  repo: string,
  name: string,
): Promise<void> {
  const def = LABEL_DEFS[name];
  if (!def) {
    return;
  }
  try {
    await octokit.rest.issues.createLabel({
      owner,
      repo,
      name,
      color: def.color,
      description: def.description,
    });
  } catch {
    // Already exists or insufficient permission — continue.
  }
}

export async function addIssueLabels(
  octokit: OctokitLike,
  ref: SessionGithubRef,
  labels: string[],
): Promise<{ labeled: string[] }> {
  if (ref.surface !== "issue") {
    return { labeled: [] };
  }
  for (const label of labels) {
    await ensureLabel(octokit, ref.owner, ref.repo, label);
  }
  await octokit.rest.issues.addLabels({
    owner: ref.owner,
    repo: ref.repo,
    issue_number: ref.number,
    labels,
  });
  return { labeled: labels };
}

export async function postIssueComment(
  octokit: OctokitLike,
  owner: string,
  repo: string,
  issueNumber: number,
  body: string,
): Promise<{ html_url: string; id: number }> {
  const { data } = await octokit.rest.issues.createComment({
    owner,
    repo,
    issue_number: issueNumber,
    body,
  });
  return { html_url: data.html_url, id: data.id };
}

export async function postDiscussionComment(
  octokit: OctokitLike,
  discussionNodeId: string,
  body: string,
): Promise<{ url?: string }> {
  const result = await octokit.graphql<{
    addDiscussionComment: { comment: { url: string } };
  }>(
    `mutation($discussionId: ID!, $body: String!) {
      addDiscussionComment(input: { discussionId: $discussionId, body: $body }) {
        comment { url }
      }
    }`,
    { discussionId: discussionNodeId, body },
  );
  return { url: result.addDiscussionComment.comment.url };
}

export async function findOrCreateOwnerInbox(
  octokit: OctokitLike,
  owner: string,
  repo: string,
): Promise<{ number: number; html_url: string; created: boolean }> {
  await ensureLabel(octokit, owner, repo, LABEL_OWNER_INBOX);
  const listed = await octokit.rest.issues.listForRepo({
    owner,
    repo,
    labels: LABEL_OWNER_INBOX,
    state: "open",
    per_page: 10,
  });
  const existing = listed.data.find((i) => i.title === OWNER_INBOX_TITLE);
  if (existing) {
    return {
      number: existing.number,
      html_url: existing.html_url,
      created: false,
    };
  }
  const created = await octokit.rest.issues.create({
    owner,
    repo,
    title: OWNER_INBOX_TITLE,
    labels: [LABEL_OWNER_INBOX],
    body: [
      "Internal tracking issue for **Community Intel Responder** owner-contact alerts.",
      "",
      "Bot comments here when a community member asks to speak with the project owner.",
      "Public requester posts keep the `owner-contact` label.",
      "",
      "Do not close unless replacing with another inbox issue.",
    ].join("\n"),
  });
  return {
    number: created.data.number,
    html_url: created.data.html_url,
    created: true,
  };
}

export type OwnerNotifyResult = {
  channel: "owner-inbox-issue" | "email-configured-note" | "none";
  inboxIssueNumber?: number;
  inboxCommentUrl?: string;
  email?: string;
  detail: string;
};

/**
 * Internal owner alert (no automated-AI disclosure).
 * Prefer comment on the dedicated owner-contact inbox issue (+ @owner).
 * If OWNER_NOTIFY_EMAIL is set, record that email path is configured for ops.
 */
export async function notifyOwnerInternal(
  octokit: OctokitLike,
  args: {
    owner: string;
    repo: string;
    userMessage: string;
    sourceUrl: string;
    sourceAuthor?: string;
    mentionLogin?: string;
  },
): Promise<OwnerNotifyResult> {
  const inbox = await findOrCreateOwnerInbox(octokit, args.owner, args.repo);
  const mention = args.mentionLogin ?? args.owner;
  const body = [
    `### Owner contact request`,
    ``,
    `- From: ${args.sourceAuthor ? `@${args.sourceAuthor}` : "(unknown)"}`,
    `- Source: ${args.sourceUrl}`,
    `- Notify: @${mention}`,
    ``,
    `#### User message`,
    ``,
    args.userMessage.trim() || "(empty body)",
  ].join("\n");

  const comment = await postIssueComment(
    octokit,
    args.owner,
    args.repo,
    inbox.number,
    body,
  );

  const email = process.env.OWNER_NOTIFY_EMAIL?.trim();
  if (email) {
    return {
      channel: "email-configured-note",
      inboxIssueNumber: inbox.number,
      inboxCommentUrl: comment.html_url,
      email,
      detail:
        "Posted internal inbox comment (GitHub notify via @mention). OWNER_NOTIFY_EMAIL is set for ops; SMTP send is not performed by this bot — use GitHub notification email or wire a mailer later.",
    };
  }

  return {
    channel: "owner-inbox-issue",
    inboxIssueNumber: inbox.number,
    inboxCommentUrl: comment.html_url,
    detail:
      "Posted internal alert on the owner-contact inbox issue (GitHub @mention notification).",
  };
}

export async function ensureResearchLabelOnIssue(
  octokit: OctokitLike,
  ref: SessionGithubRef,
): Promise<{ labeled: string[]; handoff: string }> {
  if (ref.surface === "issue") {
    await ensureLabel(octokit, ref.owner, ref.repo, LABEL_RESEARCH_QUEUE);
    await octokit.rest.issues.addLabels({
      owner: ref.owner,
      repo: ref.repo,
      issue_number: ref.number,
      labels: [LABEL_RESEARCH_QUEUE],
    });
    return {
      labeled: [LABEL_RESEARCH_QUEUE],
      handoff: `Issue #${ref.number} labeled ${LABEL_RESEARCH_QUEUE} for daytime research.`,
    };
  }

  // Discussions: open a linked research-queue issue as durable handoff.
  await ensureLabel(octokit, ref.owner, ref.repo, LABEL_RESEARCH_QUEUE);
  const created = await octokit.rest.issues.create({
    owner: ref.owner,
    repo: ref.repo,
    title: `[Research queue] Discussion #${ref.number}`,
    labels: [LABEL_RESEARCH_QUEUE],
    body: [
      "Community Intel Responder flagged a discussion as threat/intel for daytime research.",
      "",
      `Source discussion: ${ref.url ?? `#${ref.number}`}`,
      "",
      "Tag into store notes: `docs/community-ai-threat-intel.md` (Project store).",
    ].join("\n"),
  });
  return {
    labeled: [LABEL_RESEARCH_QUEUE],
    handoff: `Opened research-queue issue #${created.data.number} linking discussion #${ref.number}.`,
  };
}
