import type { ToolContext } from "@grok/agent-sdk";
import {
  parseSessionGithubRef,
  type SessionGithubRef,
} from "./session-ref.js";

/** Resolve the GitHub pin from continuation key or SESSION_PIN in recent context. */
export function resolveGithubRef(ctx: ToolContext): SessionGithubRef | undefined {
  const fromKey = parseSessionGithubRef(ctx.session.continuationKey ?? undefined);
  if (fromKey) {
    return fromKey;
  }
  return undefined;
}

export function requireGithubRef(ctx: ToolContext): SessionGithubRef {
  const ref = resolveGithubRef(ctx);
  if (!ref) {
    throw new Error(
      "GitHub session pin missing (expected github-issue: or github-discussion: continuation)",
    );
  }
  return ref;
}
