export type GithubSurface = "issue" | "discussion";

export type SessionGithubRef = {
  owner: string;
  repo: string;
  surface: GithubSurface;
  number: number;
  url?: string;
  /** GraphQL node id for discussion comments. */
  discussionNodeId?: string;
  authorLogin?: string;
};

/**
 * Recover issue/discussion pin from continuation key.
 * - `github-issue:owner/repo#N` / `cont:github-issue:…`
 * - `github-discussion:owner/repo#N:NODE_ID` / `cont:github-discussion:…`
 */
export function parseSessionGithubRef(
  key: string | undefined | null,
): SessionGithubRef | undefined {
  if (!key) {
    return undefined;
  }
  const discussion =
    /^(?:cont:)?github-discussion:([^/#\s]+)\/([^#\s]+)#(\d+):(\S+)$/.exec(key);
  if (discussion) {
    return {
      owner: discussion[1],
      repo: discussion[2],
      surface: "discussion",
      number: Number(discussion[3]),
      discussionNodeId: discussion[4],
      url: `https://github.com/${discussion[1]}/${discussion[2]}/discussions/${discussion[3]}`,
    };
  }
  const issue =
    /^(?:cont:)?github-issue:([^/#\s]+)\/([^#\s]+)#(\d+)(?:@([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ghe\.com))?$/.exec(
      key,
    );
  if (issue) {
    return {
      owner: issue[1],
      repo: issue[2],
      surface: "issue",
      number: Number(issue[3]),
      url: `https://github.com/${issue[1]}/${issue[2]}/issues/${issue[3]}`,
    };
  }
  return undefined;
}

/** @deprecated use parseSessionGithubRef */
export function parseGithubIssueContinuationKey(
  key: string | undefined,
): { owner: string; repo: string; number: number } | undefined {
  const ref = parseSessionGithubRef(key);
  if (!ref || ref.surface !== "issue") {
    return undefined;
  }
  return { owner: ref.owner, repo: ref.repo, number: ref.number };
}

export function refFromChannelState(
  state: Record<string, unknown> | undefined,
): SessionGithubRef | undefined {
  if (!state) {
    return undefined;
  }
  const owner = typeof state.owner === "string" ? state.owner : undefined;
  const repo = typeof state.repo === "string" ? state.repo : undefined;
  const number =
    typeof state.number === "number"
      ? state.number
      : typeof state.discussionNumber === "number"
        ? state.discussionNumber
        : undefined;
  const surface: GithubSurface =
    state.surface === "discussion"
      ? "discussion"
      : typeof state.discussionNumber === "number"
        ? "discussion"
        : "issue";
  if (!owner || !repo || number === undefined) {
    return undefined;
  }
  return {
    owner,
    repo,
    surface,
    number,
    ...(typeof state.url === "string" ? { url: state.url } : {}),
    ...(typeof state.discussionNodeId === "string"
      ? { discussionNodeId: state.discussionNodeId }
      : {}),
    ...(typeof state.authorLogin === "string"
      ? { authorLogin: state.authorLogin }
      : {}),
  };
}

export function jsonState(
  fields: Record<string, string | number | boolean | null>,
): Record<string, string | number | boolean | null> {
  const out: Record<string, string | number | boolean | null> = {};
  for (const [k, v] of Object.entries(fields)) {
    if (v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}
