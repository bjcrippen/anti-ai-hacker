import { defineEval, includes } from "@grok/agent-sdk/evals";

export default defineEval({
  tags: ["smoke"],
  description: "Looks up release notes knowledge for a version question.",
  async test(t) {
    await t.send(
      [
        "A user opened GitHub issue #999 asking: What changed in 0.1.11?",
        "Use lookup_knowledge, then post_public_reply with a short answer.",
        "Session is eval-only; tools should soft-skip GitHub writes.",
      ].join("\n"),
    );
    t.succeeded();
    t.calledTool("lookup_knowledge");
    t.calledTool("post_public_reply");
    t.check(t.reply, includes(/Automated AI response|0\.1\.11|lookup_knowledge/i));
  },
});
