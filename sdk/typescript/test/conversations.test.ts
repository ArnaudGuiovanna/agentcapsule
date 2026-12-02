import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AgentCapsule, AgentCapsuleError, FeatureUnavailableError, newConversationId, type Conversation } from "@agentcapsule/sdk";
import { json, problem, quickRetry, startServer, type Recorded } from "./helpers.js";

const TOKEN = "test-token-conversations"; // gitleaks:allow test fixture, not a credential
const AGENT = `agt_${"b".repeat(32)}`;
const CONV = "conv_0123456789abcdef0123456789abcdef";

function conversation(id: string, last: string, cursor = `c.${Buffer.from(`1764579900000000:${id}`).toString("base64url")}`): Conversation {
  return {
    cursor,
    conversation_id: id,
    agent_id: AGENT,
    invocation_count: 2,
    first_invocation_id: `op_${"1".repeat(32)}`,
    first_invocation_at: "2026-12-01T09:00:00Z",
    last_invocation_id: last,
    last_invocation_at: "2026-12-01T09:05:00Z",
    last_state: "completed",
  };
}

async function lab(release: string | undefined, answer: (req: Recorded) => [number, unknown]) {
  const server = await startServer(
    (req, res) => {
      const [status, body] = answer(req);
      if (status >= 400) return problem(res, status, "not_found");
      json(res, status, body);
    },
    { version: release === undefined ? { api_major: 1, cli_protocol: 1 } : { api_major: 1, cli_protocol: 1, release } },
  );
  const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true, retry: quickRetry });
  return { server, capsule };
}

const invalid = (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument";

describe("conversations", () => {
  it("generates unguessable conversation IDs in the label's form", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 100; i++) {
      const id = newConversationId();
      assert.match(id, /^conv_[0-9a-f]{32}$/);
      seen.add(id);
    }
    assert.equal(seen.size, 100);
  });

  it("labels an invocation, filters the list and pages through conversations", async () => {
    const pages = [
      { items: [conversation("conv-b", "op_b"), conversation("conv-a", "op_a")] },
      { items: [conversation("conv-0", "op_0")] },
    ];
    const { server, capsule } = await lab("v0.1.22", (req) => {
      if (req.method === "POST") return [202, { id: "op_new", agent_id: AGENT, state: "accepted", result_available: false, conversation_id: CONV }];
      if (req.url.includes("/conversations")) return [200, req.url.includes("after=") ? pages[1] : pages[0]];
      return [200, { items: [] }];
    });
    try {
      const created = await capsule.invoke(AGENT, { conversation_id: CONV, content: [{ type: "text", text: "Hello" }] }, { idempotencyKey: "first-message" });
      assert.equal(created.conversation_id, CONV);
      assert.deepEqual(JSON.parse(server.requests[0]!.body), { conversation_id: CONV, content: [{ type: "text", text: "Hello" }] });

      server.requests.length = 0;
      for await (const _ of capsule.listInvocations(AGENT, { conversationId: CONV, state: "completed" })) assert.fail("no items");
      await capsule.listInvocationsPage(AGENT, { conversationId: CONV, limit: 5 });
      assert.deepEqual(server.requests.map((r) => r.url), [
        `/v1/agents/${AGENT}/invocations?state=completed&conversation_id=${CONV}&limit=100`,
        `/v1/agents/${AGENT}/invocations?conversation_id=${CONV}&limit=5`,
      ]);

      server.requests.length = 0;
      const all: string[] = [];
      for await (const c of capsule.listConversations(AGENT, { pageSize: 2 })) all.push(c.conversation_id);
      assert.deepEqual(all, ["conv-b", "conv-a", "conv-0"]);
      const page = await capsule.listConversationsPage(AGENT, { limit: 2 });
      // The next page starts after the last item's position, not its label
      // (review R2 #8): a conversation with new activity does not repeat.
      const cursor = conversation("conv-a", "op_a").cursor;
      assert.equal(page.nextCursor, cursor);
      assert.deepEqual(server.requests.map((r) => r.url), [
        `/v1/agents/${AGENT}/conversations?limit=2`,
        `/v1/agents/${AGENT}/conversations?after=${cursor}&limit=2`,
        `/v1/agents/${AGENT}/conversations?limit=2`,
      ]);
      // A label is still accepted as a position.
      await capsule.listConversationsPage(AGENT, { after: "conv-a", limit: 2 });
      await capsule.listConversationsPage(AGENT, { after: cursor, limit: 2 });
      assert.ok(server.requests.every((r) => r.headers.authorization === `Bearer ${TOKEN}`));
    } finally {
      await server.close();
    }
  });

  it("refuses a malformed label before sending anything", async () => {
    const { server, capsule } = await lab("v0.1.22", () => [200, { items: [] }]);
    try {
      for (const bad of ["", "a b", "x".repeat(65), "conv/1", "é", 7]) {
        await assert.rejects(capsule.invoke(AGENT, { conversation_id: bad as string, content: [{ type: "text", text: "x" }] }), invalid);
        await assert.rejects(capsule.listInvocationsPage(AGENT, { conversationId: bad as string }), invalid);
        await assert.rejects(capsule.listConversationsPage(AGENT, { after: bad as string }), invalid);
      }
      for (const bad of ["c.", "c.a b", `c.${"x".repeat(199)}`, "c.a.b"]) {
        await assert.rejects(capsule.listConversationsPage(AGENT, { after: bad }), invalid);
      }
      assert.equal(server.requests.length, 0);
    } finally {
      await server.close();
    }
  });

  it("never sends a label or a filter to a release that would ignore or refuse it", async () => {
    const { server, capsule } = await lab("v0.1.21", () => [202, { id: "op_old", agent_id: AGENT, state: "accepted", result_available: false }]);
    try {
      const unavailable = (e: unknown) => e instanceof FeatureUnavailableError && e.since === "v0.1.22" && e.serverRelease === "v0.1.21";
      await assert.rejects(capsule.invoke(AGENT, { conversation_id: CONV, content: [{ type: "text", text: "x" }] }), unavailable);
      await assert.rejects(capsule.listInvocationsPage(AGENT, { conversationId: CONV }), unavailable);
      await assert.rejects(capsule.listInvocations(AGENT, { conversationId: CONV }).next(), unavailable);
      await assert.rejects(capsule.listConversationsPage(AGENT), unavailable);
      await assert.rejects(capsule.listConversations(AGENT).next(), unavailable);
      assert.equal(server.requests.length, 0);
      // Without a label, nothing changes on an older release.
      assert.equal((await capsule.invoke(AGENT, "plain")).id, "op_old");
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });
});
