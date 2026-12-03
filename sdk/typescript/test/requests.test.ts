import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AgentCapsule, AgentCapsuleError, FINAL_REQUEST_STATES, FeatureUnavailableError, type RequestActivity } from "@agentcapsule/sdk";
import { json, problem, quickRetry, startServer, type Recorded } from "./helpers.js";

const TOKEN = "test-token-requests"; // gitleaks:allow test fixture, not a credential
const hex = (c: string) => c.repeat(32);
const AGENT = `agt_${hex("b")}`;
const PEER = `agt_${hex("9")}`;
const REQ = `arq_${hex("f")}`;
const INV = `op_${hex("c")}`;

const received = { id: REQ, sender_agent_id: PEER, requested_by: `prn_${hex("1")}`, state: "PENDING_APPROVAL", created_at: "2026-12-01T09:00:00Z",
  expires_at: "2026-12-01T10:00:00Z", brief_status: "shared", brief: "Check two budget lines.", steps: 0, journal_available: false };
const sent = { id: REQ, sender_agent_id: AGENT, recipient_agent_id: PEER, invocation_id: INV, state: "REPLIED", created_at: "2026-12-01T09:00:00Z",
  expires_at: "2026-12-01T10:00:00Z", brief_status: "private", steps: 4 };
const step = (seq: number, phase: "start" | "end", extra: Record<string, unknown> = {}) =>
  ({ seq, run: 1, call: 1, tool: "write", phase, at: "2026-12-01T09:00:01Z", ...extra });

async function lab(release: string | undefined, answer: (req: Recorded, index: number) => [number, unknown]) {
  const server = await startServer(
    (req, res, index) => {
      const [status, body] = answer(req, index);
      if (status >= 400) return problem(res, status, "not_found");
      json(res, status, body);
    },
    { version: release === undefined ? { api_major: 1, cli_protocol: 1 } : { api_major: 1, cli_protocol: 1, release } },
  );
  const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true, retry: quickRetry });
  return { server, capsule };
}

const invalid = (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument";

describe("requests between agents (ADR 026)", () => {
  it("reads both sides' views on their routes", async () => {
    const { server, capsule } = await lab("v0.1.22", (req) => {
      const path = req.url.split("?")[0];
      if (path === `/v1/agents/${AGENT}/received-requests`) return [200, { items: [received] }];
      if (path === `/v1/agents/${AGENT}/received-requests/${REQ}/activity`)
        return [200, { request_id: REQ, state: "DELIVERING", steps: [step(3, "start", { path: "a.md" })], steps_truncated: false }];
      if (path === "/v1/sent-requests") return [200, { items: [sent] }];
      if (path === `/v1/sent-requests/${REQ}`) return [200, { ...sent, brief: "Mine.", reply: { content: [{ type: "text", text: "Paris" }] } }];
      if (path === `/v1/sent-requests/${REQ}/activity`) return [200, { request_id: REQ, state: "REPLIED", steps: [step(1, "start")], steps_truncated: false }];
      return [404, null];
    });
    try {
      const items = [];
      for await (const r of capsule.listReceivedRequests(AGENT)) items.push(r);
      assert.equal(items[0]?.brief, "Check two budget lines.");
      assert.equal(server.requests[0]?.url, `/v1/agents/${AGENT}/received-requests?limit=100`);
      const page = await capsule.listReceivedRequestsPage(AGENT, { limit: 1 });
      assert.equal(page.nextCursor, REQ);
      const activity = await capsule.getReceivedRequestActivity(AGENT, REQ, { after: 2, limit: 50 });
      assert.equal(activity.steps[0]?.path, "a.md");
      assert.equal(server.requests.at(-1)?.url, `/v1/agents/${AGENT}/received-requests/${REQ}/activity?after=2&limit=50`);
      const mine = [];
      for await (const r of capsule.listSentRequests({ agentId: AGENT, pageSize: 10 })) mine.push(r);
      assert.equal(mine[0]?.invocation_id, INV);
      assert.equal(server.requests.at(-1)?.url, `/v1/sent-requests?agent_id=${AGENT}&limit=10`);
      const one = await capsule.getSentRequest(REQ);
      assert.equal(one.reply?.content[0]?.type, "text");
      assert.equal((await capsule.getSentRequestActivity(REQ)).steps.length, 1);
      assert.equal(server.requests.at(-1)?.url, `/v1/sent-requests/${REQ}/activity?after=0&limit=1000`);
      for (const r of server.requests) assert.equal(r.method, "GET");
    } finally {
      await server.close();
    }
  });

  it("shares a brief, an invocation's briefs, and starts a task that shares them", async () => {
    const { server, capsule } = await lab("v0.1.22", (req) => {
      if (req.url === `/v1/sent-requests/${REQ}/share-brief`) return [200, { request_id: REQ, brief_status: "shared" }];
      if (req.url === `/v1/invocations/${INV}/share-request-briefs`) return [200, { invocation_id: INV, share_request_briefs: true }];
      if (req.url === `/v1/agents/${AGENT}/invocations`) return [202, { id: INV, agent_id: AGENT, state: "accepted", result_available: false }];
      return [404, null];
    });
    try {
      assert.equal((await capsule.shareRequestBrief(REQ, { idempotencyKey: "share-1" })).brief_status, "shared");
      assert.equal(server.requests[0]?.method, "POST");
      assert.equal(server.requests[0]?.body, "{}");
      assert.equal(server.requests[0]?.headers["idempotency-key"], "share-1");
      assert.equal((await capsule.shareRequestBriefs(INV)).share_request_briefs, true);
      assert.ok(server.requests[1]?.headers["idempotency-key"]);
      server.requests.length = 0;
      // One request: the task and the share are admitted together, or
      // neither (review R3 #8), with one idempotency key.
      const inv = await capsule.invokeSharingRequestBriefs(AGENT, "Ask the finance agent.", { idempotencyKey: "start-1" });
      assert.equal(inv.id, INV);
      assert.deepEqual(server.requests.map((r) => `${r.method} ${r.url}`), [`POST /v1/agents/${AGENT}/invocations`]);
      assert.deepEqual(JSON.parse(server.requests[0]!.body), { content: [{ type: "text", text: "Ask the finance agent." }], share_request_briefs: true });
      assert.equal(server.requests[0]!.headers["idempotency-key"], "start-1");
      server.requests.length = 0;
      await capsule.invokeSharingRequestBriefs(AGENT, { content: [{ type: "text", text: "Again." }], conversation_id: "conv-1" });
      assert.deepEqual(JSON.parse(server.requests[0]!.body), { content: [{ type: "text", text: "Again." }], conversation_id: "conv-1", share_request_briefs: true });
    } finally {
      await server.close();
    }
  });

  it("refuses, without sending it, a view an older release does not serve", async () => {
    const { server, capsule } = await lab("v0.1.21", () => [200, { items: [] }]);
    try {
      await assert.rejects(capsule.listReceivedRequestsPage(AGENT), FeatureUnavailableError);
      await assert.rejects(capsule.getSentRequest(REQ), FeatureUnavailableError);
      await assert.rejects(capsule.shareRequestBrief(REQ), FeatureUnavailableError);
      await assert.rejects(capsule.getReceivedRequestActivity(AGENT, REQ), FeatureUnavailableError);
      // No task starts without its share on a release that cannot share.
      await assert.rejects(capsule.invokeSharingRequestBriefs(AGENT, "Ask."), FeatureUnavailableError);
      assert.equal(server.requests.length, 0);
    } finally {
      await server.close();
    }
  });

  it("checks its arguments", async () => {
    const { server, capsule } = await lab("v0.1.22", () => [200, {}]);
    try {
      await assert.rejects(capsule.getReceivedRequestActivity(AGENT, REQ, { after: -1 }), invalid);
      await assert.rejects(capsule.getSentRequestActivity(REQ, { limit: 1001 }), invalid);
      await assert.rejects(capsule.listSentRequestsPage({ limit: 101 }), invalid);
      await assert.rejects(capsule.followSentRequestActivity(REQ, { intervalMs: 10 }).next(), invalid);
      assert.equal(server.requests.length, 0);
    } finally {
      await server.close();
    }
  });

  it("follows the recipient's work until the request is final and its journal came", async () => {
    const journal = { run: 1, outcome: "completed", created: 1, modified: 0, deleted: 0, complete: true,
      changes: [{ change: "created", path: "a.md", size_bytes: 3 }], at: "2026-12-01T09:00:09Z" };
    const pages: unknown[] = [
      { request_id: REQ, state: "DELIVERING", steps: [step(1, "start"), step(2, "end", { status: "ok", duration_ms: 4 })], steps_truncated: false },
      { request_id: REQ, state: "DELIVERING", steps: [], steps_truncated: false },
      { request_id: REQ, state: "REPLIED", steps: [], steps_truncated: false },
      { request_id: REQ, state: "REPLIED", steps: [], steps_truncated: false, journal },
    ];
    const { server, capsule } = await lab("v0.1.22", (_req, index) => [200, pages[Math.min(index, pages.length - 1)]]);
    try {
      const seen: RequestActivity[] = [];
      for await (const page of capsule.followReceivedRequestActivity(AGENT, REQ)) seen.push(page);
      assert.deepEqual(seen.map((p) => [p.state, p.steps.length, p.journal !== undefined]), [["DELIVERING", 2, false], ["REPLIED", 0, false], ["REPLIED", 0, true]]);
      assert.deepEqual(server.requests.map((r) => new URL(r.url, "http://x").searchParams.get("after")), ["0", "2", "2", "2"]);
      assert.ok(FINAL_REQUEST_STATES.includes("REPLIED"));
    } finally {
      await server.close();
    }
  });

  it("follows a sent request until it is final, without waiting for a journal", async () => {
    const { server, capsule } = await lab("v0.1.22", (_req, index) =>
      [200, { request_id: REQ, state: index === 0 ? "PENDING_APPROVAL" : "DECLINED", steps: [], steps_truncated: false }]);
    try {
      const states = [];
      for await (const page of capsule.followSentRequestActivity(REQ)) states.push(page.state);
      assert.deepEqual(states, ["PENDING_APPROVAL", "DECLINED"]);
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });
});
