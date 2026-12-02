import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { after, before, beforeEach, describe, it } from "node:test";
import {
  ActivationFailedError,
  ActivationRequiredError,
  AgentCapsule,
  AgentCapsuleError,
  ApiError,
  ProblemCode,
  isApiError,
  parseAppConnection,
  type Activation,
  type Invocation,
} from "@agentcapsule/sdk";
import { UUID, json, problem, quickRetry, startServer, type MockServer, type Recorded } from "./helpers.js";

const TOKEN = "test-token-person"; // gitleaks:allow test fixture, not a credential
const PROOF = "pr00f-Secret_value-0123456789abcdefghijklmnop"; // gitleaks:allow test fixture, not a credential
const hex = (c: string) => c.repeat(32);
const APP = `app_${hex("a")}`;
const AGENT = `agt_${hex("b")}`;
const INV = `op_${hex("c")}`;
const ATT = `att_${hex("d")}`;
const ACT = `act_${hex("e")}`;
const REQ = `arq_${hex("f")}`;
const POL = `pol_${hex("1")}`;
const TEAM = `team_${hex("2")}`;

function invocation(state: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { id: INV, agent_id: AGENT, state, result_available: state === "completed", ...extra };
}

function activation(state: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: ACT,
    application_id: APP,
    policy_id: POL,
    principal_id: `prn_${hex("3")}`,
    version: 1,
    disabled: false,
    state,
    agents: { personal: AGENT },
    admitted_work: { pending: 0, running: 0 },
    ...extra,
  };
}

/** Canned answers by "METHOD /path" (query left out). */
const ROUTES: Record<string, [number, unknown]> = {
  "GET /v1/organizations/current": [200, { organization: { id: "org_1", name: "Acme" }, principal_id: "prn_1", display_name: "Alice", role: "agent_user" }],
  "GET /v1/agents": [200, { items: [{ id: AGENT, name: "support", state: "READY" }] }],
  [`GET /v1/agents/${AGENT}`]: [200, { id: AGENT, name: "support", state: "READY" }],
  [`GET /v1/agents/${AGENT}/capabilities`]: [200, { agent_id: AGENT, effective: ["stream.output"] }],
  [`GET /v1/agents/${AGENT}/directory`]: [200, { agent_id: AGENT, visible: true, publication: "published" }],
  [`GET /v1/agents/${AGENT}/inbound`]: [200, { agent_id: AGENT, mode: "manual" }],
  [`POST /v1/agents/${AGENT}/invocations`]: [202, invocation("accepted")],
  [`GET /v1/agents/${AGENT}/invocations`]: [200, { items: [invocation("completed")] }],
  [`GET /v1/invocations/${INV}`]: [200, invocation("working")],
  [`POST /v1/invocations/${INV}/cancel`]: [200, invocation("canceled")],
  [`GET /v1/invocations/${INV}/result`]: [200, { content: [{ type: "text", text: "private answer" }] }],
  [`POST /v1/invocations/${INV}/result/link`]: [201, { url: "/v1/downloads/dl_result", expires_at: "2026-11-30T22:47:17.437592+01:00" }],
  [`POST /v1/agents/${AGENT}/attachments`]: [201, { id: ATT, agent_id: AGENT, name: "annual report.pdf", state: "pending" }],
  [`GET /v1/attachments/${ATT}`]: [200, { id: ATT, agent_id: AGENT, state: "pending" }],
  [`DELETE /v1/attachments/${ATT}`]: [200, { id: ATT, agent_id: AGENT, state: "purged" }],
  [`POST /v1/attachments/${ATT}/link`]: [201, { url: "/v1/downloads/dl_file", expires_at: "2026-11-30T22:47:17+01:00" }],
  [`POST /v1/applications/${APP}/invitations`]: [201, { id: `ivt_${hex("4")}`, proof: PROOF, expires_at: "2026-12-01T10:00:00+01:00" }],
  [`POST /v1/applications/${APP}/accept`]: [200, activation("preparing", { retry_after_seconds: 5 })],
  [`GET /v1/applications/${APP}/activations/${ACT}`]: [200, activation("ready")],
  [`GET /v1/agents/${AGENT}/held-requests`]: [200, { items: [{ id: REQ, sender_agent_id: `agt_${hex("5")}`, created_at: "x", expires_at: "y" }] }],
  [`POST /v1/agents/${AGENT}/held-requests/${REQ}/accept`]: [200, { request_id: REQ, state: "DELIVERING" }],
  [`POST /v1/agents/${AGENT}/held-requests/${REQ}/decline`]: [200, { request_id: REQ, state: "DECLINED" }],
  [`GET /v1/agents/${AGENT}/requests/${REQ}/diagnostics`]: [200, { request_id: REQ, state: "PENDING_APPROVAL", consent: "pending" }],
};

function route(req: Recorded): string {
  return `${req.method} ${req.url.split("?")[0]}`;
}

describe("person client routes", () => {
  let server: MockServer;
  let capsule: AgentCapsule;
  before(async () => {
    server = await startServer((req, res) => {
      const answer = ROUTES[route(req)];
      if (!answer) return problem(res, 404, "not_found");
      json(res, answer[0], answer[1]);
    });
    capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, applicationId: APP, allowInsecureLoopback: true, retry: quickRetry });
  });
  after(() => server.close());
  beforeEach(() => {
    server.requests.length = 0;
  });

  /** The one request the last call sent. */
  function sent(): Recorded {
    assert.equal(server.requests.length, 1, server.requests.map(route).join(", "));
    const req = server.requests[0]!;
    assert.equal(req.headers.authorization, `Bearer ${TOKEN}`);
    return req;
  }

  function read(method: string, url: string): Recorded {
    const req = sent();
    assert.equal(`${req.method} ${req.url}`, `${method} ${url}`);
    assert.equal(req.headers["idempotency-key"], undefined, "a read carries no key");
    assert.equal(req.body, "");
    return req;
  }

  function mutation(method: string, url: string, body: unknown, key: RegExp | string = UUID): Recorded {
    const req = sent();
    assert.equal(`${req.method} ${req.url}`, `${method} ${url}`);
    if (typeof key === "string") assert.equal(req.headers["idempotency-key"], key);
    else assert.match(String(req.headers["idempotency-key"]), key);
    if (body === undefined) {
      assert.equal(req.body, "");
    } else {
      assert.equal(req.headers["content-type"], "application/json");
      assert.deepEqual(JSON.parse(req.body), body);
    }
    return req;
  }

  it("reads the current organization", async () => {
    assert.equal((await capsule.currentOrganization()).principal_id, "prn_1");
    read("GET", "/v1/organizations/current");
  });

  it("lists and reads agents", async () => {
    const all = [];
    for await (const agent of capsule.listAgents()) all.push(agent.id);
    assert.deepEqual(all, [AGENT]);
    read("GET", "/v1/agents?limit=100");
    server.requests.length = 0;
    const page = await capsule.listAgentsPage({ after: `agt_${hex("0")}`, limit: 1 });
    assert.deepEqual(page.items.map((a) => a.id), [AGENT]);
    assert.equal(page.nextCursor, AGENT);
    read("GET", `/v1/agents?after=agt_${hex("0")}&limit=1`);
    server.requests.length = 0;
    assert.equal((await capsule.getAgent(AGENT)).name, "support");
    read("GET", `/v1/agents/${AGENT}`);
  });

  it("reads an agent's capabilities, directory entry and inbound policy", async () => {
    assert.deepEqual((await capsule.getAgentCapabilities(AGENT)).effective, ["stream.output"]);
    read("GET", `/v1/agents/${AGENT}/capabilities`);
    server.requests.length = 0;
    assert.equal((await capsule.getAgentDirectory(AGENT)).publication, "published");
    read("GET", `/v1/agents/${AGENT}/directory`);
    server.requests.length = 0;
    assert.equal((await capsule.getAgentInbound(AGENT)).mode, "manual");
    read("GET", `/v1/agents/${AGENT}/inbound`);
  });

  it("invokes with text", async () => {
    const created = await capsule.invoke(AGENT, "Hello");
    assert.equal(created.state, "accepted");
    mutation("POST", `/v1/agents/${AGENT}/invocations`, { content: [{ type: "text", text: "Hello" }] });
  });

  it("invokes with text and JSON parts, attachments and every documented option", async () => {
    const runAt = new Date("2026-12-01T09:00:00.000Z");
    await capsule.invoke(
      AGENT,
      {
        content: [
          { type: "text", text: "Total these rows." },
          { type: "json", json: { rows: [{ id: 1, amount: 12.5 }] } },
        ],
        attachments: [ATT],
        ttl_seconds: 600,
        run_at: runAt,
        work_timeout_seconds: 120,
      },
      { idempotencyKey: "invoke-total-rows" },
    );
    mutation(
      "POST",
      `/v1/agents/${AGENT}/invocations`,
      {
        content: [
          { type: "text", text: "Total these rows." },
          { type: "json", json: { rows: [{ id: 1, amount: 12.5 }] } },
        ],
        attachments: [ATT],
        ttl_seconds: 600,
        run_at: "2026-12-01T09:00:00.000Z",
        work_timeout_seconds: 120,
      },
      "invoke-total-rows",
    );
  });

  it("refuses an invocation without content, before sending it", async () => {
    for (const bad of [{ content: [] }, { content: [{ type: "json", json: undefined }] }, ""] as const) {
      await assert.rejects(capsule.invoke(AGENT, bad as never), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
    }
    assert.equal(server.requests.length, 0);
  });

  it("reads, lists and cancels invocations", async () => {
    assert.equal((await capsule.getInvocation(INV)).state, "working");
    read("GET", `/v1/invocations/${INV}`);
    server.requests.length = 0;
    const listed: Invocation[] = [];
    for await (const item of capsule.listInvocations(AGENT, { state: "completed" })) listed.push(item);
    assert.equal(listed.length, 1);
    read("GET", `/v1/agents/${AGENT}/invocations?state=completed&limit=100`);
    server.requests.length = 0;
    const page = await capsule.listInvocationsPage(AGENT, { state: "failed", limit: 5 });
    assert.equal(page.nextCursor, undefined);
    read("GET", `/v1/agents/${AGENT}/invocations?state=failed&limit=5`);
    server.requests.length = 0;
    assert.equal((await capsule.cancelInvocation(INV)).state, "canceled");
    mutation("POST", `/v1/invocations/${INV}/cancel`, undefined);
  });

  it("reads a result and mints its download link without a key", async () => {
    assert.deepEqual(await capsule.getResult(INV), { content: [{ type: "text", text: "private answer" }] });
    read("GET", `/v1/invocations/${INV}/result`);
    server.requests.length = 0;
    const link = await capsule.createResultLink(INV, { ttlSeconds: 60 });
    assert.equal(link.url, "/v1/downloads/dl_result");
    assert.equal(link.href, `${server.url}/v1/downloads/dl_result`);
    const req = sent();
    assert.equal(`${req.method} ${req.url}`, `POST /v1/invocations/${INV}/result/link?ttl_seconds=60`);
    assert.equal(req.headers["idempotency-key"], undefined, "minting stores nothing and takes no key");
    assert.equal(req.body, "");
  });

  it("uploads an attachment with its name, media type and digest", async () => {
    const bytes = new TextEncoder().encode("%PDF-1.7 annual report");
    const file = await capsule.uploadAttachment(AGENT, { data: bytes, name: "annual report.pdf", mediaType: "application/pdf" }, { ttlSeconds: 600 });
    assert.equal(file.id, ATT);
    const req = sent();
    assert.equal(`${req.method} ${req.url}`, `POST /v1/agents/${AGENT}/attachments?ttl_seconds=600`);
    assert.match(String(req.headers["idempotency-key"]), UUID);
    assert.equal(req.headers["content-type"], "application/pdf");
    assert.equal(req.headers["x-attachment-name"], "annual%20report.pdf");
    assert.equal(req.headers["x-content-sha256"], createHash("sha256").update(bytes).digest("hex"));
    assert.equal(req.body, "%PDF-1.7 annual report");
  });

  it("takes a File's name and type, and sends no digest when asked", async () => {
    const data = new File(["a,b\n1,2\n"], "rows é.csv", { type: "Text/CSV;charset=UTF-8" });
    await capsule.uploadAttachment(AGENT, { data }, { computeSha256: false, idempotencyKey: "upload-rows" });
    const req = sent();
    assert.equal(req.headers["content-type"], "text/csv");
    assert.equal(req.headers["x-attachment-name"], "rows%20%C3%A9.csv");
    assert.equal(req.headers["x-content-sha256"], undefined);
    assert.equal(req.headers["idempotency-key"], "upload-rows");
    assert.equal(req.body, "a,b\n1,2\n");
  });

  it("refuses an attachment name the API refuses, before sending it", async () => {
    for (const name of ["", ".", "..", "a/b", "a\\b", "line\nbreak", "x".repeat(201),
      "invoice\u202efdp.exe", "a\u200bb.txt", "a\u2028b", "x\u0085y", "notes.", "notes ", "CON", "lpt1.txt", "Aux .md"]) {
      await assert.rejects(capsule.uploadAttachment(AGENT, { data: "x", name }), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument", JSON.stringify(name));
    }
    await assert.rejects(capsule.uploadAttachment(AGENT, { data: "x" }), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument", "a name is required");
    assert.equal(server.requests.length, 0);
  });

  it("reads, deletes and links an attachment", async () => {
    assert.equal((await capsule.getAttachment(ATT)).state, "pending");
    read("GET", `/v1/attachments/${ATT}`);
    server.requests.length = 0;
    assert.equal((await capsule.deleteAttachment(ATT)).state, "purged");
    mutation("DELETE", `/v1/attachments/${ATT}`, undefined);
    server.requests.length = 0;
    const link = await capsule.createAttachmentLink(ATT);
    assert.equal(link.href, `${server.url}/v1/downloads/dl_file`);
    const req = sent();
    assert.equal(`${req.method} ${req.url}`, `POST /v1/attachments/${ATT}/link`);
    assert.equal(req.headers["idempotency-key"], undefined);
  });

  it("resolves download links under the base URL, and nothing else", () => {
    assert.equal(capsule.downloadUrl("/v1/downloads/dl_abc"), `${server.url}/v1/downloads/dl_abc`);
    assert.equal(capsule.downloadUrl({ url: "/v1/downloads/dl_abc" }), `${server.url}/v1/downloads/dl_abc`);
    for (const bad of ["/v1/agents", "https://evil.test/v1/downloads/dl_x", "/v1/downloads/", "/v1/downloads/a/b"]) {
      assert.throws(() => capsule.downloadUrl(bad), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument", bad);
    }
  });

  it("invites a member as a manager and returns the secret proof", async () => {
    const invitation = await capsule.invite({ email: "alice@acme.test", policy_id: POL, team_id: TEAM, expires_at: new Date("2026-12-01T09:00:00.000Z") }, { idempotencyKey: "invite-alice-support" });
    assert.equal(invitation.proof, PROOF);
    mutation(
      "POST",
      `/v1/applications/${APP}/invitations`,
      { email: "alice@acme.test", policy_id: POL, team_id: TEAM, expires_at: "2026-12-01T09:00:00.000Z" },
      "invite-alice-support",
    );
  });

  it("accepts an invitation with the proof in the body only, and reads the activation", async () => {
    const accepted = await capsule.acceptInvitation(PROOF);
    assert.equal(accepted.state, "preparing");
    const req = mutation("POST", `/v1/applications/${APP}/accept`, { proof: PROOF });
    assert.ok(!req.url.includes(PROOF));
    server.requests.length = 0;
    assert.equal((await capsule.getActivation(ACT)).state, "ready");
    read("GET", `/v1/applications/${APP}/activations/${ACT}`);
  });

  it("takes the application per call, and needs one", async () => {
    const other = `app_${hex("9")}`;
    const bare = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
    await assert.rejects(bare.getActivation(ACT), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
    assert.equal(server.requests.length, 0);
    await assert.rejects(capsule.getActivation(ACT, { applicationId: other }), (e: unknown) => isApiError(e, "not_found"));
    assert.equal(server.requests[0]!.url, `/v1/applications/${other}/activations/${ACT}`);
  });

  it("refuses a malformed proof without repeating it", async () => {
    for (const bad of ["", "has space", "line\nbreak", "x".repeat(600)]) {
      await assert.rejects(capsule.acceptInvitation(bad), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument" && (bad === "" || !e.message.includes(bad)));
    }
    assert.equal(server.requests.length, 0);
  });

  it("lists, accepts and declines held requests with an empty body", async () => {
    const held = [];
    for await (const item of capsule.listHeldRequests(AGENT)) held.push(item.id);
    assert.deepEqual(held, [REQ]);
    read("GET", `/v1/agents/${AGENT}/held-requests?limit=100`);
    server.requests.length = 0;
    const page = await capsule.listHeldRequestsPage(AGENT, { limit: 1 });
    assert.equal(page.nextCursor, REQ);
    server.requests.length = 0;
    assert.equal((await capsule.acceptHeldRequest(AGENT, REQ)).state, "DELIVERING");
    mutation("POST", `/v1/agents/${AGENT}/held-requests/${REQ}/accept`, {});
    server.requests.length = 0;
    assert.equal((await capsule.declineHeldRequest(AGENT, REQ, { idempotencyKey: "decline-1" })).state, "DECLINED");
    mutation("POST", `/v1/agents/${AGENT}/held-requests/${REQ}/decline`, {}, "decline-1");
    server.requests.length = 0;
    assert.equal((await capsule.getRequestDiagnostics(AGENT, REQ)).consent, "pending");
    read("GET", `/v1/agents/${AGENT}/requests/${REQ}/diagnostics`);
  });

  it("builds from the developer handoff", () => {
    const connection = parseAppConnection({
      version: 1,
      data: {
        api_url: "https://paas.acme.test",
        application_id: APP,
        organization_id: `org_${hex("6")}`,
        issuer: "https://idp.acme.test/realms/agentcapsule",
        discovery_url: "https://idp.acme.test/realms/agentcapsule/.well-known/openid-configuration",
        client_id: "monapp",
        audience: "agentcapsule-api",
        redirect_uris: ["https://app.acme.test/callback"],
        policy_ids: [POL],
        status: "active",
        response_type: "code",
        code_challenge_method: "S256",
      },
    });
    const fromHandoff = AgentCapsule.fromConnection(connection, { token: TOKEN });
    assert.equal(fromHandoff.baseUrl, "https://paas.acme.test");
    assert.equal(fromHandoff.applicationId, APP);
  });
});

describe("person client errors", () => {
  it("maps 403 activation_required to ActivationRequiredError, and only that", async () => {
    const server = await startServer((req, res) => {
      if (req.url.startsWith("/v1/agents")) return problem(res, 403, "activation_required");
      problem(res, 403, "forbidden");
    });
    try {
      const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
      await assert.rejects(capsule.getAgent(AGENT), (e: unknown) => {
        assert.ok(e instanceof ActivationRequiredError);
        assert.ok(e instanceof ApiError, "still an ApiError");
        assert.equal(e.code, ProblemCode.ACTIVATION_REQUIRED);
        assert.equal(e.status, 403);
        assert.equal(e.requestId, "feedfacecafebeef");
        assert.match(e.message, /invitation/);
        return true;
      });
      await assert.rejects(capsule.currentOrganization(), (e: unknown) => isApiError(e, "forbidden") && !(e instanceof ActivationRequiredError));
      assert.equal(server.requests.length, 2, "no retry of a 403");
    } finally {
      await server.close();
    }
  });

  it("never puts the proof in an error", async () => {
    const server = await startServer((_req, res) => problem(res, 404, "not_found"));
    try {
      const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, applicationId: APP, allowInsecureLoopback: true });
      await assert.rejects(capsule.acceptInvitation(PROOF), (e: unknown) => isApiError(e, "not_found") && !String(e).includes(PROOF) && !String((e as Error).stack).includes(PROOF));
    } finally {
      await server.close();
    }
  });
});

describe("waiting", () => {
  it("polls an invocation until it ends, through a lost rerun", async () => {
    const states = [invocation("accepted"), invocation("working"), invocation("lost"), invocation("completed")];
    const server = await startServer((_req, res, index) => json(res, 200, states[Math.min(index, states.length - 1)]));
    try {
      const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
      const seen: string[] = [];
      const done = await capsule.waitForInvocation(INV, { initialDelayMs: 1, maxDelayMs: 2, onUpdate: (i) => seen.push(i.state) });
      assert.equal(done.state, "completed");
      assert.deepEqual(seen, ["accepted", "working", "lost", "completed"]);
      assert.ok(server.requests.every((r) => r.method === "GET" && r.url === `/v1/invocations/${INV}`));
    } finally {
      await server.close();
    }
  });

  it("returns a lost invocation that will not run again, and a failure", async () => {
    for (const final of [invocation("lost", { error_code: "requester_revoked" }), invocation("failed", { error_code: "work_timeout" }), invocation("expired"), invocation("canceled")]) {
      const server = await startServer((_req, res) => json(res, 200, final));
      try {
        const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
        assert.equal((await capsule.waitForInvocation(INV, { initialDelayMs: 1 })).state, final.state);
        assert.equal(server.requests.length, 1);
      } finally {
        await server.close();
      }
    }
  });

  it("stops waiting when the signal aborts", async () => {
    const server = await startServer((_req, res) => json(res, 200, invocation("working")));
    try {
      const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
      await assert.rejects(capsule.waitForInvocation(INV, { signal: AbortSignal.timeout(50), initialDelayMs: 5, maxDelayMs: 5 }), (e: unknown) => e instanceof Error && e.name === "TimeoutError");
    } finally {
      await server.close();
    }
  });

  it("waits for an activation through preparing and waiting_capacity", async () => {
    const states = [activation("preparing", { reason: "allocating", retry_after_seconds: 0 }), activation("waiting_capacity", { reason: "pool", retry_after_seconds: 0 }), activation("ready")];
    const server = await startServer((_req, res, index) => json(res, 200, states[Math.min(index, 2)], { "Retry-After": "5" }));
    try {
      const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, applicationId: APP, allowInsecureLoopback: true });
      const seen: string[] = [];
      const ready: Activation = await capsule.waitForActivation(ACT, { minDelayMs: 1, onUpdate: (a) => seen.push(a.state) });
      assert.equal(ready.state, "ready");
      assert.deepEqual(seen, ["preparing", "waiting_capacity", "ready"]);
      assert.equal(server.requests.length, 3);
      assert.ok(server.requests.every((r) => r.url === `/v1/applications/${APP}/activations/${ACT}`));
    } finally {
      await server.close();
    }
  });

  it("reports a failed or disabled activation", async () => {
    for (const [state, code] of [["failed", "activation_failed"], ["disabled", "activation_disabled"]] as const) {
      const server = await startServer((_req, res) => json(res, 200, activation(state, { reason: "agent_unavailable" })));
      try {
        const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, applicationId: APP, allowInsecureLoopback: true });
        await assert.rejects(capsule.waitForActivation(ACT, { minDelayMs: 1 }), (e: unknown) => {
          assert.ok(e instanceof ActivationFailedError);
          assert.equal(e.code, code);
          assert.equal(e.activation.reason, "agent_unavailable");
          return true;
        });
      } finally {
        await server.close();
      }
    }
  });
});
