import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import {
  AgentCapsuleError,
  ApiError,
  InvalidResponseError,
  NetworkError,
  ProblemCode,
  Transport,
  apiPath,
  isApiError,
} from "@agentcapsule/sdk";
import { UUID, delay, json, problem, quickRetry, startServer, type MockServer } from "./helpers.js";

const TOKEN = "test-token-1"; // gitleaks:allow test fixture, not a credential

function transport(server: MockServer, extra: Partial<ConstructorParameters<typeof Transport>[0]> = {}): Transport {
  return new Transport({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true, retry: quickRetry, ...extra });
}

describe("requests", () => {
  let server: MockServer;
  before(async () => {
    server = await startServer((req, res) => {
      if (req.url.startsWith("/v1/agents")) {
        json(res, 200, { items: [], url: req.url }, req.method === "POST" ? { "Idempotency-Replayed": "true" } : {});
        return;
      }
      json(res, 202, { ok: true });
    });
  });
  after(() => server.close());

  it("sends the bearer token, JSON headers and the query", async () => {
    const t = transport(server);
    const response = await t.request<{ url: string }>({
      method: "GET",
      path: apiPath`/v1/agents`,
      query: { after: "agt_1", limit: 2, skipped: undefined, flag: true },
    });
    assert.equal(response.status, 200);
    assert.equal(response.data.url, "/v1/agents?after=agt_1&limit=2&flag=true");
    assert.equal(response.requestId, "0123456789abcdef");
    assert.equal(response.replayed, false);
    assert.equal(response.idempotencyKey, undefined);
    const sent = server.requests.at(-1)!;
    assert.equal(sent.headers.authorization, `Bearer ${TOKEN}`);
    assert.match(String(sent.headers.accept), /application\/json/);
    assert.equal(sent.headers["idempotency-key"], undefined);
    assert.equal(sent.headers.cookie, undefined);
  });

  it("calls the token provider for every request", async () => {
    let calls = 0;
    const t = transport(server, { token: async () => `refreshed-${++calls}` });
    await t.json({ method: "GET", path: "/v1/agents" });
    await t.json({ method: "GET", path: "/v1/agents" });
    assert.equal(calls, 2);
    assert.equal(server.requests.at(-1)!.headers.authorization, "Bearer refreshed-2");
  });

  it("refuses a token that is empty or not a header value", async () => {
    for (const token of ["", "two words", "line\nbreak"]) {
      const t = transport(server, { token });
      await assert.rejects(t.json({ method: "GET", path: "/v1/agents" }), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_token");
    }
  });

  it("generates an Idempotency-Key for every mutation and encodes the body as JSON", async () => {
    const t = transport(server);
    const first = await t.request({ method: "POST", path: "/v1/agents/agt_1/invocations", body: { content: [] } });
    const second = await t.request({ method: "POST", path: "/v1/agents/agt_1/invocations", body: { content: [] } });
    assert.match(first.idempotencyKey!, UUID);
    assert.notEqual(first.idempotencyKey, second.idempotencyKey);
    assert.equal(first.replayed, true);
    const sent = server.requests.at(-1)!;
    assert.equal(sent.headers["idempotency-key"], second.idempotencyKey);
    assert.equal(sent.headers["content-type"], "application/json");
    assert.equal(sent.body, '{"content":[]}');
  });

  it("uses the caller's Idempotency-Key and checks it before sending", async () => {
    const t = transport(server);
    const response = await t.request({ method: "PUT", path: "/v1/x", body: {}, idempotencyKey: "invite-alice-support" });
    assert.equal(response.idempotencyKey, "invite-alice-support");
    assert.equal(server.requests.at(-1)!.headers["idempotency-key"], "invite-alice-support");
    const count = server.requests.length;
    for (const key of ["", "has space", "x".repeat(201), "é"]) {
      await assert.rejects(
        t.request({ method: "POST", path: "/v1/x", body: {}, idempotencyKey: key }),
        (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument",
      );
    }
    await assert.rejects(t.request({ method: "GET", path: "/v1/x", idempotencyKey: "k" }), AgentCapsuleError);
    assert.equal(server.requests.length, count);
  });

  it("sends no key to a route that stores nothing", async () => {
    const t = transport(server);
    const response = await t.request({ method: "POST", path: "/v1/invocations/inv_1/result/link", idempotencyKey: false });
    assert.equal(response.idempotencyKey, undefined);
    assert.equal(server.requests.at(-1)!.headers["idempotency-key"], undefined);
  });

  it("sends a raw body with its own media type", async () => {
    const t = transport(server);
    await t.request({
      method: "POST",
      path: "/v1/agents/agt_1/attachments",
      rawBody: { data: new TextEncoder().encode("%PDF"), contentType: "application/pdf" },
      headers: { "X-Attachment-Name": "report.pdf" },
    });
    const sent = server.requests.at(-1)!;
    assert.equal(sent.headers["content-type"], "application/pdf");
    assert.equal(sent.headers["x-attachment-name"], "report.pdf");
    assert.match(String(sent.headers["idempotency-key"]), UUID);
    assert.equal(sent.body, "%PDF");
  });

  it("omits the token on an unauthenticated request", async () => {
    const t = transport(server);
    await t.json({ method: "GET", path: "/v1/downloads/dl_x", authenticated: false });
    assert.equal(server.requests.at(-1)!.headers.authorization, undefined);
  });

  it("builds paths with encoded segments and refuses unsafe ones", () => {
    assert.equal(apiPath`/v1/agents/${"agt 1"}/invocations`, "/v1/agents/agt%201/invocations");
    assert.equal(apiPath`/v1/agents/${42}`, "/v1/agents/42");
    for (const bad of ["", ".", "..", "a/b", "a\\b", "a\u0000"]) {
      assert.throws(() => apiPath`/v1/agents/${bad}`, (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
    }
    assert.throws(() => apiPath`agents/${"x"}`, AgentCapsuleError);
  });

  it("refuses a request path outside /v1/", async () => {
    const t = transport(server);
    await assert.rejects(t.json({ method: "GET", path: "https://elsewhere.test/v1/x" }), AgentCapsuleError);
    await assert.rejects(t.json({ method: "GET", path: "/v1/../admin" }), AgentCapsuleError);
    for (const path of ["/v1/agents/", "/v1//agents", "/v1/agents/a%2Fb", "/v1/agents/a%5cb", "/v1/agents?x=1"]) {
      await assert.rejects(t.json({ method: "GET", path }), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument", path);
    }
  });
});

describe("retries", () => {
  it("retries 503, 502 and 504 with the same Idempotency-Key", async () => {
    const server = await startServer((_req, res, i) => {
      if (i === 0) return problem(res, 503, "temporarily_unavailable");
      if (i === 1) return problem(res, 502, "bad_gateway");
      if (i === 2) return problem(res, 504, "gateway_timeout");
      json(res, 202, { id: "inv_1" });
    });
    try {
      const response = await transport(server).request({ method: "POST", path: "/v1/agents/agt_1/invocations", body: { content: [] } });
      assert.equal(response.status, 202);
      const keys = server.requests.map((r) => r.headers["idempotency-key"]);
      assert.equal(keys.length, 4);
      assert.match(String(keys[0]), UUID);
      assert.ok(keys.every((k) => k === keys[0]));
      assert.ok(server.requests.every((r) => r.body === '{"content":[]}'));
    } finally {
      await server.close();
    }
  });

  it("retries a network error with the same key", async () => {
    const server = await startServer((_req, res, i) => {
      if (i === 0) {
        res.socket?.destroy();
        return;
      }
      json(res, 200, { done: true });
    });
    try {
      const response = await transport(server).request({ method: "POST", path: "/v1/x", body: {}, idempotencyKey: "net-retry" });
      assert.deepEqual(response.data, { done: true });
      assert.deepEqual(server.requests.map((r) => r.headers["idempotency-key"]), ["net-retry", "net-retry"]);
    } finally {
      await server.close();
    }
  });

  it("honours Retry-After on 429", async () => {
    const server = await startServer((_req, res, i) => {
      if (i === 0) return problem(res, 429, "rate_limited", { "Retry-After": "1" });
      json(res, 200, {});
    });
    try {
      const started = Date.now();
      await transport(server).request({ method: "POST", path: "/v1/x", body: {} });
      assert.ok(Date.now() - started >= 950, "waited for Retry-After");
      assert.equal(server.requests.length, 2);
      assert.equal(server.requests[0]!.headers["idempotency-key"], server.requests[1]!.headers["idempotency-key"]);
    } finally {
      await server.close();
    }
  });

  it("does not retry a 429 without Retry-After, or one that asks to wait too long", async () => {
    const server = await startServer((req, res) => {
      if (req.url === "/v1/quota") return problem(res, 429, "attachment_quota_exceeded");
      problem(res, 503, "storage_pressure", { "Retry-After": "300" });
    });
    try {
      const t = transport(server);
      await assert.rejects(t.json({ method: "POST", path: "/v1/quota", body: {} }), (e: unknown) => isApiError(e, "attachment_quota_exceeded"));
      await assert.rejects(t.json({ method: "POST", path: "/v1/pressure", body: {} }), (e: unknown) => {
        assert.ok(e instanceof ApiError);
        assert.equal(e.code, ProblemCode.STORAGE_PRESSURE);
        assert.equal(e.retryAfterSeconds, 300);
        return true;
      });
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });

  it("never retries another 4xx", async () => {
    const statuses: Array<[number, string]> = [
      [400, "invalid_request"],
      [401, "authentication_required"],
      [403, "forbidden"],
      [404, "not_found"],
      [409, "invalid_transition"],
      [422, "idempotency_key_reused"],
    ];
    const server = await startServer((req, res) => {
      const [status, code] = statuses[Number(req.url.split("/").pop())]!;
      problem(res, status, code);
    });
    try {
      const t = transport(server);
      for (let i = 0; i < statuses.length; i++) {
        await assert.rejects(t.json({ method: "POST", path: `/v1/case/${i}`, body: {} }), (e: unknown) => {
          assert.ok(e instanceof ApiError);
          assert.equal(e.status, statuses[i]![0]);
          return true;
        });
      }
      assert.equal(server.requests.length, statuses.length);
    } finally {
      await server.close();
    }
  });

  it("retries 409 idempotency_key_in_progress after a second with the same key", async () => {
    const server = await startServer((_req, res, i) => {
      if (i === 0) return problem(res, 409, "idempotency_key_in_progress");
      json(res, 202, { id: "inv_1" }, { "Idempotency-Replayed": "true" });
    });
    try {
      const started = Date.now();
      const response = await transport(server).request({ method: "POST", path: "/v1/agents/agt_1/invocations", body: { content: [] } });
      assert.ok(Date.now() - started >= 950, "waited a second");
      assert.equal(response.replayed, true);
      assert.equal(server.requests.length, 2);
      assert.equal(server.requests[0]!.headers["idempotency-key"], server.requests[1]!.headers["idempotency-key"]);
    } finally {
      await server.close();
    }
  });

  it("asks a token function once for a fresh token after a 401, and resends once", async () => {
    const server = await startServer((req, res) => {
      if (req.headers.authorization === "Bearer fresh") return json(res, 200, { ok: true });
      problem(res, 401, "authentication_required", { "WWW-Authenticate": "Bearer" });
    });
    try {
      const asked: boolean[] = [];
      const refreshing = transport(server, { token: ({ refresh }) => (asked.push(refresh), refresh ? "fresh" : "stale") });
      const response = await refreshing.request({ method: "POST", path: "/v1/x", body: {} });
      assert.deepEqual(response.data, { ok: true });
      assert.deepEqual(asked, [false, true]);
      assert.deepEqual(server.requests.map((r) => r.headers.authorization), ["Bearer stale", "Bearer fresh"]);
      assert.equal(server.requests[0]!.headers["idempotency-key"], server.requests[1]!.headers["idempotency-key"]);

      const stuck = transport(server, { token: () => "stale" });
      await assert.rejects(stuck.json({ method: "GET", path: "/v1/x" }), (e: unknown) => isApiError(e, ProblemCode.AUTHENTICATION_REQUIRED));
      assert.equal(server.requests.length, 3, "the same token is not sent again");

      let n = 0;
      const rotating = transport(server, { token: () => `other-${n++}` });
      await assert.rejects(rotating.json({ method: "GET", path: "/v1/x" }), (e: unknown) => isApiError(e, "authentication_required"));
      assert.equal(server.requests.length, 5, "one resend per call at most");
    } finally {
      await server.close();
    }
  });

  it("stops after maxRetries and reports the last answer", async () => {
    const server = await startServer((_req, res) => problem(res, 503, "authority_unavailable"));
    try {
      await assert.rejects(transport(server, { retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 2 } }).json({ method: "GET", path: "/v1/x" }), (e: unknown) => isApiError(e, ProblemCode.AUTHORITY_UNAVAILABLE));
      assert.equal(server.requests.length, 3);
    } finally {
      await server.close();
    }
  });

  it("can be turned off", async () => {
    const server = await startServer((_req, res) => problem(res, 503, "temporarily_unavailable"));
    try {
      await assert.rejects(transport(server, { retry: false }).json({ method: "GET", path: "/v1/x" }), ApiError);
      await assert.rejects(transport(server).json({ method: "GET", path: "/v1/x", retry: false }), ApiError);
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });

  it("times out an attempt, retries it, then reports a timeout", async () => {
    const server = await startServer(async (_req, res) => {
      await delay(300);
      if (!res.destroyed) json(res, 200, {});
    });
    try {
      await assert.rejects(
        transport(server, { timeoutMs: 50, retry: { maxRetries: 1, baseDelayMs: 1, maxDelayMs: 1 } }).json({ method: "POST", path: "/v1/x", body: {}, idempotencyKey: "slow" }),
        (e: unknown) => e instanceof NetworkError && e.code === "timeout" && e.idempotencyKey === "slow",
      );
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });
});

describe("abort", () => {
  it("rejects with the signal's reason and does not retry", async () => {
    const server = await startServer(async (_req, res) => {
      await delay(500);
      if (!res.destroyed) json(res, 200, {});
    });
    try {
      const controller = new AbortController();
      const pending = transport(server).json({ method: "GET", path: "/v1/x", signal: controller.signal });
      setTimeout(() => controller.abort(), 30);
      await assert.rejects(pending, (e: unknown) => e instanceof Error && e.name === "AbortError");
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("interrupts the wait between two attempts", async () => {
    const server = await startServer((_req, res) => problem(res, 503, "authority_unavailable", { "Retry-After": "5" }));
    try {
      const controller = new AbortController();
      const started = Date.now();
      const pending = transport(server).json({ method: "GET", path: "/v1/x", signal: controller.signal });
      setTimeout(() => controller.abort(new Error("stop")), 100);
      await assert.rejects(pending, /stop/);
      assert.ok(Date.now() - started < 2000);
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("does not start when the signal is already aborted", async () => {
    const server = await startServer((_req, res) => json(res, 200, {}));
    try {
      await assert.rejects(transport(server).json({ method: "GET", path: "/v1/x", signal: AbortSignal.abort() }), (e: unknown) => e instanceof Error && e.name === "AbortError");
      assert.equal(server.requests.length, 0);
    } finally {
      await server.close();
    }
  });
});

describe("errors", () => {
  let server: MockServer;
  before(async () => {
    server = await startServer((req, res) => {
      switch (req.url) {
        case "/v1/quota":
          return problem(res, 409, "organization_quota_exceeded", {}, { quota: "max_agents" });
        case "/v1/capacity":
          return problem(res, 409, "deployment_capacity_exceeded", {}, { resource: "vcpus", required: 4, available: 2 });
        case "/v1/html":
          res.writeHead(502, { "Content-Type": "text/html" });
          return res.end("<html>bad gateway</html>");
        case "/v1/weird-code":
          return problem(res, 400, "Not A Code <script>");
        case "/v1/redirect":
          res.writeHead(302, { Location: "http://127.0.0.1:1/v1/elsewhere" });
          return res.end();
        case "/v1/not-json":
          res.writeHead(200, { "Content-Type": "text/plain" });
          return res.end("hello");
        case "/v1/bad-json":
          res.writeHead(200, { "Content-Type": "application/json" });
          return res.end("{");
        case "/v1/empty":
          res.writeHead(204);
          return res.end();
        default:
          return problem(res, 404, "not_found");
      }
    });
  });
  after(() => server.close());

  it("maps application/problem+json to ApiError", async () => {
    const t = transport(server);
    await assert.rejects(t.json({ method: "POST", path: "/v1/quota", body: {}, idempotencyKey: "quota-1" }), (e: unknown) => {
      assert.ok(e instanceof ApiError);
      assert.ok(e instanceof AgentCapsuleError);
      assert.equal(e.name, "ApiError");
      assert.equal(e.status, 409);
      assert.equal(e.code, ProblemCode.ORGANIZATION_QUOTA_EXCEEDED);
      assert.equal(e.title, "Problem");
      assert.equal(e.requestId, "feedfacecafebeef");
      assert.equal(e.idempotencyKey, "quota-1");
      assert.equal(e.problem.quota, "max_agents");
      assert.equal(e.quota, "max_agents");
      assert.equal(e.retryAfterSeconds, undefined);
      assert.match(e.message, /409/);
      assert.match(e.message, /organization_quota_exceeded/);
      assert.match(e.message, /feedfacecafebeef/);
      assert.doesNotMatch(e.message, /quota-1|\/v1\//);
      return true;
    });
    await assert.rejects(t.json({ method: "GET", path: "/v1/missing" }), (e: unknown) => isApiError(e, "not_found") && !isApiError(e, "forbidden"));
  });

  it("exposes the extra fields of a capacity problem", async () => {
    await assert.rejects(transport(server).json({ method: "POST", path: "/v1/capacity", body: {} }), (e: unknown) => {
      assert.ok(e instanceof ApiError);
      assert.equal(e.code, ProblemCode.DEPLOYMENT_CAPACITY_EXCEEDED);
      assert.equal(e.resource, "vcpus");
      assert.equal(e.required, 4);
      assert.equal(e.available, 2);
      assert.equal(e.quota, undefined);
      return true;
    });
  });

  it("gives http_<status> to an answer without a valid problem code", async () => {
    const t = transport(server, { retry: false });
    await assert.rejects(t.json({ method: "GET", path: "/v1/html" }), (e: unknown) => e instanceof ApiError && e.status === 502 && e.code === "http_502");
    await assert.rejects(t.json({ method: "GET", path: "/v1/weird-code" }), (e: unknown) => e instanceof ApiError && e.status === 400 && e.code === "http_400");
  });

  it("refuses to follow a redirect", async () => {
    await assert.rejects(transport(server).json({ method: "GET", path: "/v1/redirect" }), (e: unknown) => e instanceof InvalidResponseError && e.code === "unexpected_redirect");
    assert.equal(server.requests.filter((r) => r.url === "/v1/redirect").length, 1);
  });

  it("refuses a success that is not JSON", async () => {
    const t = transport(server);
    await assert.rejects(t.json({ method: "GET", path: "/v1/not-json" }), (e: unknown) => e instanceof InvalidResponseError && e.code === "invalid_response" && e.status === 200);
    await assert.rejects(t.json({ method: "GET", path: "/v1/bad-json" }), InvalidResponseError);
    assert.equal(await t.json({ method: "POST", path: "/v1/empty", body: {} }), undefined);
  });
});

describe("download links", () => {
  it("resolve against the base URL, path prefix included", () => {
    const t = new Transport({ baseUrl: "https://paas.acme.test/capsule/", token: TOKEN });
    assert.equal(t.resolveUrl("/v1/downloads/dl_abc-_123"), "https://paas.acme.test/capsule/v1/downloads/dl_abc-_123");
    assert.throws(() => t.resolveUrl("https://elsewhere.test/v1/downloads/dl_x"), AgentCapsuleError);
    assert.throws(() => t.resolveUrl("/v1/../x"), AgentCapsuleError);
  });
});

describe("raw responses", () => {
  it("returns the successful response unread", async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/pdf", "X-Content-SHA256": "abc" });
      res.end("%PDF-1.7");
    });
    try {
      const response = await transport(server).open({ method: "GET", path: "/v1/downloads/dl_1", authenticated: false });
      assert.equal(response.headers.get("x-content-sha256"), "abc");
      assert.equal(await response.text(), "%PDF-1.7");
    } finally {
      await server.close();
    }
  });
});
