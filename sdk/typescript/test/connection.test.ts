import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AgentCapsule, AgentCapsuleError, ApiError, IncompatibleServerError, SUPPORTED_API_MAJOR, Transport, normalizeBaseUrl } from "@agentcapsule/sdk";
import { json, quickRetry, startServer } from "./helpers.js";

const TOKEN = "test-token-2"; // gitleaks:allow test fixture, not a credential

function rejectsConfiguration(fn: () => unknown): void {
  assert.throws(fn, (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_configuration");
}

describe("base URL", () => {
  it("accepts HTTPS, with or without a path prefix", () => {
    assert.equal(normalizeBaseUrl("https://paas.acme.test"), "https://paas.acme.test");
    assert.equal(normalizeBaseUrl("https://paas.acme.test/"), "https://paas.acme.test");
    assert.equal(normalizeBaseUrl("https://paas.acme.test:9443/capsule/"), "https://paas.acme.test:9443/capsule");
    assert.equal(normalizeBaseUrl(new URL("https://PAAS.acme.test")), "https://paas.acme.test");
  });

  it("refuses plain HTTP unless explicitly allowed on a loopback address", () => {
    rejectsConfiguration(() => normalizeBaseUrl("http://paas.acme.test"));
    rejectsConfiguration(() => normalizeBaseUrl("http://127.0.0.1:8443"));
    rejectsConfiguration(() => normalizeBaseUrl("http://paas.acme.test", { allowInsecureLoopback: true }));
    rejectsConfiguration(() => normalizeBaseUrl("http://10.0.0.1", { allowInsecureLoopback: true }));
    rejectsConfiguration(() => normalizeBaseUrl("http://127.0.0.1.example.test", { allowInsecureLoopback: true }));
    for (const loopback of ["http://127.0.0.1:8443", "http://127.8.9.10", "http://localhost:3000", "http://[::1]:8443"]) {
      assert.equal(normalizeBaseUrl(loopback, { allowInsecureLoopback: true }), loopback);
    }
  });

  it("refuses credentials, a query, a fragment and other schemes", () => {
    for (const bad of ["https://user:pw@paas.acme.test", "https://paas.acme.test/?x=1", "https://paas.acme.test/#x", "ftp://paas.acme.test", "not a url", "file:///etc/passwd"]) {
      rejectsConfiguration(() => normalizeBaseUrl(bad));
    }
  });

  it("is checked when a client is constructed", () => {
    rejectsConfiguration(() => new AgentCapsule({ baseUrl: "http://paas.acme.test", token: TOKEN }));
    rejectsConfiguration(() => new Transport({ baseUrl: "http://paas.acme.test" }));
    assert.equal(new AgentCapsule({ baseUrl: "https://paas.acme.test/", token: TOKEN }).baseUrl, "https://paas.acme.test");
  });

  it("uses the injected fetch, without cookies or redirects", async () => {
    const seen: string[] = [];
    const inits: RequestInit[] = [];
    const client = new Transport({
      baseUrl: "https://paas.acme.test",
      token: TOKEN,
      fetch: async (url, init) => {
        seen.push(`${init.method} ${url}`);
        inits.push(init);
        const body = url.endsWith("/v1/version") ? { api_major: 1, cli_protocol: 1 } : { items: [] };
        return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
      },
    });
    await client.json({ method: "GET", path: "/v1/agents" });
    assert.deepEqual(seen, ["GET https://paas.acme.test/v1/version", "GET https://paas.acme.test/v1/agents"]);
    for (const init of inits) {
      assert.equal(init.credentials, "omit");
      assert.equal(init.redirect, "manual");
      assert.equal(init.referrerPolicy, "no-referrer");
    }
  });

  it("maps a browser's opaque redirect to unexpected_redirect", async () => {
    const opaque = Object.defineProperties(new Response(null, { status: 200 }), { type: { value: "opaqueredirect" }, status: { value: 0 }, ok: { value: false } });
    const client = new Transport({ baseUrl: "https://paas.acme.test", token: TOKEN, checkCompatibility: false, fetch: async () => opaque });
    await assert.rejects(client.json({ method: "GET", path: "/v1/agents" }), (e: unknown) => e instanceof AgentCapsuleError && e.code === "unexpected_redirect");
  });
});

describe("compatibility check", () => {
  it("runs lazily, once per client, before the first credential is sent", async () => {
    const server = await startServer((_req, res) => json(res, 200, { items: [] }));
    try {
      const client = new Transport({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
      assert.equal(server.versionRequests.length, 0);
      await Promise.all([client.json({ method: "GET", path: "/v1/agents" }), client.json({ method: "GET", path: "/v1/agents" })]);
      await client.json({ method: "GET", path: "/v1/agents" });
      assert.equal(server.versionRequests.length, 1);
      assert.equal(server.versionRequests[0]!.headers.authorization, undefined);
      assert.equal(server.requests.length, 3);
      assert.deepEqual(await client.checkCompatibility(), { api_major: 1, cli_protocol: 1 });
      assert.equal(server.versionRequests.length, 1);
      assert.equal(SUPPORTED_API_MAJOR, 1);
    } finally {
      await server.close();
    }
  });

  it("refuses another major version without sending the credential", async () => {
    const server = await startServer((_req, res) => json(res, 200, {}), { version: { api_major: 2, cli_protocol: 1 } });
    try {
      const client = new Transport({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
      for (let i = 0; i < 2; i++) {
        await assert.rejects(client.json({ method: "GET", path: "/v1/agents" }), (e: unknown) => {
          assert.ok(e instanceof IncompatibleServerError);
          assert.equal(e.code, "incompatible_server");
          assert.equal(e.apiMajor, 2);
          assert.equal(e.supportedMajor, 1);
          return true;
        });
      }
      assert.equal(server.versionRequests.length, 1, "the verdict is kept");
      assert.equal(server.requests.length, 0);
    } finally {
      await server.close();
    }
  });

  it("treats a missing version route or field as incompatible", async () => {
    const missing = await startServer((_req, res) => json(res, 404, { code: "not_found" }), { version: null });
    const empty = await startServer((_req, res) => json(res, 200, {}), { version: {} });
    try {
      for (const server of [missing, empty]) {
        const client = new Transport({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
        await assert.rejects(client.json({ method: "GET", path: "/v1/agents" }), IncompatibleServerError);
      }
      assert.equal(missing.requests.length, 1, "only GET /v1/version reached the handler");
      assert.equal(missing.requests[0]!.url, "/v1/version");
      assert.equal(empty.requests.length, 0);
    } finally {
      await missing.close();
      await empty.close();
    }
  });

  it("does not keep a failed check", async () => {
    let fail = true;
    const server = await startServer(
      (req, res) => {
        if (req.url === "/v1/version") {
          if (fail) {
            res.socket?.destroy();
            return;
          }
          return json(res, 200, { api_major: 1, cli_protocol: 1 });
        }
        json(res, 200, { items: [] });
      },
      { version: null },
    );
    try {
      const client = new Transport({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true, retry: { ...quickRetry, maxRetries: 0 } });
      await assert.rejects(client.json({ method: "GET", path: "/v1/agents" }), (e: unknown) => e instanceof AgentCapsuleError && e.code === "network_error");
      fail = false;
      assert.deepEqual(await client.json({ method: "GET", path: "/v1/agents" }), { items: [] });
    } finally {
      await server.close();
    }
  });

  it("can be turned off", async () => {
    const server = await startServer((_req, res) => json(res, 200, { items: [] }), { version: { api_major: 9 } });
    try {
      const client = new Transport({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true, checkCompatibility: false });
      await client.json({ method: "GET", path: "/v1/agents" });
      assert.equal(server.versionRequests.length, 0);
      await assert.rejects(client.checkCompatibility(), IncompatibleServerError);
    } finally {
      await server.close();
    }
  });

  it("reports an API error of the version route when waiting may help", async () => {
    const server = await startServer((_req, res) => json(res, 503, { code: "temporarily_unavailable" }), { version: null });
    try {
      const client = new Transport({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true, retry: { ...quickRetry, maxRetries: 0 } });
      await assert.rejects(client.json({ method: "GET", path: "/v1/agents" }), (e: unknown) => e instanceof ApiError && e.status === 503);
    } finally {
      await server.close();
    }
  });
});
