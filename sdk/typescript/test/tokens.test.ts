import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AgentCapsuleError, Transport, base64UrlEncode, tokenExpiry, type TokenRequest } from "@agentcapsule/sdk";
import { json, startServer } from "./helpers.js";

/** An unsigned JWT-shaped token: the SDK reads exp, never a signature. */
function jwt(claims: Record<string, unknown>): string {
  const part = (value: unknown) => base64UrlEncode(new TextEncoder().encode(JSON.stringify(value)));
  return `${part({ alg: "none", typ: "at+jwt" })}.${part(claims)}.c2lnbmF0dXJl`; // gitleaks:allow test fixture, not a credential
}

const now = () => Math.floor(Date.now() / 1000);

describe("token expiry", () => {
  it("reads exp without verifying, and ignores opaque tokens", () => {
    assert.equal(tokenExpiry(jwt({ exp: 1_900_000_000, sub: "alice" })), 1_900_000_000);
    assert.equal(tokenExpiry(jwt({ sub: "no exp" })), undefined);
    assert.equal(tokenExpiry(jwt({ exp: "soon" })), undefined);
    assert.equal(tokenExpiry("acps_opaque-provisioning-token"), undefined); // gitleaks:allow test fixture, not a credential
    assert.equal(tokenExpiry("a.b!.c"), undefined);
  });

  async function withServer(run: (t: (token: ConstructorParameters<typeof Transport>[0]["token"]) => Transport, sent: () => string[]) => Promise<void>) {
    const server = await startServer((_req, res) => json(res, 200, { ok: true }));
    try {
      await run(
        (token) => new Transport({ baseUrl: server.url, token, allowInsecureLoopback: true }),
        () => server.requests.map((r) => String(r.headers.authorization)),
      );
    } finally {
      await server.close();
    }
  }

  it("refreshes a token with less than 60 s left before sending it", async () => {
    await withServer(async (transport, sent) => {
      const expiring = jwt({ exp: now() + 30 });
      const fresh = jwt({ exp: now() + 300 });
      const requests: TokenRequest[] = [];
      const t = transport((request) => (requests.push(request), request.refresh ? fresh : expiring));
      await t.json({ method: "GET", path: "/v1/agents" });
      assert.deepEqual(requests, [{ refresh: false }, { refresh: true, reason: "expiring" }]);
      assert.deepEqual(sent(), [`Bearer ${fresh}`]);
    });
  });

  it("sends a token with time left as it is", async () => {
    await withServer(async (transport, sent) => {
      const token = jwt({ exp: now() + 600 });
      const requests: TokenRequest[] = [];
      await transport((request) => (requests.push(request), token)).json({ method: "GET", path: "/v1/agents" });
      assert.deepEqual(requests, [{ refresh: false }]);
      assert.deepEqual(sent(), [`Bearer ${token}`]);
    });
  });

  it("never sends a token whose exp has passed", async () => {
    await withServer(async (transport, sent) => {
      const expired = jwt({ exp: now() - 5 });
      const isExpired = (e: unknown) => e instanceof AgentCapsuleError && e.code === "token_expired" && !e.message.includes(expired);
      await assert.rejects(transport(expired).json({ method: "GET", path: "/v1/agents" }), isExpired);
      let asked = 0;
      await assert.rejects(transport(() => (asked++, expired)).json({ method: "POST", path: "/v1/x", body: {} }), isExpired);
      assert.equal(asked, 2, "asked once more for a fresh token");
      assert.deepEqual(sent(), []);
    });
  });

  it("sends a token still valid that the provider declined to refresh", async () => {
    await withServer(async (transport, sent) => {
      const expiring = jwt({ exp: now() + 20 });
      await transport(() => expiring).json({ method: "GET", path: "/v1/agents" });
      assert.deepEqual(sent(), [`Bearer ${expiring}`]);
    });
  });
});
