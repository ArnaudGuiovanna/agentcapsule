import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { BASELINE_RELEASE, FeatureUnavailableError, Transport, compareReleases, type ServerSentEvent } from "@agentcapsule/sdk";
import { json, startServer } from "./helpers.js";

const TOKEN = "test-token-6"; // gitleaks:allow test fixture, not a credential

describe("releases", () => {
  it("compare by semantic versioning precedence", () => {
    assert.equal(compareReleases("v0.1.18", "v0.1.19"), -1);
    assert.equal(compareReleases("v0.1.19", "0.1.19"), 0);
    assert.equal(compareReleases("v0.2.0", "v0.1.99"), 1);
    assert.equal(compareReleases("v0.1.19-rc.1", "v0.1.19"), -1);
    assert.equal(compareReleases("v0.1.19-rc.2", "v0.1.19-rc.10"), -1);
    assert.equal(compareReleases("v0.1.19-alpha", "v0.1.19-alpha.1"), -1);
    assert.equal(compareReleases("v0.1.19-1", "v0.1.19-alpha"), -1);
    assert.equal(compareReleases("v1.0.0+build.5", "v1.0.0"), 0);
    assert.equal(compareReleases("dev", "v0.1.19"), undefined);
    assert.equal(BASELINE_RELEASE, "v0.1.18");
  });
});

describe("feature gate", () => {
  async function server(version: Record<string, unknown>) {
    return startServer((req, res) => {
      if (req.url.endsWith("/events")) {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        return res.end("event: end\ndata: {}\n\n");
      }
      json(res, 200, { ok: true });
    }, { version });
  }

  it("sends an operation the installation's release serves, and ignores unknown fields", async () => {
    const s = await server({ api_major: 1, cli_protocol: 7, release: "v0.1.19", api_version: "0.1.19", future_field: { x: 1 } });
    try {
      const t = new Transport({ baseUrl: s.url, token: TOKEN, allowInsecureLoopback: true });
      assert.deepEqual(await t.json({ method: "GET", path: "/v1/new", since: "v0.1.19" }), { ok: true });
      assert.deepEqual(await t.json({ method: "GET", path: "/v1/old", since: "v0.1.0" }), { ok: true });
      const version = await t.checkCompatibility();
      assert.equal(version.release, "v0.1.19");
      assert.equal(version.api_version, "0.1.19");
      assert.equal(s.requests.length, 2);
    } finally {
      await s.close();
    }
  });

  it("refuses, without sending it, an operation newer than the installation", async () => {
    const s = await server({ api_major: 1, cli_protocol: 1, release: "v0.1.19" });
    try {
      const t = new Transport({ baseUrl: s.url, token: TOKEN, allowInsecureLoopback: true });
      await assert.rejects(t.json({ method: "POST", path: "/v1/newer", body: {}, since: "v0.1.20" }), (e: unknown) => {
        assert.ok(e instanceof FeatureUnavailableError);
        assert.equal(e.code, "feature_unavailable");
        assert.equal(e.since, "v0.1.20");
        assert.equal(e.serverRelease, "v0.1.19");
        return true;
      });
      const events = t.events({ path: "/v1/invocations/inv_1/events", since: "v0.2.0" });
      await assert.rejects(async () => {
        for await (const _ of events) assert.fail();
      }, FeatureUnavailableError);
      assert.equal(s.requests.length, 0);
    } finally {
      await s.close();
    }
  });

  it("counts a release candidate as the release it prepares, whose contract it serves", async () => {
    for (const release of ["v0.1.26-rc.1", "v0.1.26-rc.2", "v0.1.26-rehearsal.1"]) {
      const s = await server({ api_major: 1, cli_protocol: 1, release, api_version: "0.1.26" });
      try {
        const t = new Transport({ baseUrl: s.url, token: TOKEN, allowInsecureLoopback: true });
        await t.json({ method: "GET", path: "/v1/new", since: "v0.1.26" });
        await t.json({ method: "GET", path: "/v1/old", since: "v0.1.22" });
        await assert.rejects(t.json({ method: "GET", path: "/v1/next", since: "v0.1.27" }), (e: unknown) => e instanceof FeatureUnavailableError && e.serverRelease === release);
        assert.equal(s.requests.length, 2, release);
      } finally {
        await s.close();
      }
    }
  });

  it("counts an installation without release as v0.1.18", async () => {
    const s = await server({ api_major: 1, cli_protocol: 1 });
    try {
      const t = new Transport({ baseUrl: s.url, token: TOKEN, allowInsecureLoopback: true, checkCompatibility: false });
      await assert.rejects(t.json({ method: "GET", path: "/v1/new", since: "v0.1.19" }), (e: unknown) => e instanceof FeatureUnavailableError && e.serverRelease === undefined);
      assert.equal(s.versionRequests.length, 1, "since reads the version even with the check off");
      await t.json({ method: "GET", path: "/v1/old", since: "v0.1.18" });
      const seen: ServerSentEvent[] = [];
      for await (const event of t.events({ path: "/v1/invocations/inv_1/events", since: "v0.1.18", isTerminal: (e) => e.type === "end" })) seen.push(event);
      assert.equal(seen.length, 1);
      assert.equal(s.requests.length, 2);
    } finally {
      await s.close();
    }
  });

  it("lets a development build through, and refuses a since that does not parse", async () => {
    const s = await server({ api_major: 1, cli_protocol: 1, release: "dev" });
    try {
      const t = new Transport({ baseUrl: s.url, token: TOKEN, allowInsecureLoopback: true });
      await t.json({ method: "GET", path: "/v1/new", since: "v9.9.9" });
      await assert.rejects(t.json({ method: "GET", path: "/v1/new", since: "next" }), FeatureUnavailableError);
      assert.equal(s.requests.length, 1);
    } finally {
      await s.close();
    }
  });
});
