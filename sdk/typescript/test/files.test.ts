import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { AgentCapsule, AgentCapsuleError, FeatureUnavailableError, InvalidResponseError, isApiError, type ProducedFile } from "@agentcapsule/sdk";
import { json, problem, quickRetry, startServer, type MockServer, type Recorded } from "./helpers.js";

const TOKEN = "test-token-files"; // gitleaks:allow test fixture, not a credential
const INV = `op_${"c".repeat(32)}`;
const FILE = `file_${"d".repeat(32)}`;
const OTHER = `op_${"e".repeat(32)}`;

const produced: ProducedFile = {
  id: FILE,
  invocation_id: INV,
  name: "Rapport trimestriel é.pdf",
  media_type: "application/pdf",
  size: 482113,
  sha256: "9f".repeat(32),
  created_at: "2026-12-01T10:02:11Z",
  expires_at: "2026-12-08T10:02:14Z",
};

function route(req: Recorded): string {
  return `${req.method} ${req.url.split("?")[0]}`;
}

describe("produced files", () => {
  let server: MockServer;
  let old: MockServer;
  let capsule: AgentCapsule;
  before(async () => {
    const answer = (req: Recorded, res: Parameters<Parameters<typeof startServer>[0]>[1]) => {
      switch (route(req)) {
        case `GET /v1/invocations/${INV}/files`:
          return json(res, 200, { items: [produced] });
        case `GET /v1/invocations/${OTHER}/files`:
          return json(res, 200, { files: [] });
        case `POST /v1/invocations/${INV}/files/${FILE}/link`:
          return json(res, 201, { url: "/v1/downloads/dl_file", expires_at: "2026-12-01T10:07:30Z" });
        default:
          return problem(res, 404, "not_found");
      }
    };
    server = await startServer(answer, { version: { api_major: 1, cli_protocol: 1, release: "v0.1.22" } });
    old = await startServer(answer, { version: { api_major: 1, cli_protocol: 1, release: "v0.1.21" } });
    capsule = new AgentCapsule({ baseUrl: server.url + "/", token: TOKEN, allowInsecureLoopback: true, retry: quickRetry });
  });
  after(async () => {
    await server.close();
    await old.close();
  });
  beforeEach(() => {
    server.requests.length = 0;
    old.requests.length = 0;
  });

  function sent(): Recorded {
    assert.equal(server.requests.length, 1, server.requests.map(route).join(", "));
    const req = server.requests[0]!;
    assert.equal(req.headers.authorization, `Bearer ${TOKEN}`);
    assert.equal(req.headers["idempotency-key"], undefined, "neither call stores anything: no key");
    assert.equal(req.body, "");
    return req;
  }

  it("lists an invocation's files", async () => {
    assert.deepEqual(await capsule.listInvocationFiles(INV), [produced]);
    const req = sent();
    assert.equal(`${req.method} ${req.url}`, `GET /v1/invocations/${INV}/files`);
  });

  it("mints a file's link with its absolute URL, without a key", async () => {
    const link = await capsule.createFileLink(INV, FILE, { ttlSeconds: 120 });
    assert.equal(link.url, "/v1/downloads/dl_file");
    assert.equal(link.href, `${server.url}/v1/downloads/dl_file`);
    assert.equal(link.expires_at, "2026-12-01T10:07:30Z");
    const req = sent();
    assert.equal(`${req.method} ${req.url}`, `POST /v1/invocations/${INV}/files/${FILE}/link?ttl_seconds=120`);
  });

  it("gives the API's 404 to a caller who may not read the files", async () => {
    await assert.rejects(capsule.listInvocationFiles(`op_${"f".repeat(32)}`), (e: unknown) => isApiError(e, "not_found") && e.status === 404);
    await assert.rejects(capsule.createFileLink(OTHER, FILE), (e: unknown) => isApiError(e, "not_found"));
  });

  it("refuses an answer without items, and bad arguments before sending", async () => {
    await assert.rejects(capsule.listInvocationFiles(OTHER), InvalidResponseError);
    server.requests.length = 0;
    for (const bad of [0, -1, 1.5]) {
      await assert.rejects(capsule.createFileLink(INV, FILE, { ttlSeconds: bad }), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
    }
    await assert.rejects(capsule.createFileLink(INV, "a/b"), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
    assert.equal(server.requests.length, 0);
  });

  it("refuses both calls on an older installation, without sending them", async () => {
    const older = new AgentCapsule({ baseUrl: old.url, token: TOKEN, allowInsecureLoopback: true, checkCompatibility: false, retry: quickRetry });
    const unavailable = (e: unknown) => e instanceof FeatureUnavailableError && e.since === "v0.1.22" && e.serverRelease === "v0.1.21";
    await assert.rejects(older.listInvocationFiles(INV), unavailable);
    await assert.rejects(older.createFileLink(INV, FILE), unavailable);
    assert.equal(old.requests.length, 0);
  });
});
