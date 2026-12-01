import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { afterEach, describe, it } from "node:test";
import * as person from "@agentcapsule/sdk";
import { AgentCapsule, AgentCapsuleError, ClientErrorCode, ProblemCode } from "@agentcapsule/sdk";
import * as server from "@agentcapsule/sdk/server";
import { AgentCapsuleBackend } from "@agentcapsule/sdk/server";
import { json, startServer } from "./helpers.js";

const TOKEN = "test-token-5"; // gitleaks:allow test fixture, not a credential
const root = new URL("../../", import.meta.url);
const globals = globalThis as Record<string, unknown>;

describe("clients", () => {
  afterEach(() => {
    delete globals.window;
    delete globals.document;
  });

  it("construct without touching the network", async () => {
    const server = await startServer((_req, res) => json(res, 200, {}));
    try {
      new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
      new AgentCapsuleBackend({ baseUrl: server.url, applicationId: "app_1", token: async () => TOKEN, allowInsecureLoopback: true });
      assert.equal(server.versionRequests.length + server.requests.length, 0);
    } finally {
      await server.close();
    }
  });

  it("check compatibility on demand", async () => {
    const server = await startServer((_req, res) => json(res, 200, {}));
    try {
      const client = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
      assert.deepEqual(await client.checkCompatibility(), { api_major: 1, cli_protocol: 1 });
      const backend = new AgentCapsuleBackend({ baseUrl: server.url, applicationId: "app_1", token: TOKEN, allowInsecureLoopback: true });
      assert.deepEqual(await backend.checkCompatibility(), { api_major: 1, cli_protocol: 1 });
    } finally {
      await server.close();
    }
  });

  it("resolve a download link under the base URL", () => {
    const client = new AgentCapsule({ baseUrl: "https://paas.acme.test/capsule", token: TOKEN });
    assert.equal(client.resolveUrl("/v1/downloads/dl_x"), "https://paas.acme.test/capsule/v1/downloads/dl_x");
  });

  it("refuse to build the application-server client in a browser", () => {
    globals.window = {};
    globals.document = {};
    assert.throws(
      () => new AgentCapsuleBackend({ baseUrl: "https://paas.acme.test", applicationId: "app_1", token: TOKEN }),
      (e: unknown) => e instanceof AgentCapsuleError && e.code === ClientErrorCode.BROWSER_NOT_ALLOWED && /browser/.test(e.message),
    );
    new AgentCapsule({ baseUrl: "https://paas.acme.test", token: TOKEN });
    delete globals.document;
    new AgentCapsuleBackend({ baseUrl: "https://paas.acme.test", applicationId: "app_1", token: TOKEN });
  });

  it("require a token provider", () => {
    // @ts-expect-error the token is required
    assert.throws(() => new AgentCapsule({ baseUrl: "https://paas.acme.test" }), AgentCapsuleError);
    // @ts-expect-error the token is required
    assert.throws(() => new AgentCapsuleBackend({ baseUrl: "https://paas.acme.test", applicationId: "app_1" }), AgentCapsuleError);
  });
});

describe("entry points", () => {
  function imports(file: URL, seen = new Set<string>()): Set<string> {
    if (seen.has(file.href)) return seen;
    seen.add(file.href);
    const source = readFileSync(file, "utf8");
    for (const match of source.matchAll(/(?:from|import)\s*\(?\s*"([^"]+)"/g)) {
      const target = match[1]!;
      assert.ok(target.startsWith("."), `${file.pathname} imports ${target}: the SDK has no runtime dependency`);
      imports(new URL(target, file), seen);
    }
    return seen;
  }

  it("keep the application-server client out of the person entry point", () => {
    const loaded = [...imports(new URL("dist/index.js", root))].map((href) => href.slice(new URL("dist/", root).href.length));
    assert.ok(loaded.includes("core/transport.js"));
    assert.ok(!loaded.some((name) => name === "server.js" || name.startsWith("server/")), loaded.join(", "));
    assert.equal("AgentCapsuleBackend" in person, false);
    assert.equal("AgentCapsuleBackend" in server, true);
    assert.equal(server.ApiError, person.ApiError, "both entry points share one error class");
  });

  it("use no Node.js built-in at run time", () => {
    const dist = new URL("dist/", root);
    const files = readdirSync(dist, { recursive: true, encoding: "utf8" }).filter((name) => name.endsWith(".js"));
    assert.ok(files.length > 5);
    for (const name of files) {
      const source = readFileSync(new URL(name, dist), "utf8");
      assert.doesNotMatch(source, /\bnode:|\brequire\(|\bprocess\.|\bBuffer\b|\b__dirname\b/, name);
    }
  });

  it("declare the two entry points and no runtime dependency", () => {
    const pkg = JSON.parse(readFileSync(new URL("package.json", root), "utf8"));
    assert.equal(pkg.name, "@agentcapsule/sdk");
    assert.equal(pkg.type, "module");
    assert.equal(pkg.license, "MIT");
    assert.deepEqual(Object.keys(pkg.exports), [".", "./server", "./package.json"]);
    assert.equal(pkg.dependencies, undefined);
    for (const version of Object.values(pkg.devDependencies as Record<string, string>)) {
      assert.match(version, /^\d+\.\d+\.\d+$/, "dev dependencies are pinned exactly");
    }
  });
});

describe("problem codes", () => {
  it("cover every code the API answers with", () => {
    const telemetry = readFileSync(new URL("../../internal/api/telemetry.go", root), "utf8");
    const list = /var problemCodes = \[\]string\{([^}]*)\}/.exec(telemetry);
    assert.ok(list, "problemCodes found in internal/api/telemetry.go");
    const codes = [...list[1]!.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]!);
    assert.ok(codes.length > 40);
    const known = new Set<string>(Object.values(ProblemCode));
    for (const code of codes) assert.ok(known.has(code), `ProblemCode lacks ${code}`);
    for (const [name, code] of Object.entries(ProblemCode)) assert.equal(name, code.toUpperCase());
  });
});
