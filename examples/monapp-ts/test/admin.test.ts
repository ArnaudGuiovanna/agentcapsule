import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { AdminCli, CliRefusal, parseCliFailure, parseCliSuccess } from "../src/admin.js";

const dir = mkdtempSync(join(tmpdir(), "monapp-ts-admin-"));
after(() => rmSync(dir, { recursive: true, force: true }));

/**
 * A stand-in for the agentcapsule CLI: it records its arguments, its
 * AGENTCAPSULE_CONFIG_DIR and its standard input, then answers like the CLI
 * for the path it is given.
 */
const cli = join(dir, "agentcapsule");
writeFileSync(
  cli,
  `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const input = fs.readFileSync(0, "utf8");
fs.writeFileSync(${JSON.stringify(join(dir, "call.json"))}, JSON.stringify({ args, config: process.env.AGENTCAPSULE_CONFIG_DIR, input }));
const path = args.find((a) => a.startsWith("/v1/")) || "";
if (path === "/v1/missing") {
  process.stderr.write("context=x target=https://paas.acme.test method=GET path=/v1/missing\\n");
  process.stderr.write(JSON.stringify({ version: 1, error: { status: 404, code: "not_found", request_id: "r1" } }) + "\\n");
  process.exit(4);
}
if (path === "/v1/denied") {
  process.stderr.write(JSON.stringify({ version: 1, error: { status: 403, code: "forbidden" } }) + "\\n");
  process.exit(3);
}
if (path === "/v1/broken") {
  process.stderr.write(JSON.stringify({ version: 1, error: "local configuration failed" }) + "\\n");
  process.exit(1);
}
process.stdout.write(JSON.stringify({ version: 1, observed_at: "2026-12-01T00:00:00Z", data: { path, echoed: input ? JSON.parse(input) : null } }) + "\\n");
`,
);
chmodSync(cli, 0o700);
const admin = new AdminCli({ cli, configDir: join(dir, "config"), context: "sdk-acme" });
const lastCall = () => JSON.parse(readFileSync(join(dir, "call.json"), "utf8")) as { args: string[]; config: string; input: string };

test("reads the CLI's envelopes", () => {
  assert.deepEqual(parseCliSuccess(`{"version":1,"data":{"id":"app_1"}}\n`), { id: "app_1" });
  assert.equal(parseCliSuccess(""), undefined);
  assert.throws(() => parseCliSuccess(`{"data":{}}`), /version 1 envelope/);
  const stderr = `context=sdk-acme target=https://paas.acme.test method=POST path=/v1/x idempotency_key=k\n{"version":1,"error":{"status":409,"code":"expired","request_id":"r"}}\n`;
  assert.deepEqual(parseCliFailure(stderr), { status: 409, code: "expired" });
  assert.equal(parseCliFailure(`{"version":1,"error":"no context"}\n`), undefined);
  assert.equal(parseCliFailure("not json"), undefined);
});

test("runs the CLI in its context and private configuration, with the body on standard input", async () => {
  const data = (await admin.api("POST", "/v1/assignment-policies/plan", { slots: [] }, "key-1")) as { path: string; echoed: unknown };
  assert.deepEqual(data, { path: "/v1/assignment-policies/plan", echoed: { slots: [] } });
  const call = lastCall();
  assert.deepEqual(call.args, ["--context", "sdk-acme", "api", "POST", "/v1/assignment-policies/plan", "--file", "-", "--idempotency-key", "key-1", "--non-interactive"]);
  assert.equal(call.config, join(dir, "config"));

  await admin.api("GET", "/v1/pools/pool_1");
  assert.deepEqual(lastCall().args, ["--context", "sdk-acme", "api", "GET", "/v1/pools/pool_1", "--non-interactive"]);
  assert.equal(lastCall().input, "");

  await admin.as("sdk-other").local(["context", "show", "sdk-other"]);
  assert.deepEqual(lastCall().args, ["context", "show", "sdk-other", "--non-interactive"]);
});

test("turns an HTTP refusal into CliRefusal, and checks an expected one", async () => {
  const error = await admin.api("GET", "/v1/missing").catch((e: unknown) => e);
  assert.ok(error instanceof CliRefusal);
  assert.equal(error.status, 404);
  assert.equal(error.code, "not_found");
  assert.equal(error.exitCode, 4);

  const refusal = await admin.apiRefused("GET", "/v1/denied", 403, "forbidden");
  assert.equal(refusal.exitCode, 3);
  await assert.rejects(admin.apiRefused("GET", "/v1/missing", 403, "forbidden"), /HTTP 404 not_found, expected 403 forbidden/);
  await assert.rejects(admin.apiRefused("GET", "/v1/fine", 404, "not_found"), /succeeded, expected 404 not_found/);
  await assert.rejects(admin.api("GET", "/v1/broken"), (e: unknown) => e instanceof Error && !(e instanceof CliRefusal) && /exit code 1/.test(e.message));
});

test("reports a CLI that cannot run", async () => {
  const missing = new AdminCli({ cli: join(dir, "absent"), configDir: dir, context: "x" });
  await assert.rejects(missing.api("GET", "/v1/version"), /did not run/);
});
