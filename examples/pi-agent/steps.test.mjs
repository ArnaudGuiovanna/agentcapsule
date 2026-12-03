import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { stepReporter, workspacePath } from "./stream.mjs";

// Pi 1.5.0's tool events, as a real run printed them (arguments included).
const events = [
  { type: "tool_execution_start", toolCallId: "a", toolName: "read", args: { path: "notes.txt" } },
  { type: "tool_execution_end", toolCallId: "a", toolName: "read", result: { content: [{ type: "text", text: "hello world" }] }, isError: false, durationMs: 6 },
  { type: "tool_execution_start", toolCallId: "b", toolName: "write", args: { path: "/ws/reports/q3.md", content: "salary table" } },
  { type: "tool_execution_end", toolCallId: "b", toolName: "write", isError: false, durationMs: 5 },
  { type: "tool_execution_start", toolCallId: "c", toolName: "bash", args: { command: "cat /etc/shadow" } },
  { type: "tool_execution_update", toolCallId: "c", toolName: "bash", args: { command: "cat /etc/shadow" }, partialResult: { content: [] } },
  { type: "tool_execution_end", toolCallId: "c", toolName: "bash", isError: true, durationMs: 29 },
  { type: "tool_execution_start", toolCallId: "d", toolName: "read", args: { path: "/etc/passwd" } },
  { type: "tool_execution_end", toolCallId: "d", toolName: "read", isError: false, durationMs: -3 },
  { type: "tool_execution_start", toolCallId: "e", toolName: "web_search", args: { query: "merger price" } },
  { type: "tool_execution_end", toolCallId: "e", toolName: "web_search", isError: false, durationMs: 1 },
  { type: "tool_execution_end", toolCallId: "never-started", toolName: "bash", isError: false, durationMs: 1 },
];

test("Pi's tool events become steps of their form only", () => {
  const steps = [];
  const report = stepReporter("/ws", s => steps.push(s));
  for (const e of events) report(e);
  assert.deepEqual(steps, [
    { call: 1, tool: "read", phase: "start", path: "notes.txt" },
    { call: 1, tool: "read", phase: "end", status: "ok", duration_ms: 6, path: "notes.txt" },
    { call: 2, tool: "write", phase: "start", path: "reports/q3.md" },
    { call: 2, tool: "write", phase: "end", status: "ok", duration_ms: 5, path: "reports/q3.md" },
    { call: 3, tool: "bash", phase: "start" },
    { call: 3, tool: "bash", phase: "end", status: "error", duration_ms: 29 },
    { call: 4, tool: "read", phase: "start" },
    { call: 4, tool: "read", phase: "end", status: "ok", duration_ms: 0 },
    { call: 5, tool: "other", phase: "start" },
    { call: 5, tool: "other", phase: "end", status: "ok", duration_ms: 1 },
  ]);
  const text = JSON.stringify(steps);
  for (const secret of ["hello world", "salary", "shadow", "passwd", "merger", "web_search"]) assert.ok(!text.includes(secret), secret);
});

test("a step's path stays inside the workspace", () => {
  assert.equal(workspacePath("/ws", "a/b.md"), "a/b.md");
  assert.equal(workspacePath("/ws", "/ws/a/../c.md"), "c.md");
  assert.equal(workspacePath("/ws", "..hidden"), "..hidden");
  for (const outside of ["/etc/passwd", "../up", "/ws", ".", "", "a\nb", "x".repeat(300), 42, undefined]) {
    assert.equal(workspacePath("/ws", outside), undefined, String(outside));
  }
  // A path that would show other than it is (a bidi override, a zero-width
  // or C1 character, a line separator) is not shown.
  for (const deceptive of ["report\u202etxt.exe", "a\u200bb.md", "x\u2066y\u2069.md", "\u2028file", "csi\u009b.md", "bom\ufeff.md", "mark\u061c.md"]) {
    assert.equal(workspacePath("/ws", deceptive), undefined, JSON.stringify(deceptive));
  }
});

// The locked Pi executable, with a loopback model that calls write, bash and
// agent_ask: the run's steps reach the descriptor the adapter gives, and the
// brief rides in the A2A message's metadata.
test("real Pi reports its steps and sends agent_ask's brief", { skip: !process.env.PI_TEST_BIN, timeout: 120000 }, async t => {
  const home = await mkdtemp(join(tmpdir(), "pi-steps-"));
  t.after(() => rm(home, { recursive: true, force: true }));
  const a2a = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString());
    if (req.url === "/agents/peer-2") {
      a2a.push(body);
      const task = { id: "arq_9", status: { state: "TASK_STATE_SUBMITTED" }, metadata: { agentcapsule: { request_state: "PENDING_APPROVAL" } } };
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { task } }));
    }
    const done = body.messages.filter(m => m.role === "tool").length;
    const sequence = [
      ["write", { path: "report.md", content: "confidential figures" }],
      ["bash", { command: "echo secret-command > /dev/null" }],
      ["agent_ask", { agent_id: "peer-2", question: "the full private question", brief: "Check two budget lines." }],
    ];
    const use = sequence[done] && { name: sequence[done][0], arguments: JSON.stringify(sequence[done][1]) };
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const chunk = (delta, reason) => res.write("data: " + JSON.stringify({ id: "m", object: "chat.completion.chunk", created: 1, model: body.model,
      choices: [{ index: 0, delta, finish_reason: reason }], usage: reason && { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 } }) + "\n\n");
    chunk({ role: "assistant" }, null);
    chunk(use ? { tool_calls: [{ index: 0, id: "call_" + done, type: "function", function: use }] } : { content: "all done" }, null);
    chunk({}, use ? "tool_calls" : "stop");
    res.end("data: [DONE]\n\n");
  });
  await new Promise((ok, fail) => server.once("error", fail).listen(0, "127.0.0.1", ok));
  t.after(() => server.close());
  const base = "http://127.0.0.1:" + server.address().port;
  const entry = new URL("./profile.mjs", import.meta.url).href;
  const source = "import {runJob} from " + JSON.stringify(entry)
    + "; const b=[]; for await (const x of process.stdin) b.push(x); process.exitCode=await runJob(JSON.parse(Buffer.concat(b)), {pi:process.env.PI_TEST_BIN});";
  const child = spawn(process.execPath, ["--input-type=module", "-e", source], {
    stdio: ["pipe", "pipe", "pipe", "pipe"],
    env: { ...process.env, HOME: home, AGENTCAPSULE_MODEL_URL: base, AGENTCAPSULE_A2A_URL: base, AGENTCAPSULE_STEPS_FD: "3",
      PI_OFFLINE: "1", PI_SKIP_VERSION_CHECK: "1", PI_TELEMETRY: "0" },
  });
  let output = "", err = "", steps = "";
  child.stdout.on("data", b => output += b);
  child.stderr.on("data", b => err += b);
  child.stdio[3].on("data", b => steps += b);
  child.stdin.end(JSON.stringify({ kind: "invocation", content: [{ type: "text", text: "do it" }], text: "do it" }));
  const code = await new Promise((ok, fail) => { child.once("error", fail); child.once("close", ok); });
  assert.equal(code, 0, err + output);
  assert.equal(output, "all done");
  const lines = steps.trim().split("\n").map(l => JSON.parse(l));
  assert.deepEqual(lines.map(({ duration_ms, ...rest }) => rest), [
    { call: 1, tool: "write", phase: "start", path: "report.md" },
    { call: 1, tool: "write", phase: "end", status: "ok", path: "report.md" },
    { call: 2, tool: "bash", phase: "start" },
    { call: 2, tool: "bash", phase: "end", status: "ok" },
    { call: 3, tool: "agent_ask", phase: "start" },
    { call: 3, tool: "agent_ask", phase: "end", status: "ok" },
  ]);
  for (const s of lines.filter(s => s.phase === "end")) assert.ok(Number.isInteger(s.duration_ms) && s.duration_ms >= 0);
  for (const secret of ["confidential", "secret-command", "private question", "budget"]) assert.ok(!steps.includes(secret), secret);
  assert.equal(a2a.length, 1);
  assert.equal(a2a[0].params.message.parts[0].text, "the full private question");
  assert.deepEqual(a2a[0].params.message.metadata, { agentcapsule: { brief: "Check two budget lines." } });
});
