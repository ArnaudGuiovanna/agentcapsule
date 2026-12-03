import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, utimes, writeFile } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { defaults, parseJob } from "./profile.mjs";

const control = (action, fields = {}) => ({ type: "json", json: { agentcapsule_pi: { action, ...fields } } });
const prompt = text => ({ type: "text", text });
const direct = (...content) => ({ kind: "invocation", content, text: content.map(p => p.text ?? JSON.stringify(p.json)).join("\n\n") });

test("profile hints require a typed direct invocation followed by a prompt", () => {
  const hint = control("invoke", defaults);
  assert.equal(parseJob(direct(hint, prompt("question"))).text, "question");
  assert.deepEqual(parseJob(direct(control("status"))), { status: true });
  assert.equal(parseJob(direct(prompt(JSON.stringify(hint.json)))).profile, defaults);
  assert.throws(() => parseJob(direct(hint)));
  assert.throws(() => parseJob({ ...direct(hint, prompt("answer")), kind: "request" }));
  assert.throws(() => parseJob({ ...direct(control("status")), kind: "request" }));
  for (const bad of [{ context_window: 8 }, { max_output_tokens: 32000 }, { alias: "a b" }, { provider: "own-url" }]) {
    assert.throws(() => parseJob(direct(control("invoke", { ...defaults, ...bad }), prompt("hi"))));
  }
});

// Use the locked Pi executable in a deterministic loopback lab. The publisher
// runs this against the npm installation that will actually enter its image.
test("real Pi takes tools, resumes a compacted session and isolates model profiles", { skip: !process.env.PI_TEST_BIN, timeout: 120000 }, async t => {
  const home = await mkdtemp(join(tmpdir(), "pi-acceptance-"));
  t.after(() => rm(home, { recursive: true, force: true }));
  const seen = [];
  const calls = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString());
    if (req.url === "/agents/peer-2") {
      calls.push(body);
      const metadata = { agentcapsule: { request_state: body.method === "SendMessage" ? "PENDING_APPROVAL" : "REPLIED" } };
      const task = { id: "arq_123", status: { state: body.method === "SendMessage" ? "TASK_STATE_SUBMITTED" : "TASK_STATE_COMPLETED" }, metadata };
      if (body.method === "GetTask") task.artifacts = [{ parts: [{ text: "reviewed by peer" }] }];
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: body.method === "SendMessage" ? { task } : task }));
    }
    const messages = body.messages;
    const tools = body.tools?.map(t => t.function.name) ?? [];
    seen.push({ model: body.model, messages, tools });
    let text = "answer from fixture";
    let use;
    let reported = 400;
    const last = messages.at(-1);
    const lastText = JSON.stringify(last.content);
    if (!tools.length) {
      text = "compact summary from fixture";
    } else if (last.role === "tool" && JSON.stringify(messages.findLast(m => m.role === "user")?.content).includes("exercise the workspace")) {
      const first = messages.findLastIndex(m => m.role === "user");
      const history = messages.slice(first + 1).filter(m => m.role === "tool");
      const sequence = [
        ["edit", { path: "exercise.md", edits: [{oldText:"alpha", newText:"bravo"}] }],
        ["read", { path: "exercise.md" }],
        ["bash", { command: "rm -- exercise.md" }],
      ];
      if (history.length === 3) assert.match(lastText, /bravo/);
      const next = sequence[history.length - 1];
      if (next) use = { name: next[0], arguments: JSON.stringify(next[1]) };
      else text = "file created, edited, read and deleted";
    } else if (last.role === "tool") {
      text = lastText.includes("reviewed by peer") ? "received the review" : "waiting for consent";
    } else if (lastText.includes("exercise the workspace")) {
      use = { name: "write", arguments: JSON.stringify({path:"exercise.md", content:"alpha"}) };
    } else if (lastText.includes("ask peer now")) {
      use = { name: "agent_ask", arguments: JSON.stringify({ agent_id: "peer-2", question: "review the passage" }) };
    } else if (lastText.includes("look up the review")) {
      use = { name: "agent_request_status", arguments: JSON.stringify({ agent_id: "peer-2", request_id: "arq_123" }) };
    } else if (lastText.includes("long history")) {
      reported = 7500;
    }
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const chunk = (delta, reason, usage) => res.write("data: " + JSON.stringify({
      id: "message", object: "chat.completion.chunk", created: 1, model: body.model,
      choices: [{ index: 0, delta, finish_reason: reason }], usage,
    }) + "\n\n");
    chunk({ role: "assistant" }, null);
    chunk(use ? { tool_calls: [{ index: 0, id: "call_" + seen.length, type: "function", function: use }] } : { content: text }, null);
    chunk({}, use ? "tool_calls" : "stop", { prompt_tokens: reported, completion_tokens: 10, total_tokens: reported + 10 });
    res.end("data: [DONE]\n\n");
  });
  await new Promise((ok, fail) => server.once("error", fail).listen(0, "127.0.0.1", ok));
  t.after(() => server.close());
  const base = "http://127.0.0.1:" + server.address().port;
  async function invoke(job) {
    const entry = new URL("./profile.mjs", import.meta.url).href;
    const source = 'import {runJob} from ' + JSON.stringify(entry)
      + '; const b=[]; for await (const x of process.stdin) b.push(x); process.exitCode=await runJob(JSON.parse(Buffer.concat(b)), {pi:process.env.PI_TEST_BIN});';
    const child = spawn(process.execPath, ["--input-type=module", "-e", source], { env: {
      ...process.env, HOME: home, AGENTCAPSULE_MODEL_URL: base, AGENTCAPSULE_A2A_URL: base,
      PI_OFFLINE: "1", PI_SKIP_VERSION_CHECK: "1", PI_TELEMETRY: "0",
    } });
    let output = "";
    let err = "";
    child.stdout.on("data", b => output += b);
    child.stderr.on("data", b => err += b);
    child.stdin.end(JSON.stringify(job));
    const code = await new Promise((ok, fail) => { child.once("error", fail); child.once("close", ok); });
    assert.equal(code, 0, err + " " + output);
    return output;
  }
  const profile = control("invoke", { ...defaults, context_window: 8192, max_output_tokens: 512 });
  assert.equal(await invoke(direct(profile, prompt("ask peer now"))), "waiting for consent");
  assert.deepEqual(calls.map(c => c.method), ["SendMessage"]);
  assert.equal(calls[0].params.message.parts[0].text, "review the passage");
  assert.equal(calls[0].params.configuration.returnImmediately, true);
  assert.equal(await invoke(direct(profile, prompt("look up the review"))), "received the review");
  assert.deepEqual(calls.map(c => c.method), ["SendMessage", "GetTask"]);
  assert.equal(await invoke(direct(profile, prompt("exercise the workspace"))), "file created, edited, read and deleted");
  await assert.rejects(readFile(join(home, "workspace", "exercise.md")), { code: "ENOENT" });
  const names = seen[0].tools;
  for (const tool of ["read", "write", "edit", "bash", "agent_discover", "agent_ask", "agent_request_status"]) assert.ok(names.includes(tool), tool);
  assert.equal(await invoke(direct(profile, prompt("long history " + "marker ".repeat(3500)))), "answer from fixture");
  assert.equal(await invoke(direct(profile, prompt("continue after compaction"))), "answer from fixture");
  const stats = JSON.parse(await invoke(direct(control("status"))));
  assert.equal(stats.last_compaction?.outcome, "completed");
  assert.ok(stats.last_compaction.tokens_before > 0);
  assert.ok(!JSON.stringify(stats).includes("summary from fixture"));
  assert.ok(seen.at(-1).messages.some(m => JSON.stringify(m).includes("compact summary from fixture")));
  const sessionDir = join(home, "pi-sessions");
  const session = (await readdir(sessionDir)).find(name => name.endsWith(".jsonl"));
  const entries = (await readFile(join(sessionDir, session), "utf8")).trim().split("\n").map(JSON.parse);
  assert.ok(entries.some(e => e.type === "compaction" && e.summary.includes("compact summary from fixture")));
  // A v0.1.5 example ran Pi with HOME as its cwd. Preserve that history
  // untouched and resume it in the writable workspace on the next invocation.
  const beforeUpgrade = await readFile(join(sessionDir, session), "utf8");
  const old = beforeUpgrade.split("\n");
  old[0] = JSON.stringify({ ...JSON.parse(old[0]), cwd: home });
  const legacy = old.join("\n");
  await writeFile(join(sessionDir, session), legacy);
  await invoke(direct(profile, prompt("resume v0.1.5")));
  assert.ok(seen.at(-1).messages.some(m => JSON.stringify(m).includes("compact summary from fixture")));
  assert.equal(await readFile(join(sessionDir, session), "utf8"), legacy);
  await invoke(direct(control("invoke", { ...defaults, alias: "other-profile" }), prompt("separate history")));
  assert.equal(seen.at(-1).model, "other-profile");
  assert.ok(!JSON.stringify(seen.at(-1).messages).includes("long history"));
  await invoke({ ...direct(prompt("inbound question")), kind: "request" });
  assert.ok(!JSON.stringify(seen.at(-1).messages).includes("long history"));
});

test("a conversation key is optional, validated, and only for direct invocations", () => {
  const q = prompt("question");
  assert.deepEqual(parseJob(direct(control("invoke", { ...defaults, conversation: "conv_1-A" }), q)),
    { profile: defaults, conversation: "conv_1-A", text: "question" });
  // The model profile is all four fields or none: without them, the defaults.
  assert.deepEqual(parseJob(direct(control("invoke", { conversation: "c" }), q)), { profile: defaults, conversation: "c", text: "question" });
  assert.equal(parseJob(direct(control("invoke"), q)).profile, defaults);
  assert.equal(Object.hasOwn(parseJob(direct(control("invoke", defaults), q)), "conversation"), false);
  assert.deepEqual(parseJob(direct(control("status", { conversation: "c" }))), { status: true, conversation: "c" });
  for (const bad of ["", "a b", "../x", "a/b", "x".repeat(65), "é", 7, null, ["c"], "c\n"]) {
    assert.throws(() => parseJob(direct(control("invoke", { ...defaults, conversation: bad }), q)), String(bad));
    assert.throws(() => parseJob(direct(control("status", { conversation: bad }))), String(bad));
  }
  assert.equal(parseJob(direct(control("invoke", { conversation: "x".repeat(64) }), q)).conversation, "x".repeat(64));
  assert.throws(() => parseJob(direct(control("invoke", { provider: defaults.provider, conversation: "c" }), q)));
  assert.throws(() => parseJob(direct(control("invoke", { ...defaults, conversation: "c", extra: 1 }), q)));
  assert.throws(() => parseJob(direct(control("status", { conversation: "c" }), q)));
  assert.throws(() => parseJob({ ...direct(control("invoke", { conversation: "c" }), q), kind: "request" }));
  assert.throws(() => parseJob({ ...direct(control("status", { conversation: "c" })), kind: "request" }));
});

test("real Pi keeps one session and one compaction record per conversation", { skip: !process.env.PI_TEST_BIN, timeout: 120000 }, async t => {
  const home = await mkdtemp(join(tmpdir(), "pi-conversations-"));
  t.after(() => rm(home, { recursive: true, force: true }));
  const seen = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString());
    const tools = body.tools?.map(t => t.function.name) ?? [];
    seen.push({ model: body.model, messages: JSON.stringify(body.messages), tools });
    const lastText = JSON.stringify(body.messages.at(-1).content);
    const text = tools.length ? "answer from fixture" : "conversation summary from fixture";
    const reported = lastText.includes("long history") ? 7500 : 400;
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const chunk = (delta, reason, usage) => res.write("data: " + JSON.stringify({
      id: "message", object: "chat.completion.chunk", created: 1, model: body.model,
      choices: [{ index: 0, delta, finish_reason: reason }], usage,
    }) + "\n\n");
    chunk({ role: "assistant" }, null);
    chunk({ content: text }, null);
    chunk({}, "stop", { prompt_tokens: reported, completion_tokens: 10, total_tokens: reported + 10 });
    res.end("data: [DONE]\n\n");
  });
  await new Promise((ok, fail) => server.once("error", fail).listen(0, "127.0.0.1", ok));
  t.after(() => server.close());
  const base = "http://127.0.0.1:" + server.address().port;
  async function invoke(job) {
    const entry = new URL("./profile.mjs", import.meta.url).href;
    const source = 'import {runJob} from ' + JSON.stringify(entry)
      + '; const b=[]; for await (const x of process.stdin) b.push(x); process.exitCode=await runJob(JSON.parse(Buffer.concat(b)), {pi:process.env.PI_TEST_BIN});';
    const child = spawn(process.execPath, ["--input-type=module", "-e", source], { env: {
      ...process.env, HOME: home, AGENTCAPSULE_MODEL_URL: base, AGENTCAPSULE_A2A_URL: base,
      PI_OFFLINE: "1", PI_SKIP_VERSION_CHECK: "1", PI_TELEMETRY: "0",
    } });
    let output = "";
    let err = "";
    child.stdout.on("data", b => output += b);
    child.stderr.on("data", b => err += b);
    child.stdin.end(JSON.stringify(job));
    const code = await new Promise((ok, fail) => { child.once("error", fail); child.once("close", ok); });
    assert.equal(code, 0, err + " " + output);
    return output;
  }
  const say = (conversation, text, profile = {}) => invoke(direct(control("invoke", { ...profile, conversation }), prompt(text)));
  const last = () => seen.at(-1).messages;
  await say("alpha", "alpha opening marker");
  await say("beta", "beta opening marker");
  assert.ok(!last().includes("alpha opening marker"), "beta saw alpha");
  await say("alpha", "alpha follow-up");
  assert.ok(last().includes("alpha opening marker") && !last().includes("beta opening marker"), "alpha did not resume alone");
  // Without a conversation, the direct session of v0.1.21 continues apart.
  await invoke(direct(prompt("default opening marker")));
  assert.ok(!/alpha|beta/.test(last()), "the default session saw a conversation");
  await say("alpha", "alpha under another alias", { ...defaults, alias: "other-profile" });
  assert.equal(seen.at(-1).model, "other-profile");
  assert.ok(!last().includes("alpha opening marker"), "a conversation shared its history across aliases");
  await invoke(direct(prompt("default follow-up")));
  assert.ok(last().includes("default opening marker") && !/alpha|beta/.test(last()), "the default session did not resume alone");

  // A compaction is recorded for its own conversation only.
  const small = { ...defaults, context_window: 8192, max_output_tokens: 512 };
  for (const text of ["gamma one", "gamma two", "gamma three"]) await say("gamma", text, small);
  await say("gamma", "long history " + "marker ".repeat(3500), small);
  await say("gamma", "continue after compaction", small);
  assert.ok(last().includes("conversation summary from fixture"), "gamma did not resume its compacted session");
  const status = async conversation => JSON.parse(await invoke(direct(control("status", conversation ? { conversation } : {})))).last_compaction;
  const gamma = await status("gamma");
  assert.equal(gamma?.outcome, "completed");
  assert.ok(gamma.tokens_before > 0);
  assert.equal(await status("alpha"), null);
  assert.equal(await status(), null);

  // Directory names are digests, never the client's label.
  const dirs = await readdir(join(home, "pi-conversations"));
  assert.equal(dirs.length, 4);
  assert.ok(dirs.every(name => /^[0-9a-f]{64}$/.test(name)), dirs.join(" "));
  assert.deepEqual((await readdir(join(home, ".pi-agent", "conversations"))).map(n => /^[0-9a-f]{64}\.json$/.test(n)), [true]);
  assert.ok((await readdir(join(home, "pi-sessions"))).some(name => name.endsWith(".jsonl")));
});

// History reads a conversation's Pi session file and never starts Pi. The
// answer stays under the adapter's 30 KiB cut.
const historyBudget = 28 * 1024;
const history = (conversation, fields = {}) => direct(control("history", { conversation, ...fields }));

function conversationDir(home, conversation, profile = defaults) {
  const key = createHash("sha256").update(JSON.stringify([profile.provider, profile.alias, conversation])).digest("hex");
  return join(home, "pi-conversations", key);
}

// A Pi 1.5.0 session file: a header, then entries chained by parentId. The
// shapes follow files that Pi wrote against a local model.
function sessionLines(cwd, entries, start = Date.UTC(2026, 11, 1, 9, 0, 0)) {
  const lines = [{ type: "session", version: 3, id: "01a233d0-3d70-76ee-a20b-dae9d41e4ca7", timestamp: new Date(start).toISOString(), cwd }];
  let parentId = null;
  entries.forEach((entry, i) => {
    const line = { id: (i + 1).toString(16).padStart(8, "0"), parentId, timestamp: new Date(start + (i + 1) * 1000).toISOString(), ...entry };
    lines.push(line);
    parentId = line.id;
  });
  return lines;
}
const jsonl = lines => lines.map(line => JSON.stringify(line)).join("\n") + "\n";
const said = (role, content, extra = {}) => ({ type: "message", message: { role, content, timestamp: 1764579600000, ...extra } });
const userSaid = (text, extra = {}) => ({ ...said("user", [{ type: "text", text }]), ...extra });
const usage = { input: 400, output: 10, cacheRead: 0, cacheWrite: 0, totalTokens: 410, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } };
const answered = (content, stopReason = "stop", extra = {}) => ({
  ...said("assistant", content, { api: "openai-completions", provider: "capsule-openai", model: "pi-model", usage, stopReason }), ...extra,
});

// A stand-in for Pi that leaves a mark when it runs.
const trapPi = `import { writeFileSync } from "node:fs";
writeFileSync(process.env.PI_TRAP_FILE, "Pi ran");
process.exitCode = 1;
`;

async function harness(home, job, { pi = process.env.PI_TEST_BIN, env = {} } = {}) {
  const entry = new URL("./profile.mjs", import.meta.url).href;
  const source = "import {runJob} from " + JSON.stringify(entry)
    + "; const b=[]; for await (const x of process.stdin) b.push(x); process.exitCode=await runJob(JSON.parse(Buffer.concat(b)), {pi:process.env.HARNESS_PI});";
  const child = spawn(process.execPath, ["--input-type=module", "-e", source], { env: {
    ...process.env, HOME: home, HARNESS_PI: pi ?? "", PI_OFFLINE: "1", PI_SKIP_VERSION_CHECK: "1", PI_TELEMETRY: "0", ...env,
  } });
  let output = "";
  let err = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", b => output += b);
  child.stderr.on("data", b => err += b);
  child.stdin.end(JSON.stringify(job));
  const code = await new Promise((ok, fail) => { child.once("error", fail); child.once("close", ok); });
  return { code, output, err };
}

test("history is a direct control naming a conversation, with an optional profile and paging", () => {
  assert.deepEqual(parseJob(history("conv_1")), { history: true, profile: defaults, conversation: "conv_1", limit: 100 });
  const other = { ...defaults, alias: "other-profile" };
  assert.deepEqual(parseJob(history("c", { ...other, before: "0a3bf5b2", limit: 20 })),
    { history: true, profile: other, conversation: "c", before: "0a3bf5b2", limit: 20 });
  assert.equal(parseJob(history("c", { before: "01a233d4-0928-7226-bedc-48250e1e6d6a" })).before, "01a233d4-0928-7226-bedc-48250e1e6d6a");
  for (const limit of [1, 200]) assert.equal(parseJob(history("c", { limit })).limit, limit);
  // A conversation is required, and history takes no prompt.
  assert.throws(() => parseJob(direct(control("history"))));
  assert.throws(() => parseJob(direct(control("history", { conversation: "c" }), prompt("question"))));
  for (const bad of ["", "a b", "../x", "x".repeat(65), 7, null]) assert.throws(() => parseJob(history(bad)), String(bad));
  for (const before of ["", "a b", "a/b", "x".repeat(65), 7, null, ["a"]]) {
    assert.throws(() => parseJob(history("c", { before })), String(before));
  }
  for (const limit of [0, 201, 1.5, "5", null, -1]) assert.throws(() => parseJob(history("c", { limit })), String(limit));
  // The model profile is all four fields or none, checked as for invoke.
  assert.throws(() => parseJob(history("c", { provider: defaults.provider })));
  assert.throws(() => parseJob(history("c", { ...defaults, context_window: 8 })));
  assert.throws(() => parseJob(history("c", { extra: 1 })));
  // Like status, never from another agent.
  assert.throws(() => parseJob({ ...history("c"), kind: "request" }), /peer cannot use Pi controls/);
});

test("history returns the person's text and the agent's answers without running Pi", async t => {
  const home = await mkdtemp(join(tmpdir(), "pi-history-"));
  t.after(() => rm(home, { recursive: true, force: true }));
  const pi = join(home, "trap-pi.mjs");
  const trap = join(home, "pi-ran");
  await writeFile(pi, trapPi);
  const run = job => harness(home, job, { pi, env: { PI_TRAP_FILE: trap } });
  const workspace = join(home, "workspace");
  const dir = conversationDir(home, "conv_fixture");
  await mkdir(dir, { recursive: true });
  const lines = sessionLines(workspace, [
    { type: "model_change", provider: "capsule-openai", modelId: "pi-model" },
    { type: "thinking_level_change", thinkingLevel: "off" },
    said("system", "", { sections: { preamble: "SYSTEM-PROMPT-SECRET" }, toolsAdded: [{ name: "write", description: "TOOL-DECLARATION-SECRET", parameters: {} }] }),
    userSaid("Write notes.txt, then tell me."),
    answered([{ type: "thinking", thinking: "THINKING-SECRET", thinkingSignature: "reasoning_content" }, { type: "text", text: "Writing the file. " },
      { type: "toolCall", id: "call_1", name: "write", arguments: { path: "notes.txt", content: "TOOL-ARGUMENT-SECRET" } }], "toolUse"),
    said("toolResult", [{ type: "text", text: "TOOL-RESULT-SECRET" }], { toolCallId: "call_1", toolName: "write", isError: false }),
    answered([{ type: "text", text: "Done: notes.txt holds “hello”." }]),
    { type: "message", message: { role: "bashExecution", command: "BASH-COMMAND-SECRET", output: "BASH-OUTPUT-SECRET", exitCode: 0, cancelled: false, truncated: false, timestamp: 0 } },
    { type: "custom_message", customType: "extension", content: "CUSTOM-MESSAGE-SECRET", display: true },
    said("custom", "CUSTOM-ROLE-SECRET", { customType: "extension", display: true }),
    { ...said("user", [{ type: "text", text: "Look at this." }, { type: "image", data: "SU1BR0UtU0VDUkVU", mimeType: "image/png" }]) },
    answered([{ type: "text", text: "A picture of a cat." }]),
    { type: "usage", kind: "cache_warm", provider: "capsule-openai", model: "pi-model", usage },
    userSaid("Are you there?"),
    answered([], "error", { errorMessage: "PROVIDER-ERROR-SECRET" }),
    { type: "compaction", summary: "SUMMARY-SECRET", firstKeptEntryId: "0000000e", tokensBefore: 7500,
      systemMessage: { role: "system", content: "SYSTEM-CHECKPOINT-SECRET", timestamp: 0 } },
    { type: "label", targetId: "00000004", label: "LABEL-SECRET" },
    userSaid("And now?"),
    answered([{ type: "text", text: "ABANDONED-BRANCH-SECRET" }], "error"),
    { type: "context_edit", targetId: "00000004", replacement: null },
  ]);
  // The last answer continues from "And now?": the answer before it is a
  // branch that the session left.
  const now = lines.find(line => line.message?.content?.[0]?.text === "And now?");
  lines.push({ ...answered([{ type: "text", text: "Still here." }]), id: "0000ffff", parentId: now.id, timestamp: "2026-12-01T09:01:00.000Z" });
  const at = id => lines.find(line => line.id === id).timestamp;
  const main = join(dir, "2026-12-01T09-00-00-000Z_01a233d0-3d70-76ee-a20b-dae9d41e4ca7.jsonl");
  await writeFile(main, jsonl(lines) + "{not json\n");
  // Pi continues the most recent session started in the workspace. An older
  // one, and a newer one from another directory, are not that conversation.
  const old = join(dir, "2026-11-01T09-00-00-000Z_01a233d0-0000-7000-8000-000000000000.jsonl");
  await writeFile(old, jsonl(sessionLines(workspace, [userSaid("OLD-SESSION-SECRET")])));
  const elsewhere = join(dir, "2026-12-01T10-00-00-000Z_01a233d0-0000-7000-8000-000000000001.jsonl");
  await writeFile(elsewhere, jsonl(sessionLines(home, [userSaid("OTHER-DIRECTORY-SECRET")])));
  await utimes(old, new Date("2026-11-01T09:00:00Z"), new Date("2026-11-01T09:00:00Z"));
  await utimes(main, new Date("2026-12-01T09:01:00Z"), new Date("2026-12-01T09:01:00Z"));
  await utimes(elsewhere, new Date("2026-12-01T10:00:00Z"), new Date("2026-12-01T10:00:00Z"));

  const { code, output, err } = await run(history("conv_fixture"));
  assert.equal(code, 0, err);
  await assert.rejects(readFile(trap), { code: "ENOENT" });
  assert.ok(!output.includes("SECRET"), output);
  assert.ok(output.endsWith("}\n") && output.indexOf("\n") === output.length - 1);
  assert.deepEqual(JSON.parse(output), {
    version: 1, conversation: "conv_fixture", before: null, compacted: true, messages: [
      { role: "user", text: "Write notes.txt, then tell me.", at: at("00000004"), truncated: false },
      // One answer per prompt, its messages' texts joined as the invocation's
      // live output wrote them: a blank line between two messages.
      { role: "assistant", text: "Writing the file. \n\nDone: notes.txt holds “hello”.", at: at("00000007"), truncated: false },
      { role: "user", text: "Look at this.", at: at("0000000b"), truncated: false },
      { role: "assistant", text: "A picture of a cat.", at: at("0000000c"), truncated: false },
      { role: "user", text: "Are you there?", at: at("0000000e"), truncated: false },
      { role: "user", text: "And now?", at: at("00000012"), truncated: false },
      { role: "assistant", text: "Still here.", at: "2026-12-01T09:01:00.000Z", truncated: false },
    ],
  });

  // An unknown conversation, or the same one under another profile, is empty.
  const empty = conversation => ({ version: 1, conversation, messages: [], before: null, compacted: false });
  for (const job of [history("conv_unknown"), history("conv_fixture", { ...defaults, alias: "other-profile" })]) {
    const result = await run(job);
    assert.equal(result.code, 0, result.err);
    assert.deepEqual(JSON.parse(result.output), empty(job.content[0].json.agentcapsule_pi.conversation));
  }
  // A peer request cannot read a conversation.
  const peer = await run({ ...history("conv_fixture"), kind: "request" });
  assert.equal(peer.code, 1);
  assert.equal(peer.output, "");
  await assert.rejects(readFile(trap), { code: "ENOENT" });
});

test("history pages from the newest message and fits each page under 28 KiB", async t => {
  const home = await mkdtemp(join(tmpdir(), "pi-history-pages-"));
  t.after(() => rm(home, { recursive: true, force: true }));
  const pi = join(home, "trap-pi.mjs");
  const trap = join(home, "pi-ran");
  await writeFile(pi, trapPi);
  const run = async job => {
    const result = await harness(home, job, { pi, env: { PI_TRAP_FILE: trap } });
    assert.equal(result.code, 0, result.err);
    assert.ok(Buffer.byteLength(result.output) <= historyBudget, String(Buffer.byteLength(result.output)));
    return JSON.parse(result.output);
  };
  // Accents, emoji, quotes and control characters take more bytes in JSON
  // than characters. Turn 10's answer and turn 17's prompt exceed a page.
  const entries = [];
  const expected = [];
  for (let turn = 1; turn <= 24; turn++) {
    const question = turn === 17 ? "q17 " + "\u0001\"é".repeat(14000) : `question ${turn} “${"é".repeat(turn)}”`;
    const answer = turn === 10 ? "a10 " + "🙂 \\ ".repeat(9000) : `answer ${turn} ` + "word\n".repeat(turn * 40);
    entries.push(userSaid(question), answered([{ type: "text", text: answer }]));
    expected.push({ role: "user", text: question }, { role: "assistant", text: answer });
  }
  const lines = sessionLines(join(home, "workspace"), entries);
  lines.slice(1).forEach((line, i) => expected[i].at = line.timestamp);
  await mkdir(conversationDir(home, "conv_pages"), { recursive: true });
  await writeFile(join(conversationDir(home, "conv_pages"), "2026-12-01T09-00-00-000Z_01a233d0-3d70-76ee-a20b-dae9d41e4ca7.jsonl"), jsonl(lines));

  // The newest messages come first, in chronological order.
  const first = await run(history("conv_pages", { limit: 5 }));
  assert.deepEqual(first.messages, expected.slice(-5).map(m => ({ ...m, truncated: false })));
  assert.equal(first.before, lines.at(-5).id);
  assert.equal(first.compacted, false);
  const second = await run(history("conv_pages", { limit: 5, before: first.before }));
  assert.deepEqual(second.messages, expected.slice(-10, -5).map(m => ({ ...m, truncated: false })));

  // Without a limit, each page holds what fits; a message longer than a page
  // is cut, alone on its page. Following the cursor reaches the first message.
  const pages = [];
  let before;
  do {
    const page = await run(history("conv_pages", before ? { before } : {}));
    assert.ok(page.messages.length > 0);
    pages.unshift(page.messages);
    before = page.before;
    assert.ok(pages.length < 50);
  } while (before);
  assert.ok(pages.length > 3, String(pages.length));
  const collected = pages.flat();
  assert.equal(collected.length, expected.length);
  let cut = 0;
  collected.forEach((message, i) => {
    assert.equal(message.role, expected[i].role);
    assert.equal(message.at, expected[i].at);
    if (!message.truncated) return assert.equal(message.text, expected[i].text, String(i));
    cut++;
    assert.ok(expected[i].text.startsWith(message.text) && message.text.length < expected[i].text.length, String(i));
    assert.ok(message.text.length > 1000, String(i));
    assert.ok(pages.find(page => page.includes(message)).length === 1, String(i));
  });
  assert.equal(cut, 2);
  // A string of whole characters: an emoji is never split.
  const a10 = collected.find(message => message.text.startsWith("a10 "));
  assert.ok(a10.truncated && a10.text.isWellFormed());

  // A cursor that names no message gives an empty page.
  assert.deepEqual(await run(history("conv_pages", { before: "ffffffff" })),
    { version: 1, conversation: "conv_pages", messages: [], before: null, compacted: false });
  await assert.rejects(readFile(trap), { code: "ENOENT" });
});

test("real Pi history makes no model call, hides tools and reasoning, and keeps profiles apart", { skip: !process.env.PI_TEST_BIN, timeout: 180000 }, async t => {
  const home = await mkdtemp(join(tmpdir(), "pi-history-real-"));
  t.after(() => rm(home, { recursive: true, force: true }));
  let calls = 0;
  const server = http.createServer(async (req, res) => {
    calls++;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString());
    const tools = body.tools?.map(t => t.function.name) ?? [];
    const last = body.messages.at(-1);
    const lastText = JSON.stringify(last.content);
    let deltas = [{ content: "answer from fixture" }];
    let reason = "stop";
    if (!tools.length) {
      deltas = [{ content: "conversation summary from fixture" }];
    } else if (last.role === "tool") {
      deltas = [{ content: "The file is written." }];
    } else if (lastText.includes("please use a tool")) {
      deltas = [{ reasoning_content: "hidden reasoning marker" }, { content: "Writing it. " },
        { tool_calls: [{ index: 0, id: "call_1", type: "function", function: { name: "write", arguments: JSON.stringify({ path: "notes.txt", content: "tool argument marker" }) } }] }];
      reason = "tool_calls";
    } else if (lastText.includes("first question")) {
      deltas = [{ reasoning_content: "hidden reasoning marker" }, { content: "first answer" }];
    } else if (lastText.includes("long answer")) {
      deltas = [{ content: "long " + "answer ".repeat(6000) }];
    }
    const reported = lastText.includes("long history") ? 7500 : 400;
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const chunk = (delta, finish, usage) => res.write("data: " + JSON.stringify({
      id: "message", object: "chat.completion.chunk", created: 1, model: body.model,
      choices: [{ index: 0, delta, finish_reason: finish }], usage,
    }) + "\n\n");
    chunk({ role: "assistant" }, null);
    for (const delta of deltas) chunk(delta, null);
    chunk({}, reason, { prompt_tokens: reported, completion_tokens: 10, total_tokens: reported + 10 });
    res.end("data: [DONE]\n\n");
  });
  await new Promise((ok, fail) => server.once("error", fail).listen(0, "127.0.0.1", ok));
  t.after(() => server.close());
  const base = "http://127.0.0.1:" + server.address().port;
  const env = { AGENTCAPSULE_MODEL_URL: base, AGENTCAPSULE_A2A_URL: base };
  const say = async (conversation, text, profile = {}) => {
    const result = await harness(home, direct(control("invoke", { ...profile, conversation }), prompt(text)), { env });
    assert.equal(result.code, 0, result.err + " " + result.output);
    return result.output;
  };
  const read = async (conversation, fields = {}) => {
    const before = calls;
    const result = await harness(home, history(conversation, fields), { env });
    assert.equal(result.code, 0, result.err);
    assert.equal(calls, before, "history called the model");
    assert.ok(Buffer.byteLength(result.output) <= historyBudget);
    return JSON.parse(result.output);
  };
  const all = async (conversation, fields = {}) => {
    const pages = [];
    let before;
    do {
      const page = await read(conversation, before ? { ...fields, before } : fields);
      pages.unshift(page);
      before = page.before;
    } while (before);
    return { compacted: pages[0].compacted, messages: pages.flatMap(page => page.messages) };
  };
  const plain = messages => messages.map(({ role, text, truncated }) => ({ role, text, truncated }));

  assert.equal(await say("talk", "first question"), "first answer");
  // Two assistant messages around the tool call: a blank line between them,
  // live and in history alike.
  assert.equal(await say("talk", "please use a tool"), "Writing it. \n\nThe file is written.");
  // Pi recorded reasoning, a tool call and its result: history leaves them out.
  const [file] = await readdir(conversationDir(home, "talk"));
  const recorded = await readFile(join(conversationDir(home, "talk"), file), "utf8");
  for (const marker of ["hidden reasoning marker", "tool argument marker", '"toolResult"']) assert.ok(recorded.includes(marker), marker);
  const talk = await read("talk");
  assert.deepEqual(plain(talk.messages), [
    { role: "user", text: "first question", truncated: false },
    { role: "assistant", text: "first answer", truncated: false },
    { role: "user", text: "please use a tool", truncated: false },
    { role: "assistant", text: "Writing it. \n\nThe file is written.", truncated: false },
  ]);
  assert.equal(talk.before, null);
  assert.equal(talk.compacted, false);
  for (const message of talk.messages) assert.match(message.at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
  assert.deepEqual(talk.messages.map(m => m.at), talk.messages.map(m => m.at).sort());
  const text = JSON.stringify(talk);
  const instructions = (await readFile(new URL("./instructions.md", import.meta.url), "utf8")).split("\n")[0];
  for (const hidden of ["hidden reasoning marker", "tool argument marker", "Successfully wrote", instructions]) {
    assert.ok(!text.includes(hidden), hidden);
  }
  // One message a page, from the newest, reaches the same transcript.
  const one = await read("talk", { limit: 1 });
  assert.deepEqual(plain(one.messages), plain(talk.messages.slice(-1)));
  assert.ok(one.before);
  assert.deepEqual((await all("talk", { limit: 1 })).messages, talk.messages);

  // The same label under another alias is another conversation.
  const other = { ...defaults, alias: "other-profile" };
  await say("talk", "other alias question", other);
  assert.deepEqual((await read("talk")).messages, talk.messages);
  assert.deepEqual(plain((await read("talk", other)).messages), [
    { role: "user", text: "other alias question", truncated: false },
    { role: "assistant", text: "answer from fixture", truncated: false },
  ]);
  assert.deepEqual(await read("nobody"), { version: 1, conversation: "nobody", messages: [], before: null, compacted: false });

  // A prompt and an answer longer than a page are cut, each alone on its page.
  const question = "long answer please " + "question ".repeat(5000);
  await say("big", question);
  const newest = await read("big");
  assert.equal(newest.messages.length, 1);
  assert.equal(newest.messages[0].truncated, true);
  assert.ok(("long " + "answer ".repeat(6000)).startsWith(newest.messages[0].text));
  const oldest = await read("big", { before: newest.before });
  assert.equal(oldest.before, null);
  assert.equal(oldest.messages[0].truncated, true);
  assert.ok(question.startsWith(oldest.messages[0].text));

  // After a compaction, the file still holds the earlier messages.
  const small = { ...defaults, context_window: 8192, max_output_tokens: 512 };
  const squeeze = ["squeeze one", "squeeze two", "squeeze three", "long history " + "marker ".repeat(3500), "after compaction"];
  for (const text of squeeze) await say("squeeze", text, small);
  const squeezed = await all("squeeze", small);
  assert.equal(squeezed.compacted, true);
  // Pi records a prompt without its surrounding white space.
  assert.deepEqual(squeezed.messages.filter(m => m.role === "user").map(m => m.text), squeeze.map(text => text.trim()));
  assert.ok(!JSON.stringify(squeezed).includes("summary from fixture"));
  const [squeezeFile] = await readdir(conversationDir(home, "squeeze", small));
  const entries = (await readFile(join(conversationDir(home, "squeeze", small), squeezeFile), "utf8")).trim().split("\n").map(JSON.parse);
  assert.ok(entries.some(e => e.type === "compaction"));
});
