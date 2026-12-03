// Entry point for a job-json adapter command. Only a typed control part from
// a direct invocation can select a model profile. Settings live for one run.
import { createHash } from "node:crypto";
import { access, mkdir, mkdtemp, readdir, readFile, realpath, rename, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runPi } from "./stream.mjs";

const image = dirname(fileURLToPath(import.meta.url));
const template = JSON.parse(await readFile(join(image, "models.json"), "utf8"));
const defaultModel = template.providers["capsule-openai"].models[0];
export const defaults = {
  provider: "capsule-openai", alias: defaultModel.id,
  context_window: defaultModel.contextWindow, max_output_tokens: defaultModel.maxTokens,
};

function checkedProfile(value) {
  const { provider, alias, context_window, max_output_tokens } = value;
  if (!Object.hasOwn(template.providers, provider)
      || typeof alias !== "string" || !alias.length || Buffer.byteLength(alias) > 100
      || !alias.isWellFormed() || /[ \t\r\n\x00]/u.test(alias)
      || !Number.isInteger(context_window) || context_window < 1024 || context_window > 2147483647
      || !Number.isInteger(max_output_tokens) || max_output_tokens < 1
      || max_output_tokens > 1000000 || max_output_tokens >= context_window) {
    throw new Error("invalid Pi model profile");
  }
  return { provider, alias, context_window, max_output_tokens };
}

// A conversation label selects its own session. It reaches file names only
// through a digest.
const conversationLabel = /^[A-Za-z0-9_-]{1,64}$/;
const profileKeys = ["provider", "alias", "context_window", "max_output_tokens"];

export function parseJob(job) {
  const parts = job.content ?? [];
  const first = parts[0];
  if (first?.type !== "json" || !Object.hasOwn(first.json ?? {}, "agentcapsule_pi")) {
    return { profile: defaults, text: job.text };
  }
  if (job.kind !== "invocation") throw new Error("peer cannot use Pi controls");
  const control = first.json.agentcapsule_pi;
  if (!control || typeof control !== "object" || Object.keys(first.json).length !== 1) {
    throw new Error("invalid Pi control");
  }
  const label = {};
  if (Object.hasOwn(control, "conversation")) {
    if (typeof control.conversation !== "string" || !conversationLabel.test(control.conversation)) {
      throw new Error("invalid Pi conversation");
    }
    label.conversation = control.conversation;
  }
  const fields = Object.keys(control).filter(key => key !== "action" && key !== "conversation");
  if (control.action === "status" && fields.length === 0 && parts.length === 1) {
    return { status: true, ...label };
  }
  if (control.action === "history") return historyControl(control, fields, parts, label);
  if (control.action !== "invoke" || parts.length < 2
      || (fields.length !== 0 && (fields.length !== 4 || !profileKeys.every(key => Object.hasOwn(control, key))))) {
    throw new Error("Pi invocation needs a model profile and a prompt");
  }
  const text = parts.slice(1).map(p => p.type === "text" ? p.text : JSON.stringify(p.json)).join("\n\n");
  return { profile: fields.length ? checkedProfile(control) : defaults, ...label, text };
}

// A history cursor is the ID of a Pi session entry: 8 hex digits or a UUID.
const historyCursor = /^[A-Za-z0-9_-]{1,64}$/;

function historyControl(control, fields, parts, label) {
  const paging = fields.filter(key => key === "before" || key === "limit");
  const profile = fields.filter(key => !paging.includes(key));
  if (label.conversation === undefined || parts.length !== 1
      || (profile.length !== 0 && (profile.length !== 4 || !profileKeys.every(key => Object.hasOwn(control, key))))) {
    throw new Error("Pi history needs a conversation and no prompt");
  }
  const input = { history: true, profile: profile.length ? checkedProfile(control) : defaults, ...label, limit: 100 };
  if (Object.hasOwn(control, "before")) {
    if (typeof control.before !== "string" || !historyCursor.test(control.before)) throw new Error("invalid Pi history cursor");
    input.before = control.before;
  }
  if (Object.hasOwn(control, "limit")) {
    if (!Number.isInteger(control.limit) || control.limit < 1 || control.limit > 200) throw new Error("invalid Pi history limit");
    input.limit = control.limit;
  }
  return input;
}

const reasonValues = ["manual", "threshold", "overflow"];
const outcomes = ["completed", "failed", "aborted"];

function publicCompaction(data) {
  if (!data || !outcomes.includes(data.outcome) || !reasonValues.includes(data.reason)) return null;
  const result = { outcome: data.outcome, reason: data.reason };
  for (const key of ["tokens_before", "estimated_tokens_after"]) {
    if (Number.isSafeInteger(data[key]) && data[key] >= 0) result[key] = data[key];
  }
  return result;
}

async function lastCompaction(path) {
  try {
    return publicCompaction(JSON.parse(await readFile(path, "utf8")));
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

// The adapter cuts an answer at 30 KiB with a note. A history page stays
// under 28 KiB.
const historyBudget = 28 * 1024;

// The session that Pi's --continue resumes: the most recently modified
// session file whose header names the workspace.
async function continuedSession(dir, workspace) {
  let names;
  try {
    names = (await readdir(dir)).filter(name => name.endsWith(".jsonl"));
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
  const files = await Promise.all(names.map(async name => ({ path: join(dir, name), mtime: (await stat(join(dir, name))).mtimeMs })));
  files.sort((a, b) => b.mtime - a.mtime);
  for (const { path } of files) {
    // Pi skips a line that does not parse, and so does this reader.
    const entries = (await readFile(path, "utf8")).split("\n").flatMap(line => {
      try {
        return line.trim() ? [JSON.parse(line)] : [];
      } catch {
        return [];
      }
    });
    const header = entries[0];
    if (header?.type === "session" && typeof header.cwd === "string" && header.cwd && resolve(header.cwd) === resolve(workspace)) {
      return entries.slice(1);
    }
  }
  return null;
}

// Pi's context follows parentId from the last entry back to the root. A
// branch the session left is not part of the conversation.
function activePath(entries) {
  const byId = new Map(entries.map(entry => [entry?.id, entry]));
  const path = [];
  const seen = new Set();
  for (let entry = entries.at(-1); entry && typeof entry.id === "string" && !seen.has(entry.id); entry = byId.get(entry.parentId)) {
    seen.add(entry.id);
    path.push(entry);
  }
  return path.reverse();
}

const textOf = content => typeof content === "string" ? content
  : Array.isArray(content) ? content.map(part => part?.type === "text" && typeof part.text === "string" ? part.text : "").join("") : "";

function entryTime(entry) {
  const time = new Date(entry.timestamp ?? entry.message?.timestamp ?? NaN);
  return Number.isNaN(time.getTime()) ? null : time.toISOString();
}

// One message per prompt and one per answer. Only text is public, as in
// stream.mjs: an answer joins the text of the assistant messages after its
// prompt, as the invocation returned it. Reasoning, tool calls and results,
// compaction summaries, extension messages and system prompts stay out.
function transcript(path) {
  const messages = [];
  let answer;
  for (const entry of path) {
    const message = entry.type === "message" ? entry.message : undefined;
    if (message?.role === "user") {
      answer = undefined;
      messages.push({ id: entry.id, role: "user", text: textOf(message.content), at: entryTime(entry) });
    } else if (message?.role === "assistant") {
      if (!answer) messages.push(answer = { id: entry.id, role: "assistant", text: "", at: null });
      const text = textOf(message.content);
      if (text) {
        // As stream.mjs writes them live: a blank line between two messages.
        answer.text += (answer.text ? "\n\n" : "") + text;
        answer.at = entryTime(entry);
      }
    }
  }
  return messages.filter(message => message.role === "user" || message.text);
}

// Cut a message that alone exceeds a page, on a character boundary.
function cutToFit(item, room) {
  const fits = text => Buffer.byteLength(JSON.stringify({ ...item, text, truncated: true })) <= room;
  const prefix = n => item.text.slice(0, /[\uD800-\uDBFF]/.test(item.text[n - 1] ?? "") ? n - 1 : n);
  let low = 0;
  let high = Math.min(item.text.length, room);
  while (low < high) {
    const middle = Math.ceil((low + high) / 2);
    if (fits(prefix(middle))) low = middle;
    else high = middle - 1;
  }
  return { ...item, text: prefix(low), truncated: true };
}

// Never runs Pi: the person's and the agent's text of one conversation, read
// from the session file that invoke continues for this profile.
async function readHistory(home, { profile, conversation, before, limit }) {
  const result = { version: 1, conversation, messages: [], before: null, compacted: false };
  const key = createHash("sha256").update(JSON.stringify([profile.provider, profile.alias, conversation])).digest("hex");
  const entries = await continuedSession(join(home, "pi-conversations", key), join(home, "workspace"));
  if (!entries) return result;
  const path = activePath(entries);
  result.compacted = path.some(entry => entry.type === "compaction");
  const messages = transcript(path);
  const end = before === undefined ? messages.length : messages.findIndex(message => message.id === before);
  // Newest first, under the budget with the longest cursor and a newline.
  const room = historyBudget - 1 - Buffer.byteLength(JSON.stringify({ ...result, before: "x".repeat(64), compacted: false }));
  const page = [];
  let used = 0;
  let first = end;
  for (let i = end - 1; i >= 0 && page.length < limit; i--) {
    const { role, text, at } = messages[i];
    const item = { role, text, at, truncated: false };
    const size = Buffer.byteLength(JSON.stringify(item)) + (page.length ? 1 : 0);
    if (used + size > room) {
      if (page.length === 0) {
        page.push(cutToFit(item, room));
        first = i;
      }
      break;
    }
    page.push(item);
    used += size;
    first = i;
  }
  result.messages = page.reverse();
  result.before = page.length && first > 0 ? messages[first].id : null;
  return result;
}

export async function runJob(job, { home = process.env.HOME, pi = join(image, "release/node_modules/.bin/pi") } = {}) {
  const input = parseJob(job);
  if (input.history) {
    process.stdout.write(JSON.stringify(await readHistory(home, input)) + "\n");
    return 0;
  }
  const state = join(home, ".pi-agent");
  const conversationKey = input.conversation === undefined ? undefined
    : createHash("sha256").update(input.conversation).digest("hex");
  const last = conversationKey === undefined ? join(state, "last-compaction.json")
    : join(state, "conversations", conversationKey + ".json");
  if (input.status) {
    process.stdout.write(JSON.stringify({ version: 1, last_compaction: await lastCompaction(last) }) + "\n");
    return 0;
  }
  const p = input.profile;
  const provider = { ...template.providers[p.provider], models: [{
    id: p.alias, contextWindow: p.context_window, maxTokens: p.max_output_tokens,
  }] };
  // The adapter may bind its model endpoint to another loopback port.
  if (process.env.AGENTCAPSULE_MODEL_URL) {
    const modelURL = new URL(process.env.AGENTCAPSULE_MODEL_URL);
    if (modelURL.protocol !== "http:" || !["127.0.0.1", "[::1]"].includes(modelURL.hostname)) {
      throw new Error("invalid loopback model endpoint");
    }
    provider.baseUrl = modelURL.origin + (p.provider === "capsule-openai" ? "/v1" : "");
  }
  const workspace = join(home, "workspace");
  const dir = await mkdtemp(join(tmpdir(), "capsule-pi-"));
  try {
    await mkdir(dirname(last), { recursive: true, mode: 0o700 });
    await mkdir(workspace, { recursive: true, mode: 0o700 });
    await writeFile(join(dir, "models.json"), JSON.stringify({ providers: { [p.provider]: provider } }));
    const reserveTokens = Math.min(16384, Math.floor(p.context_window / 4));
    const keepRecentTokens = Math.min(20000, Math.floor(p.context_window / 3));
    await writeFile(join(dir, "settings.json"), JSON.stringify({
      compaction: { enabled: true, reserveTokens, keepRecentTokens },
    }));
    const args = [pi, "--print", "--mode", "json", "--provider", p.provider,
      "--model", p.alias, "--no-extensions", "-e", join(image, "peers.mjs"),
      "--tools", "read,write,edit,bash,agent_discover,agent_ask,agent_request_status",
      "--append-system-prompt", await readFile(join(image, "instructions.md"), "utf8")];
    if (job.kind === "invocation") {
      // Preserve v0.1.5 sessions for its default alias. Other provider/alias
      // pairs have separate histories, including when a caller switches back.
      let sessions = join(home, "pi-sessions");
      let fork;
      if (input.conversation !== undefined) {
        // One session per provider, alias and conversation, apart from the
        // sessions without a conversation.
        const key = createHash("sha256").update(JSON.stringify([p.provider, p.alias, input.conversation])).digest("hex");
        sessions = join(home, "pi-conversations", key);
      } else if (p.provider !== defaults.provider || p.alias !== defaults.alias) {
        const key = createHash("sha256").update(JSON.stringify([p.provider, p.alias])).digest("hex");
        sessions = join(home, "pi-model-sessions", key);
      } else if (await access(sessions).then(() => true, () => false)) {
        // The v0.1.5 developer image used HOME as its working directory. Pi
        // filters --continue by cwd. Fork its latest session once into the
        // new workspace using Pi's own session discovery and migration.
        const manager = join(dirname(await realpath(pi)), "../core/session-manager.js");
        const { findMostRecentSession } = await import(pathToFileURL(manager));
        if (!findMostRecentSession(sessions, workspace)) fork = findMostRecentSession(sessions, home);
      }
      args.push(...(fork ? ["--fork", fork] : ["--continue"]), "--session-dir", sessions);
    } else {
      args.push("--no-session");
    }
    return await runPi(process.execPath, args, {
      cwd: workspace, env: { ...process.env, PI_CODING_AGENT_DIR: dir },
      prompt: input.text, onCompaction: async event => {
        if (job.kind !== "invocation") return;
        const clean = publicCompaction({
          outcome: event.result ? "completed" : event.aborted ? "aborted" : "failed", reason: event.reason,
          tokens_before: event.result?.tokensBefore, estimated_tokens_after: event.result?.estimatedTokensAfter,
        });
        if (clean) {
          const writing = last + "." + process.pid;
          await writeFile(writing, JSON.stringify(clean), { mode: 0o600 });
          await rename(writing, last);
        }
      },
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const job = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    process.exitCode = await runJob(job);
  } catch {
    process.exitCode = 1;
  }
}
