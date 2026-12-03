// Only assistant text is public. Summaries, tool calls and provider errors stay
// in the guest; a tool call leaves only as steps of its form (ADR 026). Split
// on LF, as other Unicode line separators are valid in JSON.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { writeSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";

// The steps of a run (ADR 026): each tool call's start and end, its outcome
// and duration, and a file tool's path in the workspace. Never a tool's
// arguments, a command, a content or a result.
const knownTools = new Set(["read", "write", "edit", "bash", "grep", "find", "ls", "agent_discover", "agent_ask", "agent_request_status"]);
const fileTools = new Set(["read", "write", "edit"]);

// workspacePath is value relative to the workspace cwd, or undefined when it
// lies outside it or cannot be shown: a control, format (bidi, zero-width)
// or line-separator character would make it show other than it is.
export function workspacePath(cwd, value) {
  if (typeof value !== "string" || !value || !cwd) return undefined;
  const rel = relative(cwd, resolve(cwd, value));
  if (!rel || rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) return undefined;
  if (Buffer.byteLength(rel) > 256 || !rel.isWellFormed() || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(rel)) return undefined;
  return rel.split(sep).join("/");
}

// stepReporter turns Pi's tool events into steps for write.
export function stepReporter(cwd, write) {
  const calls = new Map();
  let count = 0;
  return event => {
    if (event.type === "tool_execution_start") {
      const tool = knownTools.has(event.toolName) ? event.toolName : "other";
      const call = { call: ++count, tool, path: fileTools.has(tool) ? workspacePath(cwd, event.args?.path) : undefined };
      calls.set(event.toolCallId, call);
      write({ call: call.call, tool, phase: "start", ...(call.path && { path: call.path }) });
    } else if (event.type === "tool_execution_end" && calls.has(event.toolCallId)) {
      const call = calls.get(event.toolCallId);
      calls.delete(event.toolCallId);
      const duration = Number.isSafeInteger(event.durationMs) && event.durationMs >= 0 ? event.durationMs : 0;
      write({ call: call.call, tool: call.tool, phase: "end", status: event.isError ? "error" : "ok", duration_ms: duration,
        ...(call.path && { path: call.path }) });
    }
  };
}

// The adapter reads the steps on the descriptor AGENTCAPSULE_STEPS_FD names.
function stepsDescriptor() {
  const fd = Number(process.env.AGENTCAPSULE_STEPS_FD);
  if (!Number.isInteger(fd) || fd < 3) return undefined;
  let open = true;
  return step => {
    if (!open) return;
    try {
      writeSync(fd, JSON.stringify(step) + "\n");
    } catch {
      open = false; // the adapter no longer reads: the run goes on
    }
  };
}

async function* jsonEvents(stream) {
  stream.setEncoding("utf8");
  let rest = "";
  for await (const chunk of stream) {
    const parts = (rest + chunk).split("\n");
    rest = parts.pop();
    for (const line of parts) yield JSON.parse(line);
  }
  if (rest) yield JSON.parse(rest);
}

export async function runPi(program, args, { cwd, env, prompt, onCompaction, onStep = stepsDescriptor() } = {}) {
  const child = spawn(program, args, {
    cwd, env, stdio: [prompt === undefined ? "inherit" : "pipe", "pipe", "inherit"],
  });
  const result = new Promise(resolve => {
    child.once("error", () => resolve(1));
    child.once("close", code => resolve(code ?? 1));
  });
  if (prompt !== undefined) {
    // stdin keeps user text opaque, including initial @ or -- CLI syntax.
    child.stdin.on("error", () => {});
    child.stdin.end(prompt);
  }
  let hasDelta = false;
  let completed = false;
  // An assistant message that follows one which already wrote text starts
  // after a blank line: "Here is the content:\n\nI created the file."
  let wrote = false;
  let separate = false;
  const step = onStep && stepReporter(cwd ?? process.cwd(), onStep);
  async function text(fragment) {
    if (!fragment) return;
    if (separate) fragment = "\n\n" + fragment;
    separate = false;
    wrote = true;
    if (!process.stdout.write(fragment)) await once(process.stdout, "drain");
  }
  try {
    for await (const event of jsonEvents(child.stdout)) {
      if (event.type === "compaction_end") await onCompaction?.(event);
      step?.(event);
      if (event.type === "message_start") {
        hasDelta = false;
        if (event.message?.role === "assistant") separate = wrote;
      }
      const delta = event.assistantMessageEvent;
      if (event.type === "message_update" && delta?.type === "text_delta") {
        await text(delta.delta);
        hasDelta = true;
      }
      if (event.type === "message_end" && event.message?.role === "assistant") {
        const message = event.message;
        if (!hasDelta) {
          for (const part of message.content ?? []) {
            if (part.type === "text") await text(part.text);
          }
        }
        completed = message.stopReason === "stop";
      }
      if (event.type === "agent_settled" && event.aborted) completed = false;
    }
  } catch {
    child.kill();
    await result;
    return 1;
  }
  const code = await result;
  return code || (completed ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [program, ...args] = process.argv.slice(2);
  process.exitCode = await runPi(program, [...args, "--mode", "json"]);
}
