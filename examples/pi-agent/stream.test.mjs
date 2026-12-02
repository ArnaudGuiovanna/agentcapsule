import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

// A stand-in for Pi that prints the JSON events of one run: an answer in two
// assistant messages around a tool call, one by deltas and one whole, and a
// message with a tool call only.
const fakePi = `const events = [
  { type: "message_start", message: { role: "user" } },
  { type: "message_end", message: { role: "user", content: [{ type: "text", text: "Make the file." }] } },
  { type: "message_start", message: { role: "assistant" } },
  { type: "message_update", assistantMessageEvent: { type: "text_delta", delta: "Here is " } },
  { type: "message_update", assistantMessageEvent: { type: "text_delta", delta: "the content:" } },
  { type: "message_end", message: { role: "assistant", stopReason: "toolUse", content: [{ type: "text", text: "Here is the content:" }] } },
  { type: "message_start", message: { role: "toolResult" } },
  { type: "message_end", message: { role: "toolResult", content: [{ type: "text", text: "TOOL-RESULT" }] } },
  { type: "message_start", message: { role: "assistant" } },
  { type: "message_end", message: { role: "assistant", stopReason: "toolUse", content: [{ type: "toolCall", id: "c", name: "write", arguments: {} }] } },
  { type: "message_start", message: { role: "assistant" } },
  { type: "message_end", message: { role: "assistant", stopReason: "toolUse", content: [{ type: "text", text: "Writing." }] } },
  { type: "message_start", message: { role: "assistant" } },
  { type: "message_update", assistantMessageEvent: { type: "text_delta", delta: "I created the file." } },
  { type: "message_end", message: { role: "assistant", stopReason: "stop", content: [{ type: "text", text: "I created the file." }] } },
];
for (const e of events) process.stdout.write(JSON.stringify(e) + "\\n");
`;

test("the texts of an answer's assistant messages are joined with a blank line", async t => {
  const dir = await mkdtemp(join(tmpdir(), "pi-stream-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, "pi.mjs"), fakePi);
  const entry = new URL("./stream.mjs", import.meta.url).href;
  const source = "import {runPi} from " + JSON.stringify(entry)
    + "; process.exitCode = await runPi(process.execPath, [process.env.FAKE_PI], {prompt: 'Make the file.', onStep: null});";
  const child = spawn(process.execPath, ["--input-type=module", "-e", source], { env: { ...process.env, FAKE_PI: join(dir, "pi.mjs") } });
  let output = "";
  let err = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", b => output += b);
  child.stderr.on("data", b => err += b);
  assert.equal(await new Promise((ok, fail) => { child.once("error", fail); child.once("close", ok); }), 0, err);
  assert.equal(output, "Here is the content:\n\nWriting.\n\nI created the file.");
});
