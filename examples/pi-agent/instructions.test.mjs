import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

// A stand-in for Pi records its arguments and answers with one message.
const fakePi = `import { writeFileSync } from "node:fs";
writeFileSync(process.env.PI_ARGS_FILE, JSON.stringify(process.argv.slice(2)));
process.stdout.write(JSON.stringify({ type: "message_end", message: { role: "assistant", stopReason: "stop", content: [{ type: "text", text: "ok" }] } }) + "\\n");
`;

test("Pi's appended system prompt is the shipped instructions file", async t => {
  const dir = await mkdtemp(join(tmpdir(), "pi-instructions-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, "pi.mjs"), fakePi);
  const entry = new URL("./profile.mjs", import.meta.url).href;
  const source = "import {runJob} from " + JSON.stringify(entry)
    + "; process.exitCode = await runJob(JSON.parse(process.env.JOB), {pi: process.env.FAKE_PI});";
  const job = { kind: "request", content: [{ type: "text", text: "hello" }], text: "hello" };
  const child = spawn(process.execPath, ["--input-type=module", "-e", source], { env: {
    ...process.env, HOME: dir, JOB: JSON.stringify(job), FAKE_PI: join(dir, "pi.mjs"), PI_ARGS_FILE: join(dir, "args.json"),
  } });
  let output = "";
  child.stdout.on("data", b => output += b);
  child.stderr.on("data", b => output += b);
  assert.equal(await new Promise((ok, fail) => { child.once("error", fail); child.once("close", ok); }), 0, output);
  const args = JSON.parse(await readFile(join(dir, "args.json"), "utf8"));
  const instructions = await readFile(new URL("./instructions.md", import.meta.url), "utf8");
  assert.equal(args[args.indexOf("--append-system-prompt") + 1], instructions);
  // The convention for returned files, the tools, and the corpus and peer guidance.
  for (const text of ["AGENTCAPSULE_OUTPUTS_DIR", "unset", "1 GiB", "/corpus", "INDEX.md", "agent_ask",
    "agent_request_status", "agentcapsule_mentions", "python3 script.py", "soffice --headless", "pandoc", "ffmpeg", "magick", "pdftotext"]) {
    assert.ok(instructions.includes(text), text);
  }
});
