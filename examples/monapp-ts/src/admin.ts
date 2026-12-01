/**
 * TEST ONLY: the administrators' side of the scenario, outside the SDK by
 * design. Roles, teams, policies, registrations, audit and revocation
 * records stay in the CLI (docs/plan-sdk.md), so this helper runs the
 * `agentcapsule` CLI with a private configuration directory and a named
 * context: an organization owner signing with their key, or the platform
 * operator. Its outputs can hold secrets (an invitation proof, a backend
 * token): they stay in memory and never reach a log or an error.
 */
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** An HTTP refusal the CLI reported: exit code 3 (401, 403) or 4 (other). */
export class CliRefusal extends Error {
  readonly status: number;
  readonly code: string;
  readonly exitCode: number;

  constructor(status: number, code: string, exitCode: number, what: string) {
    super(`${what}: HTTP ${status} ${code}`);
    this.name = "CliRefusal";
    this.status = status;
    this.code = code;
    this.exitCode = exitCode;
  }
}

export interface CliOptions {
  /** The agentcapsule binary. */
  cli: string;
  /** AGENTCAPSULE_CONFIG_DIR: a private directory of contexts. */
  configDir: string;
  /** The context to run with (organization owner or platform operator). */
  context: string;
  /** How long one command may take. Default 120 s. */
  timeoutMs?: number | undefined;
}

/** The `data` of the CLI's success envelope (`{"version":1,"data":...}`). */
export function parseCliSuccess(stdout: string): unknown {
  const text = stdout.trim();
  if (text === "") return undefined;
  const lines = text.split("\n").filter((l) => l.trim() !== "");
  const doc = JSON.parse(lines.length === 1 ? text : lines[lines.length - 1]!) as { version?: unknown; data?: unknown };
  if (doc === null || typeof doc !== "object" || doc.version !== 1) throw new Error("the CLI answered without its version 1 envelope");
  return doc.data;
}

/**
 * The status and code of an HTTP refusal from the CLI's standard error: its
 * last line is `{"version":1,"error":{"status":...,"code":...}}`. Undefined
 * for a failure that is not an HTTP refusal.
 */
export function parseCliFailure(stderr: string): { status: number; code: string } | undefined {
  const lines = stderr.split("\n").filter((l) => l.trim().startsWith("{"));
  for (const line of lines.reverse()) {
    try {
      const doc = JSON.parse(line) as { version?: unknown; error?: { status?: unknown; code?: unknown } };
      const error = doc?.error;
      if (doc?.version === 1 && error && typeof error === "object" && typeof error.status === "number" && typeof error.code === "string") {
        return { status: error.status, code: error.code };
      }
    } catch {
      // Not JSON: an informational line.
    }
  }
  return undefined;
}

/**
 * True for the commands whose answer is a credential, which the CLI writes
 * only to a new private --output-file (cmd/agentcapsule returnsCredential):
 * POST /v1/applications, its /rotate and /invitations, and /tokens.
 */
export function issuesCredential(args: readonly string[]): boolean {
  const words = args.filter((a, i) => !a.startsWith("--") && !(i > 0 && args[i - 1]!.startsWith("--") && !["--json", "--non-interactive"].includes(args[i - 1]!)));
  if (words[0] === "api") {
    const path = (words[2] ?? "").split("?")[0]!;
    return words[1]?.toUpperCase() === "POST" && (path === "/v1/applications" || (path.startsWith("/v1/applications/") && (path.endsWith("/rotate") || path.endsWith("/invitations"))) || path.endsWith("/tokens"));
  }
  const command = words.slice(0, 2).join(" ");
  return ["app register", "app rotate", "app invite", "key issue"].includes(command);
}

/** The administrator's CLI, in one context. */
export class AdminCli {
  readonly options: CliOptions;

  constructor(options: CliOptions) {
    this.options = options;
  }

  /** Another context with the same binary and configuration directory. */
  as(context: string): AdminCli {
    return new AdminCli({ ...this.options, context });
  }

  /**
   * Runs one command and returns its `data`. `input` goes to standard input
   * (use `--file -`). An HTTP refusal throws CliRefusal; anything else, an
   * Error naming the command only.
   */
  async run(args: readonly string[], input?: unknown): Promise<unknown> {
    return this.#run(["--context", this.options.context, ...args], input);
  }

  /** Runs a command without a context: `context add`, `identity create`. */
  async local(args: readonly string[], input?: unknown): Promise<unknown> {
    return this.#run([...args], input);
  }

  async #run(args: string[], input: unknown): Promise<unknown> {
    const shown = args[0] === "--context" ? args.slice(2) : args;
    const what = `agentcapsule ${shown.slice(0, 3).join(" ")}`;
    // The CLI writes a credential (an invitation proof, a backend token)
    // only to a new private --output-file: read it there, then remove it.
    const private_ = issuesCredential(shown) && !shown.includes("--output-file") ? mkdtempSync(join(tmpdir(), "monapp-ts-")) : undefined;
    try {
      const output = private_ ? join(private_, "answer.json") : undefined;
      const { code, stdout, stderr } = await this.#exec(output ? [...args, "--output-file", output] : args, input);
      if (code === 0) return parseCliSuccess(output ? readFileSync(output, "utf8") : stdout);
      const refusal = parseCliFailure(stderr);
      if ((code === 3 || code === 4) && refusal) throw new CliRefusal(refusal.status, refusal.code, code, what);
      throw new Error(`${what} failed with exit code ${code}`);
    } finally {
      if (private_) rmSync(private_, { recursive: true, force: true });
    }
  }

  /** Runs a command expected to be refused with this status and code. */
  async refused(args: readonly string[], status: number, code: string, input?: unknown): Promise<CliRefusal> {
    try {
      await this.run(args, input);
    } catch (error) {
      if (error instanceof CliRefusal && error.status === status && error.code === code) return error;
      if (error instanceof CliRefusal) throw new Error(`${error.message}, expected ${status} ${code}`);
      throw error;
    }
    throw new Error(`agentcapsule ${args.slice(0, 3).join(" ")} succeeded, expected ${status} ${code}`);
  }

  /** A raw API request: `agentcapsule api METHOD PATH`, with a JSON body for mutations. */
  async api(method: "GET" | "POST" | "PUT" | "DELETE", path: string, body?: unknown, idempotencyKey?: string): Promise<unknown> {
    const args = ["api", method, path];
    if (method !== "GET") args.push("--file", "-");
    if (idempotencyKey) args.push("--idempotency-key", idempotencyKey);
    return this.run(args, method === "GET" ? undefined : (body ?? {}));
  }

  /** A raw API request expected to be refused. */
  async apiRefused(method: "GET" | "POST" | "PUT" | "DELETE", path: string, status: number, code: string, body?: unknown): Promise<CliRefusal> {
    const args = ["api", method, path];
    if (method !== "GET") args.push("--file", "-");
    return this.refused(args, status, code, method === "GET" ? undefined : (body ?? {}));
  }

  #exec(args: string[], input: unknown): Promise<{ code: number; stdout: string; stderr: string }> {
    return new Promise((resolve, reject) => {
      const child = execFile(
        this.options.cli,
        [...args, "--non-interactive"],
        {
          env: { ...process.env, AGENTCAPSULE_CONFIG_DIR: this.options.configDir },
          timeout: this.options.timeoutMs ?? 120_000,
          maxBuffer: 16 * 1024 * 1024,
          encoding: "utf8",
        },
        (error, stdout, stderr) => {
          if (error && typeof (error as { code?: unknown }).code !== "number") {
            reject(new Error(`agentcapsule ${args.filter((a) => !a.startsWith("--")).slice(0, 2).join(" ")} did not run (${(error as { code?: unknown }).code ?? "killed"})`));
            return;
          }
          resolve({ code: error ? ((error as { code?: number }).code ?? 1) : 0, stdout, stderr });
        },
      );
      child.stdin?.end(input === undefined ? "" : JSON.stringify(input));
    });
  }
}
