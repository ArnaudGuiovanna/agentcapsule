// The scenario document of the acceptance client, and its command line.
import { dirname, isAbsolute, resolve } from "node:path";

/** A test member of the bundled realm, signed in by the test browser. */
export interface MemberLogin {
  email: string;
  username: string;
  /** A private file (0600) holding the member's password. */
  passwordFile: string;
}

/** The administrators' CLI: the binary, its private configuration and two contexts. */
export interface AdminScenario {
  cli: string;
  configDir: string;
  /** The test organization's owner (signing-key context). */
  context: string;
  /** The other organization's owner, for the isolation checks. */
  otherContext: string;
}

export interface Scenario {
  /** The developer handoff: `agentcapsule app connection APP --output-file` (no secret). */
  connectionFile: string;
  /** The private output of `app register --output-file`, or the provisioning token alone. */
  backendTokenFile: string;
  /** The API's CA certificate, when private. */
  apiCa: string | undefined;
  /** The issuer's CA certificate, when private and different. */
  issuerCa: string | undefined;
  admin: AdminScenario;
  /** The applied policy the invitations name (slots below). */
  policyId: string;
  supportTeamId: string;
  salesTeamId: string;
  supportAgentId: string;
  salesAgentId: string;
  /** The pool of the `personal` slot. */
  poolId: string;
  /** The pool of the `research` slot, when the policy has one. */
  secondPersonalPoolId: string | undefined;
  /** A pool with exactly one unassigned agent, for the refusal check. */
  refusalPoolId: string | undefined;
  /** The member who invites (in the policy's manager_ids); the owner's CLI invites without one. */
  manager: MemberLogin | undefined;
  /** Alice, then Bob. */
  members: [MemberLogin, MemberLogin];
  timeoutSeconds: number;
}

/** What to run: the journey, or the read-only checks after it. */
export type Command = { mode: "verify"; scenario: string } | { mode: "check-revoked"; scenario: string; report: string };

export const USAGE = "usage: verify.js SCENARIO.json [--check-revoked REPORT.json]";

/** verify.py's command line: `SCENARIO.json [--check-revoked REPORT.json]`. */
export function parseArgs(argv: readonly string[]): Command {
  if (argv.length === 1 && !argv[0]!.startsWith("-")) return { mode: "verify", scenario: argv[0]! };
  if (argv.length === 3 && !argv[0]!.startsWith("-") && argv[1] === "--check-revoked" && !argv[2]!.startsWith("-")) {
    return { mode: "check-revoked", scenario: argv[0]!, report: argv[2]! };
  }
  throw new Error(USAGE);
}

const ID = /^[A-Za-z0-9_-]{1,128}$/;
const EMAIL = /^[^@\s]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;

function fail(field: string, rule: string): Error {
  return new Error(`scenario: ${field} ${rule}`);
}

function record(value: unknown, field: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw fail(field, "is not an object");
  return value as Record<string, unknown>;
}

function text(doc: Record<string, unknown>, field: string, name = field): string {
  const value = doc[field];
  if (typeof value !== "string" || value === "") throw fail(name, "is not a non-empty string");
  return value;
}

function optionalText(doc: Record<string, unknown>, field: string): string | undefined {
  return doc[field] === undefined ? undefined : text(doc, field);
}

function id(doc: Record<string, unknown>, field: string): string {
  const value = text(doc, field);
  if (!ID.test(value)) throw fail(field, "is not an identifier");
  return value;
}

function optionalId(doc: Record<string, unknown>, field: string): string | undefined {
  return doc[field] === undefined ? undefined : id(doc, field);
}

function member(value: unknown, field: string, path: (p: string) => string): MemberLogin {
  const doc = record(value, field);
  const email = text(doc, "email", `${field}.email`);
  if (!EMAIL.test(email)) throw fail(`${field}.email`, "is not an e-mail address");
  const login = record(doc.keycloak_login, `${field}.keycloak_login`);
  return {
    email,
    username: text(login, "username", `${field}.keycloak_login.username`),
    passwordFile: path(text(login, "password_file", `${field}.keycloak_login.password_file`)),
  };
}

/**
 * Reads and checks a scenario. Relative file paths are relative to the
 * scenario's directory (`baseDir`).
 */
export function parseScenario(value: unknown, baseDir: string): Scenario {
  const doc = record(value, "document");
  if (doc.schema_version !== 1) throw fail("schema_version", "is not 1");
  const path = (p: string) => (isAbsolute(p) ? p : resolve(baseDir, p));
  const optionalPath = (field: string) => {
    const p = optionalText(doc, field);
    return p === undefined ? undefined : path(p);
  };
  const admin = record(doc.admin, "admin");
  if (!Array.isArray(doc.members) || doc.members.length !== 2) throw new Error("supply two distinct test members");
  const members: [MemberLogin, MemberLogin] = [member(doc.members[0], "members[0]", path), member(doc.members[1], "members[1]", path)];
  if (members[0].email === members[1].email || members[0].username === members[1].username) throw new Error("supply two distinct test members");
  const manager = doc.manager === undefined ? undefined : member(doc.manager, "manager", path);
  if (manager && members.some((m) => m.email === manager.email || m.username === manager.username)) {
    throw fail("manager", "is one of the members: the manager is a third person");
  }
  const timeout = doc.timeout_seconds ?? 180;
  if (typeof timeout !== "number" || !Number.isInteger(timeout) || timeout < 10 || timeout > 3600) throw fail("timeout_seconds", "is not 10 to 3600");
  const scenario: Scenario = {
    connectionFile: path(text(doc, "connection_file")),
    backendTokenFile: path(text(doc, "backend_token_file")),
    apiCa: optionalPath("api_ca"),
    issuerCa: optionalPath("issuer_ca"),
    admin: {
      cli: path(text(admin, "cli", "admin.cli")),
      configDir: path(text(admin, "config_dir", "admin.config_dir")),
      context: text(admin, "context", "admin.context"),
      otherContext: text(admin, "other_context", "admin.other_context"),
    },
    policyId: id(doc, "policy_id"),
    supportTeamId: id(doc, "support_team_id"),
    salesTeamId: id(doc, "sales_team_id"),
    supportAgentId: id(doc, "support_agent_id"),
    salesAgentId: id(doc, "sales_agent_id"),
    poolId: id(doc, "pool_id"),
    secondPersonalPoolId: optionalId(doc, "second_personal_pool_id"),
    refusalPoolId: optionalId(doc, "refusal_pool_id"),
    manager,
    members,
    timeoutSeconds: timeout,
  };
  if (scenario.admin.context === scenario.admin.otherContext) throw fail("admin.other_context", "is the test organization's context");
  if (scenario.salesTeamId === scenario.supportTeamId || scenario.salesAgentId === scenario.supportAgentId) {
    throw new Error("use distinct Support and Sales teams and shared agents");
  }
  if (scenario.refusalPoolId !== undefined && [scenario.poolId, scenario.secondPersonalPoolId].includes(scenario.refusalPoolId)) {
    throw fail("refusal_pool_id", "is a personal pool: use a dedicated pool");
  }
  return scenario;
}

/** The personal slots of the policy: `personal`, and `research` with a second pool. */
export function personalSlots(scenario: Scenario): Record<string, string> {
  const slots: Record<string, string> = { personal: scenario.poolId };
  if (scenario.secondPersonalPoolId) slots.research = scenario.secondPersonalPoolId;
  return slots;
}

export function scenarioDir(file: string): string {
  return dirname(resolve(file));
}
