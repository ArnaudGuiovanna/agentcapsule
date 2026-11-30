/**
 * The two-member MonApp acceptance journey on the TypeScript SDK: the port of
 * examples/monapp/verify.py. Every call of a signed-in person goes through
 * AgentCapsule (with OidcClient and Session for the sign-in), every call of
 * the application's server through AgentCapsuleBackend. The administrators'
 * steps, outside the SDK by design, go through the CLI (admin.ts), and the
 * realm's password form through the test browser (keycloak.ts).
 *
 *   node dist/src/verify.js scenario.json > report.json
 *   node dist/src/verify.js scenario.json --check-revoked report.json
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import {
  ActivationRequiredError,
  AgentCapsule,
  ApiError,
  BASELINE_RELEASE,
  FeatureUnavailableError,
  OidcClient,
  parseAppConnection,
  parseTimestamp,
  type Activation,
  type AppConnection,
  type Invitation,
  type InvitationInput,
} from "@agentcapsule/sdk";
import { AgentCapsuleBackend, BackendTokenRejectedError, ReactivationRefusedError, type AccessRevocation, type SyncResult } from "@agentcapsule/sdk/server";
import { AdminCli, CliRefusal } from "./admin.js";
import { check, liveClaims, refused, same, sleep } from "./checks.js";
import { readJson, readProvisioningToken } from "./files.js";
import { accessClaims, signIn, signInAgain, type SignedIn } from "./person.js";
import { parseArgs, parseScenario, personalSlots, scenarioDir, type MemberLogin, type Scenario } from "./scenario.js";
import { trustCertificates } from "./tls.js";

const PERMISSIONS = ["read_metadata", "invoke", "read_content"];
const PERSON_SCOPES = ["org:read", "agent:read", "agent:invoke", "agent:content:read", "member:accept"];

/** What every step shares. */
interface Context {
  scenario: Scenario;
  connection: AppConnection;
  oidc: OidcClient;
  backend: AgentCapsuleBackend;
  backendToken: string;
  admin: AdminCli;
  foreign: AdminCli;
  appId: string;
  appPath: string;
  release: string;
  timeoutMs: number;
}

interface Revocation {
  id: string;
  kind: string;
  state: string;
}

export interface Report {
  schema_version: 1;
  client: "@agentcapsule/sdk";
  server_release: string;
  application_id: string;
  activations: string[];
  personal_slots: Record<string, Record<string, string>>;
  transfer: { from_team_id: string; to_team_id: string; version: number; agents: Record<string, string>; revocations: Revocation[] };
  invocation_id: string;
  departure: string;
  admitted_work: { pending: number; running: number };
  revocations: Revocation[];
  application_revocations: Revocation[];
  optional_checks: Record<string, boolean>;
  sdk_checks: Record<string, unknown>;
  revoked_check?: RevokedCheck;
}

export interface RevokedCheck {
  application_id: string;
  status: "disabled";
  receipt_states: Record<string, string>;
}

async function setUp(scenario: Scenario): Promise<Context> {
  trustCertificates([scenario.apiCa ?? "", scenario.issuerCa ?? ""]);
  const connection = parseAppConnection(readFileSync(scenario.connectionFile, "utf8"));
  const oidc = OidcClient.fromConnection(connection);
  const backendToken = readProvisioningToken(scenario.backendTokenFile);
  const backend = AgentCapsuleBackend.fromConnection(connection, { token: backendToken });
  const version = await backend.checkCompatibility();
  const admin = new AdminCli({ cli: scenario.admin.cli, configDir: scenario.admin.configDir, context: scenario.admin.context });
  return {
    scenario,
    connection,
    oidc,
    backend,
    backendToken,
    admin,
    foreign: admin.as(scenario.admin.otherContext),
    appId: connection.applicationId,
    appPath: `/v1/applications/${connection.applicationId}`,
    release: version.release ?? BASELINE_RELEASE,
    timeoutMs: scenario.timeoutSeconds * 1000,
  };
}

function revocationsOf(value: unknown): Revocation[] {
  const list = (value as { revocations?: unknown } | null)?.revocations;
  return Array.isArray(list) ? (list as Revocation[]).map(({ id, kind, state }) => ({ id, kind, state })) : [];
}

function receipts(list: readonly AccessRevocation[]): Revocation[] {
  return list.map(({ id, kind, state }) => ({ id, kind, state }));
}

/** Submits, waits for the end (live stream or polling), reads the private result. */
async function invokeAndRead(ctx: Context, person: SignedIn, agentId: string, text: string, follow: boolean): Promise<{ id: string; echoed: boolean; streamed?: string }> {
  const invocation = await person.client.invoke(agentId, text);
  const signal = AbortSignal.timeout(ctx.timeoutMs);
  let streamed: string | undefined;
  if (follow) {
    const outcome = await person.client.follow(invocation.id, { signal }).collect();
    check(outcome.end.state === "completed", `invocation ${invocation.id}: ${outcome.end.state} (${outcome.end.error_code ?? ""})`);
    streamed = outcome.text;
  } else {
    const done = await person.client.waitForInvocation(invocation.id, { signal });
    check(done.state === "completed", `invocation ${invocation.id}: ${done.state} (${done.error_code ?? ""})`);
  }
  const result = await person.client.getResult(invocation.id);
  return { id: invocation.id, echoed: JSON.stringify(result).includes(text), streamed };
}

/** An invitation from the policy's manager through the SDK, or from the owner's CLI without one. */
function inviter(ctx: Context, manager: SignedIn | undefined) {
  return async (member: MemberLogin, expiresAt: Date, idempotencyKey?: string): Promise<Invitation> => {
    const input: InvitationInput = { policy_id: ctx.scenario.policyId, team_id: ctx.scenario.supportTeamId, email: member.email, expires_at: expiresAt };
    if (manager) return manager.client.invite(input, { idempotencyKey });
    const args = ["app", "invite", ctx.appId, "--file", "-"];
    if (idempotencyKey) args.push("--idempotency-key", idempotencyKey);
    try {
      return (await ctx.admin.run(args, { ...input, expires_at: expiresAt.toISOString() })) as Invitation;
    } catch (error) {
      // The same shape as the SDK's refusal, for the assertions below.
      if (error instanceof CliRefusal) throw new ApiError({ status: error.status, code: error.code });
      throw error;
    }
  };
}

/** A dedicated pool with exactly one eligible agent refuses a two-slot rule, and keeps its inventory. */
async function checkPoolRefusal(ctx: Context, alice: SignedIn, pool: string): Promise<void> {
  type Pool = { available: number; preparing: number };
  const before = (await ctx.admin.api("GET", `/v1/pools/${pool}`)) as Pool;
  check(before.available + before.preparing === 1, "refusal_pool_id must have exactly one unassigned agent");
  const slots = ["first", "second"].map((name) => ({ name, pool_id: pool, permissions: ["read_metadata"] }));
  const policy = (await ctx.admin.run(["assignment-policy", "plan", "--file", "-"], { application_id: ctx.appId, on_exhaustion: "refuse", slots })) as { id: string };
  await ctx.admin.run(["assignment-policy", "apply", "--plan", policy.id]);
  const invitation = (await ctx.admin.run(["app", "invite", ctx.appId, "--file", "-"], {
    email: alice.login.email,
    policy_id: policy.id,
    expires_at: new Date(Date.now() + 3_600_000).toISOString(),
  })) as Invitation;
  await refused(alice.client.acceptInvitation(invitation.proof), 409, "pool_exhausted", "accepting a rule the pool cannot fill");
  const after = (await ctx.admin.api("GET", `/v1/pools/${pool}`)) as Pool;
  check(after.available + after.preparing === 1, "refused activation consumed a pool agent");
}

export async function verify(scenario: Scenario): Promise<Report> {
  const ctx = await setUp(scenario);
  const { connection, oidc, backend, admin, foreign, appId, appPath } = ctx;
  const s = scenario;
  const personal = personalSlots(s);
  const sdk: Record<string, unknown> = {};

  // The registration the owner prepared is active and holds the policy.
  const registration = (await admin.api("GET", appPath)) as { status: string; issuer: string; client_id: string; policy_ids?: string[] };
  check(registration.status === "active", "the application is not active");
  check(registration.issuer === connection.issuer && registration.client_id === connection.clientId, "the app connection differs from the registration");
  check((registration.policy_ids ?? []).includes(s.policyId), "the policy is not applied to the application");

  // Sign-ins through the SDK.
  const manager = s.manager ? await signIn(connection, oidc, s.manager, true) : undefined;
  if (manager) await accessClaims(connection, manager, [...PERSON_SCOPES, "member:invite"]);
  const alice = await signIn(connection, oidc, s.members[0]);
  const bob = await signIn(connection, oidc, s.members[1]);
  for (const person of [alice, bob]) await accessClaims(connection, person, PERSON_SCOPES);

  // A signed-in person without an activation: 403 activation_required since
  // the release that answers it, 401 before (v0.1.18).
  const onBaseline = ctx.release === BASELINE_RELEASE;
  const unactivated = await refused(
    alice.client.currentOrganization(),
    onBaseline ? 401 : 403,
    onBaseline ? "authentication_required" : "activation_required",
    "a person before activation",
  );
  check(onBaseline || unactivated instanceof ActivationRequiredError, "the SDK did not raise ActivationRequiredError");
  sdk.unactivated_person = { status: unactivated.status, code: unactivated.code, error: unactivated.name };

  if (s.refusalPoolId) await checkPoolRefusal(ctx, alice, s.refusalPoolId);

  const invite = inviter(ctx, manager);
  sdk.invitations_by = manager ? "manager (AgentCapsule.invite)" : "owner (CLI)";
  const expires = new Date(Date.now() + 5_000);
  const short = await invite(s.members[0], expires);
  check(parseTimestamp(short.expires_at).getTime() === expires.getTime(), "invitation was issued with a different expiration");
  await foreign.apiRefused("GET", appPath, 404, "not_found");
  await foreign.apiRefused("POST", `${appPath}/invitations`, 404, "not_found", {
    policy_id: s.policyId,
    team_id: s.supportTeamId,
    email: s.members[0].email,
    expires_at: new Date(Date.now() + 3_600_000).toISOString(),
  });
  const key = randomUUID();
  const hour = () => new Date(Date.now() + 3_600_000);
  const invitations = [await invite(s.members[0], hour(), key)];
  await refused(invite(s.members[1], hour(), key), 422, "idempotency_key_reused", "another invitation with the same idempotency key");
  invitations.push(await invite(s.members[1], hour()));
  const aliceProof = invitations[0]!.proof;
  await refused(bob.client.acceptInvitation(aliceProof), 404, "not_found", "Bob accepting Alice's invitation");
  await sleep(expires.getTime() - Date.now() + 200);
  await refused(alice.client.acceptInvitation(short.proof), 409, "expired", "accepting an expired invitation");

  // Alice and Bob accept concurrently; each replays with the same and a fresh key.
  const accept = async (person: SignedIn, invitation: Invitation): Promise<Activation> => {
    const key = randomUUID();
    const first = await person.client.acceptInvitation(invitation.proof, { idempotencyKey: key });
    for (const replayKey of [key, randomUUID()]) {
      const replay = await person.client.acceptInvitation(invitation.proof, { idempotencyKey: replayKey });
      for (const field of ["id", "principal_id", "policy_id", "agents"] as const) {
        check(same(replay[field], first[field]), `acceptance replay changed ${field}`);
      }
    }
    const ready = await person.client.waitForActivation(first.id, { signal: AbortSignal.timeout(ctx.timeoutMs) });
    const seen = await backend.getActivation(first.id);
    check(seen.state === "ready" && seen.principal_id === ready.principal_id && same(seen.agents, ready.agents), "the backend reads another activation than the member");
    return ready;
  };
  const [aliceAct, bobAct] = await Promise.all([accept(alice, invitations[0]!), accept(bob, invitations[1]!)]);

  // The backend finds an activation from the invitation it issued (since v0.1.19).
  try {
    const found = await backend.findActivationByInvitation(invitations[0]!.id);
    check(found?.id === aliceAct.id, "findActivationByInvitation returned another activation");
    sdk.find_activation_by_invitation = "found";
  } catch (error) {
    if (!(error instanceof FeatureUnavailableError)) throw error;
    check(ctx.release === BASELINE_RELEASE || error.serverRelease !== undefined, "the since-gate refused a release that lists activations");
    sdk.find_activation_by_invitation = `feature_unavailable on ${error.serverRelease ?? BASELINE_RELEASE} (since ${error.since}, not sent)`;
  }

  const distinct = new Set([aliceAct, bobAct].flatMap((a) => Object.keys(personal).map((name) => a.agents[name])));
  check(
    distinct.size === 2 * Object.keys(personal).length && !distinct.has(s.supportAgentId) && !distinct.has(undefined) && [aliceAct, bobAct].every((a) => a.agents.support === s.supportAgentId),
    "incorrect personal/shared allocation",
  );
  await refused(bob.client.acceptInvitation(aliceProof), 404, "not_found", "Bob replaying Alice's consumed invitation");
  await foreign.apiRefused("GET", `${appPath}/activations/${aliceAct.id}`, 404, "not_found");
  for (const [person, activation] of [[alice, aliceAct], [bob, bobAct]] as const) {
    const visible = new Set<string>();
    for await (const agent of person.client.listAgents()) visible.add(agent.id);
    check(Object.values(activation.agents).every((id) => visible.has(id)), "assigned agent missing from member inventory");
  }
  for (const name of Object.keys(personal)) {
    await refused(bob.client.getAgent(aliceAct.agents[name]!), 404, "not_found", "Bob reading Alice's personal agent");
  }
  await foreign.apiRefused("GET", `/v1/agents/${s.supportAgentId}`, 404, "not_found");
  const backendAsPerson = new AgentCapsule({ baseUrl: connection.apiUrl, token: ctx.backendToken });
  await refused(backendAsPerson.getAgent(s.supportAgentId), 403, undefined, "the backend token reading an agent");

  const explained = (await admin.run(["access", "explain", "--member", aliceAct.principal_id, "--agent", s.supportAgentId])) as { permissions: string[]; sources: Array<{ policy_id?: string }> };
  check(PERMISSIONS.every((p) => explained.permissions.includes(p)) && explained.sources.some((x) => x.policy_id === s.policyId), "access explain lacks Alice's Support access");

  const first = await invokeAndRead(ctx, alice, s.supportAgentId, "MonApp acceptance", true);
  const invocationId = first.id;
  const privateResult = invocationId;
  await refused(bob.client.getResult(privateResult), 404, "not_found", "Bob reading Alice's result");
  sdk.follow_stream = { completed: true, echoed: first.echoed, streamed_text: first.streamed !== undefined && first.streamed !== "" };
  // Held requests: the starter harness sends no request to another agent, so
  // the list is read, and empty.
  let held = 0;
  for await (const _request of alice.client.listHeldRequests(aliceAct.agents.personal!)) held++;
  sdk.held_requests = { listed: held, inbound_mode: (await alice.client.getAgentInbound(aliceAct.agents.personal!)).mode };

  // The backend moves Alice from Support to Sales.
  const target = aliceAct.id;
  for (const person of [alice, bob]) await refused(person.client.getAgent(s.salesAgentId), 404, "not_found", "reading Sales before the transfer");
  const moved = await backend.transfer(target, 2, s.salesTeamId);
  const again = await backend.transfer(target, 2, s.salesTeamId);
  check(again.replayed && again.idempotencyKey === moved.idempotencyKey, "the same event did not replay its first answer");
  const expected: Record<string, string> = Object.fromEntries(Object.keys(personal).map((name) => [name, aliceAct.agents[name]!]));
  expected.sales = s.salesAgentId;
  for (const state of [moved.activation, again.activation, await backend.getActivation(target)]) {
    check(
      state.version === 2 && state.state === "ready" && state.team_id === s.salesTeamId && state.principal_id === aliceAct.principal_id && same(state.agents, expected),
      "team transfer did not preserve the requested activation and personal slots",
    );
  }
  sdk.backend_replay = { replayed: again.replayed, idempotency_key: moved.idempotencyKey };
  const aliceSessions = [alice, await signInAgain(connection, oidc, alice)];
  const removed = (await admin.run(["access", "explain", "--member", aliceAct.principal_id, "--agent", s.supportAgentId])) as { permissions: string[] };
  check(removed.permissions.length === 0, "access explain still grants Alice the Support agent");
  for (const person of aliceSessions) {
    await refused(person.client.getAgent(s.supportAgentId), 404, "not_found", "Alice reading Support after the transfer");
    await refused(person.client.invoke(s.supportAgentId, "Removed Support access"), 404, "not_found", "Alice invoking Support after the transfer");
    await refused(person.client.getResult(privateResult), 404, "not_found", "Alice reading her Support result after the transfer");
    for (const agent of Object.values(expected)) await person.client.getAgent(agent);
  }
  await invokeAndRead(ctx, bob, s.supportAgentId, "Bob still belongs to Support", false);
  await refused(bob.client.getAgent(s.salesAgentId), 404, "not_found", "Bob reading Sales");
  const sales = await invokeAndRead(ctx, aliceSessions[aliceSessions.length - 1]!, s.salesAgentId, "Sales acceptance", true);
  await refused(bob.client.getResult(sales.id), 404, "not_found", "Bob reading Alice's Sales result");

  // The backend records Alice's departure.
  const left: SyncResult = await backend.depart(target, 3);
  aliceSessions.push(await signInAgain(connection, oidc, aliceSessions[aliceSessions.length - 1]!));
  for (const person of aliceSessions) {
    liveClaims(await person.session.accessToken());
    await refused(person.client.listAgentsPage(), 401, "authentication_required", "a departed member's session");
  }
  const latest = aliceSessions[aliceSessions.length - 1]!;
  await refused(latest.client.invoke(expected.personal!, "After departure"), 401, "authentication_required", "a departed member invoking");
  const stale = await refused(backend.syncActivation(target, { version: 2, teamId: s.supportTeamId }), 409, "invalid_transition", "a stale transfer after departure");
  check(stale instanceof ReactivationRefusedError, "the SDK did not explain the refused event as a departed member's");
  sdk.stale_event = stale.name;
  const final = await backend.getActivation(target);
  check(final.version === 3 && final.state === "disabled", "stale transfer changed the departed activation");
  await bob.client.getAgent(s.supportAgentId);
  const audit = (await admin.api("GET", "/v1/audit?limit=100")) as { items: Array<{ action: string; target: string }> };
  check(audit.items.some((e) => e.action === "application.member_updated" && e.target === aliceAct.id), "missing application offboarding audit record");
  await refused(alice.client.acceptInvitation(aliceProof), 403, "forbidden", "a consumed invitation restoring membership");

  // The owner revokes the whole application.
  const revoked = await admin.run(["app", "revoke", appId]);
  const rejected = await refused(backend.getActivation(target), 401, "authentication_required", "the revoked backend token");
  check(rejected instanceof BackendTokenRejectedError, "the SDK did not raise BackendTokenRejectedError");
  const bobNew = await signIn(connection, oidc, s.members[1]);
  await refused(bobNew.client.listAgentsPage(), 401, "authentication_required", "a new session after the application's revocation");

  const report: Report = {
    schema_version: 1,
    client: "@agentcapsule/sdk",
    server_release: ctx.release,
    application_id: appId,
    activations: [aliceAct.id, bobAct.id],
    personal_slots: Object.fromEntries([aliceAct, bobAct].map((a) => [a.id, Object.fromEntries(Object.keys(personal).map((name) => [name, a.agents[name]!]))])),
    transfer: { from_team_id: s.supportTeamId, to_team_id: s.salesTeamId, version: moved.activation.version, agents: moved.activation.agents, revocations: receipts(moved.revocations) },
    invocation_id: invocationId,
    departure: left.activation.state,
    admitted_work: left.admittedWork,
    revocations: receipts(left.revocations),
    application_revocations: revocationsOf(revoked),
    optional_checks: {
      sales_agent: true,
      fresh_member_sessions: true,
      fresh_session_after_app_revoke: true,
      pool_refusal: s.refusalPoolId !== undefined,
      second_personal_slot: s.secondPersonalPoolId !== undefined,
      manager_invitations: manager !== undefined,
      wrong_audience: false,
      reassigned_email: false,
    },
    sdk_checks: sdk,
  };
  report.revoked_check = await verifyRevoked(scenario, report, ctx);
  return report;
}

/** Reopens connections and inspects the recorded outcome, including after a restart. */
export async function verifyRevoked(scenario: Scenario, report: Report, existing?: Context): Promise<RevokedCheck> {
  const ctx = existing ?? (await setUp(scenario));
  const { admin, foreign, appPath, connection, oidc } = ctx;
  check(report.application_id === ctx.appId, "the report belongs to another application");
  check(((await admin.api("GET", appPath)) as { status: string }).status === "disabled", "revoked application is active");
  for (const activation of report.activations) {
    const state = (await admin.api("GET", `${appPath}/activations/${activation}`)) as { state: string };
    check(state.state === "disabled", "revoked activation regained access");
  }
  for (const member of scenario.members) {
    const person = await signIn(connection, oidc, member);
    await accessClaims(connection, person, ["agent:read"]);
    liveClaims(await person.session.accessToken());
    await refused(person.client.listAgentsPage(), 401, "authentication_required", "a member of the revoked application");
  }
  const states: Record<string, string> = {};
  for (const receipt of [...(report.transfer?.revocations ?? []), ...report.revocations, ...report.application_revocations]) {
    const path = `/v1/access-revocations/${receipt.id}`;
    const current = (await admin.api("GET", path)) as Revocation;
    check(
      current.id === receipt.id && current.kind === receipt.kind && ["pending", "confirmed"].includes(current.state) && !(receipt.state === "confirmed" && current.state !== "confirmed"),
      "revocation receipt changed identity or regressed",
    );
    states[current.id] = current.state;
    await foreign.apiRefused("GET", path, 404, "not_found");
  }
  return { application_id: report.application_id, status: "disabled", receipt_states: states };
}

async function main(argv: readonly string[]): Promise<void> {
  const command = parseArgs(argv);
  const scenario = parseScenario(readJson(command.scenario), scenarioDir(command.scenario));
  const result = command.mode === "verify" ? await verify(scenario) : await verifyRevoked(scenario, readJson(command.report) as Report);
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((error: unknown) => {
    process.stderr.write(`verify: ${error instanceof Error ? `${error.name}: ${error.message}` : String(error)}\n`);
    process.exit(1);
  });
}
