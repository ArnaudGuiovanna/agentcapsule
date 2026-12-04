import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  AgentCapsule,
  AgentCapsuleError,
  ApiError,
  FeatureUnavailableError,
  MANAGER_AREA_SCOPES,
  ProblemCode,
  isApiError,
  type AgentAssignment,
  type ManagedAgent,
  type ManagedAssignee,
  type ManagedMember,
  type ManagedTeam,
  type ManagerTemplate,
} from "@agentcapsule/sdk";
import { UUID, json, problem, quickRetry, startServer, type Recorded } from "./helpers.js";

// The manager area (ADR 027): views of the teams a person manages through
// the application, and the two events a manager may send.

const TOKEN = "test-token-manager"; // gitleaks:allow test fixture, not a credential
const hex = (c: string) => c.repeat(32);
const APP = `app_${hex("a")}`;
const TEAM = `team_${hex("2")}`;
const OTHER_TEAM = `team_${hex("4")}`;
const ACT = `act_${hex("e")}`;
const AGENT = `agt_${hex("b")}`;

const team: ManagedTeam = { id: TEAM, name: "Équipe Démo", status: "active", created_at: "2026-12-01T09:00:00Z", policy_ids: [`pol_${hex("1")}`] };

function member(id: string): ManagedMember {
  return {
    activation_id: id,
    principal_id: `prn_${hex("3")}`,
    display_name: "Member",
    email: "melvin@acme.test",
    status: "active",
    manager: false,
    policy_id: `pol_${hex("1")}`,
    team_id: TEAM,
    version: 2,
    state: "ready",
    agents: { personal: AGENT },
  };
}

function agent(id: string): ManagedAgent {
  return { id, name: "pi-melvin-1", state: "READY", access: [{ assignment_id: `asg_${hex("5")}`, principal_id: `prn_${hex("3")}`, permissions: ["read_metadata", "invoke", "read_content"] }] };
}

function activation(extra: Record<string, unknown>): Record<string, unknown> {
  return { id: ACT, application_id: APP, policy_id: `pol_${hex("1")}`, principal_id: `prn_${hex("3")}`, version: 3, disabled: false, state: "ready", agents: {}, admitted_work: { pending: 0, running: 1 }, ...extra };
}

async function lab(release: string | undefined, answer: (req: Recorded) => [number, unknown] | [number, unknown, Record<string, unknown>]) {
  const server = await startServer(
    (req, res) => {
      const [status, body, extra] = answer(req);
      if (status >= 400) return problem(res, status, String(body), {}, extra);
      json(res, status, body);
    },
    { version: release === undefined ? { api_major: 1, cli_protocol: 1 } : { api_major: 1, cli_protocol: 1, release } },
  );
  const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, applicationId: APP, allowInsecureLoopback: true, retry: quickRetry });
  return { server, capsule };
}

const invalid = (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument";

describe("manager area", () => {
  it("names the scopes a manager's sign-in asks for", () => {
    assert.deepEqual([...MANAGER_AREA_SCOPES], ["managed-team:read", "managed-member:read", "managed-member:manage", "managed-agent:manage"]);
    assert.ok(Object.isFrozen(MANAGER_AREA_SCOPES));
  });

  it("lists the managed teams, and pages through members and agents", async () => {
    const members = [member(`act_${hex("6")}`), member(`act_${hex("7")}`)];
    const { server, capsule } = await lab("v0.1.22", (req) => {
      const url = new URL(req.url, "http://x");
      if (url.pathname.endsWith("/managed-teams")) return [200, { items: [team] }];
      if (url.pathname.endsWith("/members")) return [200, { items: url.searchParams.get("after") === null ? members : [] }];
      if (url.pathname.endsWith("/agents")) return [200, { items: [agent(AGENT)] }];
      return [404, "not_found"];
    });
    try {
      assert.deepEqual(await capsule.listManagedTeams(), [team]);
      const seen: string[] = [];
      for await (const m of capsule.listManagedMembers(TEAM, { pageSize: 2 })) seen.push(m.activation_id);
      assert.deepEqual(seen, members.map((m) => m.activation_id));
      const page = await capsule.listManagedMembersPage(TEAM, { limit: 2 });
      assert.equal(page.nextCursor, members[1]!.activation_id, "members continue after the last activation");
      const agents = await capsule.listManagedAgentsPage(TEAM, { limit: 1 });
      assert.equal(agents.nextCursor, AGENT);
      const all: ManagedAgent[] = [];
      for await (const a of capsule.listManagedAgents(TEAM)) all.push(a);
      assert.deepEqual(all, [agent(AGENT)]);
      const urls = server.requests.map((r) => `${r.method} ${r.url}`);
      assert.deepEqual(urls, [
        `GET /v1/applications/${APP}/managed-teams`,
        `GET /v1/applications/${APP}/managed-teams/${TEAM}/members?limit=2`,
        `GET /v1/applications/${APP}/managed-teams/${TEAM}/members?after=${members[1]!.activation_id}&limit=2`,
        `GET /v1/applications/${APP}/managed-teams/${TEAM}/members?limit=2`,
        `GET /v1/applications/${APP}/managed-teams/${TEAM}/agents?limit=1`,
        `GET /v1/applications/${APP}/managed-teams/${TEAM}/agents?limit=100`,
      ]);
      for (const r of server.requests) {
        assert.equal(r.headers.authorization, `Bearer ${TOKEN}`);
        assert.equal(r.headers["idempotency-key"], undefined, "a read carries no key");
      }
    } finally {
      await server.close();
    }
  });

  it("transfers and disables a member with the next version and a key", async () => {
    const { server, capsule } = await lab("v0.1.22", (req) =>
      req.url.endsWith("/transfer") ? [200, activation({ team_id: OTHER_TEAM, admitted_work: undefined })] : [200, activation({ disabled: true, state: "disabled", version: 4 })],
    );
    try {
      const moved = await capsule.transferMember(ACT, { version: 3, team_id: OTHER_TEAM }, { idempotencyKey: "move-melvin" });
      assert.equal(moved.team_id, OTHER_TEAM);
      assert.equal(moved.admitted_work, undefined); // only a departure counts the member's work
      const left = await capsule.disableMember(ACT, { version: 4 });
      assert.equal(left.state, "disabled");
      assert.equal(left.admitted_work?.running, 1);
      const [transfer, disable] = server.requests;
      assert.equal(`${transfer!.method} ${transfer!.url}`, `POST /v1/applications/${APP}/activations/${ACT}/transfer`);
      assert.deepEqual(JSON.parse(transfer!.body), { version: 3, team_id: OTHER_TEAM });
      assert.equal(transfer!.headers["idempotency-key"], "move-melvin");
      assert.equal(`${disable!.method} ${disable!.url}`, `POST /v1/applications/${APP}/activations/${ACT}/disable`);
      assert.deepEqual(JSON.parse(disable!.body), { version: 4 });
      assert.match(String(disable!.headers["idempotency-key"]), UUID);
    } finally {
      await server.close();
    }
  });

  it("refuses bad arguments before sending anything", async () => {
    const { server, capsule } = await lab("v0.1.22", () => [200, { items: [] }]);
    try {
      await assert.rejects(capsule.listManagedMembersPage("", {}), invalid);
      await assert.rejects(capsule.listManagedMembersPage(TEAM, { limit: 101 }), invalid);
      await assert.rejects(capsule.listManagedAgentsPage(TEAM, { limit: 0 }), invalid);
      await assert.rejects(async () => {
        for await (const _ of capsule.listManagedMembers(TEAM, { pageSize: 200 })) break;
      }, invalid);
      await assert.rejects(capsule.transferMember(ACT, { version: 0, team_id: OTHER_TEAM }), invalid);
      await assert.rejects(capsule.transferMember(ACT, { version: 3, team_id: "" }), invalid);
      await assert.rejects(capsule.disableMember(ACT, { version: 1.5 }), invalid);
      await assert.rejects(capsule.disableMember("", { version: 2 }), invalid);
      assert.equal(server.requests.length, 0);
    } finally {
      await server.close();
    }
  });

  it("refuses an older installation without sending the request", async () => {
    const { server, capsule } = await lab("v0.1.21", () => [200, { items: [team] }]);
    try {
      await assert.rejects(capsule.listManagedTeams(), (e: unknown) => e instanceof FeatureUnavailableError && e.since === "v0.1.22");
      await assert.rejects(capsule.transferMember(ACT, { version: 3, team_id: OTHER_TEAM }), FeatureUnavailableError);
      await assert.rejects(capsule.listManagedMembersPage(TEAM), FeatureUnavailableError);
      assert.equal(server.requests.length, 0);
    } finally {
      await server.close();
    }
  });

  it("passes the API's refusals through as API errors", async () => {
    const { server, capsule } = await lab("v0.1.22", (req) => (req.url.includes("managed-teams") ? [403, "forbidden"] : [404, "not_found"]));
    try {
      await assert.rejects(capsule.listManagedTeams(), (e: unknown) => isApiError(e, "forbidden"));
      await assert.rejects(capsule.disableMember(ACT, { version: 2 }), (e: unknown) => isApiError(e, "not_found"));
    } finally {
      await server.close();
    }
  });
});

// Agents a manager creates from the administrators' approved templates, and
// the settings of the agents of their teams (ADR 028, v0.1.26).

const MEMBER = `prn_${hex("3")}`;
const NEW = `agt_${hex("8")}`;
const ASG = `asg_${hex("5")}`;

const template: ManagerTemplate = {
  approval_id: `tap_${hex("6")}`,
  template: "compagnon@3",
  resources: { vcpus: 2, memory_mib: 2048, data_volume_mib: 8192 },
  corpora: [],
  llm_profile: "pi-model",
  capabilities: null,
  max_agents: 10,
  agents: 2,
};

function framed(extra: Partial<ManagedAgent> = {}): ManagedAgent {
  return { id: NEW, name: "Pi d'Inès", state: "STOPPED", access: [], framed: true, template: "compagnon@3", visible: true, consent: "manual", ...extra };
}

const assignment: AgentAssignment = { id: ASG, agent_id: NEW, principal_id: MEMBER, permissions: ["read_metadata", "invoke", "read_content"], status: "active", created_at: "2026-12-04T09:00:00Z" };

describe("agents a manager creates and sets (ADR 028)", () => {
  const base = `/v1/applications/${APP}`;

  it("lists the approved templates, creates, follows, assigns, withdraws and deletes an agent", async () => {
    const { server, capsule } = await lab("v0.1.26", (req) => {
      const route = `${req.method} ${req.url}`;
      if (route === `GET ${base}/manager-templates`) return [200, { items: [template] }];
      if (route === `POST ${base}/managed-teams/${TEAM}/agents`) return [202, { agent_id: NEW, assignment_id: ASG, status: "PENDING" }];
      if (route === `GET ${base}/managed-agents/${NEW}`) return [200, framed({ access: [{ assignment_id: ASG, principal_id: MEMBER, permissions: ["read_metadata", "invoke", "read_content"] }] })];
      if (route === `POST ${base}/managed-agents/${NEW}/withdraw`) return [200, { agent_id: NEW, revoked: [ASG] }];
      if (route === `POST ${base}/managed-agents/${NEW}/assign`) return [201, { ...assignment, principal_id: undefined, team_id: TEAM }];
      if (route === `DELETE ${base}/managed-agents/${NEW}`) return [202, { agent_id: NEW, status: "PENDING" }];
      return [404, "not_found"];
    });
    try {
      const [choice] = await capsule.listManagerTemplates();
      assert.equal(choice?.template, "compagnon@3");
      const created = await capsule.createManagedAgent(TEAM, { template: choice!.template, name: "Pi d'Inès", assignee: { principal_id: MEMBER } }, { idempotencyKey: "create-ines" });
      assert.deepEqual(created, { agent_id: NEW, assignment_id: ASG, status: "PENDING" });
      const agent = await capsule.getManagedAgent(created.agent_id);
      assert.deepEqual([agent.framed, agent.template, agent.visible, agent.consent], [true, "compagnon@3", true, "manual"]);
      const withdrawn = await capsule.withdrawManagedAgent(NEW);
      assert.deepEqual(withdrawn.revoked, [ASG]);
      const given = await capsule.assignManagedAgent(NEW, { team: true });
      assert.equal(given.team_id, TEAM);
      const deleted = await capsule.deleteManagedAgent(NEW, { idempotencyKey: "delete-ines" });
      assert.equal(deleted.status, "PENDING");
      const [list, create, read, withdraw, assign, remove] = server.requests;
      assert.equal(`${list!.method} ${list!.url}`, `GET ${base}/manager-templates`);
      assert.equal(`${create!.method} ${create!.url}`, `POST ${base}/managed-teams/${TEAM}/agents`);
      assert.deepEqual(JSON.parse(create!.body), { template: "compagnon@3", name: "Pi d'Inès", assignee: { principal_id: MEMBER } });
      assert.equal(create!.headers["idempotency-key"], "create-ines");
      assert.equal(`${read!.method} ${read!.url}`, `GET ${base}/managed-agents/${NEW}`);
      assert.equal(`${withdraw!.method} ${withdraw!.url}`, `POST ${base}/managed-agents/${NEW}/withdraw`);
      assert.deepEqual(JSON.parse(withdraw!.body), {});
      assert.match(String(withdraw!.headers["idempotency-key"]), UUID);
      assert.equal(`${assign!.method} ${assign!.url}`, `POST ${base}/managed-agents/${NEW}/assign`);
      assert.deepEqual(JSON.parse(assign!.body), { team: true });
      assert.equal(`${remove!.method} ${remove!.url}`, `DELETE ${base}/managed-agents/${NEW}`);
      assert.equal(remove!.body, "", "a deletion sends no body");
      assert.equal(remove!.headers["idempotency-key"], "delete-ines");
      for (const r of [list!, read!]) assert.equal(r.headers["idempotency-key"], undefined, "a read carries no key");
      for (const r of server.requests) assert.equal(r.headers.authorization, `Bearer ${TOKEN}`);
    } finally {
      await server.close();
    }
  });

  it("renames, and sets the consent and the visibility of an agent of a managed team", async () => {
    const { server, capsule } = await lab("v0.1.26", (req) => {
      const body = JSON.parse(req.body);
      if (req.url.endsWith("/name")) return [200, framed({ name: body.name })];
      if (req.url.endsWith("/inbound")) return [200, framed({ consent: body.mode })];
      if (req.url.endsWith("/visibility")) return [200, framed({ visible: body.visible })];
      return [404, "not_found"];
    });
    try {
      assert.equal((await capsule.renameManagedAgent(NEW, "Pi de l'accueil")).name, "Pi de l'accueil");
      assert.equal((await capsule.setManagedAgentConsent(NEW, "auto")).consent, "auto");
      assert.equal((await capsule.setManagedAgentVisibility(NEW, false, { idempotencyKey: "hide" })).visible, false);
      assert.deepEqual(
        server.requests.map((r) => [`${r.method} ${r.url}`, JSON.parse(r.body)]),
        [
          [`PUT ${base}/managed-agents/${NEW}/name`, { name: "Pi de l'accueil" }],
          [`PUT ${base}/managed-agents/${NEW}/inbound`, { mode: "auto" }],
          [`PUT ${base}/managed-agents/${NEW}/visibility`, { visible: false }],
        ],
      );
      assert.equal(server.requests[2]!.headers["idempotency-key"], "hide");
      for (const r of server.requests) assert.match(String(r.headers["idempotency-key"]), /^(hide|[0-9a-f-]{36})$/);
    } finally {
      await server.close();
    }
  });

  it("takes the application per call, and needs one", async () => {
    const OTHER_APP = `app_${hex("f")}`;
    const { server, capsule } = await lab("v0.1.26", () => [200, framed()]);
    try {
      await capsule.getManagedAgent(NEW, { applicationId: OTHER_APP });
      assert.equal(server.requests[0]?.url, `/v1/applications/${OTHER_APP}/managed-agents/${NEW}`);
      const bare = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
      await assert.rejects(bare.listManagerTemplates(), invalid);
      await assert.rejects(bare.setManagedAgentVisibility(NEW, true), invalid);
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("sends only the fields the contract allows, and refuses the rest before sending anything", async () => {
    const { server, capsule } = await lab("v0.1.26", (req) => [req.method === "POST" && req.url.endsWith("/assign") ? 201 : 202, { agent_id: NEW, status: "PENDING" }]);
    try {
      // Extra fields are left out: the API refuses a body outside its schema.
      await capsule.assignManagedAgent(NEW, { principal_id: MEMBER, note: "x" } as ManagedAssignee);
      await capsule.createManagedAgent(TEAM, { template: "compagnon@3", name: "Compta", assignee: { team: true }, resources: { vcpus: 64 } } as never);
      assert.deepEqual(server.requests.map((r) => JSON.parse(r.body)), [
        { principal_id: MEMBER },
        { template: "compagnon@3", name: "Compta", assignee: { team: true } },
      ]);
      server.requests.length = 0;
      const assignees = [
        { principal_id: MEMBER, team: true },
        { team: false },
        { team: "true" },
        { principal_id: "" },
        { principal_id: "p".repeat(101) },
        { principal_id: 7 },
        {},
        null,
        "prn_1",
      ];
      for (const assignee of assignees) {
        await assert.rejects(capsule.assignManagedAgent(NEW, assignee as ManagedAssignee), invalid, JSON.stringify(assignee));
        await assert.rejects(capsule.createManagedAgent(TEAM, { template: "compagnon@3", name: "X", assignee: assignee as ManagedAssignee }), invalid, JSON.stringify(assignee));
      }
      for (const name of ["", " Pi", "Pi‮", "x".repeat(61)]) {
        await assert.rejects(capsule.createManagedAgent(TEAM, { template: "compagnon@3", name, assignee: { team: true } }), invalid);
        await assert.rejects(capsule.renameManagedAgent(NEW, name), invalid);
      }
      for (const t of ["", "a@", "x".repeat(113), 3]) {
        await assert.rejects(capsule.createManagedAgent(TEAM, { template: t as string, name: "X", assignee: { team: true } }), invalid);
      }
      await assert.rejects(capsule.createManagedAgent(TEAM, null as never), invalid);
      await assert.rejects(capsule.createManagedAgent("", { template: "compagnon@3", name: "X", assignee: { team: true } }), invalid);
      await assert.rejects(capsule.setManagedAgentConsent(NEW, "never" as "auto"), invalid);
      await assert.rejects(capsule.setManagedAgentVisibility(NEW, "false" as unknown as boolean), invalid);
      await assert.rejects(capsule.getManagedAgent(".."), invalid);
      await assert.rejects(capsule.deleteManagedAgent("a/b"), invalid);
      assert.equal(server.requests.length, 0);
    } finally {
      await server.close();
    }
  });

  it("refuses an installation older than v0.1.26 without sending the request", async () => {
    const { server, capsule } = await lab("v0.1.25", () => [200, { items: [agent(AGENT)] }]);
    try {
      const calls: Array<() => Promise<unknown>> = [
        () => capsule.listManagerTemplates(),
        () => capsule.createManagedAgent(TEAM, { template: "compagnon@3", name: "X", assignee: { team: true } }),
        () => capsule.getManagedAgent(NEW),
        () => capsule.assignManagedAgent(NEW, { team: true }),
        () => capsule.withdrawManagedAgent(NEW),
        () => capsule.deleteManagedAgent(NEW),
        () => capsule.renameManagedAgent(NEW, "X"),
        () => capsule.setManagedAgentConsent(NEW, "manual"),
        () => capsule.setManagedAgentVisibility(NEW, true),
      ];
      for (const call of calls) await assert.rejects(call(), (e: unknown) => e instanceof FeatureUnavailableError && e.since === "v0.1.26");
      assert.equal(server.requests.length, 0);
      // The manager area of v0.1.22 is still there.
      assert.equal((await capsule.listManagedAgentsPage(TEAM)).items.length, 1);
    } finally {
      await server.close();
    }
  });

  it("passes a creation's refusals through, with what each one says", async () => {
    const answers: Array<[number, string, Record<string, unknown>]> = [
      [409, "approval_cap_reached", {}],
      [409, "organization_quota_exceeded", { quota: "max_agents" }],
      [409, "deployment_capacity_exceeded", { resource: "memory_mib", required: 2048, available: 1024 }],
      [422, "harness_unavailable", {}],
      [403, "forbidden", {}],
    ];
    let next = 0;
    const { server, capsule } = await lab("v0.1.26", () => answers[next++]!);
    try {
      const input = { template: "compagnon@3", name: "Pi d'Inès", assignee: { principal_id: MEMBER } };
      await assert.rejects(capsule.createManagedAgent(TEAM, input), (e: unknown) => isApiError(e, ProblemCode.APPROVAL_CAP_REACHED) && e.status === 409);
      await assert.rejects(capsule.createManagedAgent(TEAM, input), (e: unknown) => isApiError(e, ProblemCode.ORGANIZATION_QUOTA_EXCEEDED) && e.quota === "max_agents");
      await assert.rejects(capsule.createManagedAgent(TEAM, input), (e: unknown) => isApiError(e, "deployment_capacity_exceeded") && e.resource === "memory_mib" && e.available === 1024);
      await assert.rejects(capsule.createManagedAgent(TEAM, input), (e: unknown) => isApiError(e, "harness_unavailable"));
      await assert.rejects(capsule.deleteManagedAgent(NEW), (e: unknown) => e instanceof ApiError && e.status === 403);
      assert.equal(server.requests.length, answers.length, "a refusal is not retried");
    } finally {
      await server.close();
    }
  });

  it("leaves storage pressure's long wait to the caller", async () => {
    const server = await startServer((_req, res) => problem(res, 503, "storage_pressure", { "Retry-After": "300" }), { version: { api_major: 1, cli_protocol: 1, release: "v0.1.26" } });
    try {
      const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, applicationId: APP, allowInsecureLoopback: true, retry: quickRetry });
      await assert.rejects(capsule.createManagedAgent(TEAM, { template: "compagnon@3", name: "X", assignee: { team: true } }, { idempotencyKey: "create-x" }), (e: unknown) =>
        isApiError(e, "storage_pressure") && e.retryAfterSeconds === 300 && e.idempotencyKey === "create-x");
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });
});
