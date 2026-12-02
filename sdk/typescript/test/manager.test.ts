import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AgentCapsule, AgentCapsuleError, FeatureUnavailableError, MANAGER_AREA_SCOPES, isApiError, type ManagedAgent, type ManagedMember, type ManagedTeam } from "@agentcapsule/sdk";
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

async function lab(release: string | undefined, answer: (req: Recorded) => [number, unknown]) {
  const server = await startServer(
    (req, res) => {
      const [status, body] = answer(req);
      if (status >= 400) return problem(res, status, String(body));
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
    assert.deepEqual([...MANAGER_AREA_SCOPES], ["managed-team:read", "managed-member:read", "managed-member:manage"]);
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
