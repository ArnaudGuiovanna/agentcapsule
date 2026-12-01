// The application-server client (AgentCapsuleBackend) against a local
// stand-in for the API's activation routes.
import assert from "node:assert/strict";
import type { ServerResponse } from "node:http";
import { afterEach, describe, it } from "node:test";
import {
  AgentCapsuleBackend,
  AgentCapsuleError,
  ApiError,
  BackendTokenRejectedError,
  FeatureUnavailableError,
  MemberNotManageableError,
  MembershipEventError,
  NetworkError,
  ReactivationRefusedError,
  StaleEventError,
  isApiError,
  parseAppConnection,
  type Activation,
  type DesiredMembership,
  type ReconcileOutcome,
} from "@agentcapsule/sdk/server";
import { json, problem, quickRetry, startServer, type MockServer, type Recorded } from "./helpers.js";

const TOKEN = "acp-backend-token-1"; // gitleaks:allow test fixture, not a credential
const ROTATED = "acp-backend-token-2"; // gitleaks:allow test fixture, not a credential
const hex = (c: string) => c.repeat(32);
const APP = `app_${hex("a")}`;
const OTHER_APP = `app_${hex("9")}`;
const POL = `pol_${hex("1")}`;
const SUPPORT = `team_${hex("2")}`;
const SALES = `team_${hex("3")}`;
const CLOSED = `team_${hex("4")}`;
const AGENT = `agt_${hex("b")}`;
const RELEASE = { api_major: 1, cli_protocol: 1, release: "v0.1.19", api_version: "0.1.19" };
const BASELINE = { api_major: 1, cli_protocol: 1 };
const act = (c: string) => `act_${hex(c)}`;
const ivt = (c: string) => `ivt_${hex(c)}`;
const BASE = `/v1/applications/${APP}/activations`;

interface Row {
  id: string;
  version: number;
  team?: string | undefined;
  disabled: boolean;
  invitation: string;
  /** An administrator gave the member an administrative role. */
  promoted?: boolean;
}

/**
 * A stand-in for the activation routes of one application, with the API's
 * rules: version ordering, no reactivation, a member out of the backend's
 * authority, the policy's allowed teams, idempotency receipts, and the token.
 */
class FakeApi {
  readonly rows = new Map<string, Row>();
  readonly receipts = new Map<string, { body: string; answer: unknown }>();
  /** Activations whose next PUT is applied, then its answer lost. */
  readonly lose = new Set<string>();
  token = TOKEN;
  allowedTeams = new Set([SUPPORT, SALES, CLOSED]);
  closedTeams = new Set([CLOSED]);
  server!: MockServer;

  add(row: Row): this {
    this.rows.set(row.id, row);
    return this;
  }

  view(row: Row, revocations: unknown[] = []): Record<string, unknown> {
    return {
      id: row.id,
      application_id: APP,
      policy_id: POL,
      principal_id: `prn_${row.id.slice(4)}`,
      invitation_id: row.invitation,
      version: row.version,
      ...(row.team ? { team_id: row.team } : {}),
      disabled: row.disabled,
      state: row.disabled ? "disabled" : "ready",
      agents: { personal: AGENT },
      admitted_work: { pending: 1, running: 2 },
      ...(revocations.length ? { revocations } : {}),
    };
  }

  async start(version: Record<string, unknown> = RELEASE): Promise<this> {
    this.server = await startServer((req, res) => this.handle(req, res), { version });
    return this;
  }

  handle(req: Recorded, res: ServerResponse): void {
    if (req.headers.authorization !== `Bearer ${this.token}`) return problem(res, 401, "authentication_required");
    const url = new URL(req.url, "http://x");
    const [, v1, applications, app, activations, id, ...rest] = url.pathname.split("/");
    if (v1 !== "v1" || applications !== "applications" || activations !== "activations" || rest.length) return problem(res, 404, "not_found");
    if (app !== APP) return problem(res, id === undefined ? 404 : 403, id === undefined ? "not_found" : "forbidden");
    if (id === undefined && req.method === "GET") {
      const after = url.searchParams.get("after") ?? "";
      const limit = Number(url.searchParams.get("limit") ?? "100");
      if (!Number.isInteger(limit) || limit < 1 || limit > 100) return problem(res, 400, "invalid_request");
      const invitation = url.searchParams.get("invitation_id");
      const items = [...this.rows.values()]
        .filter((row) => row.id > after && (invitation === null || row.invitation === invitation))
        .sort((a, b) => (a.id < b.id ? -1 : 1))
        .slice(0, limit)
        .map((row) => this.view(row));
      return json(res, 200, { items });
    }
    const row = id === undefined ? undefined : this.rows.get(id);
    if (!row) return problem(res, 404, "not_found");
    if (req.method === "GET") return json(res, 200, this.view(row));
    if (req.method !== "PUT") return problem(res, 405, "method_not_allowed");
    const key = String(req.headers["idempotency-key"] ?? "");
    if (!key) return problem(res, 400, "idempotency_key_required");
    const event = JSON.parse(req.body) as { version: number; team_id?: string; disabled?: boolean };
    const receipt = this.receipts.get(`${row.id} ${key}`);
    if (receipt) {
      if (receipt.body !== req.body) return problem(res, 422, "idempotency_key_reused");
      return json(res, 200, receipt.answer, { "Idempotency-Replayed": "true" });
    }
    const disabled = event.disabled === true;
    if (disabled && event.team_id) return problem(res, 400, "invalid_request");
    const sameEvent = row.team === event.team_id && row.disabled === disabled;
    if (event.version < row.version || (event.version === row.version && !sameEvent) || (row.disabled && !disabled)) {
      return problem(res, 409, "invalid_transition");
    }
    const revocations: unknown[] = [];
    if (!row.disabled) {
      if (row.promoted) return problem(res, 403, "forbidden");
      if (event.team_id !== undefined && !this.allowedTeams.has(event.team_id)) return problem(res, 403, "forbidden");
      if (event.team_id !== undefined && this.closedTeams.has(event.team_id)) return problem(res, 409, "invalid_transition");
      if (disabled) revocations.push({ id: `rvk_member_${row.id}`, kind: "member", state: "pending", recorded_at: "2026-12-01T10:00:00.000000+01:00" });
      else if (row.team && row.team !== event.team_id) {
        revocations.push({ id: `rvk_team_${row.id}`, kind: "team_membership", state: "confirmed", recorded_at: "2026-12-01T10:00:00.000000+01:00", confirmed_at: "2026-12-01T10:00:01.000000+01:00" });
      }
    }
    if (event.version > row.version) {
      row.version = event.version;
      row.team = disabled ? undefined : event.team_id;
      row.disabled = row.disabled || disabled;
    }
    const answer = this.view(row, revocations);
    this.receipts.set(`${row.id} ${key}`, { body: req.body, answer });
    if (this.lose.delete(row.id)) {
      res.socket?.destroy();
      return;
    }
    json(res, 200, answer);
  }

  client(options: Partial<ConstructorParameters<typeof AgentCapsuleBackend>[0]> = {}): AgentCapsuleBackend {
    return new AgentCapsuleBackend({ baseUrl: this.server.url, applicationId: APP, token: TOKEN, allowInsecureLoopback: true, retry: quickRetry, ...options });
  }

  /** "METHOD path?query" of every request but GET /v1/version. */
  sent(): string[] {
    return this.server.requests.map((r) => `${r.method} ${r.url}`);
  }

  puts(): string[] {
    return this.sent().filter((line) => line.startsWith("PUT "));
  }

  close(): Promise<void> {
    return this.server.close();
  }
}

async function fake(rows: Row[], version?: Record<string, unknown>): Promise<FakeApi> {
  const api = new FakeApi();
  for (const row of rows) api.add(row);
  return api.start(version);
}

function rejectsWith<T>(type: abstract new (...args: never[]) => T, check: (error: T) => void = () => undefined): (error: unknown) => boolean {
  return (error: unknown) => {
    assert.ok(error instanceof type, `expected ${type.name}, got ${String(error)}`);
    check(error);
    return true;
  };
}

describe("application-server client calls", () => {
  it("reads an activation with the provisioning token, its invitation included", async () => {
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1") }]);
    try {
      const activation: Activation = await api.client().getActivation(act("1"));
      assert.equal(activation.id, act("1"));
      assert.equal(activation.invitation_id, ivt("1"));
      assert.equal(activation.team_id, SUPPORT);
      assert.deepEqual(activation.admitted_work, { pending: 1, running: 2 });
      const [req] = api.server.requests;
      assert.equal(api.server.requests.length, 1);
      assert.equal(`${req!.method} ${req!.url}`, `GET ${BASE}/${act("1")}`);
      assert.equal(req!.headers.authorization, `Bearer ${TOKEN}`);
      assert.equal(req!.headers["idempotency-key"], undefined);
      assert.equal(req!.body, "");
    } finally {
      await api.close();
    }
  });

  it("lists activations page by page, and filters by invitation", async () => {
    const rows = ["1", "2", "3", "4", "5"].map((c) => ({ id: act(c), version: 1, team: SUPPORT, disabled: false, invitation: ivt(c) }));
    const api = await fake(rows);
    try {
      const backend = api.client();
      const ids: string[] = [];
      for await (const activation of backend.listActivations({ pageSize: 2 })) ids.push(activation.id);
      assert.deepEqual(ids, rows.map((r) => r.id));
      assert.deepEqual(api.sent(), [`GET ${BASE}?limit=2`, `GET ${BASE}?after=${act("2")}&limit=2`, `GET ${BASE}?after=${act("4")}&limit=2`]);
      for (const req of api.server.requests) {
        assert.equal(req.headers.authorization, `Bearer ${TOKEN}`);
        assert.equal(req.headers["idempotency-key"], undefined);
      }

      api.server.requests.length = 0;
      const first = await backend.listActivationsPage({ limit: 4 });
      assert.deepEqual(first.items.map((a) => a.id), rows.slice(0, 4).map((r) => r.id));
      assert.equal(first.nextCursor, act("4"));
      const last = await backend.listActivationsPage({ after: first.nextCursor, limit: 4 });
      assert.deepEqual(last.items.map((a) => a.id), [act("5")]);
      assert.equal(last.nextCursor, undefined);
      const all = await backend.listActivationsPage();
      assert.equal(all.items.length, 5);
      assert.deepEqual(api.sent(), [`GET ${BASE}?limit=4`, `GET ${BASE}?after=${act("4")}&limit=4`, `GET ${BASE}?limit=100`]);

      api.server.requests.length = 0;
      const found = await backend.findActivationByInvitation(ivt("3"));
      assert.equal(found?.id, act("3"));
      assert.equal(await backend.findActivationByInvitation(ivt("8")), undefined);
      const filtered: string[] = [];
      for await (const activation of backend.listActivations({ invitationId: ivt("2"), after: act("1") })) filtered.push(activation.id);
      assert.deepEqual(filtered, [act("2")]);
      const page = await backend.listActivationsPage({ invitationId: ivt("5"), limit: 3 });
      assert.deepEqual(page.items.map((a) => a.id), [act("5")]);
      assert.deepEqual(api.sent(), [
        `GET ${BASE}?limit=1&invitation_id=${ivt("3")}`,
        `GET ${BASE}?limit=1&invitation_id=${ivt("8")}`,
        `GET ${BASE}?after=${act("1")}&limit=100&invitation_id=${ivt("2")}`,
        `GET ${BASE}?limit=3&invitation_id=${ivt("5")}`,
      ]);
    } finally {
      await api.close();
    }
  });

  it("ends a list whose last page is full with an empty page", async () => {
    const rows = ["1", "2", "3", "4"].map((c) => ({ id: act(c), version: 1, disabled: false, invitation: ivt(c) }));
    const api = await fake(rows);
    try {
      const ids: string[] = [];
      for await (const activation of api.client().listActivations({ pageSize: 2 })) ids.push(activation.id);
      assert.equal(ids.length, 4);
      assert.equal(api.sent().length, 3);
    } finally {
      await api.close();
    }
  });

  it("refuses a page size or an identifier the API refuses, before sending", async () => {
    const api = await fake([]);
    try {
      const backend = api.client();
      for (const limit of [0, 101, 1.5]) {
        await assert.rejects(backend.listActivationsPage({ limit }), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
        await assert.rejects(backend.listActivations({ pageSize: limit }).next(), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
      }
      await assert.rejects(backend.findActivationByInvitation(""), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
      await assert.rejects(backend.getActivation("../x"), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
      assert.equal(api.sent().length, 0);
    } finally {
      await api.close();
    }
  });

  it("sends a membership event with a key derived from it, and replays it", async () => {
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1") }]);
    try {
      const backend = api.client();
      const moved = await backend.syncActivation(act("1"), { version: 2, teamId: SALES });
      const [req] = api.server.requests;
      assert.equal(`${req!.method} ${req!.url}`, `PUT ${BASE}/${act("1")}`);
      assert.equal(req!.headers.authorization, `Bearer ${TOKEN}`);
      assert.equal(req!.headers["content-type"], "application/json");
      assert.equal(req!.headers["idempotency-key"], `sync:${act("1")}:v2:team:${SALES}`);
      assert.deepEqual(JSON.parse(req!.body), { version: 2, team_id: SALES });
      assert.equal(moved.activation.team_id, SALES);
      assert.equal(moved.activation.version, 2);
      assert.deepEqual(moved.admittedWork, { pending: 1, running: 2 });
      assert.deepEqual(moved.revocations.map((r) => [r.id, r.kind, r.state]), [[`rvk_team_${act("1")}`, "team_membership", "confirmed"]]);
      assert.equal(moved.replayed, false);
      assert.equal(moved.idempotencyKey, `sync:${act("1")}:v2:team:${SALES}`);

      // The same event again, from a new process say: the first answer.
      const again = await backend.syncActivation(act("1"), { version: 2, teamId: SALES });
      assert.equal(again.replayed, true);
      assert.deepEqual(again.revocations, moved.revocations);
      assert.equal(api.server.requests[1]!.headers["idempotency-key"], moved.idempotencyKey);
    } finally {
      await api.close();
    }
  });

  it("transfers, takes out of the team and departs with the documented bodies", async () => {
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1") }]);
    try {
      const backend = api.client();
      const moved = await backend.transfer(act("1"), 2, SALES);
      const out = await backend.syncActivation(act("1"), { version: 3, disabled: false }, { idempotencyKey: "monapp-event-3" });
      const left = await backend.depart(act("1"), 4);
      const bodies = api.server.requests.map((r) => [r.method, r.headers["idempotency-key"], JSON.parse(r.body)]);
      assert.deepEqual(bodies, [
        ["PUT", `sync:${act("1")}:v2:team:${SALES}`, { version: 2, team_id: SALES }],
        ["PUT", "monapp-event-3", { version: 3 }],
        ["PUT", `sync:${act("1")}:v4:departed`, { version: 4, disabled: true }],
      ]);
      assert.equal(moved.activation.team_id, SALES);
      assert.equal(out.activation.team_id, undefined);
      assert.equal(out.idempotencyKey, "monapp-event-3");
      assert.equal(left.activation.disabled, true);
      assert.equal(left.activation.state, "disabled");
      assert.deepEqual(left.admittedWork, { pending: 1, running: 2 });
      assert.deepEqual(left.revocations.map((r) => [r.kind, r.state]), [["member", "pending"]]);
    } finally {
      await api.close();
    }
  });

  it("refuses a malformed event before sending it", async () => {
    const api = await fake([]);
    try {
      const backend = api.client();
      const events: unknown[] = [
        { version: 0 },
        { version: 1.5 },
        { version: "2" },
        { version: 2, disabled: true, teamId: SALES },
        { version: 2, teamId: "" },
        { version: 2, teamId: 7 },
        { version: 2, disabled: "yes" },
        null,
      ];
      for (const event of events) {
        await assert.rejects(backend.syncActivation(act("1"), event as never), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument", JSON.stringify(event));
      }
      await assert.rejects(backend.transfer(act("1"), 2, ""), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
      assert.equal(api.sent().length, 0);
    } finally {
      await api.close();
    }
  });

  it("derives a valid key from identifiers too long to spell out", async () => {
    const long = `team_${"x".repeat(250)}`;
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1") }]);
    api.allowedTeams.add(long);
    try {
      const backend = api.client();
      const first = await backend.transfer(act("1"), 2, long);
      const second = await backend.transfer(act("1"), 2, long);
      assert.match(first.idempotencyKey, /^sync:sha256:[0-9a-f]{64}$/);
      assert.equal(second.idempotencyKey, first.idempotencyKey);
      assert.equal(second.replayed, true);
    } finally {
      await api.close();
    }
  });
});

describe("application-server client errors", () => {
  it("reports a rejected backend token after one refresh, without the token", async () => {
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1") }]);
    api.token = ROTATED;
    try {
      const check = (error: BackendTokenRejectedError) => {
        assert.ok(error instanceof ApiError);
        assert.equal(error.status, 401);
        assert.equal(error.code, "authentication_required");
        assert.match(error.message, /rotate|reload/);
        assert.doesNotMatch(error.message, /acp-backend-token/);
      };
      // A string cannot be refreshed: one request.
      await assert.rejects(api.client().getActivation(act("1")), rejectsWith(BackendTokenRejectedError, check));
      assert.equal(api.sent().length, 1);

      // A function that gives the same token declines: one request.
      api.server.requests.length = 0;
      const asked: unknown[] = [];
      const same = api.client({ token: async (request) => (asked.push(request), TOKEN) });
      await assert.rejects(same.syncActivation(act("1"), { version: 2, teamId: SALES }), rejectsWith(BackendTokenRejectedError, check));
      assert.deepEqual(asked, [{ refresh: false }, { refresh: true, reason: "rejected" }]);
      assert.equal(api.sent().length, 1);

      // A function that reloads the rotated secret: the call goes through.
      api.server.requests.length = 0;
      let store = TOKEN;
      const reloading = api.client({ token: async ({ refresh }) => (refresh ? (store = ROTATED) : store) });
      assert.equal((await reloading.getActivation(act("1"))).id, act("1"));
      assert.deepEqual(api.server.requests.map((r) => r.headers.authorization), [`Bearer ${TOKEN}`, `Bearer ${ROTATED}`]);

      // A fresh token refused too: the typed error after the one resend.
      api.server.requests.length = 0;
      api.token = "acp-backend-token-3"; // gitleaks:allow test fixture, not a credential
      const pages = api.client({ token: async ({ refresh }) => (refresh ? ROTATED : TOKEN) }).listActivations();
      await assert.rejects(pages.next(), rejectsWith(BackendTokenRejectedError, check));
      assert.equal(api.sent().length, 2);
      await assert.rejects(api.client().findActivationByInvitation(ivt("1")), rejectsWith(BackendTokenRejectedError));
    } finally {
      await api.close();
    }
  });

  it("reports another application's list as not found, and a mismatched read as forbidden", async () => {
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1") }]);
    try {
      const other = new AgentCapsuleBackend({ baseUrl: api.server.url, applicationId: OTHER_APP, token: TOKEN, allowInsecureLoopback: true, retry: quickRetry });
      await assert.rejects(other.listActivations().next(), (e: unknown) => isApiError(e, "not_found") && e.status === 404 && !(e instanceof BackendTokenRejectedError));
      await assert.rejects(other.getActivation(act("1")), (e: unknown) => isApiError(e, "forbidden") && e.status === 403);
      // The event's refusal is classified only by a read that succeeds.
      await assert.rejects(other.depart(act("1"), 2), (e: unknown) => isApiError(e, "forbidden") && !(e instanceof MembershipEventError));
      assert.deepEqual(api.sent(), [`GET /v1/applications/${OTHER_APP}/activations?limit=100`, `GET /v1/applications/${OTHER_APP}/activations/${act("1")}`, `PUT /v1/applications/${OTHER_APP}/activations/${act("1")}`, `GET /v1/applications/${OTHER_APP}/activations/${act("1")}`]);
    } finally {
      await api.close();
    }
  });

  it("maps a stale event to StaleEventError, with the activation as it stands", async () => {
    const api = await fake([{ id: act("1"), version: 3, team: SALES, disabled: false, invitation: ivt("1") }]);
    try {
      const backend = api.client();
      await assert.rejects(
        backend.transfer(act("1"), 2, SUPPORT),
        rejectsWith(StaleEventError, (e) => {
          assert.ok(e instanceof MembershipEventError && e instanceof ApiError);
          assert.equal(e.status, 409);
          assert.equal(e.code, "invalid_transition");
          assert.equal(e.reason, "older_version");
          assert.equal(e.activationId, act("1"));
          assert.deepEqual(e.event, { version: 2, teamId: SUPPORT });
          assert.equal(e.current.version, 3);
          assert.equal(e.current.team_id, SALES);
        }),
      );
      await assert.rejects(
        backend.transfer(act("1"), 3, SUPPORT),
        rejectsWith(StaleEventError, (e) => {
          assert.equal(e.reason, "version_conflict");
          assert.equal(e.current.version, 3);
        }),
      );
      assert.deepEqual(api.sent(), [`PUT ${BASE}/${act("1")}`, `GET ${BASE}/${act("1")}`, `PUT ${BASE}/${act("1")}`, `GET ${BASE}/${act("1")}`]);
      assert.equal(api.rows.get(act("1"))!.team, SALES);
    } finally {
      await api.close();
    }
  });

  it("never reactivates a departed member", async () => {
    const api = await fake([{ id: act("1"), version: 3, disabled: true, invitation: ivt("1") }]);
    try {
      const backend = api.client();
      for (const call of [() => backend.transfer(act("1"), 4, SUPPORT), () => backend.syncActivation(act("1"), { version: 5 })]) {
        await assert.rejects(
          call(),
          rejectsWith(ReactivationRefusedError, (e) => {
            assert.ok(e instanceof MembershipEventError);
            assert.equal(e.status, 409);
            assert.equal(e.current.disabled, true);
          }),
        );
      }
      // A later departure of a departed member is accepted.
      assert.equal((await backend.depart(act("1"), 4)).activation.version, 4);
      assert.equal(api.rows.get(act("1"))!.disabled, true);
    } finally {
      await api.close();
    }
  });

  it("maps a member outside the backend's authority to MemberNotManageableError", async () => {
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1"), promoted: true }]);
    try {
      const backend = api.client();
      await assert.rejects(
        backend.depart(act("1"), 2),
        rejectsWith(MemberNotManageableError, (e) => {
          assert.equal(e.status, 403);
          assert.equal(e.code, "forbidden");
          assert.equal(e.teamChange, false);
          assert.equal(e.current.version, 1);
        }),
      );
      await assert.rejects(backend.transfer(act("1"), 2, SALES), rejectsWith(MemberNotManageableError, (e) => assert.equal(e.teamChange, true)));
      assert.equal(api.rows.get(act("1"))!.version, 1);
    } finally {
      await api.close();
    }
  });

  it("leaves another refusal as the API's error", async () => {
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1") }]);
    try {
      // A team that is no longer active: 409, but not a stale event.
      await assert.rejects(api.client().transfer(act("1"), 2, CLOSED), (e: unknown) => isApiError(e, "invalid_transition") && !(e instanceof MembershipEventError));
      await assert.rejects(api.client().getActivation(act("9")), (e: unknown) => isApiError(e, "not_found"));
    } finally {
      await api.close();
    }
  });

  it("refuses an answer it cannot read", async () => {
    const server = await startServer((req, res) => (req.url.includes("?") ? json(res, 200, {}) : json(res, 200, { id: act("1"), disabled: false })), { version: RELEASE });
    try {
      const backend = new AgentCapsuleBackend({ baseUrl: server.url, applicationId: APP, token: TOKEN, allowInsecureLoopback: true });
      const unreadable = (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_response";
      await assert.rejects(backend.findActivationByInvitation(ivt("1")), unreadable);
      await assert.rejects(backend.listActivationsPage(), unreadable);
      await assert.rejects(backend.getActivation(act("1")), unreadable);
    } finally {
      await server.close();
    }
  });

  it("reports a key reused for another event as the API's 422, without retrying", async () => {
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1") }]);
    try {
      const backend = api.client();
      await backend.transfer(act("1"), 2, SALES, { idempotencyKey: "monapp-event" });
      await assert.rejects(backend.depart(act("1"), 3, { idempotencyKey: "monapp-event" }), (e: unknown) => {
        assert.ok(isApiError(e, "idempotency_key_reused"));
        assert.equal(e.status, 422);
        assert.equal(e.idempotencyKey, "monapp-event");
        assert.ok(!(e instanceof MembershipEventError));
        return true;
      });
      assert.equal(api.puts().length, 2);
    } finally {
      await api.close();
    }
  });
});

describe("application-server client feature gate", () => {
  it("refuses the list on an installation without release, without sending it", async () => {
    const api = await fake([{ id: act("1"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("1") }], BASELINE);
    try {
      for (const backend of [api.client(), api.client({ checkCompatibility: false })]) {
        const unavailable = rejectsWith(FeatureUnavailableError, (e) => {
          assert.equal(e.since, "v0.1.19");
          assert.equal(e.serverRelease, undefined);
        });
        await assert.rejects(backend.listActivations().next(), unavailable);
        await assert.rejects(backend.listActivationsPage(), unavailable);
        await assert.rejects(backend.findActivationByInvitation(ivt("1")), unavailable);
      }
      assert.equal(api.sent().length, 0);
      assert.ok(api.server.versionRequests.length >= 1);
      // The routes of v0.1.18 still work.
      assert.equal((await api.client().getActivation(act("1"))).id, act("1"));
    } finally {
      await api.close();
    }
  });
});

describe("reconciliation", () => {
  // A: transfer due. B: departure due. C: in step. D: departed, the app
  // wants it back. E: the API holds a later event. H: same version, another
  // team. F: promoted to an administrative role. G: unknown. I: untracked.
  const rows = (): Row[] => [
    { id: act("a"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("a") },
    { id: act("b"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("b") },
    { id: act("c"), version: 2, team: SALES, disabled: false, invitation: ivt("c") },
    { id: act("d"), version: 3, disabled: true, invitation: ivt("d") },
    { id: act("e"), version: 4, team: SUPPORT, disabled: false, invitation: ivt("e") },
    { id: act("f"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("f"), promoted: true },
    { id: act("h"), version: 2, team: SALES, disabled: false, invitation: ivt("h") },
    { id: act("i"), version: 1, team: SUPPORT, disabled: false, invitation: ivt("i") },
  ];
  const desired: DesiredMembership[] = [
    { activationId: act("a"), version: 2, teamId: SALES },
    { activationId: act("b"), version: 2, departed: true, teamId: SUPPORT },
    { activationId: act("c"), version: 2, teamId: SALES },
    { activationId: act("d"), version: 4, teamId: SUPPORT },
    { activationId: act("e"), version: 3, teamId: SALES },
    { activationId: act("f"), version: 2, teamId: SALES },
    { activationId: act("g"), version: 2, teamId: SALES },
    { activationId: act("h"), version: 2, teamId: SUPPORT },
  ];
  const statuses = (outcomes: ReconcileOutcome[]) => Object.fromEntries(outcomes.map((o) => [o.activationId.slice(4, 5), o.status]));

  it("sends only the events needed, and a rerun sends nothing new", async () => {
    const api = await fake(rows());
    try {
      const backend = api.client();
      const report = await backend.reconcile(desired);
      assert.deepEqual(statuses(report.outcomes), { a: "applied", b: "applied", c: "in_sync", d: "departed", e: "stale", f: "not_manageable", g: "missing", h: "conflict" });
      assert.deepEqual(report.outcomes.map((o) => o.activationId), desired.map((d) => d.activationId));
      assert.deepEqual(report.untracked?.map((a) => a.id), [act("i")]);
      assert.deepEqual(api.puts(), [`PUT ${BASE}/${act("a")}`, `PUT ${BASE}/${act("b")}`, `PUT ${BASE}/${act("f")}`]);
      const byId = new Map(report.outcomes.map((o) => [o.activationId, o]));
      const a = byId.get(act("a"))!;
      assert.deepEqual(a.event, { version: 2, teamId: SALES });
      assert.equal(a.result?.activation.team_id, SALES);
      assert.equal(a.activation?.version, 2);
      const b = byId.get(act("b"))!;
      assert.deepEqual(b.event, { version: 2, disabled: true });
      assert.deepEqual(b.result?.revocations.map((r) => r.kind), ["member"]);
      assert.deepEqual(b.result?.admittedWork, { pending: 1, running: 2 });
      assert.equal(byId.get(act("e"))!.activation?.version, 4);
      assert.equal(byId.get(act("h"))!.activation?.team_id, SALES);
      assert.ok(byId.get(act("f"))!.error instanceof MemberNotManageableError);
      for (const id of ["c", "d", "e", "g", "h"]) assert.equal(byId.get(act(id))!.event, undefined, id);

      api.server.requests.length = 0;
      const rerun = await backend.reconcile(desired);
      assert.deepEqual(statuses(rerun.outcomes), { a: "in_sync", b: "in_sync", c: "in_sync", d: "departed", e: "stale", f: "not_manageable", g: "missing", h: "conflict" });
      assert.deepEqual(api.puts(), [`PUT ${BASE}/${act("f")}`]);
    } finally {
      await api.close();
    }
  });

  it("plans without sending on a dry run", async () => {
    const api = await fake(rows());
    try {
      const report = await api.client().reconcile(desired, { dryRun: true });
      assert.deepEqual(statuses(report.outcomes), { a: "planned", b: "planned", c: "in_sync", d: "departed", e: "stale", f: "planned", g: "missing", h: "conflict" });
      assert.deepEqual(report.outcomes.find((o) => o.activationId === act("b"))!.event, { version: 2, disabled: true });
      assert.deepEqual(api.puts(), []);
    } finally {
      await api.close();
    }
  });

  it("is safe to rerun after a lost answer", async () => {
    const api = await fake(rows());
    try {
      // Without retries, the lost answer fails the outcome, and the rest goes on.
      api.lose.add(act("a"));
      const cut = await api.client({ retry: false }).reconcile(desired.slice(0, 3));
      assert.deepEqual(statuses(cut.outcomes), { a: "failed", b: "applied", c: "in_sync" });
      assert.ok(cut.outcomes[0]!.error instanceof NetworkError);
      assert.equal(api.rows.get(act("a"))!.version, 2, "the API applied the event");
      api.server.requests.length = 0;
      const rerun = await api.client().reconcile(desired.slice(0, 3));
      assert.deepEqual(statuses(rerun.outcomes), { a: "in_sync", b: "in_sync", c: "in_sync" });
      assert.deepEqual(api.puts(), []);

      // With retries, the resend replays the first answer, revocations included.
      const fresh = await fake(rows());
      try {
        fresh.lose.add(act("b"));
        const report = await fresh.client().reconcile(desired.slice(1, 2));
        const b = report.outcomes[0]!;
        assert.equal(b.status, "applied");
        assert.equal(b.result?.replayed, true);
        assert.deepEqual(b.result?.revocations.map((r) => r.kind), ["member"]);
        assert.equal(fresh.puts().length, 2);
      } finally {
        await fresh.close();
      }
    } finally {
      await api.close();
    }
  });

  it("reads each activation from an installation without the list", async () => {
    const api = await fake(rows(), BASELINE);
    try {
      const report = await api.client().reconcile(desired);
      assert.deepEqual(statuses(report.outcomes), { a: "applied", b: "applied", c: "in_sync", d: "departed", e: "stale", f: "not_manageable", g: "missing", h: "conflict" });
      assert.equal(report.untracked, undefined);
      assert.ok(api.sent().every((line) => !line.includes("?")), "no list request");
      assert.equal(api.sent().filter((line) => line.startsWith("GET ")).length, desired.length + 1, "one read each, and the 403's classifying read");
    } finally {
      await api.close();
    }
  });

  it("stops on a rejected backend token", async () => {
    const api = await fake(rows());
    api.token = ROTATED;
    try {
      await assert.rejects(api.client().reconcile(desired), rejectsWith(BackendTokenRejectedError));
      await assert.rejects(api.client({ checkCompatibility: false }).reconcile(desired, { dryRun: true }), rejectsWith(BackendTokenRejectedError));
    } finally {
      await api.close();
    }
  });

  it("refuses duplicate or malformed desired states before any request", async () => {
    const api = await fake(rows());
    try {
      const backend = api.client();
      const bad: unknown[] = [
        [desired[0], desired[0]],
        [{ activationId: "", version: 2 }],
        [{ activationId: act("a"), version: 0 }],
        [{ activationId: act("a"), version: 2, teamId: "" }],
        [{ activationId: act("a"), version: 2, departed: "no" }],
        [null],
      ];
      for (const states of bad) {
        await assert.rejects(backend.reconcile(states as DesiredMembership[]), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument", JSON.stringify(states));
      }
      assert.equal(api.sent().length, 0);
    } finally {
      await api.close();
    }
  });
});

describe("application-server client construction", () => {
  const globals = globalThis as Record<string, unknown>;
  afterEach(() => {
    delete globals.window;
    delete globals.document;
  });

  const handoff = {
    version: 1,
    data: {
      api_url: "https://paas.acme.test",
      application_id: APP,
      organization_id: `org_${hex("6")}`,
      issuer: "https://idp.acme.test/realms/agentcapsule",
      discovery_url: "https://idp.acme.test/realms/agentcapsule/.well-known/openid-configuration",
      client_id: "monapp",
      audience: "agentcapsule-api",
      redirect_uris: ["https://app.acme.test/callback"],
      policy_ids: [POL],
    },
  };

  it("builds from the developer handoff, and needs the application", () => {
    const backend = AgentCapsuleBackend.fromConnection(parseAppConnection(handoff), { token: async () => TOKEN });
    assert.equal(backend.baseUrl, "https://paas.acme.test");
    assert.equal(backend.applicationId, APP);
    for (const applicationId of [undefined, "", "a/b", ".."]) {
      assert.throws(
        () => new AgentCapsuleBackend({ baseUrl: "https://paas.acme.test", token: TOKEN, applicationId: applicationId as string }),
        (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_configuration",
        String(applicationId),
      );
    }
  });

  it("refuses to run in a browser, from the handoff too", () => {
    globals.window = {};
    globals.document = {};
    const browser = (e: unknown) => e instanceof AgentCapsuleError && e.code === "browser_not_allowed";
    assert.throws(() => new AgentCapsuleBackend({ baseUrl: "https://paas.acme.test", applicationId: APP, token: TOKEN }), browser);
    assert.throws(() => AgentCapsuleBackend.fromConnection(parseAppConnection(handoff), { token: TOKEN }), browser);
  });
});
