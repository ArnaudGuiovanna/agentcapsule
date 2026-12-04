import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  AgentCapsule,
  AgentCapsuleError,
  FeatureUnavailableError,
  InvalidResponseError,
  isApiError,
  type DirectoryAgent,
  type HeldRequest,
  type ReceivedRequest,
  type SentRequest,
  type TenantAgent,
} from "@agentcapsule/sdk";
import { UUID, json, problem, quickRetry, startServer, type Recorded } from "./helpers.js";

// The organization's directory, agent names and the owner's settings
// (ADR 028, v0.1.26).

const TOKEN = "test-token-directory"; // gitleaks:allow test fixture, not a credential
const hex = (c: string) => c.repeat(32);
const AGENT = `agt_${hex("b")}`;
const PEER = `agt_${hex("9")}`;
const OTHER = `agt_${hex("c")}`;

const melvin: DirectoryAgent = {
  agent_id: AGENT,
  name: "Pi de Melvin",
  owner: { principal_id: `prn_${hex("3")}`, display_name: "Melvin Durand" },
  accepts_requests: true,
  consent: "manual",
};
const accueil: DirectoryAgent = { agent_id: PEER, name: "Accueil", team: { id: `team_${hex("2")}`, name: "Équipe Démo" }, accepts_requests: false, consent: "auto" };
const owned: TenantAgent = { id: AGENT, name: "Pi de Melvin", state: "READY", owned: true } as TenantAgent;

async function lab(release: string | undefined, answer: (req: Recorded) => [number, unknown]) {
  const server = await startServer(
    (req, res) => {
      const [status, body] = answer(req);
      if (status >= 400) return problem(res, status, String(body));
      json(res, status, body);
    },
    { version: release === undefined ? { api_major: 1, cli_protocol: 1 } : { api_major: 1, cli_protocol: 1, release } },
  );
  const capsule = new AgentCapsule({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true, retry: quickRetry });
  return { server, capsule };
}

const invalid = (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument";

describe("the organization's directory (ADR 028)", () => {
  it("pages through the directory after the last agent_id, with the search", async () => {
    const { server, capsule } = await lab("v0.1.26", (req) => {
      const url = new URL(req.url, "http://x");
      if (url.pathname !== "/v1/directory/agents") return [404, "not_found"];
      return [200, { items: url.searchParams.get("after") === null ? [melvin, accueil] : [] }];
    });
    try {
      const seen: DirectoryAgent[] = [];
      for await (const a of capsule.listDirectoryAgents({ pageSize: 2, q: "mel" })) seen.push(a);
      assert.deepEqual(seen, [melvin, accueil]);
      const page = await capsule.listDirectoryAgentsPage({ limit: 2 });
      assert.equal(page.nextCursor, PEER, "the next page starts after the last agent_id");
      const last = await capsule.listDirectoryAgentsPage({ after: PEER, q: "" });
      assert.equal(last.nextCursor, undefined);
      assert.deepEqual(
        server.requests.map((r) => `${r.method} ${r.url}`),
        [
          "GET /v1/directory/agents?q=mel&limit=2",
          `GET /v1/directory/agents?q=mel&after=${PEER}&limit=2`,
          "GET /v1/directory/agents?limit=2",
          `GET /v1/directory/agents?after=${PEER}&limit=100`,
        ],
      );
      for (const r of server.requests) {
        assert.equal(r.headers.authorization, `Bearer ${TOKEN}`);
        assert.equal(r.headers["idempotency-key"], undefined, "a read carries no key");
      }
    } finally {
      await server.close();
    }
  });

  it("encodes the search and refuses one the API refuses, before sending anything", async () => {
    const { server, capsule } = await lab("v0.1.26", () => [200, { items: [] }]);
    try {
      await capsule.listDirectoryAgentsPage({ q: "Pi d'Inès & 100%_" });
      assert.equal(server.requests[0]?.url, "/v1/directory/agents?q=Pi+d%27In%C3%A8s+%26+100%25_&limit=100");
      server.requests.length = 0;
      await assert.rejects(capsule.listDirectoryAgentsPage({ q: "x".repeat(61) }), invalid);
      await capsule.listDirectoryAgentsPage({ q: "é".repeat(60) }); // characters, not bytes
      await assert.rejects(capsule.listDirectoryAgentsPage({ limit: 101 }), invalid);
      await assert.rejects(capsule.listDirectoryAgentsPage({ limit: 0 }), invalid);
      await assert.rejects(async () => {
        for await (const _ of capsule.listDirectoryAgents({ pageSize: 200 })) break;
      }, invalid);
      await assert.rejects(async () => {
        for await (const _ of capsule.listDirectoryAgents({ q: 5 as unknown as string })) break;
      }, invalid);
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("refuses an answer it cannot continue after", async () => {
    const { server, capsule } = await lab("v0.1.26", () => [200, { items: [{ name: "Sans ID", accepts_requests: true, consent: "manual" }] }]);
    try {
      await assert.rejects(capsule.listDirectoryAgentsPage({ limit: 1 }), InvalidResponseError);
    } finally {
      await server.close();
    }
  });
});

describe("an owner's settings (ADR 028)", () => {
  it("renames an owned agent and sets its inbound mode, each with a key", async () => {
    const { server, capsule } = await lab("v0.1.26", (req) => {
      if (req.url === `/v1/agents/${AGENT}/name`) return [200, { ...owned, name: JSON.parse(req.body).name }];
      if (req.url === `/v1/agents/${AGENT}/inbound`) return [200, { agent_id: AGENT, mode: JSON.parse(req.body).mode }];
      return [404, "not_found"];
    });
    try {
      const renamed = await capsule.renameAgent(AGENT, "Pi de l’accueil", { idempotencyKey: "rename-1" });
      assert.equal(renamed.name, "Pi de l’accueil");
      assert.equal(renamed.owned, true);
      assert.equal((await capsule.setInboundMode(AGENT, "auto")).mode, "auto");
      const [rename, inbound] = server.requests;
      assert.equal(`${rename!.method} ${rename!.url}`, `PUT /v1/agents/${AGENT}/name`);
      assert.deepEqual(JSON.parse(rename!.body), { name: "Pi de l’accueil" });
      assert.equal(rename!.headers["idempotency-key"], "rename-1");
      assert.equal(rename!.headers["content-type"], "application/json");
      assert.equal(`${inbound!.method} ${inbound!.url}`, `PUT /v1/agents/${AGENT}/inbound`);
      assert.deepEqual(JSON.parse(inbound!.body), { mode: "auto" });
      assert.match(String(inbound!.headers["idempotency-key"]), UUID);
    } finally {
      await server.close();
    }
  });

  it("refuses a name or a mode the API refuses, before sending anything", async () => {
    const { server, capsule } = await lab("v0.1.26", () => [200, owned]);
    try {
      const refused = [
        "",
        " ",
        " Pi",
        "Pi ",
        "Pi ",
        "x".repeat(61),
        "é".repeat(61),
        "😀".repeat(61),
        "Pi\nde Melvin",
        "Pi\tde Melvin",
        "Pi\u0085",
        "Pi ‮niveleM",
        "Pi​Melvin",
        "﻿Pi",
        "Pi Melvin",
        "Pi Melvin",
        "Pi\ud800",
        42,
        null,
      ];
      for (const name of refused) await assert.rejects(capsule.renameAgent(AGENT, name as string), invalid, JSON.stringify(name));
      await assert.rejects(capsule.setInboundMode(AGENT, "AUTO" as "auto"), invalid);
      await assert.rejects(capsule.setInboundMode(AGENT, undefined as unknown as "auto"), invalid);
      await assert.rejects(capsule.renameAgent("", "Pi"), invalid);
      assert.equal(server.requests.length, 0);
      // The limits are characters: 60 accented letters or emoji are 120 or
      // 240 bytes, still a name.
      for (const name of ["P", "é".repeat(60), "😀".repeat(60), "Pi de Melvin (compta) 2", "Pi de Melvin", "名前"]) await capsule.renameAgent(AGENT, name);
      assert.equal(server.requests.length, 6);
    } finally {
      await server.close();
    }
  });

  it("refuses an older installation without sending the request", async () => {
    const { server, capsule } = await lab("v0.1.25", () => [200, { items: [] }]);
    try {
      await assert.rejects(capsule.listDirectoryAgentsPage(), (e: unknown) => e instanceof FeatureUnavailableError && e.since === "v0.1.26" && e.serverRelease === "v0.1.25");
      await assert.rejects(async () => {
        for await (const _ of capsule.listDirectoryAgents()) break;
      }, FeatureUnavailableError);
      await assert.rejects(capsule.renameAgent(AGENT, "Pi"), FeatureUnavailableError);
      await assert.rejects(capsule.setInboundMode(AGENT, "manual"), FeatureUnavailableError);
      assert.equal(server.requests.length, 0);
      // Reading the inbound mode was always served.
      await capsule.getAgentInbound(AGENT);
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("reaches a release candidate of v0.1.26, whose contract is v0.1.26's", async () => {
    const { server, capsule } = await lab("v0.1.26-rc.1", () => [200, { items: [] }]);
    try {
      await capsule.listDirectoryAgentsPage();
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("passes the API's refusals through as API errors", async () => {
    const { server, capsule } = await lab("v0.1.26", (req) => (req.url.endsWith("/name") ? [403, "forbidden"] : [409, "agent_unavailable"]));
    try {
      await assert.rejects(capsule.renameAgent(AGENT, "Pi"), (e: unknown) => isApiError(e, "forbidden") && e.status === 403);
      await assert.rejects(capsule.setInboundMode(AGENT, "manual"), (e: unknown) => isApiError(e, "agent_unavailable"));
    } finally {
      await server.close();
    }
  });
});

describe("request lists name their agents (ADR 028 §5)", () => {
  it("carries the agents' names from the API", async () => {
    const held: HeldRequest = { id: `arq_${hex("f")}`, sender_agent_id: PEER, sender_name: "Accueil", created_at: "2026-12-04T09:00:00Z", expires_at: "2026-12-04T10:00:00Z" };
    const received = { id: held.id, sender_agent_id: PEER, sender_name: "Accueil", requested_by: `prn_${hex("1")}`, state: "REPLIED", created_at: held.created_at,
      expires_at: held.expires_at, brief_status: "none", steps: 0, journal_available: false } as ReceivedRequest;
    const sent = { id: held.id, sender_agent_id: AGENT, sender_name: "Pi de Melvin", recipient_agent_id: OTHER, recipient_name: "Compta", invocation_id: `op_${hex("c")}`,
      state: "REPLIED", created_at: held.created_at, expires_at: held.expires_at, brief_status: "private", steps: 2 } as SentRequest;
    const { server, capsule } = await lab("v0.1.26", (req) => {
      const path = req.url.split("?")[0];
      if (path === `/v1/agents/${AGENT}/held-requests`) return [200, { items: [held] }];
      if (path === `/v1/agents/${AGENT}/received-requests`) return [200, { items: [received] }];
      if (path === "/v1/sent-requests") return [200, { items: [sent] }];
      return [404, "not_found"];
    });
    try {
      assert.equal((await capsule.listHeldRequestsPage(AGENT)).items[0]?.sender_name, "Accueil");
      assert.equal((await capsule.listReceivedRequestsPage(AGENT)).items[0]?.sender_name, "Accueil");
      const mine = (await capsule.listSentRequestsPage()).items[0];
      assert.deepEqual([mine?.sender_name, mine?.recipient_name], ["Pi de Melvin", "Compta"]);
    } finally {
      await server.close();
    }
  });
});
