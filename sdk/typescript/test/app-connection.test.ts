// The developer handoff of `agentcapsule app connection` as the SDK's configuration.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { AgentCapsuleError, MANAGER_AREA_SCOPES, MANAGER_SCOPE, OidcClient, PERSON_SCOPES, parseAppConnection } from "@agentcapsule/sdk";

const hex = (c: string) => c.repeat(32);

/** The `data` of `agentcapsule app connection` at v0.1.18. */
function handoff(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    api_url: "https://paas.acme.test",
    application_id: `app_${hex("a")}`,
    organization_id: `org_${hex("b")}`,
    issuer: "https://idp.acme.test/realms/agentcapsule",
    discovery_url: "https://idp.acme.test/realms/agentcapsule/.well-known/openid-configuration",
    client_id: "monapp",
    audience: "agentcapsule-api",
    redirect_uris: ["https://app.acme.test/callback"],
    policy_ids: [`pol_${hex("1")}`],
    status: "active",
    response_type: "code",
    code_challenge_method: "S256",
    ...extra,
  };
}

function refused(input: unknown, label: string): void {
  assert.throws(() => parseAppConnection(input), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_configuration", label);
}

describe("app connection", () => {
  it("reads the CLI's envelope, its data, or their JSON text", () => {
    const expected = {
      apiUrl: "https://paas.acme.test",
      applicationId: `app_${hex("a")}`,
      organizationId: `org_${hex("b")}`,
      issuer: "https://idp.acme.test/realms/agentcapsule",
      discoveryUrl: "https://idp.acme.test/realms/agentcapsule/.well-known/openid-configuration",
      clientId: "monapp",
      audience: "agentcapsule-api",
      redirectUris: ["https://app.acme.test/callback"],
      policyIds: [`pol_${hex("1")}`],
      status: "active",
      scopes: undefined,
      policies: [{ id: `pol_${hex("1")}`, allowedTeams: undefined, managerIds: undefined }],
    };
    const envelope = { version: 1, context: "acme", observed_at: "2026-11-30T21:00:00Z", request_id: "r1", data: handoff() };
    assert.deepEqual(parseAppConnection(envelope), expected);
    assert.deepEqual(parseAppConnection(handoff()), expected);
    assert.deepEqual(parseAppConnection(JSON.stringify(envelope)), expected);
  });

  it("reads the scopes and the policies' teams and managers", () => {
    const team = `team_${hex("2")}`;
    const manager = `prn_${hex("3")}`;
    const connection = parseAppConnection(
      handoff({
        scopes: "openid email org:read agent:read agent:invoke agent:content:read member:accept owned-agent:configure member:invite",
        policies: [{ id: `pol_${hex("1")}`, allowed_teams: [team, { id: `team_${hex("4")}`, name: "Sales" }], manager_ids: [manager] }],
      }),
    );
    assert.deepEqual(connection.scopes, [...PERSON_SCOPES, MANAGER_SCOPE]);
    assert.deepEqual(connection.policies, [{ id: `pol_${hex("1")}`, allowedTeams: [{ id: team }, { id: `team_${hex("4")}`, name: "Sales" }], managerIds: [manager] }]);
    assert.deepEqual(parseAppConnection(handoff({ scopes: [...PERSON_SCOPES] })).scopes, [...PERSON_SCOPES]);
  });

  it("reads the file the CLI writes, as docs/api/app-connection.schema.json describes it", () => {
    const schema = JSON.parse(readFileSync(new URL("../../../../docs/api/app-connection.schema.json", import.meta.url), "utf8"));
    const connection = schema.$defs.connection;
    // Every scope the CLI may hand over is one the SDK knows.
    assert.deepEqual([...connection.properties.scopes.items.enum].sort(), [...PERSON_SCOPES, MANAGER_SCOPE, ...MANAGER_AREA_SCOPES].sort());
    // A file shaped like TestApplicationConnectionMatchesItsPublishedSchema's output (cmd/agentcapsule).
    const file = {
      version: 1,
      context: "acme",
      observed_at: "2026-11-30T00:00:00Z",
      request_id: "req_1",
      data: handoff({
        scopes: connection.properties.scopes.items.enum,
        policies: [{ id: `pol_${hex("1")}`, allowed_teams: [`team_${hex("2")}`], manager_ids: [`prn_${hex("3")}`] }],
      }),
    };
    for (const field of connection.required) assert.ok(field in file.data, `the fixture lacks ${field}`);
    for (const field of Object.keys(file.data)) assert.ok(field in connection.properties, `the schema has no ${field}`);
    const parsed = parseAppConnection(JSON.stringify(file));
    assert.equal(parsed.clientId, "monapp");
    assert.deepEqual(parsed.scopes, [...PERSON_SCOPES, MANAGER_SCOPE, ...MANAGER_AREA_SCOPES]);
    assert.deepEqual(parsed.policies, [{ id: `pol_${hex("1")}`, allowedTeams: [{ id: `team_${hex("2")}` }], managerIds: [`prn_${hex("3")}`] }]);
    // Without policies (an API before v0.1.19), each policy ID stands alone.
    const older = parseAppConnection({ ...file, data: { ...file.data, policies: undefined } });
    assert.deepEqual(older.policies, [{ id: `pol_${hex("1")}`, allowedTeams: undefined, managerIds: undefined }]);
  });

  it("refuses what would weaken the sign-in or reach another place", () => {
    refused(null, "null");
    refused("{not json", "text");
    refused(handoff({ api_url: "http://paas.acme.test" }), "plain HTTP API");
    refused(handoff({ issuer: "https://idp.acme.test/realms/x?y=1" }), "issuer query");
    refused(handoff({ discovery_url: "https://idp.evil.test/.well-known/openid-configuration" }), "discovery elsewhere");
    refused(handoff({ redirect_uris: [] }), "no redirect");
    refused(handoff({ redirect_uris: ["https://app.acme.test/callback#x"] }), "redirect fragment");
    refused(handoff({ redirect_uris: ["http://app.acme.test/callback"] }), "redirect over HTTP");
    refused(handoff({ response_type: "token" }), "implicit flow");
    refused(handoff({ code_challenge_method: "plain" }), "plain PKCE");
    refused(handoff({ client_id: "" }), "no client");
    refused(handoff({ audience: "monapp" }), "audience = client");
    refused(handoff({ application_id: "../agents" }), "application id");
    refused(handoff({ policy_ids: "pol_x" }), "policy ids");
    refused(handoff({ scopes: "email org:read" }), "scopes without openid");
    refused(handoff({ scopes: ["openid", "bad scope"] }), "scope syntax");
    refused(handoff({ policies: [{ allowed_teams: ["team_x"] }] }), "policy without id");
  });

  it("configures sign-in: the registered redirect URI, and member:invite only for managers", async () => {
    const connection = parseAppConnection(handoff({ scopes: [...PERSON_SCOPES, MANAGER_SCOPE] }));
    const oidc = OidcClient.fromConnection(connection);
    assert.equal(oidc.redirectUri, "https://app.acme.test/callback");
    assert.equal(oidc.clientId, "monapp");
    assert.deepEqual(oidc.scopes, [...PERSON_SCOPES]);

    const two = parseAppConnection(handoff({ redirect_uris: ["https://app.acme.test/callback", "https://admin.acme.test/callback"] }));
    assert.throws(() => OidcClient.fromConnection(two), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_configuration", "choose one of several");
    assert.equal(OidcClient.fromConnection(two, { redirectUri: "https://admin.acme.test/callback" }).redirectUri, "https://admin.acme.test/callback");
    assert.throws(() => OidcClient.fromConnection(two, { redirectUri: "https://evil.test/callback" }), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_configuration");
  });
});
