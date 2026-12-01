import assert from "node:assert/strict";
import { test } from "node:test";
import { parsePrepareArgs } from "../src/prepare.js";
import { USAGE, parseArgs, parseScenario, personalSlots } from "../src/scenario.js";

function scenario(): Record<string, unknown> {
  return {
    schema_version: 1,
    connection_file: "connection.json",
    backend_token_file: "secrets/backend.json",
    api_ca: "/srv/acceptance/api.crt",
    issuer_ca: "owner/oidc-ca.pem",
    admin: { cli: "/opt/agentcapsule/agentcapsule", config_dir: "cli-config", context: "sdk-acme", other_context: "sdk-other" },
    policy_id: "pol_arrival",
    support_team_id: "team_support",
    sales_team_id: "team_sales",
    support_agent_id: "agt_support",
    sales_agent_id: "agt_sales",
    pool_id: "pool_personal",
    second_personal_pool_id: "pool_personal",
    refusal_pool_id: "pool_refusal",
    manager: { email: "carol@acme.test", keycloak_login: { username: "carol", password_file: "secrets/carol.password" } },
    members: [
      { email: "alice@acme.test", keycloak_login: { username: "alice", password_file: "secrets/alice.password" } },
      { email: "bob@acme.test", keycloak_login: { username: "bob", password_file: "/secure/bob.password" } },
    ],
    timeout_seconds: 300,
  };
}

test("reads verify.py's command line", () => {
  assert.deepEqual(parseArgs(["scenario.json"]), { mode: "verify", scenario: "scenario.json" });
  assert.deepEqual(parseArgs(["scenario.json", "--check-revoked", "report.json"]), { mode: "check-revoked", scenario: "scenario.json", report: "report.json" });
  for (const argv of [[], ["a.json", "b.json"], ["--check-revoked", "r.json"], ["s.json", "--check-revoked"], ["s.json", "--revoked", "r.json"], ["s.json", "--check-revoked", "--x"]]) {
    assert.throws(() => parseArgs(argv), { message: USAGE });
  }
});

test("reads a scenario and resolves its paths against its directory", () => {
  const s = parseScenario(scenario(), "/srv/acceptance");
  assert.equal(s.connectionFile, "/srv/acceptance/connection.json");
  assert.equal(s.backendTokenFile, "/srv/acceptance/secrets/backend.json");
  assert.equal(s.issuerCa, "/srv/acceptance/owner/oidc-ca.pem");
  assert.equal(s.apiCa, "/srv/acceptance/api.crt");
  assert.deepEqual(s.admin, { cli: "/opt/agentcapsule/agentcapsule", configDir: "/srv/acceptance/cli-config", context: "sdk-acme", otherContext: "sdk-other" });
  assert.equal(s.members[0].passwordFile, "/srv/acceptance/secrets/alice.password");
  assert.equal(s.members[1].passwordFile, "/secure/bob.password");
  assert.equal(s.manager?.username, "carol");
  assert.equal(s.timeoutSeconds, 300);
  assert.deepEqual(personalSlots(s), { personal: "pool_personal", research: "pool_personal" });
});

test("leaves the optional checks out when their inputs are absent", () => {
  const doc = scenario();
  for (const field of ["api_ca", "issuer_ca", "second_personal_pool_id", "refusal_pool_id", "manager", "timeout_seconds"]) delete doc[field];
  const s = parseScenario(doc, "/srv/acceptance");
  assert.equal(s.apiCa, undefined);
  assert.equal(s.manager, undefined);
  assert.equal(s.refusalPoolId, undefined);
  assert.equal(s.timeoutSeconds, 180);
  assert.deepEqual(personalSlots(s), { personal: "pool_personal" });
});

test("refuses a scenario the journey cannot run", () => {
  const cases: Array<[(d: Record<string, unknown>) => void, RegExp]> = [
    [(d) => (d.schema_version = 2), /schema_version/],
    [(d) => (d.members = [(d.members as unknown[])[0]]), /two distinct test members/],
    [(d) => ((d.members as Array<Record<string, unknown>>)[1]!.email = "alice@acme.test"), /two distinct test members/],
    [(d) => ((d.members as Array<Record<string, unknown>>)[1]!.email = "not-an-address"), /members\[1\]\.email/],
    [(d) => delete (d.members as Array<Record<string, unknown>>)[0]!.keycloak_login, /members\[0\]\.keycloak_login/],
    [(d) => ((d.manager as Record<string, unknown>).email = "alice@acme.test"), /manager is a third person/],
    [(d) => (d.sales_team_id = "team_support"), /distinct Support and Sales/],
    [(d) => (d.sales_agent_id = "agt_support"), /distinct Support and Sales/],
    [(d) => (d.refusal_pool_id = "pool_personal"), /dedicated pool/],
    [(d) => (d.policy_id = "pol/../x"), /policy_id is not an identifier/],
    [(d) => delete d.connection_file, /connection_file/],
    [(d) => ((d.admin as Record<string, unknown>).other_context = "sdk-acme"), /other_context/],
    [(d) => (d.timeout_seconds = 5), /timeout_seconds/],
  ];
  for (const [change, message] of cases) {
    const doc = scenario();
    change(doc);
    assert.throws(() => parseScenario(doc, "/srv/acceptance"), message);
  }
  assert.throws(() => parseScenario([], "/srv"), /document is not an object/);
});

test("reads the preparation's command line", () => {
  const o = parsePrepareArgs(["--evidence", "/srv/e", "--cli", "/opt/agentcapsule", "--new-cli", "/srv/e/bin/agentcapsule"]);
  assert.equal(o.evidence, "/srv/e");
  assert.equal(o.apiCa, "/etc/agentcapsule/api.crt");
  assert.equal(o.cleanup, false);
  assert.equal(parsePrepareArgs(["--evidence", "/srv/e", "--cli", "/opt/agentcapsule", "--cleanup"]).cleanup, true);
  assert.throws(() => parsePrepareArgs(["--evidence", "/srv/e", "--cli", "/opt/agentcapsule"]), /--new-cli/);
  assert.throws(() => parsePrepareArgs(["--evidence", "/srv/e"]), /--cli/);
  assert.throws(() => parsePrepareArgs(["--evidence", "/srv/e", "--evidence", "/srv/f", "--cli", "x"]), /usage/);
  assert.throws(() => parsePrepareArgs(["--evidence"]), /usage/);
});
