/**
 * Builds the disposable test organization the acceptance client needs on a
 * real installation, and writes its scenario.json. Idempotent and
 * resumable: each step records its result in DIR/state.json and sends its
 * mutations with fixed idempotency keys, so a rerun continues where the
 * previous one stopped.
 *
 *   node dist/src/prepare.js --evidence DIR --cli INSTALLED_CLI --new-cli NEW_CLI [--api-url URL] [--api-ca FILE]
 *   node dist/src/prepare.js --evidence DIR --cli INSTALLED_CLI --cleanup
 *
 * Prerequisites, from owner-root-steps.sh: the platform context
 * `sdk-platform` logged in under DIR/cli-config; the application client of
 * the bundled realm (DIR/owner/client.json) and its test members; the
 * issuer's public certificate (DIR/owner/oidc-ca.pem); the members'
 * passwords in DIR/secrets/*.password (0600).
 *
 * The installed CLI runs every operation the installation's release has. The
 * CLI built from this tree (--new-cli) runs `app register`, which confirms
 * the issuer's keys by fingerprint, and `app connection`, which hands the
 * scopes to request.
 */
import { X509Certificate, randomBytes } from "node:crypto";
import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { OidcClient, parseAppConnection } from "@agentcapsule/sdk";
import { AdminCli, CliRefusal } from "./admin.js";
import { check } from "./checks.js";
import { readJson, readPrivate } from "./files.js";
import { signIn } from "./person.js";
import type { MemberLogin } from "./scenario.js";
import { trustCertificates } from "./tls.js";

/** The fixture's fictional names; owner-root-steps.sh creates the same. */
export const FIXTURE = {
  clientId: "sdk-acceptance",
  redirectUri: "https://monapp.acme.test/sdk-acceptance/callback",
  audience: "agentcapsule-api",
  application: "sdk-monapp",
  contexts: { platform: "sdk-platform", acme: "sdk-acme", other: "sdk-other" },
  members: [
    { username: "sdk-alice", email: "sdk-alice@acme.test" },
    { username: "sdk-bob", email: "sdk-bob@acme.test" },
  ],
  manager: { username: "sdk-carol", email: "sdk-carol@acme.test" },
  // Small quotas: two shared agents, four personal ones, one for the refusal check.
  quota: { max_agents: 8, max_active_vms: 3, max_vcpus: 3, max_memory_mib: 1024, max_storage_mib: 1024 },
  resources: { vcpus: 1, memory_mib: 256, data_volume_mib: 64 },
  deployments: { shared: 2, personal: 4, refusal: 1 },
} as const;

const PERMISSIONS = ["read_metadata", "invoke", "read_content"];

export interface PrepareOptions {
  evidence: string;
  cli: string;
  newCli: string | undefined;
  apiUrl: string | undefined;
  apiCa: string;
  cleanup: boolean;
}

export function parsePrepareArgs(argv: readonly string[]): PrepareOptions {
  const values: Record<string, string> = {};
  let cleanup = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--cleanup") {
      cleanup = true;
      continue;
    }
    if (!["--evidence", "--cli", "--new-cli", "--api-url", "--api-ca"].includes(arg) || i + 1 >= argv.length || values[arg] !== undefined) {
      throw new Error("usage: prepare.js --evidence DIR --cli INSTALLED_CLI [--new-cli NEW_CLI] [--api-url URL] [--api-ca FILE] [--cleanup]");
    }
    values[arg] = argv[++i]!;
  }
  if (!values["--evidence"] || !values["--cli"]) throw new Error("prepare.js needs --evidence DIR and --cli INSTALLED_CLI");
  if (!cleanup && !values["--new-cli"]) throw new Error("prepare.js needs --new-cli, the CLI built from this tree, for app register and app connection");
  return {
    evidence: resolve(values["--evidence"]),
    cli: resolve(values["--cli"]),
    newCli: values["--new-cli"] ? resolve(values["--new-cli"]) : undefined,
    apiUrl: values["--api-url"],
    apiCa: resolve(values["--api-ca"] ?? "/etc/agentcapsule/api.crt"),
    cleanup,
  };
}

/** The HTTPS origin of the API from its certificate's first DNS name, on port 9443. */
function apiUrlFromCertificate(file: string): string {
  const cert = new X509Certificate(readFileSync(file));
  const name = /DNS:([^,\s]+)/.exec(cert.subjectAltName ?? "")?.[1];
  if (!name) throw new Error("the API certificate names no DNS host: pass --api-url");
  return `https://${name}:9443`;
}

type State = Record<string, unknown> & { tag: string };

class Preparation {
  readonly o: PrepareOptions;
  readonly dir: (...parts: string[]) => string;
  readonly statePath: string;
  state: State;
  readonly platform: AdminCli;
  readonly acme: AdminCli;
  readonly other: AdminCli;
  readonly newAcme: AdminCli | undefined;

  constructor(o: PrepareOptions) {
    this.o = o;
    this.dir = (...parts) => join(o.evidence, ...parts);
    this.statePath = this.dir("state.json");
    this.state = existsSync(this.statePath) ? (readJson(this.statePath) as State) : { tag: `${new Date().toISOString().slice(0, 10).replaceAll("-", "")}-${randomBytes(3).toString("hex")}` };
    const base = { cli: o.cli, configDir: this.dir("cli-config"), timeoutMs: 900_000 };
    this.platform = new AdminCli({ ...base, context: FIXTURE.contexts.platform });
    this.acme = this.platform.as(FIXTURE.contexts.acme);
    this.other = this.platform.as(FIXTURE.contexts.other);
    this.newAcme = o.newCli ? new AdminCli({ ...base, cli: o.newCli, context: FIXTURE.contexts.acme }) : undefined;
  }

  key(name: string): string {
    return `sdk-acceptance-${this.state.tag}-${name}`;
  }

  save(): void {
    const next = `${this.statePath}.next`;
    writeFileSync(next, JSON.stringify(this.state, null, 2) + "\n", { mode: 0o600 });
    renameSync(next, this.statePath);
  }

  /** Runs a step once: its result is kept in the state. */
  async step<T>(name: string, run: () => Promise<T>): Promise<T> {
    if (this.state[name] !== undefined) return this.state[name] as T;
    process.stderr.write(`prepare: ${name}\n`);
    const value = await run();
    this.state[name] = value;
    this.save();
    return value;
  }

  member(login: { username: string; email: string }): MemberLogin {
    return { ...login, passwordFile: this.dir("secrets", `${login.username}.password`) };
  }

  /** The bundled realm's answer to `host oidc client create`. */
  client(): { issuer: string; fingerprints: string[] } {
    const doc = readJson(this.dir("owner", "client.json")) as { data?: unknown } & Record<string, unknown>;
    const body = (doc.data ?? doc) as { client_id?: string; issuer?: string; redirect_uris?: string[]; signing_keys?: Array<{ key_fingerprint?: string }> };
    check(body.client_id === FIXTURE.clientId, "owner/client.json is not the sdk-acceptance client");
    check(body.redirect_uris?.includes(FIXTURE.redirectUri), "the client lacks the fixture's redirect URI");
    check(typeof body.issuer === "string", "owner/client.json names no issuer");
    const fingerprints = (body.signing_keys ?? []).map((k) => k.key_fingerprint).filter((f): f is string => typeof f === "string");
    check(fingerprints.length > 0, "owner/client.json lists no signing key");
    return { issuer: body.issuer, fingerprints };
  }

  async identity(name: string, display: string): Promise<string> {
    const key = this.dir("secrets", `${name}.pem`);
    const pub = this.dir("owner", `${name}.json`);
    if (!existsSync(pub)) {
      const verb = existsSync(key) ? "show" : "create";
      const data = await this.platform.local(["identity", verb, "--key-file", key, "--display-name", display]);
      writeFileSync(pub, JSON.stringify({ version: 1, data }) + "\n", { mode: 0o600 });
    }
    return pub;
  }

  async context(cli: AdminCli, name: string, org: string, key: string, apiUrl: string): Promise<void> {
    try {
      await cli.local(["context", "show", name]);
    } catch {
      await cli.local(["context", "add", name, "--url", apiUrl, "--kind", "organization", "--organization", org, "--ca", this.o.apiCa]);
    }
    await cli.local(["--context", name, "login", "--key-file", key]);
  }

  /**
   * Publishes the template on the first approved system image that carries
   * the starter harness, the one an earlier template used first.
   */
  async template(name: string, images: readonly string[]): Promise<string> {
    const chosen = this.state.system_image as string | undefined;
    const order = chosen ? [chosen, ...images.filter((i) => i !== chosen)] : images;
    for (const image of order) {
      try {
        const template = (await this.acme.run(["template", "publish", "--file", "-", "--idempotency-key", this.key(`template-${name}-${image}`)], {
          name: `sdk-${name}`,
          system_image: image,
          harness: { name: "starter", version: "1.0.0" },
          resources: FIXTURE.resources,
          capabilities: [],
        })) as { reference: string };
        this.state.system_image = image;
        return template.reference;
      } catch (error) {
        if (!(error instanceof CliRefusal) || error.status === 401 || error.status === 403 || error.status >= 500) throw error;
        process.stderr.write(`prepare: ${image} cannot run the starter harness (${error.status} ${error.code})\n`);
      }
    }
    throw new Error("no approved system image runs the starter harness 1.0.0");
  }

  async deployment(name: string, count: number, images: readonly string[]): Promise<{ template: string; deployment: string }> {
    return this.step(`deployment_${name}`, async () => {
      const template = { reference: await this.template(name, images) };
      const plan = (await this.acme.run([
        "deployment", "plan", "--template", template.reference, "--count", String(count), "--active-count", "0", "--idempotency-key", this.key(`plan-${name}`),
      ])) as { id: string; admitted: boolean; checks?: unknown };
      check(plan.admitted, `the ${name} deployment was not admitted: ${JSON.stringify(plan.checks ?? [])}`);
      await this.acme.run(["deployment", "apply", "--plan", plan.id, "--idempotency-key", this.key(`apply-${name}`)]);
      await this.acme.run(["operation", "wait", "--type", "deployment", plan.id]);
      return { template: template.reference, deployment: plan.id };
    });
  }

  async policy(name: string, spec: Record<string, unknown>): Promise<string> {
    return this.step(`policy_${name}`, async () => {
      const plan = (await this.acme.run(["assignment-policy", "plan", "--file", "-", "--idempotency-key", this.key(`policy-${name}`)], spec)) as { id: string };
      await this.acme.run(["assignment-policy", "apply", "--plan", plan.id, "--idempotency-key", this.key(`policy-apply-${name}`)]);
      return plan.id;
    });
  }

  async connection(): Promise<void> {
    const file = this.dir("connection.json");
    rmSync(file, { force: true });
    await this.newAcme!.run(["app", "connection", this.state.application_id as string, "--output-file", file]);
  }

  async run(): Promise<void> {
    const o = this.o;
    const apiUrl = o.apiUrl ?? apiUrlFromCertificate(o.apiCa);
    const issuerCa = this.dir("owner", "oidc-ca.pem");
    trustCertificates([o.apiCa, issuerCa]);
    const client = this.client();
    for (const m of [...FIXTURE.members, FIXTURE.manager]) readPrivate(this.member(m).passwordFile);
    const session = (await this.platform.run(["session", "show"])) as { expires_at?: string };
    process.stderr.write(`prepare: platform session until ${session.expires_at ?? "?"}\n`);
    this.state.release = ((await this.platform.local(["version"])) as { release?: string }).release;

    // Organizations, owners and quotas.
    const acmeOwner = await this.identity("acme-owner", "SDK acceptance owner");
    const otherOwner = await this.identity("other-owner", "SDK acceptance other owner");
    const org = await this.step("organization_id", async () =>
      ((await this.platform.run(["organization", "create", "--name", `SDK acceptance ${this.state.tag}`, "--owner-file", acmeOwner, "--idempotency-key", this.key("org")])) as { id: string }).id,
    );
    const otherOrg = await this.step("other_organization_id", async () =>
      ((await this.platform.run(["organization", "create", "--name", `SDK acceptance other ${this.state.tag}`, "--owner-file", otherOwner, "--idempotency-key", this.key("org-other")])) as { id: string }).id,
    );
    await this.step("quota", () => this.platform.run(["quota", "set", org, "--file", "-", "--idempotency-key", this.key("quota")], FIXTURE.quota));
    await this.context(this.acme, FIXTURE.contexts.acme, org, this.dir("secrets", "acme-owner.pem"), apiUrl);
    await this.context(this.other, FIXTURE.contexts.other, otherOrg, this.dir("secrets", "other-owner.pem"), apiUrl);
    await this.step("client_approval", () =>
      this.platform.run(["organization", "approve-client", org, "--file", "-", "--idempotency-key", this.key("approve")], { issuer: client.issuer, client_id: FIXTURE.clientId }),
    );

    // Teams, agents and pools.
    const teams = await this.step("teams", async () => ({
      support: ((await this.acme.run(["team", "create", "--name", "Support", "--idempotency-key", this.key("team-support")])) as { id: string }).id,
      sales: ((await this.acme.run(["team", "create", "--name", "Sales", "--idempotency-key", this.key("team-sales")])) as { id: string }).id,
    }));
    const images = await this.step("system_images", async () => {
      const answer = (await this.acme.run(["system-image", "list"])) as { items?: Array<{ reference: string }> } | Array<{ reference: string }>;
      const list = (Array.isArray(answer) ? answer : (answer.items ?? [])).map((i) => i.reference);
      check(list.length > 0, "no approved system image: the platform operator publishes one (docs/cli.md, Select inference and provision a pool)");
      return list.includes("ubuntu@1") ? ["ubuntu@1", ...list.filter((r) => r !== "ubuntu@1")] : list;
    });
    const shared = await this.deployment("shared", FIXTURE.deployments.shared, images);
    const personalDeployment = await this.deployment("personal", FIXTURE.deployments.personal, images);
    const refusalDeployment = await this.deployment("refusal", FIXTURE.deployments.refusal, images);
    const pools = await this.step("pools", async () => ({
      personal: ((await this.acme.run(["pool", "create", "sdk-personal", "--deployment", personalDeployment.deployment, "--idempotency-key", this.key("pool-personal")])) as { id: string }).id,
      refusal: ((await this.acme.run(["pool", "create", "sdk-refusal", "--deployment", refusalDeployment.deployment, "--idempotency-key", this.key("pool-refusal")])) as { id: string }).id,
    }));
    const agents = await this.step("shared_agents", async () => {
      const list = (await this.acme.run(["agent", "list", "--limit", "100"])) as { items: Array<{ id: string; name: string }> };
      const named = (n: string) => list.items.find((a) => a.name === n)?.id;
      const support = named("sdk-shared-1");
      const sales = named("sdk-shared-2");
      check(support && sales, `the ${shared.deployment} deployment's agents sdk-shared-1 and -2 are missing`);
      return { support, sales };
    });

    // The application: registration with the issuer's keys confirmed by fingerprint.
    const registerConfig = this.dir("app-register.json");
    writeFileSync(registerConfig, JSON.stringify({ name: FIXTURE.application, issuer: client.issuer, client_id: FIXTURE.clientId, audience: FIXTURE.audience, redirect_uris: [FIXTURE.redirectUri] }, null, 2) + "\n");
    const appId = await this.step("application_id", async () => {
      const output = this.dir("secrets", "backend.json");
      if (!existsSync(output)) {
        const args = ["app", "register", FIXTURE.application, "--config", registerConfig, "--issuer-ca", issuerCa, "--output-file", output, "--idempotency-key", this.key("app")];
        for (const fingerprint of client.fingerprints) args.push("--key-fingerprint", fingerprint);
        await this.newAcme!.run(args);
      }
      const id = (JSON.parse(readPrivate(output)) as { data?: { id?: string } }).data?.id;
      check(typeof id === "string", "secrets/backend.json holds no application ID");
      return id;
    });

    // The manager: activated under a bootstrap policy, then named in the arrival policy.
    const bootstrap = await this.policy("bootstrap", {
      application_id: appId,
      allowed_teams: [teams.support],
      on_exhaustion: "refuse",
      slots: [{ name: "support", team_id: teams.support, agent_id: agents.support, permissions: ["read_metadata"] }],
    });
    await this.connection();
    const manager = await this.step("manager", async () => {
      const connection = parseAppConnection(readFileSync(this.dir("connection.json"), "utf8"));
      const oidc = OidcClient.fromConnection(connection);
      check(oidc.issuer === client.issuer, "the registration's issuer differs from the realm's");
      const carol = await signIn(connection, oidc, this.member(FIXTURE.manager));
      const invitation = (await this.acme.run(["app", "invite", appId, "--file", "-"], {
        policy_id: bootstrap,
        team_id: teams.support,
        email: FIXTURE.manager.email,
        expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      })) as { id: string; proof: string };
      const accepted = await carol.client.acceptInvitation(invitation.proof);
      const ready = await carol.client.waitForActivation(accepted.id, { signal: AbortSignal.timeout(300_000) });
      return { activation_id: ready.id, principal_id: ready.principal_id };
    });
    const arrival = await this.policy("arrival", {
      application_id: appId,
      allowed_teams: [teams.support, teams.sales],
      manager_ids: [manager.principal_id],
      on_exhaustion: "refuse",
      slots: [
        { name: "personal", pool_id: pools.personal, permissions: PERMISSIONS },
        { name: "research", pool_id: pools.personal, permissions: PERMISSIONS },
        { name: "support", team_id: teams.support, agent_id: agents.support, permissions: PERMISSIONS },
        { name: "sales", team_id: teams.sales, agent_id: agents.sales, permissions: PERMISSIONS },
      ],
    });
    this.state.app_verify = await this.acme.run(["app", "verify", appId, "--issuer-ca", issuerCa]);
    await this.connection();
    const inventory = async (pool: string) => (await this.acme.api("GET", `/v1/pools/${pool}`)) as { available: number; preparing: number };
    const personalPool = await inventory(pools.personal);
    const refusalPool = await inventory(pools.refusal);
    check(personalPool.available + personalPool.preparing === 4, "the personal pool does not hold four unassigned agents");
    check(refusalPool.available + refusalPool.preparing === 1, "the refusal pool does not hold one unassigned agent");
    this.save();

    const scenario = {
      schema_version: 1,
      connection_file: "connection.json",
      backend_token_file: "secrets/backend.json",
      api_ca: o.apiCa,
      issuer_ca: "owner/oidc-ca.pem",
      admin: { cli: o.cli, config_dir: "cli-config", context: FIXTURE.contexts.acme, other_context: FIXTURE.contexts.other },
      policy_id: arrival,
      support_team_id: teams.support,
      sales_team_id: teams.sales,
      support_agent_id: agents.support,
      sales_agent_id: agents.sales,
      pool_id: pools.personal,
      second_personal_pool_id: pools.personal,
      refusal_pool_id: pools.refusal,
      manager: { email: FIXTURE.manager.email, keycloak_login: { username: FIXTURE.manager.username, password_file: `secrets/${FIXTURE.manager.username}.password` } },
      members: FIXTURE.members.map((m) => ({ email: m.email, keycloak_login: { username: m.username, password_file: `secrets/${m.username}.password` } })),
      timeout_seconds: 300,
    };
    writeFileSync(this.dir("scenario.json"), JSON.stringify(scenario, null, 2) + "\n", { mode: 0o600 });
    process.stdout.write(JSON.stringify({ scenario: this.dir("scenario.json"), organization_id: org, other_organization_id: otherOrg, application_id: appId, policy_id: arrival }, null, 2) + "\n");
  }

  /**
   * Leaves nothing active: the application revoked, every agent of the test
   * organization deleted, both organizations disabled, the platform session
   * closed. Reports what remains. The Keycloak members are disabled by the
   * owner (owner-root-steps.sh cleanup).
   */
  async cleanup(): Promise<void> {
    const outcome: Record<string, unknown> = {};
    const attempt = async (name: string, run: () => Promise<unknown>) => {
      try {
        outcome[name] = { ok: true, data: await run() };
      } catch (error) {
        outcome[name] = { ok: false, error: error instanceof CliRefusal ? `${error.status} ${error.code}` : (error as Error).message };
      }
    };
    const appId = this.state.application_id as string | undefined;
    if (appId) {
      await attempt("application", async () => {
        const app = (await this.acme.api("GET", `/v1/applications/${appId}`)) as { status: string };
        if (app.status === "active") return { revoked: await this.acme.run(["app", "revoke", appId]) };
        return { status: app.status };
      });
    }
    if (this.state.organization_id) {
      await attempt("agents", async () => {
        const list = (await this.acme.run(["agent", "list", "--limit", "100"])) as { items: Array<{ id: string; name: string }> };
        const deleted: Record<string, string> = {};
        for (const agent of list.items) {
          try {
            await this.acme.run(["agent", "delete", agent.id, "--idempotency-key", this.key(`delete-${agent.id}`)]);
            deleted[agent.name] = "deleted";
          } catch (error) {
            deleted[agent.name] = error instanceof CliRefusal ? `${error.status} ${error.code}` : "failed";
          }
        }
        return deleted;
      });
    }
    for (const field of ["organization_id", "other_organization_id"]) {
      const org = this.state[field] as string | undefined;
      if (org) await attempt(field, () => this.platform.run(["organization", "disable", org, "--idempotency-key", this.key(`disable-${org}`)]));
    }
    await attempt("platform_session", () => this.platform.run(["logout"]));
    this.state.cleanup = outcome;
    this.save();
    process.stdout.write(JSON.stringify(outcome, null, 2) + "\n");
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  (async () => {
    const options = parsePrepareArgs(process.argv.slice(2));
    const preparation = new Preparation(options);
    await (options.cleanup ? preparation.cleanup() : preparation.run());
  })().catch((error: unknown) => {
    process.stderr.write(`prepare: ${error instanceof Error ? `${error.name}: ${error.message}` : String(error)}\n`);
    process.exit(1);
  });
}
