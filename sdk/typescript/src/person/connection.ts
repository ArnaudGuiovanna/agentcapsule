/**
 * The developer handoff of `agentcapsule app connection` as the SDK's
 * configuration. It holds no secret: the API URL, the application, the
 * issuer and the public OAuth client.
 */
import { AgentCapsuleError } from "../core/errors.js";

/** A team a policy allows. */
export interface AllowedTeam {
  id: string;
  /** The team's name, when the handoff gives it. */
  name?: string;
}

/** One assignment policy of the application. */
export interface AppConnectionPolicy {
  id: string;
  /** The teams a manager may name in an invitation (`team_id`). */
  allowedTeams: AllowedTeam[] | undefined;
  /** The principals who may invite members under this policy. */
  managerIds: string[] | undefined;
}

/** The application's connection, checked and in the SDK's naming. */
export interface AppConnection {
  /** The AgentCapsule API: the clients' `baseUrl`. */
  apiUrl: string;
  applicationId: string;
  organizationId: string;
  issuer: string;
  discoveryUrl: string;
  /** The public OAuth client of the application. */
  clientId: string;
  /** The API's audience in the access tokens. */
  audience: string;
  redirectUris: string[];
  policyIds: string[];
  /** `active` or `disabled` at the time of the handoff. */
  status: string | undefined;
  /** The scopes to request, when the handoff lists them. */
  scopes: string[] | undefined;
  policies: AppConnectionPolicy[];
}

const IDENTIFIER = /^[A-Za-z0-9_-]{1,128}$/;
const SCOPE = /^[\x21\x23-\x5b\x5d-\x7e]+$/;

function refuse(field: string, rule: string): AgentCapsuleError {
  return new AgentCapsuleError("invalid_configuration", `app connection: ${field} ${rule}`);
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function https(doc: Record<string, unknown>, field: string, noQuery: boolean): string {
  const value = doc[field];
  let url: URL | undefined;
  try {
    url = typeof value === "string" && value.length <= 2048 && !/[\s*#]/.test(value) ? new URL(value) : undefined;
  } catch {
    url = undefined;
  }
  if (!url || url.protocol !== "https:" || !url.hostname || url.username || url.password || (noQuery && url.search !== "") || (noQuery && String(value).includes("?"))) {
    throw refuse(field, "is not an HTTPS URL without credentials, fragment" + (noQuery ? " or query" : ""));
  }
  return value as string;
}

function text(doc: Record<string, unknown>, field: string, max = 200): string {
  const value = doc[field];
  if (typeof value !== "string" || value === "" || value.length > max || /[\u0000-\u001f\u007f]/.test(value)) {
    throw refuse(field, `is not a string of 1 to ${max} characters`);
  }
  return value;
}

function identifier(value: unknown, field: string): string {
  if (typeof value !== "string" || !IDENTIFIER.test(value)) throw refuse(field, "is not an identifier");
  return value;
}

function identifiers(value: unknown, field: string): string[] {
  if (!Array.isArray(value)) throw refuse(field, "is not a list of identifiers");
  return value.map((v) => identifier(v, field));
}

function parseScopes(value: unknown): string[] | undefined {
  if (value === undefined) return undefined;
  const list = typeof value === "string" ? value.split(" ").filter(Boolean) : value;
  if (!Array.isArray(list) || list.some((s) => typeof s !== "string" || !SCOPE.test(s)) || !list.includes("openid")) {
    throw refuse("scopes", "are not OAuth scope tokens including openid");
  }
  return [...new Set(list as string[])];
}

function parseTeams(value: unknown): AllowedTeam[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) throw refuse("allowed_teams", "is not a list");
  return value.map((team) => {
    if (typeof team === "string") return { id: identifier(team, "allowed_teams") };
    if (!record(team)) throw refuse("allowed_teams", "holds an entry that is neither an ID nor a team");
    const entry: AllowedTeam = { id: identifier(team.id, "allowed_teams") };
    if (team.name !== undefined) entry.name = text(team, "name");
    return entry;
  });
}

function parsePolicies(doc: Record<string, unknown>, policyIds: string[]): AppConnectionPolicy[] {
  if (doc.policies === undefined) return policyIds.map((id) => ({ id, allowedTeams: undefined, managerIds: undefined }));
  if (!Array.isArray(doc.policies)) throw refuse("policies", "is not a list");
  return doc.policies.map((policy) => {
    if (!record(policy)) throw refuse("policies", "holds an entry that is not an object");
    return {
      id: identifier(policy.id ?? policy.policy_id, "policies[].id"),
      allowedTeams: parseTeams(policy.allowed_teams),
      managerIds: policy.manager_ids === undefined ? undefined : identifiers(policy.manager_ids, "manager_ids"),
    };
  });
}

/**
 * Reads the output of `agentcapsule app connection --output-file`: the CLI's
 * envelope (`{"version":1,"data":{...}}`), its `data`, or their JSON text.
 * Throws `invalid_configuration` on a field the sign-in or the API cannot
 * use safely: plain HTTP, a redirect URI with a query or fragment, another
 * flow than the code flow with S256.
 */
export function parseAppConnection(input: unknown): AppConnection {
  let value = input;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      throw refuse("document", "is not JSON");
    }
  }
  if (record(value) && record(value.data) && value.api_url === undefined) value = value.data;
  if (!record(value)) throw refuse("document", "is not a JSON object");
  const doc = value;
  const issuer = https(doc, "issuer", true);
  const discoveryUrl = https(doc, "discovery_url", false);
  if (new URL(discoveryUrl).origin !== new URL(issuer).origin) throw refuse("discovery_url", "is not on the issuer's origin");
  const clientId = text(doc, "client_id");
  const audience = text(doc, "audience");
  if (clientId === audience) throw refuse("audience", "is the client ID");
  if (!Array.isArray(doc.redirect_uris) || doc.redirect_uris.length < 1 || doc.redirect_uris.length > 16) {
    throw refuse("redirect_uris", "is not a list of 1 to 16 URIs");
  }
  const redirectUris = doc.redirect_uris.map((uri) => https({ redirect_uris: uri }, "redirect_uris", true));
  if (doc.response_type !== undefined && doc.response_type !== "code") throw refuse("response_type", "is not code");
  if (doc.code_challenge_method !== undefined && doc.code_challenge_method !== "S256") throw refuse("code_challenge_method", "is not S256");
  const policyIds = doc.policy_ids === undefined ? [] : identifiers(doc.policy_ids, "policy_ids");
  return {
    apiUrl: https(doc, "api_url", true),
    applicationId: identifier(doc.application_id, "application_id"),
    organizationId: identifier(doc.organization_id, "organization_id"),
    issuer,
    discoveryUrl,
    clientId,
    audience,
    redirectUris,
    policyIds,
    status: typeof doc.status === "string" ? doc.status : undefined,
    scopes: parseScopes(doc.scopes),
    policies: parsePolicies(doc, policyIds),
  };
}
