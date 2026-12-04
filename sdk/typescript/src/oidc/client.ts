/**
 * Sign-in of a person with the OIDC authorization code flow and PKCE S256,
 * for browsers and Node.js, on fetch and WebCrypto only. The issuer is the
 * one registered for the application (`agentcapsule app connection`).
 */
import { AgentCapsuleError } from "../core/errors.js";
import { tokenExpiry } from "../core/jwt.js";
import { createNonce, createPkcePair, createState } from "../core/pkce.js";
import type { FetchLike, RequestControl } from "../core/transport.js";
import type { AppConnection } from "../person/connection.js";
import { OidcError, SignInRequiredError } from "./errors.js";
import { checkHttpsUrl, isObject, issuerRequest, type IssuerHttp } from "./http.js";
import { KeySet, verifyIdToken, type IdTokenClaims } from "./jwt.js";

/**
 * The scopes a signed-in person's session asks for: sign-in, the e-mail the
 * invitation is matched against, and the five application scopes a member
 * uses. Every route of the person client needs only these.
 */
export const PERSON_SCOPES: readonly string[] = Object.freeze(["openid", "email", "org:read", "agent:read", "agent:invoke", "agent:content:read", "member:accept", "owned-agent:configure"]);

/**
 * The scope a manager adds to invite members (`startSignIn({ manager: true })`).
 * The API also requires the person in the policy's `manager_ids`.
 */
export const MANAGER_SCOPE = "member:invite";

/**
 * The scopes a manager's area adds (`startSignIn({ managerArea: true })`):
 * the teams the person manages, their members, and the transfer and
 * departure of those members (ADR 027). The API honours them only while an
 * applied policy names the person in `manager_ids`. The identity provider
 * must offer them to the application's client.
 */
export const MANAGER_AREA_SCOPES: readonly string[] = Object.freeze(["managed-team:read", "managed-member:read", "managed-member:manage", "managed-agent:manage"]);

const SCOPE = /^[\x21\x23-\x5b\x5d-\x7e]+$/;
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_LEEWAY_SECONDS = 30;

export interface OidcClientOptions {
  /** The issuer, exactly as registered (`issuer` in the app connection). */
  issuer: string;
  /** The application's public OAuth client (`client_id`). */
  clientId: string;
  /** The registered redirect URI this sign-in returns to, exactly. */
  redirectUri: string;
  /** Default: the issuer followed by `/.well-known/openid-configuration`. */
  discoveryUrl?: string | undefined;
  /**
   * The scopes of every sign-in; must include `openid`. Default
   * {@link PERSON_SCOPES}. A manager's sign-in adds {@link MANAGER_SCOPE},
   * a manager's area {@link MANAGER_AREA_SCOPES}: listed here, they are
   * left for those sign-ins.
   */
  scopes?: readonly string[] | undefined;
  /** The fetch for the issuer, which may use another CA than the API. */
  fetch?: FetchLike | undefined;
  /** The time one request to the issuer may take. Default 30,000 ms. */
  timeoutMs?: number | undefined;
  /** The clock difference tolerated on the ID token's exp, iat and nbf. Default 30 s. */
  clockSkewSeconds?: number | undefined;
  /** Allows plain HTTP to a loopback issuer, for tests. */
  allowInsecureLoopback?: boolean | undefined;
}

/** What `fromConnection` takes besides the app connection. */
export type OidcConnectionOptions = Omit<OidcClientOptions, "issuer" | "clientId" | "discoveryUrl" | "redirectUri"> & {
  /** One of the connection's redirect URIs; required when it registers several. */
  redirectUri?: string | undefined;
};

/** The parts of the issuer's discovery document the SDK uses. */
export interface IssuerMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  end_session_endpoint?: string | undefined;
  /** True when the issuer adds `iss` to its authorization answers (RFC 9207). */
  authorization_response_iss_parameter_supported?: boolean | undefined;
}

export interface StartSignInOptions extends RequestControl {
  /** Also asks for `member:invite`, for a person who invites members. */
  manager?: boolean | undefined;
  /** Also asks for {@link MANAGER_AREA_SCOPES}, for a person who manages teams (v0.1.22 and later). */
  managerArea?: boolean | undefined;
  /** Prefills the login form (`login_hint`). */
  loginHint?: string | undefined;
  /** `prompt`, such as "login" to ask for the password again. */
  prompt?: "none" | "login" | "consent" | "select_account" | undefined;
}

/**
 * One sign-in in progress. Keep it until the callback, for this browser tab
 * only (sessionStorage, or the server session of a Node.js application),
 * then delete it: it holds the PKCE verifier, a secret of that sign-in.
 */
export interface SignInTransaction {
  issuer: string;
  clientId: string;
  redirectUri: string;
  state: string;
  nonce: string;
  codeVerifier: string;
  scope: string;
  /** When the sign-in started, in milliseconds since the epoch. */
  createdAt: number;
}

/** The tokens of a sign-in or a refresh. Secrets: never log them. */
export interface TokenSet {
  /** The bearer token for the AgentCapsule API. */
  accessToken: string;
  /** When the access token expires, in seconds since the epoch. */
  expiresAt: number;
  /** The rotated refresh token, when the issuer gave one. */
  refreshToken?: string | undefined;
  /** The ID token, when the issuer gave one (always at sign-in). */
  idToken?: string | undefined;
  /** The ID token's validated claims. */
  claims?: IdTokenClaims | undefined;
  /** The scopes the issuer granted. */
  scope: string[];
}

/** A completed sign-in: always with a validated ID token. */
export interface SignInResult extends TokenSet {
  idToken: string;
  claims: IdTokenClaims;
}

export interface RefreshOptions extends RequestControl {
  /** The subject of the session, checked against a refreshed ID token. */
  subject?: string | undefined;
}

export interface LogoutOptions {
  /** The session's ID token: the issuer then ends that session without asking. */
  idTokenHint?: string | undefined;
  /** Where the issuer sends the person after logout; registered at the issuer. */
  postLogoutRedirectUri?: string | undefined;
  /** Returned unchanged to the post-logout redirect URI. */
  state?: string | undefined;
}

function configuration(message: string): AgentCapsuleError {
  return new AgentCapsuleError("invalid_configuration", message);
}

function checkScopes(scopes: readonly string[]): string[] {
  if (!Array.isArray(scopes) || scopes.some((s) => typeof s !== "string" || !SCOPE.test(s)) || !scopes.includes("openid")) {
    throw configuration("the scopes are OAuth scope tokens and include openid");
  }
  return [...new Set(scopes)];
}

/** The OIDC relying party of the application: sign-in, refresh, logout. */
export class OidcClient {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly discoveryUrl: string;
  /** The scopes of every sign-in; a manager's adds {@link MANAGER_SCOPE}, a manager's area {@link MANAGER_AREA_SCOPES}. */
  readonly scopes: readonly string[];
  readonly #http: IssuerHttp;
  readonly #leeway: number;
  readonly #keys: KeySet;
  #metadata: Promise<IssuerMetadata> | undefined;

  constructor(options: OidcClientOptions) {
    const loopback = options?.allowInsecureLoopback === true;
    const issuer = checkHttpsUrl(options?.issuer, loopback, true);
    if (!issuer) throw configuration("the issuer is an HTTPS URL without credentials, query or fragment");
    this.issuer = issuer;
    if (typeof options.clientId !== "string" || options.clientId === "" || options.clientId.length > 200 || /[\u0000-\u001f\u007f]/.test(options.clientId)) {
      throw configuration("the client ID is 1 to 200 characters");
    }
    this.clientId = options.clientId;
    const redirect = checkHttpsUrl(options.redirectUri, false, true);
    if (!redirect) throw configuration("the redirect URI is a registered HTTPS URL without credentials, query or fragment");
    this.redirectUri = redirect;
    const discovery = checkHttpsUrl(options.discoveryUrl ?? `${issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`, loopback, false);
    if (!discovery || new URL(discovery).origin !== new URL(issuer).origin) throw configuration("the discovery URL is an HTTPS URL on the issuer's origin");
    this.discoveryUrl = discovery;
    this.scopes = Object.freeze(checkScopes(options.scopes ?? PERSON_SCOPES).filter((s) => s !== MANAGER_SCOPE && !MANAGER_AREA_SCOPES.includes(s)));
    const fetchFunction = options.fetch ?? (globalThis as { fetch?: FetchLike }).fetch;
    if (typeof fetchFunction !== "function") throw configuration("no fetch: use Node.js 20 or later, a browser, or pass one");
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw configuration("a timeout is a positive number of milliseconds");
    this.#leeway = options.clockSkewSeconds ?? DEFAULT_LEEWAY_SECONDS;
    if (!Number.isFinite(this.#leeway) || this.#leeway < 0 || this.#leeway > 300) throw configuration("the clock skew is 0 to 300 seconds");
    this.#http = { fetch: (input, init) => fetchFunction(input, init), timeoutMs, allowInsecureLoopback: loopback };
    this.#keys = new KeySet(async (signal) => {
      const { jwks_uri } = await this.discover({ signal });
      const answer = await issuerRequest(this.#http, jwks_uri, { method: "GET" }, { signal }, "discovery_failed");
      if (answer.status !== 200) throw new OidcError("discovery_failed", `the issuer's key set answered HTTP ${answer.status}`, { status: answer.status });
      return answer.body;
    });
  }

  /**
   * The sign-in of an application from its developer handoff. With several
   * registered redirect URIs, `redirectUri` picks one of them.
   */
  static fromConnection(connection: AppConnection, options: OidcConnectionOptions = {}): OidcClient {
    const registered = connection?.redirectUris;
    if (!Array.isArray(registered) || registered.length === 0) throw configuration("the app connection has no redirect URI");
    let redirectUri = options.redirectUri;
    if (redirectUri === undefined) {
      if (registered.length !== 1) throw configuration("the app connection registers several redirect URIs: choose one with redirectUri");
      redirectUri = registered[0]!;
    } else if (!registered.includes(redirectUri)) {
      throw configuration("redirectUri is not one of the app connection's redirect URIs");
    }
    return new OidcClient({
      ...options,
      issuer: connection.issuer,
      clientId: connection.clientId,
      discoveryUrl: connection.discoveryUrl,
      redirectUri,
      scopes: options.scopes ?? connection.scopes,
    });
  }

  /** Reads and checks the issuer's discovery document, once. */
  discover(control: RequestControl = {}): Promise<IssuerMetadata> {
    if (!this.#metadata) {
      const loading = this.#discover(control);
      this.#metadata = loading;
      loading.catch(() => {
        if (this.#metadata === loading) this.#metadata = undefined;
      });
    }
    return this.#metadata;
  }

  async #discover(control: RequestControl): Promise<IssuerMetadata> {
    const answer = await issuerRequest(this.#http, this.discoveryUrl, { method: "GET" }, control, "discovery_failed");
    const doc = answer.body;
    const fail = (why: string) => new OidcError("discovery_failed", `the issuer's discovery document ${why}`, { status: answer.status });
    if (answer.status !== 200 || !isObject(doc)) throw fail(`is not a JSON object (HTTP ${answer.status})`);
    if (doc.issuer !== this.issuer) throw fail("names another issuer");
    const loopback = this.#http.allowInsecureLoopback;
    const endpoint = (name: string, required: boolean): string | undefined => {
      const value = doc[name];
      if (value === undefined && !required) return undefined;
      const url = checkHttpsUrl(value, loopback, false);
      if (!url) throw fail(`has no usable HTTPS ${name}`);
      return url;
    };
    const supports = (name: string, value: string) => {
      const list = doc[name];
      if (list === undefined) return;
      if (!Array.isArray(list) || !list.includes(value)) throw fail(`does not list ${value} in ${name}`);
    };
    supports("response_types_supported", "code");
    supports("code_challenge_methods_supported", "S256");
    supports("id_token_signing_alg_values_supported", "RS256");
    return {
      issuer: this.issuer,
      authorization_endpoint: endpoint("authorization_endpoint", true)!,
      token_endpoint: endpoint("token_endpoint", true)!,
      jwks_uri: endpoint("jwks_uri", true)!,
      end_session_endpoint: endpoint("end_session_endpoint", false),
      authorization_response_iss_parameter_supported: doc.authorization_response_iss_parameter_supported === true,
    };
  }

  /**
   * Starts a sign-in: the URL to send the person to, and the transaction to
   * keep until the callback. Each call draws a fresh state, nonce and PKCE
   * verifier.
   */
  async startSignIn(options: StartSignInOptions = {}): Promise<{ url: string; transaction: SignInTransaction }> {
    const metadata = await this.discover(options);
    const pkce = await createPkcePair();
    const scope = [...this.scopes, ...(options.manager ? [MANAGER_SCOPE] : []), ...(options.managerArea ? MANAGER_AREA_SCOPES : [])].join(" ");
    const transaction: SignInTransaction = {
      issuer: this.issuer,
      clientId: this.clientId,
      redirectUri: this.redirectUri,
      state: createState(),
      nonce: createNonce(),
      codeVerifier: pkce.verifier,
      scope,
      createdAt: Date.now(),
    };
    const url = new URL(metadata.authorization_endpoint);
    const params = url.searchParams;
    params.set("response_type", "code");
    params.set("client_id", this.clientId);
    params.set("redirect_uri", this.redirectUri);
    params.set("scope", scope);
    params.set("state", transaction.state);
    params.set("nonce", transaction.nonce);
    params.set("code_challenge", pkce.challenge);
    params.set("code_challenge_method", "S256");
    if (options.loginHint !== undefined) params.set("login_hint", options.loginHint);
    if (options.prompt !== undefined) params.set("prompt", options.prompt);
    return { url: url.href, transaction };
  }

  /**
   * Finishes a sign-in at the redirect URI: checks the callback (exact
   * redirect URI, issuer, state), exchanges the code with the verifier, and
   * validates the ID token. Call it once per transaction.
   */
  async finishSignIn(callbackUrl: string | URL, transaction: SignInTransaction, control: RequestControl = {}): Promise<SignInResult> {
    if (
      !isObject(transaction) ||
      transaction.issuer !== this.issuer ||
      transaction.clientId !== this.clientId ||
      transaction.redirectUri !== this.redirectUri ||
      typeof transaction.state !== "string" ||
      typeof transaction.nonce !== "string" ||
      typeof transaction.codeVerifier !== "string"
    ) {
      throw new AgentCapsuleError("invalid_argument", "the sign-in transaction belongs to another issuer, client or redirect URI");
    }
    let callback: URL;
    try {
      callback = new URL(String(callbackUrl));
    } catch {
      throw new OidcError("redirect_mismatch", "the callback is not an absolute URL");
    }
    const target = new URL(this.redirectUri);
    if (callback.origin !== target.origin || callback.pathname !== target.pathname || callback.hash !== "" || callback.username || callback.password) {
      throw new OidcError("redirect_mismatch", "the callback is not the sign-in's redirect URI");
    }
    const params = callback.searchParams;
    const metadata = await this.discover(control);
    const iss = params.get("iss");
    if (iss !== null ? iss !== this.issuer : metadata.authorization_response_iss_parameter_supported) {
      throw new OidcError("issuer_mismatch", "the callback comes from another issuer");
    }
    if (params.getAll("state").length !== 1 || params.get("state") !== transaction.state) {
      throw new OidcError("state_mismatch", "the callback's state is not the sign-in's: start the sign-in again");
    }
    const error = params.get("error");
    if (error !== null) throw new OidcError("authorization_denied", "the identity provider refused the sign-in", { oauthError: error });
    const code = params.get("code");
    if (!code || params.getAll("code").length !== 1) throw new OidcError("authorization_denied", "the callback carries no authorization code");
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.redirectUri,
      client_id: this.clientId,
      code_verifier: transaction.codeVerifier,
    });
    const tokens = await this.#token(metadata, form, control, { nonce: transaction.nonce });
    if (tokens.idToken === undefined || tokens.claims === undefined) {
      throw new OidcError("token_request_failed", "the token endpoint gave no ID token: is openid among the scopes?");
    }
    if (tokens.scope.length === 0) tokens.scope = transaction.scope.split(" ");
    return tokens as SignInResult;
  }

  /**
   * Exchanges a refresh token for new tokens. The issuer rotates refresh
   * tokens: use the new one, and never the old one again. A refused refresh
   * token (expired, revoked or already used) throws SignInRequiredError.
   */
  async refresh(refreshToken: string, options: RefreshOptions = {}): Promise<TokenSet> {
    if (typeof refreshToken !== "string" || refreshToken === "") throw new SignInRequiredError("there is no refresh token: sign in again");
    const metadata = await this.discover(options);
    const form = new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: this.clientId });
    return this.#token(metadata, form, options, { subject: options.subject });
  }

  /**
   * The URL that ends the person's session at the issuer (OIDC RP-Initiated
   * Logout). Forget the local tokens too.
   */
  async logoutUrl(options: LogoutOptions = {}, control: RequestControl = {}): Promise<string> {
    const metadata = await this.discover(control);
    if (!metadata.end_session_endpoint) throw new OidcError("logout_unavailable", "the issuer offers no end_session_endpoint");
    const url = new URL(metadata.end_session_endpoint);
    url.searchParams.set("client_id", this.clientId);
    if (options.idTokenHint !== undefined) url.searchParams.set("id_token_hint", options.idTokenHint);
    if (options.postLogoutRedirectUri !== undefined) {
      if (!checkHttpsUrl(options.postLogoutRedirectUri, false, false)) throw new AgentCapsuleError("invalid_argument", "the post-logout redirect URI is an HTTPS URL");
      url.searchParams.set("post_logout_redirect_uri", options.postLogoutRedirectUri);
    }
    if (options.state !== undefined) url.searchParams.set("state", options.state);
    return url.href;
  }

  async #token(metadata: IssuerMetadata, form: URLSearchParams, control: RequestControl, check: { nonce?: string; subject?: string | undefined }): Promise<TokenSet> {
    const answer = await issuerRequest(this.#http, metadata.token_endpoint, { method: "POST", form }, control, "token_request_failed");
    const body = answer.body;
    if (answer.status !== 200) {
      const oauthError = isObject(body) ? body.error : undefined;
      if (oauthError === "invalid_grant") {
        throw new SignInRequiredError("the identity provider refused the grant: sign in again", { oauthError, status: answer.status });
      }
      throw new OidcError("token_request_failed", `the token endpoint answered HTTP ${answer.status}`, { oauthError, status: answer.status });
    }
    const fail = (why: string) => new OidcError("token_request_failed", `the token endpoint's answer ${why}`, { status: answer.status });
    if (!isObject(body)) throw fail("is not a JSON object");
    const { access_token: accessToken, token_type: tokenType, expires_in: expiresIn, refresh_token: refreshToken, id_token: idToken, scope } = body;
    if (typeof accessToken !== "string" || !/^[!-~]+$/.test(accessToken)) throw fail("has no usable access token");
    if (typeof tokenType !== "string" || tokenType.toLowerCase() !== "bearer") throw fail("is not a bearer token");
    if (refreshToken !== undefined && typeof refreshToken !== "string") throw fail("has a malformed refresh token");
    if (idToken !== undefined && typeof idToken !== "string") throw fail("has a malformed ID token");
    const issuedAt = Date.now() / 1000;
    const lifetime = typeof expiresIn === "number" && Number.isFinite(expiresIn) && expiresIn > 0 ? expiresIn : undefined;
    let claims: IdTokenClaims | undefined;
    if (typeof idToken === "string") {
      claims = await verifyIdToken(
        idToken,
        this.#keys,
        { issuer: this.issuer, clientId: this.clientId, nonce: check.nonce, subject: check.subject, accessToken, leewaySeconds: this.#leeway },
        control.signal,
      );
    } else if (check.nonce !== undefined) {
      throw fail("has no ID token");
    }
    // The earlier of expires_in (on this machine's clock) and the token's exp.
    const expiries = [lifetime === undefined ? undefined : issuedAt + lifetime, tokenExpiry(accessToken)].filter((t): t is number => t !== undefined);
    return {
      accessToken,
      expiresAt: Math.floor(expiries.length > 0 ? Math.min(...expiries) : issuedAt + 300),
      refreshToken: typeof refreshToken === "string" && refreshToken !== "" ? refreshToken : undefined,
      idToken: typeof idToken === "string" ? idToken : undefined,
      claims,
      scope: typeof scope === "string" ? scope.split(" ").filter(Boolean) : [],
    };
  }
}
