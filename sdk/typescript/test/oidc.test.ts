import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  AgentCapsule,
  AgentCapsuleError,
  MANAGER_AREA_SCOPES,
  MANAGER_SCOPE,
  OidcClient,
  OidcError,
  PERSON_SCOPES,
  Session,
  SignInRequiredError,
  createCodeChallenge,
  webStorageStore,
  type OidcClientOptions,
  type SignInTransaction,
} from "@agentcapsule/sdk";
import { json, problem, startServer } from "./helpers.js";
import { CLIENT_ID, REDIRECT_URI, SUBJECT, now, rsaSigner, signJwt, startIssuer, type MockIssuer, type Signer } from "./issuer.js";

let signer: Signer;
let other: Signer;
let issuer: MockIssuer;

beforeEach(async () => {
  signer ??= await rsaSigner("key-1");
  other ??= await rsaSigner("key-1");
  issuer = await startIssuer(signer);
});

afterEach(async () => {
  await issuer.close();
});

function client(extra: Partial<OidcClientOptions> = {}): OidcClient {
  return new OidcClient({ issuer: issuer.issuer, clientId: CLIENT_ID, redirectUri: REDIRECT_URI, allowInsecureLoopback: true, ...extra });
}

/** Runs the authorization request as the issuer would, and returns the callback URL. */
async function authorize(oidc: OidcClient, options: { manager?: boolean; managerArea?: boolean } = {}) {
  const { url, transaction } = await oidc.startSignIn(options);
  const auth = new URL(url);
  const code = issuer.issueCode({ nonce: auth.searchParams.get("nonce")!, challenge: auth.searchParams.get("code_challenge")! });
  const callback = `${REDIRECT_URI}?state=${encodeURIComponent(transaction.state)}&session_state=s-1&iss=${encodeURIComponent(issuer.issuer)}&code=${code}`;
  return { auth, transaction, code, callback };
}

function oidcError(code: string, secrets: string[] = []) {
  return (e: unknown) => {
    assert.ok(e instanceof OidcError, `expected OidcError, got ${String(e)}`);
    assert.equal(e.code, code);
    for (const secret of secrets) assert.ok(!e.message.includes(secret) && !String(e.stack).includes(secret), "no secret in the error");
    return true;
  };
}

describe("issuer discovery", () => {
  it("reads the discovery document once and keeps it", async () => {
    const oidc = client();
    const first = await oidc.discover();
    const second = await oidc.discover();
    assert.equal(first.token_endpoint, `${issuer.issuer}/protocol/openid-connect/token`);
    assert.equal(second, first);
    assert.equal(issuer.hits.discovery, 1);
  });

  it("refuses a document that names another issuer", async () => {
    issuer.discovery.issuer = "https://idp.evil.test/realms/agentcapsule";
    await assert.rejects(client().discover(), oidcError("discovery_failed"));
  });

  it("refuses plain-HTTP endpoints off loopback, and an issuer without S256 or RS256", async () => {
    issuer.discovery.token_endpoint = "http://idp.acme.test/token";
    await assert.rejects(client().discover(), oidcError("discovery_failed"));
    issuer.discovery.token_endpoint = `${issuer.issuer}/protocol/openid-connect/token`;
    issuer.discovery.code_challenge_methods_supported = ["plain"];
    await assert.rejects(client().discover(), oidcError("discovery_failed"));
    issuer.discovery.code_challenge_methods_supported = ["S256"];
    issuer.discovery.id_token_signing_alg_values_supported = ["ES256"];
    await assert.rejects(client().discover(), oidcError("discovery_failed"));
  });

  it("checks the issuer and redirect URI when built", () => {
    const configuration = (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_configuration";
    const base = { issuer: "https://idp.acme.test/realms/agentcapsule", clientId: CLIENT_ID, redirectUri: REDIRECT_URI };
    new OidcClient(base);
    assert.throws(() => new OidcClient({ ...base, issuer: "http://idp.acme.test/realms/agentcapsule" }), configuration);
    assert.throws(() => new OidcClient({ ...base, issuer: "https://idp.acme.test/realms/x?y=1" }), configuration);
    assert.throws(() => new OidcClient({ ...base, redirectUri: "https://app.acme.test/callback?x=1" }), configuration);
    assert.throws(() => new OidcClient({ ...base, redirectUri: "https://app.acme.test/callback#x" }), configuration);
    assert.throws(() => new OidcClient({ ...base, redirectUri: "http://app.acme.test/callback" }), configuration);
    assert.throws(() => new OidcClient({ ...base, clientId: "" }), configuration);
    assert.throws(() => new OidcClient({ ...base, scopes: ["openid", "bad scope"] }), configuration);
    assert.throws(() => new OidcClient({ ...base, scopes: ["email"] }), configuration, "openid is required");
  });
});

describe("sign-in", () => {
  it("builds the authorization request with PKCE S256, a fresh state and nonce", async () => {
    const oidc = client();
    const { url, transaction } = await oidc.startSignIn();
    const auth = new URL(url);
    assert.equal(auth.origin + auth.pathname, `${issuer.issuer}/protocol/openid-connect/auth`);
    const params = Object.fromEntries(auth.searchParams);
    assert.deepEqual(Object.keys(params).sort(), ["client_id", "code_challenge", "code_challenge_method", "nonce", "redirect_uri", "response_type", "scope", "state"]);
    assert.equal(params.response_type, "code");
    assert.equal(params.client_id, CLIENT_ID);
    assert.equal(params.redirect_uri, REDIRECT_URI);
    assert.equal(params.scope, "openid email org:read agent:read agent:invoke agent:content:read member:accept owned-agent:configure");
    assert.equal(params.scope, PERSON_SCOPES.join(" "));
    assert.equal(params.state, transaction.state);
    assert.equal(params.nonce, transaction.nonce);
    assert.equal(params.code_challenge_method, "S256");
    assert.equal(params.code_challenge, await createCodeChallenge(transaction.codeVerifier));
    assert.ok(!url.includes(transaction.codeVerifier), "the verifier stays with the application");
    assert.equal(transaction.redirectUri, REDIRECT_URI);
    assert.equal(transaction.issuer, issuer.issuer);

    const again = (await oidc.startSignIn()).transaction;
    assert.notEqual(again.state, transaction.state);
    assert.notEqual(again.nonce, transaction.nonce);
    assert.notEqual(again.codeVerifier, transaction.codeVerifier);
    assert.equal(JSON.parse(JSON.stringify(again)).state, again.state, "a transaction survives JSON");
  });

  it("asks for member:invite only for a manager", async () => {
    const { auth } = await authorize(client(), { manager: true });
    assert.equal(auth.searchParams.get("scope"), `${PERSON_SCOPES.join(" ")} ${MANAGER_SCOPE}`);
    assert.equal(MANAGER_SCOPE, "member:invite");
  });

  it("asks for the manager area's scopes only for a manager's area", async () => {
    const area = (await authorize(client(), { managerArea: true })).auth;
    assert.equal(area.searchParams.get("scope"), `${PERSON_SCOPES.join(" ")} ${MANAGER_AREA_SCOPES.join(" ")}`);
    const both = (await authorize(client(), { manager: true, managerArea: true })).auth;
    assert.equal(both.searchParams.get("scope"), `${PERSON_SCOPES.join(" ")} ${MANAGER_SCOPE} ${MANAGER_AREA_SCOPES.join(" ")}`);
    // Listed in the configured scopes (an app connection lists them all),
    // they still wait for a manager's sign-in.
    const listed = client({ scopes: [...PERSON_SCOPES, MANAGER_SCOPE, ...MANAGER_AREA_SCOPES] });
    assert.deepEqual(listed.scopes, PERSON_SCOPES);
    assert.equal((await authorize(listed)).auth.searchParams.get("scope"), PERSON_SCOPES.join(" "));
  });

  it("exchanges the code with its verifier and validates the ID token", async () => {
    const oidc = client();
    const { callback, transaction, code } = await authorize(oidc);
    const result = await oidc.finishSignIn(callback, transaction);
    assert.equal(issuer.tokenRequests.length, 1);
    assert.deepEqual(Object.fromEntries(issuer.tokenRequests[0]!), {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: transaction.codeVerifier,
    });
    assert.equal(result.claims.sub, SUBJECT);
    assert.equal(result.claims.email, "alice@acme.test");
    assert.equal(result.refreshToken, issuer.refreshTokens[0]);
    assert.ok(result.scope.includes("agent:invoke"));
    assert.ok(Math.abs(result.expiresAt - (now() + 300)) <= 2);
    assert.match(result.accessToken, /^[\w-]+\.[\w-]+\.[\w-]+$/);
    assert.match(result.idToken, /^[\w-]+\.[\w-]+\.[\w-]+$/);
  });

  it("refuses a callback to another redirect URI, before any token request", async () => {
    const oidc = client();
    const { callback, transaction, code } = await authorize(oidc);
    const query = new URL(callback).search;
    for (const wrong of ["https://app.acme.test/other", "https://evil.acme.test/callback", "http://app.acme.test/callback", "https://app.acme.test/callback/", "https://app.acme.test:8443/callback"]) {
      await assert.rejects(oidc.finishSignIn(wrong + query, transaction), oidcError("redirect_mismatch", [code]), wrong);
    }
    await assert.rejects(oidc.finishSignIn(`${callback}#code=x`, transaction), oidcError("redirect_mismatch"));
    assert.equal(issuer.tokenRequests.length, 0);
  });

  it("refuses a callback whose state differs or is missing", async () => {
    const oidc = client();
    const { callback, transaction, code } = await authorize(oidc);
    const forged = new URL(callback);
    forged.searchParams.set("state", "forged");
    await assert.rejects(oidc.finishSignIn(forged.href, transaction), oidcError("state_mismatch", [code, transaction.state]));
    forged.searchParams.delete("state");
    await assert.rejects(oidc.finishSignIn(forged.href, transaction), oidcError("state_mismatch"));
    assert.equal(issuer.tokenRequests.length, 0);
  });

  it("refuses a callback from another issuer (RFC 9207)", async () => {
    const oidc = client();
    const { callback, transaction } = await authorize(oidc);
    const mixed = new URL(callback);
    mixed.searchParams.set("iss", "https://idp.evil.test/realms/agentcapsule");
    await assert.rejects(oidc.finishSignIn(mixed.href, transaction), oidcError("issuer_mismatch"));
    mixed.searchParams.delete("iss");
    await assert.rejects(oidc.finishSignIn(mixed.href, transaction), oidcError("issuer_mismatch"), "the issuer advertises iss: it must be there");
    assert.equal(issuer.tokenRequests.length, 0);

    issuer.discovery.authorization_response_iss_parameter_supported = false;
    const plain = client();
    const second = await authorize(plain);
    const withoutIss = new URL(second.callback);
    withoutIss.searchParams.delete("iss");
    await plain.finishSignIn(withoutIss.href, second.transaction);
  });

  it("reports the issuer's refusal, after checking the state", async () => {
    const oidc = client();
    const { transaction } = await authorize(oidc);
    const denied = `${REDIRECT_URI}?error=access_denied&error_description=private%20detail&state=${encodeURIComponent(transaction.state)}&iss=${encodeURIComponent(issuer.issuer)}`;
    await assert.rejects(oidc.finishSignIn(denied, transaction), (e: unknown) => {
      assert.ok(oidcError("authorization_denied")(e));
      assert.equal((e as OidcError).oauthError, "access_denied");
      assert.ok(!(e as Error).message.includes("private detail"));
      return true;
    });
    const forged = denied.replace(/state=[^&]+/, "state=forged");
    await assert.rejects(oidc.finishSignIn(forged, transaction), oidcError("state_mismatch"));
  });

  it("refuses a transaction made for another issuer or client", async () => {
    const oidc = client();
    const { callback, transaction } = await authorize(oidc);
    const foreign: SignInTransaction = { ...transaction, clientId: "other" };
    await assert.rejects(oidc.finishSignIn(callback, foreign), (e: unknown) => e instanceof AgentCapsuleError && e.code === "invalid_argument");
  });

  it("asks to sign in again when the issuer refuses the code", async () => {
    const oidc = client();
    const { callback, transaction, code } = await authorize(oidc);
    await oidc.finishSignIn(callback, transaction);
    await assert.rejects(oidc.finishSignIn(callback, transaction), (e: unknown) => {
      assert.ok(e instanceof SignInRequiredError);
      assert.equal(e.code, "sign_in_required");
      assert.equal(e.oauthError, "invalid_grant");
      assert.ok(!e.message.includes(code) && !e.message.includes("Code not valid"));
      return true;
    });
  });
});

describe("ID token validation", () => {
  async function refuses(change: (claims: Record<string, unknown>) => Promise<string>, label: string) {
    issuer.idToken = change;
    const oidc = client();
    const { callback, transaction } = await authorize(oidc);
    let token = "";
    const original = issuer.idToken;
    issuer.idToken = async (claims) => (token = await original(claims));
    await assert.rejects(oidc.finishSignIn(callback, transaction), (e: unknown) => {
      assert.ok(oidcError("invalid_id_token")(e), label);
      assert.ok(token && !(e as Error).message.includes(token), "no token in the error");
      return true;
    }, label);
  }

  it("refuses a signature by another key", () => refuses((c) => signJwt(other, c), "other key, same kid"));

  it("refuses an unknown key after reading the key set again, and accepts a rotated one", async () => {
    const rotated = await rsaSigner("key-2");
    await refuses((c) => signJwt(rotated, c), "unknown kid");
    assert.equal(issuer.hits.jwks, 2, "the key set is read again once for an unknown kid");
    issuer.jwks.keys.push({ kid: "key-2", kty: "RSA", use: "sig", alg: "RS256", n: rotated.publicJwk.n, e: rotated.publicJwk.e });
    issuer.idToken = (c) => signJwt(rotated, c);
    const oidc = client();
    const { callback, transaction } = await authorize(oidc);
    assert.equal((await oidc.finishSignIn(callback, transaction)).claims.sub, SUBJECT);
  });

  it("refuses the wrong issuer, audience or authorized party", async () => {
    await refuses((c) => signJwt(signer, { ...c, iss: "https://idp.evil.test/realms/agentcapsule" }), "iss");
    await refuses((c) => signJwt(signer, { ...c, aud: "someone-else" }), "aud");
    await refuses((c) => signJwt(signer, { ...c, azp: "other-client" }), "azp");
    await refuses((c) => {
      const { azp: _azp, ...rest } = c;
      return signJwt(signer, { ...rest, aud: [CLIENT_ID, "another"] });
    }, "several audiences without azp");
  });

  it("refuses an expired token, one issued in the future, and a missing or different nonce", async () => {
    await refuses((c) => signJwt(signer, { ...c, exp: now() - 120 }), "exp");
    await refuses((c) => signJwt(signer, { ...c, iat: now() + 600 }), "iat");
    await refuses((c) => signJwt(signer, { ...c, nonce: "other" }), "nonce");
    await refuses((c) => {
      const { nonce: _nonce, ...rest } = c;
      return signJwt(signer, rest);
    }, "no nonce");
    await refuses((c) => signJwt(signer, { ...c, at_hash: "AAAAAAAAAAAAAAAAAAAAAA" }), "at_hash");
  });

  it("refuses alg none, HS256 and a malformed token", async () => {
    const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
    await refuses(async (c) => `${part({ alg: "none", typ: "JWT" })}.${part(c)}.`, "none");
    await refuses(async (c) => `${part({ alg: "HS256", typ: "JWT", kid: "key-1" })}.${part(c)}.c2ln`, "HS256");
    await refuses(async () => "not-a-jwt", "malformed");
  });

  it("accepts a token within the clock leeway", async () => {
    issuer.idToken = (c) => signJwt(signer, { ...c, exp: now() - 10, iat: now() + 10 });
    const oidc = client();
    const { callback, transaction } = await authorize(oidc);
    assert.equal((await oidc.finishSignIn(callback, transaction)).claims.sub, SUBJECT);
  });
});

/** A minimal Web Storage stand-in. */
function memoryStorage() {
  const map = new Map<string, string>();
  return {
    map,
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => void map.set(key, value),
    removeItem: (key: string) => void map.delete(key),
  };
}

describe("session and refresh", () => {
  async function signedIn(extra: Partial<ConstructorParameters<typeof Session>[0]> = {}) {
    const oidc = client();
    const session = new Session({ oidc, ...extra });
    const { callback, transaction } = await authorize(oidc);
    const claims = await session.finishSignIn(callback, transaction);
    assert.equal(claims.sub, SUBJECT);
    return { oidc, session };
  }

  it("rotates the refresh token at each refresh, and the old one fails", async () => {
    const { oidc, session } = await signedIn();
    assert.equal(session.signedIn, true);
    const first = await session.accessToken();
    const second = await session.accessToken({ forceRefresh: true });
    assert.notEqual(second, first);
    assert.deepEqual(Object.fromEntries(issuer.tokenRequests[1]!), { grant_type: "refresh_token", refresh_token: issuer.refreshTokens[0], client_id: CLIENT_ID });
    await session.accessToken({ forceRefresh: true });
    assert.equal(issuer.tokenRequests[2]!.get("refresh_token"), issuer.refreshTokens[1], "the rotated token is used");
    const reused = issuer.refreshTokens[0]!;
    await assert.rejects(oidc.refresh(reused), (e: unknown) => {
      assert.ok(e instanceof SignInRequiredError);
      assert.ok(!e.message.includes(reused));
      return true;
    });
  });

  it("refreshes once for concurrent callers", async () => {
    const { session } = await signedIn();
    const tokens = await Promise.all([session.accessToken({ forceRefresh: true }), session.accessToken({ forceRefresh: true }), session.accessToken({ forceRefresh: true })]);
    assert.equal(issuer.tokenRequests.length, 2);
    assert.equal(new Set(tokens).size, 1);
  });

  it("refreshes a token that expires within a minute before handing it out", async () => {
    issuer.accessLifetime = 40;
    const { session } = await signedIn();
    issuer.accessLifetime = 300;
    await session.accessToken();
    assert.equal(issuer.tokenRequests.length, 2);
    await session.accessToken();
    assert.equal(issuer.tokenRequests.length, 2, "a token with time left is reused");
  });

  it("keeps a valid token when the issuer cannot refresh it, but not on request", async () => {
    issuer.accessLifetime = 40;
    const { session } = await signedIn();
    const current = await (async () => {
      issuer.onToken = () => ({ status: 503, body: { error: "temporarily_unavailable" } });
      return session.accessToken();
    })();
    assert.ok(current);
    await assert.rejects(session.accessToken({ forceRefresh: true }), oidcError("token_request_failed"));
    assert.equal(session.signedIn, true);
  });

  it("signs out locally when the refresh token is refused", async () => {
    const storage = memoryStorage();
    const { session } = await signedIn({ store: webStorageStore(storage) });
    assert.equal(storage.map.size, 1);
    issuer.onToken = () => ({ status: 400, body: { error: "invalid_grant", error_description: "Session not active" } });
    await assert.rejects(session.accessToken({ forceRefresh: true }), SignInRequiredError);
    assert.equal(session.signedIn, false);
    assert.equal(storage.map.size, 0);
    const before = issuer.tokenRequests.length;
    await assert.rejects(session.accessToken(), SignInRequiredError);
    assert.equal(issuer.tokenRequests.length, before);
  });

  it("restores a session from its store, and ignores a foreign or corrupt one", async () => {
    const storage = memoryStorage();
    const { session } = await signedIn({ store: webStorageStore(storage, "app.session") });
    const token = await session.accessToken();
    assert.deepEqual([...storage.map.keys()], ["app.session"]);

    const restored = new Session({ oidc: client(), store: webStorageStore(storage, "app.session") });
    assert.equal(restored.signedIn, false);
    assert.equal(await restored.restore(), true);
    assert.equal(restored.claims?.email, "alice@acme.test");
    assert.equal(await restored.accessToken(), token);

    const foreign = new Session({ oidc: client({ clientId: "other-app" }), store: webStorageStore(storage, "app.session") });
    assert.equal(await foreign.restore(), false);
    storage.map.set("app.session", "{not json");
    const corrupt = new Session({ oidc: client(), store: webStorageStore(storage, "app.session") });
    assert.equal(await corrupt.restore(), false);
    await assert.rejects(corrupt.accessToken(), SignInRequiredError);
  });

  it("serves as the API client's token provider and refreshes once on 401", async () => {
    const { session } = await signedIn();
    const stale = await session.accessToken();
    const api = await startServer((req, res) => {
      if (req.headers.authorization === `Bearer ${stale}`) return problem(res, 401, "authentication_required");
      json(res, 200, { organization: { id: "org_1" }, principal_id: "prn_1", display_name: "Alice", role: "agent_user" });
    });
    try {
      const capsule = new AgentCapsule({ baseUrl: api.url, token: session.tokenProvider, allowInsecureLoopback: true });
      const current = await capsule.currentOrganization();
      assert.equal(current.principal_id, "prn_1");
      assert.equal(api.requests.length, 2);
      assert.notEqual(api.requests[1]!.headers.authorization, `Bearer ${stale}`);
      assert.equal(issuer.tokenRequests.length, 2);
    } finally {
      await api.close();
    }
  });

  it("asks to sign in before handing out any token", async () => {
    const session = new Session({ oidc: client() });
    assert.equal(session.signedIn, false);
    await assert.rejects(session.accessToken(), SignInRequiredError);
    assert.equal(issuer.tokenRequests.length, 0);
  });
});

describe("sign-out", () => {
  it("builds the RP-initiated logout URL", async () => {
    const url = new URL(await client().logoutUrl({ idTokenHint: "id.token.hint", postLogoutRedirectUri: "https://app.acme.test/", state: "s1" }));
    assert.equal(url.origin + url.pathname, `${issuer.issuer}/protocol/openid-connect/logout`);
    assert.deepEqual(Object.fromEntries(url.searchParams), {
      client_id: CLIENT_ID,
      id_token_hint: "id.token.hint",
      post_logout_redirect_uri: "https://app.acme.test/",
      state: "s1",
    });
  });

  it("forgets the session and hands the logout URL with its ID token", async () => {
    const storage = memoryStorage();
    const oidc = client();
    const session = new Session({ oidc, store: webStorageStore(storage) });
    const { callback, transaction } = await authorize(oidc);
    const { idToken } = await oidc.finishSignIn(callback, transaction).then(async (result) => {
      await session.start(result);
      return result;
    });
    const url = new URL((await session.signOut({ postLogoutRedirectUri: "https://app.acme.test/" }))!);
    assert.equal(url.searchParams.get("id_token_hint"), idToken);
    assert.equal(session.signedIn, false);
    assert.equal(storage.map.size, 0);
  });

  it("reports an issuer without a logout endpoint", async () => {
    delete issuer.discovery.end_session_endpoint;
    await assert.rejects(client().logoutUrl({}), oidcError("logout_unavailable"));
  });
});
