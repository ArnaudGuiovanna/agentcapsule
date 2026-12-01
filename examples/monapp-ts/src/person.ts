// A test member signed in through the SDK: OidcClient.startSignIn(), the
// test browser on the realm's password form, Session.finishSignIn(), then the
// person client on the session's token provider.
import { AgentCapsule, Session, type AppConnection, type IdTokenClaims, type OidcClient } from "@agentcapsule/sdk";
import { audiences, check, claimsOf } from "./checks.js";
import { readPrivate } from "./files.js";
import { TestBrowser } from "./keycloak.js";
import type { MemberLogin } from "./scenario.js";

export interface SignedIn {
  login: MemberLogin;
  session: Session;
  client: AgentCapsule;
  /** The validated ID token's claims. */
  claims: IdTokenClaims;
}

/**
 * Signs a test member in, in a new browser: a new session at the issuer.
 * `manager` asks for member:invite too.
 */
export async function signIn(connection: AppConnection, oidc: OidcClient, login: MemberLogin, manager = false): Promise<SignedIn> {
  const { url, transaction } = await oidc.startSignIn({ manager, loginHint: login.username });
  const browser = new TestBrowser(oidc.issuer, oidc.redirectUri);
  const callback = await browser.authorize(url, { username: login.username, password: readPrivate(login.passwordFile) });
  const session = new Session({ oidc });
  const claims = await session.finishSignIn(callback, transaction);
  check(claims.email === login.email && claims.email_verified === true, `${login.username}: the ID token lacks the verified e-mail of the scenario`);
  const client = AgentCapsule.fromConnection(connection, { token: session.tokenProvider });
  return { login, session, client, claims };
}

/**
 * The access token's claims of a session, checked as the API will check
 * them: issuer, audience, client, and these scopes.
 */
export async function accessClaims(connection: AppConnection, person: SignedIn, scopes: readonly string[]): Promise<Record<string, unknown>> {
  const claims = claimsOf(await person.session.accessToken());
  check(claims.iss === connection.issuer, "the access token comes from another issuer");
  check(audiences(claims).includes(connection.audience), "the access token lacks the API audience");
  check((claims.azp ?? claims.client_id) === connection.clientId, "the access token belongs to another client");
  const granted = typeof claims.scope === "string" ? claims.scope.split(" ") : [];
  for (const scope of scopes) check(granted.includes(scope), `the access token lacks ${scope}`);
  return claims;
}

/**
 * Signs the member in again in a new browser, and checks that it is a
 * separate session of the same subject and client (verify.py
 * sign_in_again).
 */
export async function signInAgain(connection: AppConnection, oidc: OidcClient, previous: SignedIn): Promise<SignedIn> {
  const before = await accessClaims(connection, previous, ["agent:read"]);
  const next = await signIn(connection, oidc, previous.login);
  const after = await accessClaims(connection, next, ["agent:read"]);
  check(after.sub === before.sub && next.claims.sub === previous.claims.sub, "the new session belongs to another subject");
  check(!before.sid || (after.sid !== undefined && after.sid !== before.sid), "expected a separate issuer session");
  check((await next.session.accessToken()) !== (await previous.session.accessToken()), "the new session reused the previous token");
  return next;
}
