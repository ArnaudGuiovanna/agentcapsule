// A local node:http server that stands in for an OIDC issuer (Keycloak) in
// tests: discovery, JWKS with a real RSA key, and a token endpoint that
// checks PKCE and rotates refresh tokens.
import { createServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { base64UrlEncode } from "@agentcapsule/sdk";

export const CLIENT_ID = "monapp";
export const AUDIENCE = "agentcapsule-api";
export const REDIRECT_URI = "https://app.acme.test/callback";
export const SUBJECT = "f1e2d3c4-0000-4000-8000-000000000001";

const encoder = new TextEncoder();

export interface Signer {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey;
}

/** A fresh RSA 2048 key pair for RS256, generated with WebCrypto. */
export async function rsaSigner(kid: string): Promise<Signer> {
  const pair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { kid, privateKey: pair.privateKey, publicJwk };
}

function part(value: unknown): string {
  return base64UrlEncode(encoder.encode(JSON.stringify(value)));
}

/** A JWS compact token signed with RS256 by the signer. */
export async function signJwt(signer: Signer, claims: Record<string, unknown>, header: Record<string, unknown> = {}): Promise<string> {
  const input = `${part({ alg: "RS256", typ: "JWT", kid: signer.kid, ...header })}.${part(claims)}`;
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signer.privateKey, encoder.encode(input));
  return `${input}.${base64UrlEncode(new Uint8Array(signature))}`;
}

/** An access-token-shaped JWT: the SDK reads its exp and verifies nothing. */
export function accessJwt(claims: Record<string, unknown>): string {
  return `${part({ alg: "RS256", typ: "at+jwt" })}.${part(claims)}.c2lnbmF0dXJl`; // gitleaks:allow test fixture, not a credential
}

export async function s256(verifier: string): Promise<string> {
  return base64UrlEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(verifier))));
}

export const now = () => Math.floor(Date.now() / 1000);

export interface TokenReply {
  status: number;
  body: unknown;
}

export interface PendingCode {
  nonce: string;
  challenge: string;
}

export interface MockIssuer {
  /** http://127.0.0.1:<port> */
  origin: string;
  /** origin + /realms/agentcapsule */
  issuer: string;
  discoveryUrl: string;
  /** The discovery document, mutable by a test. */
  discovery: Record<string, unknown>;
  /** The JWKS, mutable by a test. */
  jwks: { keys: Array<Record<string, unknown>> };
  /** Every token request's form, in order. */
  tokenRequests: URLSearchParams[];
  hits: { discovery: number; jwks: number };
  /** Registers a code the authorization endpoint would have issued. */
  issueCode(pending: PendingCode): string;
  /** Changes the ID token the token endpoint signs (claims, header, signer). */
  idToken: (claims: Record<string, unknown>) => Promise<string>;
  /** Access-token lifetime, in seconds. */
  accessLifetime: number;
  /** Replaces the token endpoint's answer for the next requests. */
  onToken: ((form: URLSearchParams) => TokenReply | Promise<TokenReply>) | undefined;
  /** The refresh tokens issued, in order; only the last one is valid. */
  refreshTokens: string[];
  close(): Promise<void>;
}

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(body));
}

export async function startIssuer(signer: Signer): Promise<MockIssuer> {
  const codes = new Map<string, PendingCode>();
  let counter = 0;
  const state = {} as MockIssuer;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const path = (req.url ?? "").split("?")[0];
      if (req.method === "GET" && path === "/realms/agentcapsule/.well-known/openid-configuration") {
        state.hits.discovery++;
        reply(res, 200, state.discovery);
        return;
      }
      if (req.method === "GET" && path === "/realms/agentcapsule/protocol/openid-connect/certs") {
        state.hits.jwks++;
        reply(res, 200, state.jwks);
        return;
      }
      if (req.method === "POST" && path === "/realms/agentcapsule/protocol/openid-connect/token") {
        const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
        state.tokenRequests.push(form);
        const answer = state.onToken ? state.onToken(form) : grant(form);
        Promise.resolve(answer).then(
          (r) => reply(res, r.status, r.body),
          (error: unknown) => res.destroy(error instanceof Error ? error : new Error(String(error))),
        );
        return;
      }
      reply(res, 404, { error: "not_found" });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const origin = `http://127.0.0.1:${port}`;
  const issuer = `${origin}/realms/agentcapsule`;

  async function tokens(nonce: string | undefined): Promise<TokenReply> {
    counter++;
    const iat = now();
    const refresh = `rt-${counter}-${Math.random().toString(36).slice(2)}`; // gitleaks:allow test fixture, not a credential
    state.refreshTokens.push(refresh);
    const access = accessJwt({
      iss: issuer,
      aud: AUDIENCE,
      azp: CLIENT_ID,
      sub: SUBJECT,
      typ: "Bearer",
      scope: "openid email org:read agent:read agent:invoke agent:content:read member:accept",
      iat,
      exp: iat + state.accessLifetime,
      jti: `jti-${counter}`,
    });
    const claims: Record<string, unknown> = {
      iss: issuer,
      aud: CLIENT_ID,
      azp: CLIENT_ID,
      sub: SUBJECT,
      typ: "ID",
      iat,
      exp: iat + state.accessLifetime,
      email: "alice@acme.test",
      email_verified: true,
      name: "Alice",
    };
    if (nonce !== undefined) claims.nonce = nonce;
    return {
      status: 200,
      body: {
        access_token: access,
        token_type: "Bearer",
        expires_in: state.accessLifetime,
        refresh_token: refresh,
        id_token: await state.idToken(claims),
        scope: "openid email org:read agent:read agent:invoke agent:content:read member:accept",
        session_state: "s-1",
      },
    };
  }

  async function grant(form: URLSearchParams): Promise<TokenReply> {
    if (form.get("client_id") !== CLIENT_ID) return { status: 401, body: { error: "invalid_client" } };
    if (form.get("grant_type") === "authorization_code") {
      const pending = codes.get(form.get("code") ?? "");
      codes.delete(form.get("code") ?? "");
      const verifier = form.get("code_verifier") ?? "";
      if (!pending || form.get("redirect_uri") !== REDIRECT_URI || !verifier || (await s256(verifier)) !== pending.challenge) {
        return { status: 400, body: { error: "invalid_grant", error_description: "Code not valid" } };
      }
      return tokens(pending.nonce);
    }
    if (form.get("grant_type") === "refresh_token") {
      const presented = form.get("refresh_token");
      if (!presented || presented !== state.refreshTokens[state.refreshTokens.length - 1]) {
        // Rotation: a refresh token already used, or unknown, is refused.
        return { status: 400, body: { error: "invalid_grant", error_description: "Maximum allowed refresh token reuse exceeded" } };
      }
      return tokens(undefined);
    }
    return { status: 400, body: { error: "unsupported_grant_type" } };
  }

  Object.assign(state, {
    origin,
    issuer,
    discoveryUrl: `${issuer}/.well-known/openid-configuration`,
    discovery: {
      issuer,
      authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
      token_endpoint: `${issuer}/protocol/openid-connect/token`,
      jwks_uri: `${issuer}/protocol/openid-connect/certs`,
      end_session_endpoint: `${issuer}/protocol/openid-connect/logout`,
      response_types_supported: ["code", "none", "id_token", "token", "id_token token", "code id_token"],
      code_challenge_methods_supported: ["plain", "S256"],
      id_token_signing_alg_values_supported: ["PS384", "RS256", "ES256"],
      authorization_response_iss_parameter_supported: true,
    },
    jwks: {
      keys: [
        { kid: "enc-1", kty: "RSA", use: "enc", alg: "RSA-OAEP", n: signer.publicJwk.n, e: signer.publicJwk.e },
        { kid: signer.kid, kty: "RSA", use: "sig", alg: "RS256", n: signer.publicJwk.n, e: signer.publicJwk.e },
      ],
    },
    tokenRequests: [],
    hits: { discovery: 0, jwks: 0 },
    issueCode(pending: PendingCode): string {
      const code = `code-${codes.size + 1}-${Math.random().toString(36).slice(2)}`;
      codes.set(code, pending);
      return code;
    },
    idToken: (claims: Record<string, unknown>) => signJwt(signer, claims),
    accessLifetime: 300,
    onToken: undefined,
    refreshTokens: [],
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  } satisfies Partial<MockIssuer>);
  return state;
}
