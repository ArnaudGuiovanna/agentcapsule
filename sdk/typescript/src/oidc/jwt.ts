/**
 * ID token validation (OIDC Core §3.1.3.7): an RS256 signature checked with
 * WebCrypto against the issuer's key set, then the issuer, audience,
 * authorized party, times and nonce. No error carries the token.
 */
import { base64UrlDecode, base64UrlEncode, webCrypto } from "../core/encoding.js";
import { OidcError } from "./errors.js";
import { isObject } from "./http.js";

/** The claims of a validated ID token. */
export interface IdTokenClaims {
  iss: string;
  /** The person's stable identifier at the issuer. */
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  azp?: string;
  nonce?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  preferred_username?: string;
  [claim: string]: unknown;
}

export interface IdTokenCheck {
  issuer: string;
  clientId: string;
  /** The sign-in's nonce; required at sign-in, absent at refresh. */
  nonce?: string | undefined;
  /** At refresh: the subject of the first ID token. */
  subject?: string | undefined;
  /** The access token issued with it, for `at_hash`. */
  accessToken?: string | undefined;
  leewaySeconds: number;
}

/** Loads the issuer's JWKS; called again once for an unknown key. */
export type KeySetLoader = (signal: AbortSignal | undefined) => Promise<unknown>;

const RSA = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;

/** The issuer's signing keys, imported once and read again on an unknown `kid`. */
export class KeySet {
  #keys: Promise<Map<string, CryptoKey>> | undefined;
  #anonymous: CryptoKey[] = [];
  readonly #load: KeySetLoader;

  constructor(load: KeySetLoader) {
    this.#load = load;
  }

  /** The key for a `kid`; reads the key set again once when it is unknown. */
  async key(kid: string | undefined, signal: AbortSignal | undefined): Promise<CryptoKey> {
    let found = await this.#find(kid, signal, false);
    if (!found) found = await this.#find(kid, signal, true);
    if (!found) throw invalid("the ID token is signed with a key the issuer does not publish");
    return found;
  }

  async #find(kid: string | undefined, signal: AbortSignal | undefined, reload: boolean): Promise<CryptoKey | undefined> {
    if (reload || !this.#keys) {
      const loading = this.#import(signal);
      this.#keys = loading;
      loading.catch(() => {
        if (this.#keys === loading) this.#keys = undefined;
      });
    }
    const keys = await this.#keys;
    if (kid !== undefined) return keys.get(kid);
    // A token without kid: only when the issuer publishes a single key.
    return keys.size + this.#anonymous.length === 1 ? (keys.values().next().value ?? this.#anonymous[0]) : undefined;
  }

  async #import(signal: AbortSignal | undefined): Promise<Map<string, CryptoKey>> {
    const document = await this.#load(signal);
    if (!isObject(document) || !Array.isArray(document.keys)) {
      throw new OidcError("discovery_failed", "the issuer's key set is not a JWKS document");
    }
    const subtle = webCrypto().subtle;
    const keys = new Map<string, CryptoKey>();
    const anonymous: CryptoKey[] = [];
    for (const jwk of document.keys) {
      if (!isObject(jwk) || jwk.kty !== "RSA" || typeof jwk.n !== "string" || typeof jwk.e !== "string") continue;
      if (jwk.use !== undefined && jwk.use !== "sig") continue;
      if (jwk.alg !== undefined && jwk.alg !== "RS256") continue;
      if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes("verify")) continue;
      let modulus: Uint8Array;
      try {
        modulus = base64UrlDecode(jwk.n);
      } catch {
        continue;
      }
      // At least 2048 bits, leading zero bytes aside.
      let leading = 0;
      while (leading < modulus.length && modulus[leading] === 0) leading++;
      if (modulus.length - leading < 256) continue;
      let key: CryptoKey;
      try {
        key = await subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, ext: true }, RSA, false, ["verify"]);
      } catch {
        continue;
      }
      if (typeof jwk.kid === "string") {
        if (!keys.has(jwk.kid)) keys.set(jwk.kid, key);
      } else {
        anonymous.push(key);
      }
    }
    this.#anonymous = anonymous;
    return keys;
  }
}

function invalid(message: string): OidcError {
  return new OidcError("invalid_id_token", message);
}

function decodePart(part: string, what: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(base64UrlDecode(part)));
  } catch {
    throw invalid(`the ID token's ${what} is not base64url JSON`);
  }
  if (!isObject(value)) throw invalid(`the ID token's ${what} is not a JSON object`);
  return value;
}

/** Verifies an ID token and returns its claims; throws invalid_id_token. */
export async function verifyIdToken(token: string, keys: KeySet, check: IdTokenCheck, signal?: AbortSignal): Promise<IdTokenClaims> {
  if (typeof token !== "string" || token.length > 16 * 1024) throw invalid("the ID token is missing or too large");
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p === "")) throw invalid("the ID token is not a signed JWT (three non-empty parts)");
  const [encodedHeader, encodedClaims, encodedSignature] = parts as [string, string, string];
  const header = decodePart(encodedHeader, "header");
  if (header.alg !== "RS256") throw invalid("the ID token is not signed with RS256");
  if (header.crit !== undefined) throw invalid("the ID token has critical header parameters the SDK does not know");
  if (typeof header.typ === "string" && /^(application\/)?at\+jwt$/i.test(header.typ)) throw invalid("an access token was given as the ID token");
  if (header.kid !== undefined && typeof header.kid !== "string") throw invalid("the ID token's key identifier is not a string");
  const claims = decodePart(encodedClaims, "claims");
  let signature: Uint8Array;
  try {
    signature = base64UrlDecode(encodedSignature);
  } catch {
    throw invalid("the ID token's signature is not base64url");
  }
  const key = await keys.key(header.kid as string | undefined, signal);
  const signed = new TextEncoder().encode(`${encodedHeader}.${encodedClaims}`);
  const valid = await webCrypto().subtle.verify(RSA, key, signature as Uint8Array<ArrayBuffer>, signed);
  if (!valid) throw invalid("the ID token's signature does not verify");

  if (claims.iss !== check.issuer) throw invalid("the ID token was issued by another issuer");
  const audience = claims.aud;
  const audiences = typeof audience === "string" ? [audience] : Array.isArray(audience) && audience.every((a) => typeof a === "string") ? (audience as string[]) : undefined;
  if (!audiences || !audiences.includes(check.clientId)) throw invalid("the ID token is for another client");
  if (claims.azp !== undefined && claims.azp !== check.clientId) throw invalid("the ID token's authorized party is another client");
  if (audiences.length > 1 && claims.azp === undefined) throw invalid("the ID token has several audiences and no authorized party");
  if (typeof claims.sub !== "string" || claims.sub === "") throw invalid("the ID token has no subject");
  const now = Date.now() / 1000;
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || claims.exp + check.leewaySeconds <= now) throw invalid("the ID token has expired");
  if (typeof claims.iat !== "number" || !Number.isFinite(claims.iat) || claims.iat - check.leewaySeconds > now) throw invalid("the ID token was issued in the future");
  if (claims.nbf !== undefined && (typeof claims.nbf !== "number" || claims.nbf - check.leewaySeconds > now)) throw invalid("the ID token is not valid yet");
  if (check.nonce !== undefined && claims.nonce !== check.nonce) throw invalid("the ID token's nonce is not the sign-in's");
  if (check.subject !== undefined && claims.sub !== check.subject) throw invalid("the refreshed ID token names another person");
  if (claims.at_hash !== undefined && check.accessToken !== undefined) {
    const digest = new Uint8Array(await webCrypto().subtle.digest("SHA-256", new TextEncoder().encode(check.accessToken)));
    if (claims.at_hash !== base64UrlEncode(digest.slice(0, 16))) throw invalid("the ID token's at_hash does not match the access token");
  }
  return claims as IdTokenClaims;
}
