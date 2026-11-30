/**
 * Helpers for the OIDC authorization code flow with PKCE (RFC 7636), on
 * WebCrypto. In a browser, WebCrypto's digest needs a secure context: a page
 * served over HTTPS, or from localhost.
 */
import { base64UrlEncode, randomBytes, webCrypto } from "./encoding.js";
import { AgentCapsuleError } from "./errors.js";

export interface PkcePair {
  /** Kept by the application until the token exchange; never sent before. */
  verifier: string;
  /** Sent in the authorization request as code_challenge. */
  challenge: string;
  /** Sent as code_challenge_method. */
  method: "S256";
}

const VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;

/**
 * A random code verifier: base64url of `byteLength` random bytes (32 to 96,
 * giving 43 to 128 characters). The default, 32 bytes, follows RFC 7636 §4.1.
 */
export function createCodeVerifier(byteLength = 32): string {
  if (!Number.isInteger(byteLength) || byteLength < 32 || byteLength > 96) {
    throw new AgentCapsuleError("invalid_argument", "a code verifier takes 32 to 96 random bytes");
  }
  return base64UrlEncode(randomBytes(byteLength));
}

/** The S256 code challenge of a verifier: base64url(SHA-256(verifier)). */
export async function createCodeChallenge(verifier: string): Promise<string> {
  if (!VERIFIER.test(verifier)) {
    throw new AgentCapsuleError("invalid_argument", "a code verifier is 43 to 128 unreserved characters (RFC 7636 §4.1)");
  }
  const crypto = webCrypto();
  if (!crypto.subtle) {
    throw new AgentCapsuleError("crypto_unavailable", "WebCrypto digests need a secure context (HTTPS or localhost)");
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64UrlEncode(new Uint8Array(digest));
}

/** A fresh verifier and its S256 challenge, for one login. */
export async function createPkcePair(): Promise<PkcePair> {
  const verifier = createCodeVerifier();
  return { verifier, challenge: await createCodeChallenge(verifier), method: "S256" };
}

/** A fresh random `state` for one authorization request (256 bits). */
export function createState(): string {
  return base64UrlEncode(randomBytes(32));
}

/** A fresh random `nonce` for one authorization request (256 bits). */
export function createNonce(): string {
  return base64UrlEncode(randomBytes(32));
}
