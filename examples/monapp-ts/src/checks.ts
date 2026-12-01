// Assertions of the acceptance client. Messages name what failed, never a
// token, a proof or content.
import { isDeepStrictEqual } from "node:util";
import { ApiError } from "@agentcapsule/sdk";

export function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

export function same(a: unknown, b: unknown): boolean {
  return isDeepStrictEqual(a, b);
}

/**
 * Awaits a call the API must refuse with this status and, when given, this
 * problem code. Returns the SDK's error, whose class the caller may check.
 */
export async function refused(call: Promise<unknown>, status: number, code: string | undefined, what: string): Promise<ApiError> {
  let outcome: unknown;
  try {
    await call;
  } catch (error) {
    outcome = error;
  }
  if (outcome === undefined) throw new Error(`${what}: succeeded, expected ${status}${code ? ` ${code}` : ""}`);
  if (!(outcome instanceof ApiError)) throw new Error(`${what}: ${(outcome as Error)?.message ?? String(outcome)}, expected HTTP ${status}`);
  if (outcome.status !== status || (code !== undefined && outcome.code !== code)) {
    throw new Error(`${what}: HTTP ${outcome.status} ${outcome.code}, expected ${status}${code ? ` ${code}` : ""}`);
  }
  return outcome;
}

/** A JWT's claims, decoded without verification: fixture preconditions only. The API verifies every token. */
export function claimsOf(token: string): Record<string, unknown> {
  const part = token.split(".")[1];
  if (!part) throw new Error("the access token is not a JWT");
  return JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as Record<string, unknown>;
}

/** The claims of a token that has not expired, so that expiry cannot explain a denial. */
export function liveClaims(token: string): Record<string, unknown> {
  const claims = claimsOf(token);
  check(typeof claims.exp === "number" && claims.exp > Date.now() / 1000 + 5, "renew the expired member session");
  return claims;
}

export function audiences(claims: Record<string, unknown>): string[] {
  const aud = claims.aud;
  return Array.isArray(aud) ? aud.map(String) : typeof aud === "string" ? [aud] : [];
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}
