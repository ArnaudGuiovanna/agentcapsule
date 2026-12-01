import { base64UrlDecode } from "./encoding.js";

/**
 * The `exp` claim of a JWT, in seconds, read without verifying anything:
 * only to refresh a token before it expires. Undefined for an opaque token
 * (a provisioning token) or a JWT without a numeric `exp`.
 */
export function tokenExpiry(token: string): number | undefined {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[1] === undefined) return undefined;
  try {
    const claims: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(base64UrlDecode(parts[1])));
    const exp = (claims as { exp?: unknown } | null)?.exp;
    return typeof exp === "number" && Number.isFinite(exp) ? exp : undefined;
  } catch {
    return undefined;
  }
}
