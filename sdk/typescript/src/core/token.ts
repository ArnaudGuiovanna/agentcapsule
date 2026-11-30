import { AgentCapsuleError } from "./errors.js";

/** What the SDK tells a token function. */
export interface TokenRequest {
  /**
   * True when the SDK wants a fresh token: return one, or the same token to
   * decline. The SDK asks at most once per call for each reason.
   */
  refresh: boolean;
  /**
   * Why a fresh token is wanted: the token's `exp` is less than 60 s away
   * (`expiring`), or the API refused it with 401 (`rejected`; the SDK then
   * resends the call once, only with a different token).
   */
  reason?: "expiring" | "rejected" | undefined;
}

/**
 * The bearer token, or a function that returns it. The function is called
 * for each attempt of each request, so that the application can refresh an
 * expiring OIDC access token. The SDK never stores or logs the token.
 */
export type TokenProvider = string | ((request: TokenRequest) => string | Promise<string>);

const TOKEN = /^[!-~]+$/;

/** Calls the provider and checks that its value fits an Authorization header. */
export async function resolveToken(provider: TokenProvider, reason?: "expiring" | "rejected"): Promise<string> {
  const token = typeof provider === "function" ? await provider(reason ? { refresh: true, reason } : { refresh: false }) : provider;
  if (typeof token !== "string" || !TOKEN.test(token)) {
    throw new AgentCapsuleError("invalid_token", "the token provider gave no usable bearer token");
  }
  return token;
}
