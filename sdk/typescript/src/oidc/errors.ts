import { AgentCapsuleError } from "../core/errors.js";

/**
 * Codes of the sign-in errors. None of these errors carries a token, a code,
 * a verifier or the issuer's free-text description: only the code and, from
 * the issuer, its OAuth `error` code.
 */
export const SignInErrorCode = {
  /** The discovery document or key set is unreachable, malformed, or names another issuer. */
  DISCOVERY_FAILED: "discovery_failed",
  /** The callback URL is not the registered redirect URI of the sign-in. */
  REDIRECT_MISMATCH: "redirect_mismatch",
  /** The callback's `state` is not the sign-in's: a forged or stale callback. */
  STATE_MISMATCH: "state_mismatch",
  /** The callback's `iss` (RFC 9207) names another issuer, or is missing although advertised. */
  ISSUER_MISMATCH: "issuer_mismatch",
  /** The issuer answered the authorization request with an error (`oauthError`). */
  AUTHORIZATION_DENIED: "authorization_denied",
  /** The token endpoint refused the request or answered something unusable. */
  TOKEN_REQUEST_FAILED: "token_request_failed",
  /** The ID token failed a check: signature, issuer, audience, time or nonce. */
  INVALID_ID_TOKEN: "invalid_id_token",
  /** The person must sign in again: no session, or the issuer refused the code or refresh token. */
  SIGN_IN_REQUIRED: "sign_in_required",
  /** The issuer offers no RP-initiated logout (no `end_session_endpoint`). */
  LOGOUT_UNAVAILABLE: "logout_unavailable",
} as const;

export type SignInErrorCode = (typeof SignInErrorCode)[keyof typeof SignInErrorCode];

const OAUTH_ERROR = /^[\x20-\x21\x23-\x5b\x5d-\x7e]{1,64}$/;

/** A sign-in step failed. */
export class OidcError extends AgentCapsuleError {
  declare readonly code: SignInErrorCode;
  /** The issuer's OAuth `error` code (`access_denied`, `invalid_grant`...), when it gave one. */
  readonly oauthError: string | undefined;
  /** The HTTP status of the issuer's answer, when there was one. */
  readonly status: number | undefined;

  constructor(code: SignInErrorCode, message: string, options?: { cause?: unknown; oauthError?: unknown; status?: number | undefined }) {
    const oauthError = typeof options?.oauthError === "string" && OAUTH_ERROR.test(options.oauthError) ? options.oauthError : undefined;
    super(code, oauthError ? `${message} (${oauthError})` : message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = "OidcError";
    this.oauthError = oauthError;
    this.status = options?.status;
  }
}

/**
 * The person must sign in again: nobody signed in, or the issuer refused the
 * refresh token (expired, revoked, or already used once: the issuer rotates
 * refresh tokens) or the authorization code.
 */
export class SignInRequiredError extends OidcError {
  declare readonly code: "sign_in_required";

  constructor(message = "The person must sign in again.", options?: { cause?: unknown; oauthError?: unknown; status?: number | undefined }) {
    super("sign_in_required", message, options);
    this.name = "SignInRequiredError";
  }
}
