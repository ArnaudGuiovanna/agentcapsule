import { AgentCapsuleError, ApiError } from "../core/errors.js";
import type { Activation } from "./types.js";

/** Codes of the errors the person client raises itself. */
export const PersonErrorCode = {
  /** follow(): the person lost the right to read the invocation's stream. */
  ACCESS_REVOKED: "access_revoked",
  /** waitForActivation(): the activation failed (an agent is unavailable). */
  ACTIVATION_FAILED: "activation_failed",
  /** waitForActivation(): the activation is disabled (the member left). */
  ACTIVATION_DISABLED: "activation_disabled",
  /** An invocation stream's collect() ended without an end event (closed). */
  STREAM_CLOSED: "stream_closed",
} as const;

export type PersonErrorCode = (typeof PersonErrorCode)[keyof typeof PersonErrorCode];

/**
 * 403 `activation_required`: the person signed in with a valid token but was
 * never activated through this application. Show the invitation step: the
 * person accepts an invitation (`acceptInvitation`) first. Releases before
 * the one that answers this code answer 401 `authentication_required`
 * instead, like an invalid token. It is an ApiError: `isApiError(e,
 * "activation_required")` also matches it.
 */
export class ActivationRequiredError extends ApiError {
  constructor(source: ApiError) {
    super({
      status: source.status,
      code: source.code,
      title: source.title,
      requestId: source.requestId,
      retryAfterSeconds: source.retryAfterSeconds,
      idempotencyKey: source.idempotencyKey,
      problem: source.problem,
    });
    this.name = "ActivationRequiredError";
    const request = source.requestId ? ` (request ${source.requestId})` : "";
    this.message = `The signed-in person has no activation through this application: accept an invitation first (403 activation_required)${request}`;
  }
}

/** Turns the API's 403 activation_required into ActivationRequiredError. */
export function personError(error: unknown): unknown {
  if (error instanceof ApiError && !(error instanceof ActivationRequiredError) && error.status === 403 && error.code === "activation_required") {
    return new ActivationRequiredError(error);
  }
  return error;
}

/** Why the API revoked an invocation stream, when it says (`revoked` data). */
export type RevokedReason = "credential_expired" | "access_changed";

/**
 * follow(): the person may no longer read the invocation's stream. The API
 * revoked it twice in a row, said the access changed, or refused to reopen
 * it (401, 403 or 404). The person may have lost the assignment, the
 * `read_content` permission, or the membership. Check with getInvocation()
 * or sign in again; `lastEventId` resumes the stream if access comes back.
 */
export class AccessRevokedError extends AgentCapsuleError {
  declare readonly code: "access_revoked";
  readonly invocationId: string;
  /** The reason the API gave in its last `revoked` event, if any. */
  readonly reason: RevokedReason | undefined;
  /** The last event ID received: pass it to follow() to resume. */
  readonly lastEventId: string;

  constructor(invocationId: string, reason: RevokedReason | undefined, lastEventId: string, options?: { cause?: unknown }) {
    super("access_revoked", `Access to the invocation's event stream was revoked${reason ? ` (${reason})` : ""}: the person may no longer read it`, options);
    this.name = "AccessRevokedError";
    this.invocationId = invocationId;
    this.reason = reason;
    this.lastEventId = lastEventId;
  }
}

/**
 * waitForActivation(): the activation ended in `failed` (an agent of the
 * policy is unavailable; `activation.reason` says which) or `disabled`.
 */
export class ActivationFailedError extends AgentCapsuleError {
  declare readonly code: "activation_failed" | "activation_disabled";
  readonly activation: Activation;

  constructor(activation: Activation) {
    const disabled = activation.state === "disabled";
    super(disabled ? "activation_disabled" : "activation_failed", disabled ? "The activation is disabled: the member left the application" : "The activation failed: an agent of the policy is unavailable");
    this.name = "ActivationFailedError";
    this.activation = activation;
  }
}
