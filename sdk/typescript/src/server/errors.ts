import { ApiError } from "../core/errors.js";
import type { Activation, MembershipEvent } from "./types.js";

function details(source: ApiError) {
  return {
    status: source.status,
    code: source.code,
    title: source.title,
    requestId: source.requestId,
    retryAfterSeconds: source.retryAfterSeconds,
    idempotencyKey: source.idempotencyKey,
    problem: source.problem,
  };
}

function request(source: ApiError): string {
  return source.requestId ? ` (request ${source.requestId})` : "";
}

/**
 * 401 to the application's backend: the API refused the provisioning token,
 * after the SDK asked a token function once for a fresh one. The token was
 * rotated (`agentcapsule app rotate` revokes the previous one), the
 * application was revoked, or the token expired (90 days). Reload the secret
 * from the secret store, or have an administrator rotate it. It is an
 * ApiError: `code` is the API's, `authentication_required`.
 */
export class BackendTokenRejectedError extends ApiError {
  constructor(source: ApiError) {
    super(details(source));
    this.name = "BackendTokenRejectedError";
    this.message = `The API refused the application's backend token (401): reload the secret from the secret store, or rotate it with agentcapsule app rotate${request(source)}`;
  }
}

/**
 * The API refused a membership event, and the activation, read after the
 * refusal, tells why. Sending the same event again will not help. It is an
 * ApiError with the API's status and code.
 */
export class MembershipEventError extends ApiError {
  readonly activationId: string;
  /** The event refused. */
  readonly event: MembershipEvent;
  /** The activation as it stands after the refusal. */
  readonly current: Activation;

  constructor(source: ApiError, activationId: string, event: MembershipEvent, current: Activation, message: string) {
    super(details(source));
    this.name = "MembershipEventError";
    this.activationId = activationId;
    this.event = event;
    this.current = current;
    this.message = `${message} (${source.status} ${source.code})${request(source)}`;
  }
}

/**
 * 409 `invalid_transition`: the activation already holds a later event
 * (`older_version`), or another event with the same version
 * (`version_conflict`). Events apply in version order; `current` is the
 * state to keep.
 */
export class StaleEventError extends MembershipEventError {
  readonly reason: "older_version" | "version_conflict";

  constructor(source: ApiError, activationId: string, event: MembershipEvent, current: Activation) {
    const older = event.version < current.version;
    super(source, activationId, event, current, older ? "The activation already holds a later membership event" : "The activation holds another membership event with this version");
    this.name = "StaleEventError";
    this.reason = older ? "older_version" : "version_conflict";
  }
}

/**
 * 409 `invalid_transition`: the member left (the activation is disabled),
 * and the event would bring them back. The API never reactivates a departed
 * member; only a later departure is accepted. An administrator disabling
 * the member's account has the same effect.
 */
export class ReactivationRefusedError extends MembershipEventError {
  constructor(source: ApiError, activationId: string, event: MembershipEvent, current: Activation) {
    super(source, activationId, event, current, "The member left the application, and the API never reactivates a member");
    this.name = "ReactivationRefusedError";
  }
}

/**
 * 403 `forbidden` on a membership event: the member is no longer an active
 * `agent_user` (an administrator gave them an administrative role or
 * changed their membership), so they are outside this backend's authority,
 * departure included. When the event moves the member to another team
 * (`teamChange`), the same 403 can also mean that the team is not among the
 * policy's allowed teams.
 */
export class MemberNotManageableError extends MembershipEventError {
  /** True when the event named a team other than the member's current one. */
  readonly teamChange: boolean;

  constructor(source: ApiError, activationId: string, event: MembershipEvent, current: Activation) {
    const teamChange = event.disabled !== true && event.teamId !== undefined && event.teamId !== current.team_id;
    super(
      source,
      activationId,
      event,
      current,
      teamChange
        ? "The API refused the membership event: the member is no longer an active agent_user, or the team is not allowed by the policy"
        : "The member is no longer an active agent_user: an administrator manages them now",
    );
    this.name = "MemberNotManageableError";
    this.teamChange = teamChange;
  }
}

/** Turns a 401 into BackendTokenRejectedError. */
export function backendError(error: unknown): unknown {
  if (error instanceof ApiError && error.status === 401 && !(error instanceof BackendTokenRejectedError)) return new BackendTokenRejectedError(error);
  return error;
}

/**
 * The typed error of a refused membership event, given the activation read
 * after the refusal; undefined when the activation does not explain it.
 */
export function classifyRefusal(source: ApiError, activationId: string, event: MembershipEvent, current: Activation): MembershipEventError | undefined {
  if (source.status === 403 && source.code === "forbidden") return new MemberNotManageableError(source, activationId, event, current);
  if (source.status !== 409 || source.code !== "invalid_transition") return undefined;
  if (current.disabled && event.disabled !== true) return new ReactivationRefusedError(source, activationId, event, current);
  if (event.version < current.version) return new StaleEventError(source, activationId, event, current);
  if (event.version === current.version && !sameEvent(event, current)) return new StaleEventError(source, activationId, event, current);
  return undefined;
}

/** True when the activation holds this event's membership. */
export function sameEvent(event: MembershipEvent, current: Activation): boolean {
  if (current.disabled) return event.disabled === true;
  return event.disabled !== true && (event.teamId ?? undefined) === (current.team_id ?? undefined);
}
