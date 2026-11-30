// The application-server client's types, from the generated contract.
import type { components } from "../generated/openapi.js";
import type { RequestControl } from "../core/transport.js";

type Schemas = components["schemas"];

/**
 * A member's activation through the application, as GET
 * /v1/applications/{id}/activations/{activation_id} answers it.
 *
 * LOCAL TYPE until openapi/openapi.yaml gains `invitation_id` (SDK-08) and
 * src/generated/openapi.ts is regenerated: then use Schemas["AppActivation"].
 */
export type Activation = Schemas["AppActivation"] & {
  /**
   * The invitation whose acceptance created the activation. Since v0.1.19;
   * absent from older installations and from an answer replayed from an
   * earlier receipt.
   */
  invitation_id?: string | undefined;
};

/**
 * GET /v1/applications/{id}/activations (since v0.1.19).
 *
 * LOCAL TYPE until the contract describes the route (operationId
 * listActivations) and src/generated/openapi.ts is regenerated: then use
 * Schemas["AppActivationList"].
 */
export interface ActivationList {
  items: Activation[];
}

/** A revocation record: its ID and state, never what it revoked. */
export type AccessRevocation = Schemas["AccessRevocation"];

/** The member's invocations still pending or running. */
export type AdmittedWork = Schemas["AppActivation"]["admitted_work"];

/**
 * A membership event of the application's backend for one activation.
 * Versions order the events of an activation: the API applies a version
 * above the activation's, and refuses an older one.
 */
export interface MembershipEvent {
  /** The event's version: a whole number above the activation's current one. */
  version: number;
  /**
   * The member's team, among the policy's allowed teams. Left out, the
   * member leaves their team and keeps their personal agents.
   */
  teamId?: string | undefined;
  /** True for a departure, which names no team. The API never reactivates. */
  disabled?: boolean | undefined;
}

/** The API's answer to a membership event. */
export interface SyncResult {
  /** The activation after the event. A replayed answer is the first one. */
  activation: Activation;
  /**
   * The member's invocations admitted before the event and still pending or
   * running: they continue under their admission contract.
   */
  admittedWork: AdmittedWork;
  /**
   * The revocations the event recorded (a team membership, a member), with
   * their state now: `recording`, `pending` or `confirmed`. Empty when none.
   */
  revocations: AccessRevocation[];
  /** True when the API replayed the answer it first gave to this key. */
  replayed: boolean;
  /** The Idempotency-Key the event was sent with. */
  idempotencyKey: string;
}

/** Reading the application's activations, page after page. */
export interface ActivationListOptions extends RequestControl {
  /** Activations per request, 1 to 100. Default 100. */
  pageSize?: number | undefined;
  /** Start after this activation ID. */
  after?: string | undefined;
  /** Only the activation this invitation was accepted into: none, or one. */
  invitationId?: string | undefined;
}

/** Reading one page of the application's activations. */
export interface ActivationPageOptions {
  /** The previous page's `nextCursor`. */
  after?: string | undefined;
  /** Activations in the page, 1 to 100. Default 100. */
  limit?: number | undefined;
  /** Only the activation this invitation was accepted into: none, or one. */
  invitationId?: string | undefined;
}
