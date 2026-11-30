// Membership events: their checks, their body, their idempotency key, and
// the plan that brings an activation to the application's desired state.
import { webCrypto } from "../core/encoding.js";
import { AgentCapsuleError, InvalidResponseError } from "../core/errors.js";
import { sameEvent } from "./errors.js";
import type { Activation, DesiredMembership, MembershipEvent, ReconcileStatus } from "./types.js";

const KEY = /^[!-~]{1,200}$/;

function argument(message: string): AgentCapsuleError {
  return new AgentCapsuleError("invalid_argument", message);
}

function checkVersion(version: unknown): number {
  if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 1) throw argument("an event's version is a whole number from 1");
  return version;
}

function checkTeam(teamId: unknown): string | undefined {
  if (teamId !== undefined && (typeof teamId !== "string" || teamId === "")) throw argument("a team ID is a non-empty string");
  return teamId;
}

/**
 * Checks an event and returns it with only the fields that matter: a
 * departure without team, `disabled` only when true.
 */
export function normalizeEvent(event: MembershipEvent): MembershipEvent {
  if (event === null || typeof event !== "object") throw argument("a membership event is {version, teamId?, disabled?}");
  const version = checkVersion(event.version);
  const teamId = checkTeam(event.teamId);
  if (event.disabled !== undefined && typeof event.disabled !== "boolean") throw argument("disabled is true or false");
  if (event.disabled === true) {
    if (teamId !== undefined) throw argument("a departure names no team");
    return { version, disabled: true };
  }
  return teamId === undefined ? { version } : { version, teamId };
}

/** The body of PUT /v1/applications/{id}/activations/{activation_id}. */
export function eventBody(event: MembershipEvent): Record<string, unknown> {
  if (event.disabled === true) return { version: event.version, disabled: true };
  return event.teamId === undefined ? { version: event.version } : { version: event.version, team_id: event.teamId };
}

/**
 * The default Idempotency-Key of an event: derived from the activation and
 * the event, so that sending the same event again, from any process,
 * replays the first answer for 24 hours, and another event never reuses it.
 * A key that would pass 200 characters becomes a SHA-256 digest.
 */
export async function eventKey(activationId: string, event: MembershipEvent): Promise<string> {
  const target = event.disabled === true ? "departed" : event.teamId === undefined ? "no-team" : `team:${encodeURIComponent(event.teamId)}`;
  const key = `sync:${encodeURIComponent(activationId)}:v${event.version}:${target}`;
  if (KEY.test(key)) return key;
  const digest = new Uint8Array(await webCrypto().subtle.digest("SHA-256", new TextEncoder().encode(key)));
  return `sync:sha256:${[...digest].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** Checks the API's answer enough to compare versions and memberships. */
export function checkActivation(value: unknown): Activation {
  const a = value as Partial<Activation> | null;
  if (a === null || typeof a !== "object" || typeof a.id !== "string" || typeof a.version !== "number" || typeof a.disabled !== "boolean") {
    throw new InvalidResponseError("invalid_response", "AgentCapsule API answered with an activation the SDK cannot read", 200);
  }
  return a as Activation;
}

/** Checks the desired states: well formed, one per activation. */
export function checkDesired(desired: Iterable<DesiredMembership>): DesiredMembership[] {
  if (desired === null || typeof desired !== "object" || typeof (desired as Iterable<unknown>)[Symbol.iterator] !== "function") {
    throw argument("reconcile takes a list of desired memberships");
  }
  const list = [...desired];
  const seen = new Set<string>();
  for (const d of list) {
    if (d === null || typeof d !== "object" || typeof d.activationId !== "string" || d.activationId === "") {
      throw argument("a desired membership has an activationId");
    }
    if (seen.has(d.activationId)) throw argument("a desired membership names an activation twice");
    seen.add(d.activationId);
    checkVersion(d.version);
    checkTeam(d.teamId);
    if (d.departed !== undefined && typeof d.departed !== "boolean") throw argument("departed is true or false");
  }
  return list;
}

/** The event that records a desired state. */
export function desiredEvent(d: DesiredMembership): MembershipEvent {
  return normalizeEvent(d.departed === true ? { version: d.version, disabled: true } : { version: d.version, teamId: d.teamId });
}

/**
 * What to do for one activation: nothing (with the reason), or send the
 * desired state's event. A departed member is never sent a return; a lower
 * or equal version is never sent, since the API would refuse it.
 */
export function plan(d: DesiredMembership, current: Activation | undefined): { status: ReconcileStatus; event?: MembershipEvent } {
  if (current === undefined) return { status: "missing" };
  const event = desiredEvent(d);
  if (current.disabled) return { status: event.disabled === true ? "in_sync" : "departed" };
  if (event.version < current.version) return { status: "stale" };
  if (event.version === current.version) return { status: sameEvent(event, current) ? "in_sync" : "conflict" };
  return { status: "planned", event };
}
