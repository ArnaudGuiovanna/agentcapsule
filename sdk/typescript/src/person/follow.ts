/**
 * follow(): an invocation's event stream (GET /v1/invocations/{id}/events),
 * read with fetch so that the token stays in a header. The core reader
 * reconnects with Last-Event-ID after a close without `end` or a network
 * error; this layer types the frames, keeps the current attempt's text,
 * fetches a large result, and handles `revoked`.
 */
import { AgentCapsuleError, ApiError, InvalidResponseError } from "../core/errors.js";
import type { EventStream, ReconnectOptions, ServerSentEvent } from "../core/sse.js";
import type { components } from "../generated/openapi.js";
import { AccessRevokedError, PersonErrorCode, personError, type RevokedReason } from "./errors.js";

type Schemas = components["schemas"];

/** The invocation's state, first, then at each change. */
export type StateEvent = { type: "state" } & Schemas["StateEvent"];
/** A fragment of the text the agent streams. */
export type DeltaEvent = { type: "delta"; /** `<attempt>:<seq>` */ id: string } & Schemas["DeltaEvent"];
/** A step the agent announces. */
export type StepEvent = { type: "step"; id: string } & Schemas["StepEvent"];
/** The deltas and steps received before are void: a new attempt starts. */
export type ResetEvent = { type: "reset"; id: string } & Schemas["ResetEvent"];
/** The attempt reached its stream limits: no more deltas; the outcome is not affected. */
export type TruncatedEvent = { type: "truncated" } & Schemas["TruncatedEvent"];
/**
 * The final state. A completed end carries the result; when the API said
 * `result_available` instead, follow() read it from /result (unless
 * `fetchResult: false`). Reading a result starts its retention.
 */
export type EndEvent = { type: "end" } & Schemas["EndEvent"];

export type InvocationEvent = StateEvent | DeltaEvent | StepEvent | ResetEvent | TruncatedEvent | EndEvent;

export interface FollowOptions {
  /** Resume after this event ID (`<attempt>:<seq>`), from a previous stream. */
  lastEventId?: string | undefined;
  /** Stops the stream; the iteration then rejects with the signal's reason. */
  signal?: AbortSignal | undefined;
  /** The time each connection may take to answer. */
  timeoutMs?: number | undefined;
  /** Reads a result larger than 32 KiB from /result at the end. Default true. */
  fetchResult?: boolean | undefined;
  /** Called at each heartbeat (every 15 s without another frame). */
  onHeartbeat?: (() => void) | undefined;
  /** Reconnection after a close without end or a network error. */
  reconnect?: ReconnectOptions | undefined;
  /** Reconnects after this long without any frame. Default 45,000 ms. */
  idleTimeoutMs?: number | undefined;
}

/** What collect() returns. */
export interface InvocationOutcome {
  end: EndEvent;
  /** The current attempt's streamed text. */
  text: string;
  steps: StepEvent[];
}

/** What a stream needs from its client. */
export interface FollowDependencies {
  open(lastEventId: string): EventStream;
  /** Asks the token provider for a fresh token; returns it. */
  refreshToken(): Promise<string>;
  readResult(): Promise<unknown>;
}

const EVENT_ID = /^([0-9]{1,9}):([0-9]{1,18})$/;

function malformed(type: string): InvalidResponseError {
  return new InvalidResponseError("invalid_response", `the API sent a malformed ${type} event`, 200);
}

function integer(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function revokedReason(data: string): RevokedReason | undefined {
  try {
    const reason = (JSON.parse(data) as { reason?: unknown } | null)?.reason;
    return reason === "credential_expired" || reason === "access_changed" ? reason : undefined;
  } catch {
    return undefined;
  }
}

/** Errors that mean the stream's rights are gone, once it was readable. */
function refusedAccess(error: unknown): boolean {
  if (error instanceof ApiError) return error.status === 401 || error.status === 403 || error.status === 404;
  return error instanceof AgentCapsuleError && error.code === "token_expired";
}

/** An invocation's events. Iterate it once with `for await`, or call collect(). */
export class InvocationStream implements AsyncIterable<InvocationEvent> {
  readonly invocationId: string;
  #text = "";
  #steps: StepEvent[] = [];
  #attempt: number | undefined;
  #seq = 0;
  #state: StateEvent | undefined;
  #lastEventId: string;
  #closed = false;
  #iterated = false;
  #stream: EventStream | undefined;
  readonly #deps: FollowDependencies;
  readonly #fetchResult: boolean;

  constructor(invocationId: string, deps: FollowDependencies, options: FollowOptions) {
    this.invocationId = invocationId;
    this.#deps = deps;
    this.#fetchResult = options.fetchResult ?? true;
    const resume = options.lastEventId ?? "";
    if (resume !== "" && !EVENT_ID.test(resume)) throw new AgentCapsuleError("invalid_argument", "lastEventId is <attempt>:<seq>, as an event's id");
    this.#lastEventId = resume;
  }

  /** The current attempt's streamed text: the deltas since the last reset. */
  get text(): string {
    return this.#text;
  }

  /** The current attempt's steps, in order. */
  get steps(): readonly StepEvent[] {
    return this.#steps;
  }

  /** The last state the stream gave. */
  get state(): StateEvent | undefined {
    return this.#state;
  }

  /** The last event ID received: follow() again with it to resume. */
  get lastEventId(): string {
    return this.#lastEventId;
  }

  /** Stops the stream; the iteration ends without an error. */
  close(): void {
    this.#closed = true;
    this.#stream?.close();
  }

  /** Reads the stream to its end. Rejects with `stream_closed` after close(). */
  async collect(): Promise<InvocationOutcome> {
    for await (const event of this) {
      if (event.type === "end") return { end: event, text: this.#text, steps: [...this.#steps] };
    }
    throw new AgentCapsuleError(PersonErrorCode.STREAM_CLOSED, "the invocation stream was closed before its end");
  }

  [Symbol.asyncIterator](): AsyncIterator<InvocationEvent> {
    if (this.#iterated) throw new AgentCapsuleError("invalid_argument", "an invocation stream is read once; follow() again to read it again");
    this.#iterated = true;
    return this.#run();
  }

  async *#run(): AsyncGenerator<InvocationEvent, void, undefined> {
    let delivered = false;
    let reasonlessReopen = false;
    let lastFresh: string | undefined;
    let reopenedAfter: { reason: RevokedReason | undefined } | undefined;
    for (;;) {
      if (this.#closed) return;
      const stream = this.#deps.open(this.#lastEventId);
      this.#stream = stream;
      let revoked: { reason: RevokedReason | undefined } | undefined;
      let end: EndEvent | undefined;
      try {
        for await (const frame of stream) {
          delivered = true;
          this.#lastEventId = stream.lastEventId;
          if (frame.type === "revoked") {
            revoked = { reason: revokedReason(frame.data) };
            break;
          }
          const event = this.#accept(frame);
          if (!event) continue;
          if (event.type === "end") {
            end = event;
            break;
          }
          yield event;
          if (this.#closed) return;
        }
      } catch (error) {
        if (stream.lastEventId) this.#lastEventId = stream.lastEventId;
        if ((delivered || reopenedAfter) && refusedAccess(error)) {
          throw new AccessRevokedError(this.invocationId, reopenedAfter?.reason, this.#lastEventId, { cause: error });
        }
        throw personError(error);
      } finally {
        this.#stream = undefined;
      }
      if (end) {
        if (end.result_available === true && end.result === undefined && this.#fetchResult) end.result = await this.#deps.readResult();
        yield end;
        return;
      }
      if (!revoked || this.#closed) return;
      // revoked: the API closes. A credential that expired is renewed, each
      // time with a new token; a reason-less revoked (releases before the
      // reason) once; a changed access is final.
      if (revoked.reason === "access_changed") throw new AccessRevokedError(this.invocationId, "access_changed", this.#lastEventId);
      if (revoked.reason === "credential_expired") {
        const fresh = await this.#deps.refreshToken();
        if (fresh === lastFresh) throw new AccessRevokedError(this.invocationId, "credential_expired", this.#lastEventId);
        lastFresh = fresh;
      } else {
        if (reasonlessReopen) throw new AccessRevokedError(this.invocationId, undefined, this.#lastEventId);
        reasonlessReopen = true;
        await this.#deps.refreshToken();
      }
      reopenedAfter = revoked;
    }
  }

  /** Types a frame and keeps the attempt's text; undefined for a frame to skip. */
  #accept(frame: ServerSentEvent): InvocationEvent | undefined {
    let data: unknown;
    try {
      data = JSON.parse(frame.data);
    } catch {
      throw malformed(frame.type);
    }
    if (data === null || typeof data !== "object" || Array.isArray(data)) throw malformed(frame.type);
    const d = data as Record<string, unknown>;
    switch (frame.type) {
      case "state": {
        if (typeof d.state !== "string" || !integer(d.attempt)) throw malformed("state");
        const event = { ...d, type: "state" } as StateEvent;
        if (this.#attempt !== undefined && event.attempt !== this.#attempt) this.#newAttempt(event.attempt);
        this.#attempt = event.attempt;
        const previous = this.#state;
        this.#state = event;
        // A reconnection repeats the state: give it once.
        return previous && previous.state === event.state && previous.attempt === event.attempt ? undefined : event;
      }
      case "delta":
      case "step": {
        if (!integer(d.seq) || (frame.type === "delta" ? typeof d.text !== "string" : typeof d.step !== "string" || typeof d.state !== "string")) {
          throw malformed(frame.type);
        }
        const id = EVENT_ID.exec(frame.lastEventId);
        if (id) {
          const attempt = Number(id[1]);
          const seq = Number(id[2]);
          if (this.#attempt !== undefined && attempt < this.#attempt) return undefined;
          if (this.#attempt !== undefined && attempt > this.#attempt) this.#newAttempt(attempt);
          else if (seq <= this.#seq) return undefined; // already received
          this.#attempt = attempt;
          this.#seq = seq;
        }
        if (frame.type === "delta") {
          const event = { ...d, type: "delta", id: frame.lastEventId } as DeltaEvent;
          this.#text += event.text;
          return event;
        }
        const event = { ...d, type: "step", id: frame.lastEventId } as StepEvent;
        this.#steps.push(event);
        return event;
      }
      case "reset": {
        if (!integer(d.attempt)) throw malformed("reset");
        this.#newAttempt(d.attempt);
        return { ...d, type: "reset", id: frame.lastEventId } as ResetEvent;
      }
      case "truncated": {
        if (!integer(d.attempt)) throw malformed("truncated");
        return { ...d, type: "truncated" } as TruncatedEvent;
      }
      case "end": {
        if (typeof d.state !== "string" || !integer(d.attempt)) throw malformed("end");
        return { ...d, type: "end" } as EndEvent;
      }
      default:
        // An event type this SDK does not know: newer than it.
        return undefined;
    }
  }

  /** Drops the deltas and steps of the attempt before. */
  #newAttempt(attempt: number): void {
    this.#attempt = attempt;
    this.#seq = 0;
    this.#text = "";
    this.#steps = [];
  }
}
