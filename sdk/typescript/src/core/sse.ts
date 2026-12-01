/**
 * Server-Sent Events over fetch, so that the bearer token goes in a header
 * (EventSource cannot send one). The parser follows the WHATWG HTML
 * "event stream" interpretation; the reader reconnects with Last-Event-ID.
 */
import { AgentCapsuleError, ApiError, InvalidResponseError, NetworkError, responseRequestId } from "./errors.js";
import { throwIfAborted } from "./retry.js";
import type { Query, RequestControl, RequestOptions } from "./transport.js";

/** One dispatched event. */
export interface ServerSentEvent {
  /** The `event:` field; "message" when the event had none. */
  type: string;
  /** The `data:` lines, joined with "\n". */
  data: string;
  /**
   * The last event ID when the event was dispatched: its own `id:`, or the
   * latest one before it, kept across reconnections. "" when none was seen.
   */
  lastEventId: string;
}

export interface EventStreamParserOptions {
  /** Called with each comment line, such as the API's `: heartbeat`. */
  onComment?: ((text: string) => void) | undefined;
  /** The last event ID to start from, when resuming. */
  lastEventId?: string | undefined;
}

/** Incremental parser: push decoded text, get the events it completes. */
export class EventStreamParser {
  /** The ID a reconnection sends as Last-Event-ID. */
  lastEventId: string;
  /** The reconnection delay the server asked for with `retry:`, in ms. */
  retryMs: number | undefined;
  #idBuffer: string;
  #type = "";
  #data = "";
  #hasData = false;
  #pending = "";
  #skipLineFeed = false;
  #started = false;
  readonly #onComment: ((text: string) => void) | undefined;

  constructor(options: EventStreamParserOptions = {}) {
    this.lastEventId = options.lastEventId ?? "";
    this.#idBuffer = this.lastEventId;
    this.#onComment = options.onComment;
  }

  /** Parses the next piece of decoded text; returns the events it completes. */
  push(text: string): ServerSentEvent[] {
    let chunk = text;
    if (!this.#started && chunk.length > 0) {
      this.#started = true;
      if (chunk.charCodeAt(0) === 0xfeff) chunk = chunk.slice(1);
    }
    if (this.#skipLineFeed && chunk.length > 0) {
      this.#skipLineFeed = false;
      if (chunk.charCodeAt(0) === 10) chunk = chunk.slice(1);
    }
    const buffer = this.#pending + chunk;
    const events: ServerSentEvent[] = [];
    let start = 0;
    for (let i = this.#pending.length; i < buffer.length; i++) {
      const c = buffer.charCodeAt(i);
      if (c !== 10 && c !== 13) continue;
      this.#line(buffer.slice(start, i), events);
      if (c === 13) {
        if (i + 1 === buffer.length) this.#skipLineFeed = true;
        else if (buffer.charCodeAt(i + 1) === 10) i++;
      }
      start = i + 1;
    }
    this.#pending = buffer.slice(start);
    return events;
  }

  /** Ends the stream: an event without its closing blank line is dropped. */
  end(): void {
    this.#pending = "";
    this.#type = "";
    this.#data = "";
    this.#hasData = false;
    this.#skipLineFeed = false;
    this.#idBuffer = this.lastEventId;
  }

  #line(line: string, events: ServerSentEvent[]): void {
    if (line === "") {
      this.#dispatch(events);
      return;
    }
    if (line.charCodeAt(0) === 58) {
      this.#onComment?.(line.slice(line.charCodeAt(1) === 32 ? 2 : 1));
      return;
    }
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.charCodeAt(0) === 32) value = value.slice(1);
    switch (field) {
      case "event":
        this.#type = value;
        break;
      case "data":
        this.#data += `${value}\n`;
        this.#hasData = true;
        break;
      case "id":
        if (!value.includes("\u0000")) this.#idBuffer = value;
        break;
      case "retry":
        if (/^[0-9]+$/.test(value)) this.retryMs = Number(value);
        break;
      default:
        break;
    }
  }

  #dispatch(events: ServerSentEvent[]): void {
    this.lastEventId = this.#idBuffer;
    if (this.#hasData) {
      events.push({ type: this.#type || "message", data: this.#data.slice(0, -1), lastEventId: this.lastEventId });
    }
    this.#type = "";
    this.#data = "";
    this.#hasData = false;
  }
}

/** Reconnection of an event stream. */
export interface ReconnectOptions {
  /**
   * Consecutive failed connections tolerated before the error is thrown.
   * A connection that delivers an event or a comment resets the count.
   * Default 5.
   */
  maxRetries?: number | undefined;
  /** The delay before reconnecting when the server gave no `retry:`. Default 1,000 ms. */
  initialDelayMs?: number | undefined;
  /** The longest backoff between failed connections. Default 30,000 ms. */
  maxDelayMs?: number | undefined;
}

export interface EventStreamOptions extends RequestControl {
  /** A clean path under /v1/; build it with {@link apiPath}. */
  path: string;
  query?: Query | undefined;
  /** Resume after this event ID (sent as Last-Event-ID). */
  lastEventId?: string | undefined;
  /**
   * True for the event after which the server closes the stream for good
   * (for an invocation: `end` and `revoked`). The reader then stops instead
   * of reconnecting.
   */
  isTerminal?: ((event: ServerSentEvent) => boolean) | undefined;
  /** Reconnection after the connection ends or fails; `false` turns it off. */
  reconnect?: ReconnectOptions | false | undefined;
  /**
   * Reconnects when nothing, not even a heartbeat, arrives for this long.
   * The API sends a heartbeat every 15 s. Default 45,000 ms; 0 turns it off.
   */
  idleTimeoutMs?: number | undefined;
  /** Called with each comment line, such as `heartbeat`. */
  onComment?: ((text: string) => void) | undefined;
  /** Sends the bearer token. Default true. */
  authenticated?: boolean | undefined;
  /** The release that first serves the route; see RequestOptions.since. */
  since?: string | undefined;
}

/** An event stream: iterate it once with `for await`. */
export interface EventStream extends AsyncIterable<ServerSentEvent> {
  /** The ID to resume from later, with `lastEventId`. */
  readonly lastEventId: string;
  /** Stops the stream: the iteration ends without an error. */
  close(): void;
}

type Opener = (request: RequestOptions) => Promise<Response>;

const DEFAULT_IDLE_TIMEOUT_MS = 45_000;

class IdleMarker extends Error {
  constructor() {
    super("event stream idle");
    this.name = "IdleError";
  }
}

/** The fetch-based reader behind Transport.events(). */
export class EventStreamReader implements EventStream {
  #lastEventId: string;
  #closed = false;
  #iterated = false;
  #connection: AbortController | undefined;
  #wake: (() => void) | undefined;
  readonly #open: Opener;
  readonly #options: EventStreamOptions;
  readonly #maxRetries: number;
  readonly #initialDelayMs: number;
  readonly #maxDelayMs: number;
  readonly #idleTimeoutMs: number;

  constructor(open: Opener, options: EventStreamOptions) {
    this.#open = open;
    this.#options = options;
    this.#lastEventId = options.lastEventId ?? "";
    const reconnect = options.reconnect === false ? { maxRetries: 0 } : (options.reconnect ?? {});
    this.#maxRetries = reconnect.maxRetries ?? 5;
    this.#initialDelayMs = reconnect.initialDelayMs ?? 1000;
    this.#maxDelayMs = reconnect.maxDelayMs ?? 30_000;
    this.#idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    const numbers = [this.#maxRetries, this.#initialDelayMs, this.#maxDelayMs, this.#idleTimeoutMs];
    if (!Number.isInteger(this.#maxRetries) || numbers.some((n) => !Number.isFinite(n) || n < 0)) {
      throw new AgentCapsuleError("invalid_configuration", "reconnect and idleTimeoutMs take non-negative numbers");
    }
    if (this.#lastEventId.includes("\u0000") || /[\r\n]/.test(this.#lastEventId)) {
      throw new AgentCapsuleError("invalid_argument", "lastEventId holds a forbidden character");
    }
  }

  get lastEventId(): string {
    return this.#lastEventId;
  }

  close(): void {
    this.#closed = true;
    this.#connection?.abort();
    this.#wake?.();
  }

  [Symbol.asyncIterator](): AsyncIterator<ServerSentEvent> {
    if (this.#iterated) throw new AgentCapsuleError("invalid_argument", "an event stream is iterated once; open another to read again");
    this.#iterated = true;
    return this.#run();
  }

  async *#run(): AsyncGenerator<ServerSentEvent, void, undefined> {
    const signal = this.#options.signal;
    const reconnect = this.#options.reconnect !== false;
    let failures = 0;
    let retryMs: number | undefined;
    for (;;) {
      throwIfAborted(signal);
      if (this.#closed) return;
      const connection = new AbortController();
      this.#connection = connection;
      const onAbort = () => connection.abort(signal?.reason);
      signal?.addEventListener("abort", onAbort, { once: true });
      let received = false;
      let failure: AgentCapsuleError | undefined;
      let advised: number | undefined;
      try {
        let response: Response | undefined;
        try {
          response = await this.#open({
            method: "GET",
            path: this.#options.path,
            query: this.#options.query,
            accept: "text/event-stream",
            headers: this.#lastEventId ? { "Last-Event-ID": this.#lastEventId } : undefined,
            authenticated: this.#options.authenticated,
            signal: connection.signal,
            timeoutMs: this.#options.timeoutMs,
            retry: false,
            since: this.#options.since,
          });
        } catch (error) {
          if (signal?.aborted) throw signal.reason;
          if (this.#closed) return;
          if (!reconnect || !reconnectable(error)) throw error;
          failure = error as AgentCapsuleError;
          if (error instanceof ApiError) advised = error.retryAfterSeconds;
        }
        if (response) {
          const media = (response.headers.get("Content-Type") ?? "").split(";")[0]!.trim().toLowerCase();
          if (media !== "text/event-stream" || !response.body) {
            await response.body?.cancel().catch(() => undefined);
            throw new InvalidResponseError("invalid_response", "AgentCapsule API answered with something other than an event stream", response.status, responseRequestId(response));
          }
          const parser = new EventStreamParser({
            lastEventId: this.#lastEventId,
            onComment: (text) => {
              received = true;
              this.#options.onComment?.(text);
            },
          });
          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let idle: ReturnType<typeof setTimeout> | undefined;
          const arm = () => {
            if (this.#idleTimeoutMs === 0) return;
            if (idle !== undefined) clearTimeout(idle);
            idle = setTimeout(() => connection.abort(new IdleMarker()), this.#idleTimeoutMs);
          };
          try {
            arm();
            for (;;) {
              const { done, value } = await reader.read();
              const events = parser.push(done ? decoder.decode() : decoder.decode(value, { stream: true }));
              if (!done) arm();
              for (const event of events) {
                received = true;
                this.#lastEventId = parser.lastEventId;
                yield event;
                if (this.#closed || this.#options.isTerminal?.(event)) return;
              }
              if (done) break;
            }
            parser.end();
            if (!reconnect) return;
          } catch (error) {
            if (signal?.aborted) throw signal.reason;
            if (this.#closed) return;
            const idleOut = connection.signal.reason instanceof IdleMarker;
            failure = idleOut
              ? new NetworkError("timeout", `the event stream was silent for ${this.#idleTimeoutMs} ms`)
              : new NetworkError("network_error", "the event stream was cut", { cause: error });
            if (!reconnect) throw failure;
          } finally {
            if (idle !== undefined) clearTimeout(idle);
            if (parser.retryMs !== undefined) retryMs = parser.retryMs;
            reader.cancel().catch(() => undefined);
          }
        }
      } finally {
        signal?.removeEventListener("abort", onAbort);
        connection.abort();
        this.#connection = undefined;
        if (received) failures = 0;
        else failures++;
      }
      if (failures > this.#maxRetries) {
        throw failure ?? new NetworkError("network_error", "the event stream keeps closing without sending anything");
      }
      const base = retryMs ?? this.#initialDelayMs;
      const delay =
        advised !== undefined
          ? Math.min(advised * 1000, this.#maxDelayMs)
          : failures === 0
            ? base
            : Math.min(this.#maxDelayMs, base * 2 ** (failures - 1)) * (0.5 + Math.random() / 2);
      await this.#pause(delay, signal);
    }
  }

  /** Waits before reconnecting; close() and the signal cut the wait short. */
  #pause(ms: number, signal: AbortSignal | undefined): Promise<void> {
    throwIfAborted(signal);
    return new Promise<void>((resolve, reject) => {
      const finish = (error?: unknown) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        this.#wake = undefined;
        if (error === undefined) resolve();
        else reject(error);
      };
      const onAbort = () => finish(signal?.reason);
      const timer = setTimeout(() => finish(), ms);
      this.#wake = () => finish();
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }
}

/**
 * Errors after which a new connection may succeed: network errors, 502, 503
 * and 504, and 429 (the stream limits answer without Retry-After; another
 * subscription may end meanwhile).
 */
function reconnectable(error: unknown): boolean {
  if (error instanceof NetworkError) return true;
  return error instanceof ApiError && [429, 502, 503, 504].includes(error.status);
}
