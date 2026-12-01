/**
 * The HTTP transport every client of the SDK is built on: one base URL, one
 * token provider, one fetch. It adds the bearer token and an Idempotency-Key
 * to each mutation, retries what waiting may fix, maps errors, and checks the
 * API's major version once before the first credential is sent.
 */
import type { paths } from "../generated/openapi.js";
import { AgentCapsuleError, ApiError, IncompatibleServerError, InvalidResponseError, NetworkError, responseRequestId } from "./errors.js";
import { checkIdempotencyKey, newIdempotencyKey } from "./idempotency.js";
import { AttemptController, abortable, backoffDelay, parseRetryAfter, retryPolicy, sleep, throwIfAborted, type RetryOptions, type RetryPolicy } from "./retry.js";
import { EventStreamReader, type EventStream, type EventStreamOptions } from "./sse.js";
import { tokenExpiry } from "./jwt.js";
import { resolveToken, type TokenProvider } from "./token.js";
import { checkApiPath, normalizeBaseUrl, type BaseUrlOptions } from "./url.js";
import { SUPPORTED_API_MAJOR, requireRelease } from "./version.js";

/** The subset of the WHATWG fetch the SDK calls. globalThis.fetch fits. */
export type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

export interface TransportOptions extends BaseUrlOptions {
  /** The installation's HTTPS URL, as `app connection` gives it. */
  baseUrl: string | URL;
  /** The bearer token, or a function called for each attempt. */
  token?: TokenProvider | undefined;
  /**
   * The fetch to use; globalThis.fetch by default. Pass one to reach an API
   * whose certificate a private CA signed (see the README), or for tests.
   */
  fetch?: FetchLike | undefined;
  /** The time one attempt may take, in milliseconds. Default 30,000. */
  timeoutMs?: number | undefined;
  /** Retries of network errors, 502, 503, 504, 429 and 409 idempotency_key_in_progress; `false` turns them off. */
  retry?: RetryOptions | false | undefined;
  /** Checks GET /v1/version before the first request. Default true. */
  checkCompatibility?: boolean | undefined;
}

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export type QueryValue = string | number | boolean | null | undefined;

/** Query parameters; undefined and null values are left out. */
export type Query = Readonly<Record<string, QueryValue>>;

/** What every call of a client accepts. */
export interface RequestControl {
  /** Aborts the call; it then rejects with the signal's reason. */
  signal?: AbortSignal | undefined;
  /** Overrides the client's timeout for each attempt of this call. */
  timeoutMs?: number | undefined;
}

/** What every mutating call of a client accepts. */
export interface MutationControl extends RequestControl {
  /**
   * The Idempotency-Key. Default: a new random key per call, reused by the
   * SDK's own retries. Pass your own to resume an intent after a crash.
   */
  idempotencyKey?: string | undefined;
}

/** A body sent as is, with its media type (an attachment's bytes). */
export interface RawBody {
  data: Blob | ArrayBuffer | ArrayBufferView | string;
  contentType: string;
}

export interface RequestOptions extends RequestControl {
  method: HttpMethod;
  /** A clean path under /v1/; build it with {@link apiPath}. */
  path: string;
  query?: Query | undefined;
  /** A value sent as JSON. */
  body?: unknown;
  /** A body sent as is; exclusive with `body`. */
  rawBody?: RawBody | undefined;
  /** Extra request headers. Authorization and Idempotency-Key are the SDK's. */
  headers?: Readonly<Record<string, string>> | undefined;
  /**
   * For a mutation: the key to send, a new one when undefined, or `false`
   * for the routes that store nothing and take none (download links).
   * Refused on GET.
   */
  idempotencyKey?: string | false | undefined;
  /** Sends the bearer token. Default true; false for a download link. */
  authenticated?: boolean | undefined;
  /** The Accept header. Default application/json. */
  accept?: string | undefined;
  /** False turns off the retries of this request. */
  retry?: boolean | undefined;
  /**
   * The release that first serves this operation (the contract's
   * `x-since`). An older installation gets FeatureUnavailableError, and the
   * request is not sent. Reads GET /v1/version even when the client's
   * compatibility check is off.
   */
  since?: string | undefined;
}

/** A successful answer. */
export interface ApiResponse<T> {
  status: number;
  data: T;
  headers: Headers;
  /** The X-Request-ID the API gave the request. */
  requestId: string | undefined;
  /** The key the mutation was sent with. */
  idempotencyKey: string | undefined;
  /** True when the API replayed the first answer to this key. */
  replayed: boolean;
  /** Retry-After, in seconds, when the API advises a delay before polling. */
  retryAfterSeconds: number | undefined;
}

/** GET /v1/version: the wire protocol versions, readable before login. */
export type ApiVersion = paths["/v1/version"]["get"]["responses"][200]["content"]["application/json"] & {
  /** The installation's release, such as `v0.1.19`; absent up to v0.1.18. */
  release?: string;
  /** The contract's version (`info.version`); absent up to v0.1.18. */
  api_version?: string;
};

const DEFAULT_TIMEOUT_MS = 30_000;
/** A token with less than this left is refreshed before it is sent. */
const REFRESH_MARGIN_SECONDS = 60;
const VERSION_PATH = "/v1/version";
const PROBLEM_CODE = /^[a-z][a-z0-9_]{0,63}$/;
const ERROR_BODY_LIMIT = 64 * 1024;
const RESERVED_HEADERS = new Set(["authorization", "idempotency-key", "content-type", "accept"]);

interface Prepared {
  url: string;
  method: HttpMethod;
  headers: Headers;
  body: BodyInit | undefined;
  key: string | undefined;
  authenticated: boolean;
  signal: AbortSignal | undefined;
  timeoutMs: number;
  policy: RetryPolicy;
  since: string | undefined;
}

export class Transport {
  /** The installation's base URL, without a trailing slash. */
  readonly baseUrl: string;
  readonly #token: TokenProvider | undefined;
  readonly #fetch: FetchLike;
  readonly #timeoutMs: number;
  readonly #policy: RetryPolicy;
  readonly #checkCompatibility: boolean;
  #compatibility: Promise<ApiVersion> | undefined;

  constructor(options: TransportOptions) {
    this.baseUrl = normalizeBaseUrl(options.baseUrl, options);
    if (options.token !== undefined && typeof options.token !== "string" && typeof options.token !== "function") {
      throw new AgentCapsuleError("invalid_configuration", "the token is a string or a function that returns one");
    }
    this.#token = options.token;
    const fetchFunction = options.fetch ?? (globalThis as { fetch?: FetchLike }).fetch;
    if (typeof fetchFunction !== "function") {
      throw new AgentCapsuleError("invalid_configuration", "no fetch: use Node.js 20 or later, a browser, or pass one");
    }
    // Called unbound: a browser's fetch refuses another `this`.
    this.#fetch = (input, init) => fetchFunction(input, init);
    this.#timeoutMs = checkTimeout(options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    const policy = retryPolicy(options.retry);
    if (!policy) throw new AgentCapsuleError("invalid_configuration", "retry takes 0 to 10 retries and non-negative delays");
    this.#policy = policy;
    this.#checkCompatibility = options.checkCompatibility ?? true;
  }

  /** Sends a request and returns its decoded JSON answer with its metadata. */
  async request<T = unknown>(options: RequestOptions): Promise<ApiResponse<T>> {
    const prepared = this.#prepare(options);
    await this.#ensureCompatible(prepared);
    const { response, text } = await this.#send(prepared, true);
    return {
      status: response.status,
      data: decodeJson(response, text ?? "") as T,
      headers: response.headers,
      requestId: responseRequestId(response),
      idempotencyKey: prepared.key,
      replayed: response.headers.get("Idempotency-Replayed") === "true",
      retryAfterSeconds: parseRetryAfter(response.headers.get("Retry-After")),
    };
  }

  /** Sends a request and returns its decoded JSON answer. */
  async json<T = unknown>(options: RequestOptions): Promise<T> {
    return (await this.request<T>(options)).data;
  }

  /**
   * Sends a request and returns the successful answer with its body unread,
   * for a download or a stream. The timeout covers the wait for the headers;
   * the caller's signal still aborts the body.
   */
  async open(options: RequestOptions): Promise<Response> {
    const prepared = this.#prepare(options);
    await this.#ensureCompatible(prepared);
    return (await this.#send(prepared, false)).response;
  }

  /**
   * Follows a Server-Sent Events route, reconnecting with Last-Event-ID.
   * Pass `isTerminal` for a stream the server ends with a final event, or
   * the reader reconnects after it.
   */
  events(options: EventStreamOptions): EventStream {
    return new EventStreamReader((request) => this.open(request), options);
  }

  /**
   * Reads GET /v1/version and checks that the API's major version is the
   * one this SDK speaks. The first request does it once per transport.
   */
  checkCompatibility(control: RequestControl = {}): Promise<ApiVersion> {
    if (!this.#compatibility) {
      const check = this.#readVersion();
      this.#compatibility = check;
      check.catch((error: unknown) => {
        // Only a verdict is kept: a network failure is tried again later.
        if (!(error instanceof IncompatibleServerError) && this.#compatibility === check) this.#compatibility = undefined;
      });
    }
    return abortable(this.#compatibility, control.signal);
  }

  /**
   * The absolute URL of an API path, such as the `url` of a download link
   * (`/v1/downloads/dl_…`), resolved against the base URL, path prefix
   * included. A download link needs no token.
   */
  resolveUrl(path: string): string {
    return this.baseUrl + checkApiPath(path);
  }

  async #ensureCompatible(prepared: Prepared): Promise<void> {
    if (prepared.since !== undefined) {
      const version = await this.checkCompatibility({ signal: prepared.signal });
      requireRelease(typeof version.release === "string" ? version.release : undefined, prepared.since);
    } else if (this.#checkCompatibility) {
      await this.checkCompatibility({ signal: prepared.signal });
    }
  }

  async #readVersion(): Promise<ApiVersion> {
    const prepared = this.#prepare({ method: "GET", path: VERSION_PATH, authenticated: false });
    let text: string | undefined;
    let response: Response;
    try {
      ({ response, text } = await this.#send(prepared, true));
    } catch (error) {
      if (error instanceof ApiError && error.status === 404) throw new IncompatibleServerError(undefined, SUPPORTED_API_MAJOR, { cause: error });
      throw error;
    }
    let version: unknown;
    try {
      version = decodeJson(response, text ?? "");
    } catch (error) {
      throw new IncompatibleServerError(undefined, SUPPORTED_API_MAJOR, { cause: error });
    }
    const major = (version as { api_major?: unknown } | null)?.api_major;
    if (typeof major !== "number") throw new IncompatibleServerError(undefined, SUPPORTED_API_MAJOR);
    if (major !== SUPPORTED_API_MAJOR) throw new IncompatibleServerError(major, SUPPORTED_API_MAJOR);
    return version as ApiVersion;
  }

  #prepare(options: RequestOptions): Prepared {
    const method = options.method;
    if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method)) throw argument("the method is GET, POST, PUT, PATCH or DELETE");
    const url = this.baseUrl + checkApiPath(options.path) + queryString(options.query);
    const mutation = method !== "GET";
    let key: string | undefined;
    if (options.idempotencyKey !== undefined && options.idempotencyKey !== false) {
      if (!mutation) throw argument("a GET takes no Idempotency-Key");
      key = checkIdempotencyKey(options.idempotencyKey);
    } else if (mutation && options.idempotencyKey !== false) {
      key = newIdempotencyKey();
    }
    if (options.body !== undefined && options.rawBody !== undefined) throw argument("a request takes body or rawBody, not both");
    if (!mutation && (options.body !== undefined || options.rawBody !== undefined)) throw argument("a GET takes no body");
    let headers: Headers;
    try {
      headers = new Headers(options.headers);
    } catch (cause) {
      throw new AgentCapsuleError("invalid_argument", "a request header is not a valid HTTP header", { cause });
    }
    for (const name of headers.keys()) {
      if (RESERVED_HEADERS.has(name)) throw argument(`the SDK sets ${name} itself`);
    }
    headers.set("Accept", options.accept ?? "application/json, application/problem+json");
    if (key !== undefined) headers.set("Idempotency-Key", key);
    let body: BodyInit | undefined;
    if (options.rawBody !== undefined) {
      try {
        headers.set("Content-Type", options.rawBody.contentType);
      } catch (cause) {
        throw new AgentCapsuleError("invalid_argument", "the raw body's media type is not a valid header value", { cause });
      }
      body = options.rawBody.data as BodyInit;
    } else if (options.body !== undefined) {
      const encoded = JSON.stringify(options.body);
      if (encoded === undefined) throw argument("the body cannot be encoded as JSON");
      headers.set("Content-Type", "application/json");
      body = encoded;
    }
    return {
      url,
      method,
      headers,
      body,
      key,
      authenticated: options.authenticated ?? true,
      signal: options.signal,
      timeoutMs: checkTimeout(options.timeoutMs ?? this.#timeoutMs),
      policy: options.retry === false ? { ...this.#policy, maxRetries: 0 } : this.#policy,
      since: options.since,
    };
  }

  /**
   * The token for one attempt. A JWT whose `exp` (read, not verified) is
   * less than 60 s away is refreshed once per call through the token
   * function; one whose `exp` has passed is never sent.
   */
  async #tokenForAttempt(given: string | undefined, asked: { expiring: boolean }): Promise<string> {
    const provider = this.#token!;
    let token = given ?? (await resolveToken(provider));
    let exp = tokenExpiry(token);
    const now = () => Date.now() / 1000;
    if (exp !== undefined && exp - now() < REFRESH_MARGIN_SECONDS && typeof provider === "function" && !asked.expiring) {
      asked.expiring = true;
      token = await resolveToken(provider, "expiring");
      exp = tokenExpiry(token);
    }
    if (exp !== undefined && exp <= now()) {
      throw new AgentCapsuleError("token_expired", "the bearer token has expired, by this machine's clock; refresh it or sign in again");
    }
    return token;
  }

  /**
   * Sends the prepared request until it succeeds, fails for good, or runs
   * out of retries. Every attempt resends the same key and body. With
   * `consume`, the body is read inside the attempt, under its timeout.
   */
  async #send(prepared: Prepared, consume: boolean): Promise<{ response: Response; text?: string }> {
    const { policy } = prepared;
    let retries = 0;
    const asked = { expiring: false, rejected: false };
    let nextToken: string | undefined;
    for (;;) {
      throwIfAborted(prepared.signal);
      const headers = new Headers(prepared.headers);
      let sent: string | undefined;
      if (prepared.authenticated) {
        if (this.#token === undefined) throw new AgentCapsuleError("invalid_token", "this request needs a token, and the client has none");
        sent = await this.#tokenForAttempt(nextToken, asked);
        nextToken = undefined;
        headers.set("Authorization", `Bearer ${sent}`);
      }
      const attempt = new AttemptController(prepared.signal, prepared.timeoutMs);
      let failure: AgentCapsuleError;
      try {
        const response = await this.#fetch(prepared.url, {
          method: prepared.method,
          headers,
          body: prepared.body ?? null,
          signal: attempt.signal,
          redirect: "manual",
          credentials: "omit",
          referrerPolicy: "no-referrer",
        });
        if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
          await discard(response);
          throw new InvalidResponseError("unexpected_redirect", `AgentCapsule API answered a redirect (${response.status}); the SDK does not follow one`, response.status, responseRequestId(response));
        }
        if (response.ok) {
          if (!consume) {
            attempt.clearTimeout();
            return { response };
          }
          const text = await response.text();
          attempt.dispose();
          return { response, text };
        }
        failure = await problemError(response, prepared.key);
      } catch (error) {
        attempt.dispose();
        if (error instanceof AgentCapsuleError) throw error;
        if (prepared.signal?.aborted) throw prepared.signal.reason;
        failure = attempt.timedOut
          ? new NetworkError("timeout", `AgentCapsule API did not answer within ${prepared.timeoutMs} ms`, { idempotencyKey: prepared.key })
          : new NetworkError("network_error", "AgentCapsule API could not be reached", { cause: error, idempotencyKey: prepared.key });
      }
      attempt.dispose();
      // A refused token: ask the provider once for a fresh one, and resend
      // at once only if it gave another token.
      if (failure instanceof ApiError && failure.status === 401 && sent !== undefined && typeof this.#token === "function" && !asked.rejected) {
        asked.rejected = true;
        const fresh = await resolveToken(this.#token, "rejected");
        if (fresh === sent) throw failure;
        nextToken = fresh;
        continue;
      }
      const wait = retries < policy.maxRetries ? retryDelay(failure, retries, policy) : undefined;
      if (wait === undefined) throw failure;
      retries++;
      await sleep(wait, prepared.signal);
    }
  }
}

function argument(message: string): AgentCapsuleError {
  return new AgentCapsuleError("invalid_argument", message);
}

function checkTimeout(ms: number): number {
  if (!Number.isFinite(ms) || ms <= 0) throw new AgentCapsuleError("invalid_configuration", "a timeout is a positive number of milliseconds");
  return ms;
}

function queryString(query: Query | undefined): string {
  if (!query) return "";
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) {
    if (value !== undefined && value !== null) params.append(name, String(value));
  }
  const text = params.toString();
  return text ? `?${text}` : "";
}

function decodeJson(response: Response, text: string): unknown {
  if (text === "") return undefined;
  const media = (response.headers.get("Content-Type") ?? "").split(";")[0]!.trim().toLowerCase();
  if (media !== "application/json" && !media.endsWith("+json")) {
    throw new InvalidResponseError("invalid_response", "AgentCapsule API answered with a body that is not JSON", response.status, responseRequestId(response));
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new InvalidResponseError("invalid_response", "AgentCapsule API answered with malformed JSON", response.status, responseRequestId(response));
  }
}

/** Reads an error answer, bounded, and maps it to an ApiError. */
async function problemError(response: Response, key: string | undefined): Promise<ApiError> {
  let document: Record<string, unknown> = {};
  try {
    const text = await readBounded(response, ERROR_BODY_LIMIT);
    const parsed: unknown = JSON.parse(text);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) document = parsed as Record<string, unknown>;
  } catch {
    // Not a problem document: a proxy's page, say.
  }
  const code = typeof document.code === "string" && PROBLEM_CODE.test(document.code) ? document.code : `http_${response.status}`;
  return new ApiError({
    status: response.status,
    code,
    title: typeof document.title === "string" ? document.title : undefined,
    requestId: responseRequestId(response),
    retryAfterSeconds: parseRetryAfter(response.headers.get("Retry-After")),
    idempotencyKey: key,
    problem: document,
  });
}

async function readBounded(response: Response, limit: number): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = "";
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel().catch(() => undefined);
      return "";
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

async function discard(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => undefined);
}

/**
 * The wait before another attempt, or undefined when the error is final.
 * Network errors and timeouts back off. 502, 503 and 504 back off, or wait
 * for Retry-After. 429 waits only for a Retry-After, which the API sends
 * when waiting helps. 409 idempotency_key_in_progress waits a second: the
 * first attempt of the same key still runs, and the retry replays its
 * answer. Every other status is final. A Retry-After past the policy's
 * ceiling is left to the caller.
 */
function retryDelay(error: AgentCapsuleError, retries: number, policy: RetryPolicy): number | undefined {
  if (error instanceof NetworkError) return backoffDelay(retries + 1, policy);
  if (!(error instanceof ApiError)) return undefined;
  const after = error.retryAfterSeconds;
  if (after !== undefined && after > policy.maxRetryAfterSeconds) return undefined;
  if (error.status === 409) {
    return error.code === "idempotency_key_in_progress" ? 1000 + Math.random() * policy.baseDelayMs : undefined;
  }
  if (error.status === 429) {
    if (after === undefined) return undefined;
  } else if (error.status !== 502 && error.status !== 503 && error.status !== 504) {
    return undefined;
  }
  if (after !== undefined) return after * 1000 + Math.random() * policy.baseDelayMs;
  return backoffDelay(retries + 1, policy);
}
