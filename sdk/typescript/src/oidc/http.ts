/**
 * Requests to the OIDC issuer: discovery, key set and token endpoint. They
 * go to the issuer, not to the AgentCapsule API, so they do not use the
 * API transport. No credential cookie is sent, redirects are refused, and
 * bodies are read with a size bound.
 */
import { AgentCapsuleError, NetworkError } from "../core/errors.js";
import { AttemptController, throwIfAborted } from "../core/retry.js";
import type { FetchLike, RequestControl } from "../core/transport.js";
import { isLoopbackHost } from "../core/url.js";
import { OidcError, type SignInErrorCode } from "./errors.js";

export interface IssuerHttp {
  fetch: FetchLike;
  timeoutMs: number;
  allowInsecureLoopback: boolean;
}

export interface IssuerAnswer {
  status: number;
  /** The decoded JSON body, or undefined when the body is not JSON. */
  body: unknown;
}

const BODY_LIMIT = 512 * 1024;

/**
 * Checks an issuer URL (issuer, endpoint, redirect URI): HTTPS, or plain HTTP
 * to a loopback address when allowed; no credentials and no fragment; with
 * `noQuery`, no query either. Returns the URL as written.
 */
export function checkHttpsUrl(raw: unknown, allowInsecureLoopback: boolean, noQuery: boolean): string | undefined {
  if (typeof raw !== "string" || raw.length > 2048 || /[\s*]/.test(raw)) return undefined;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return undefined;
  }
  const plainLoopback = url.protocol === "http:" && allowInsecureLoopback && isLoopbackHost(url.hostname);
  if ((url.protocol !== "https:" && !plainLoopback) || !url.hostname || url.username || url.password || raw.includes("#")) return undefined;
  if (noQuery && raw.includes("?")) return undefined;
  return raw;
}

/** Sends one request to the issuer and decodes its JSON answer. */
export async function issuerRequest(
  http: IssuerHttp,
  url: string,
  init: { method: "GET" | "POST"; form?: URLSearchParams },
  control: RequestControl,
  failure: SignInErrorCode,
): Promise<IssuerAnswer> {
  throwIfAborted(control.signal);
  const attempt = new AttemptController(control.signal, control.timeoutMs ?? http.timeoutMs);
  try {
    const headers = new Headers({ Accept: "application/json" });
    if (init.form) headers.set("Content-Type", "application/x-www-form-urlencoded");
    let response: Response;
    try {
      response = await http.fetch(url, {
        method: init.method,
        headers,
        body: init.form ? init.form.toString() : null,
        signal: attempt.signal,
        redirect: "manual",
        credentials: "omit",
        referrerPolicy: "no-referrer",
      });
    } catch (error) {
      if (control.signal?.aborted) throw control.signal.reason;
      throw attempt.timedOut
        ? new NetworkError("timeout", "the identity provider did not answer in time")
        : new NetworkError("network_error", "the identity provider could not be reached", { cause: error });
    }
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      await response.body?.cancel().catch(() => undefined);
      throw new OidcError(failure, `the identity provider answered a redirect (${response.status}); the SDK does not follow one`, { status: response.status });
    }
    let text: string;
    try {
      text = await readBounded(response, BODY_LIMIT);
    } catch (error) {
      if (control.signal?.aborted) throw control.signal.reason;
      if (error instanceof AgentCapsuleError) throw error;
      throw new NetworkError(attempt.timedOut ? "timeout" : "network_error", "the identity provider's answer was cut", { cause: error });
    }
    let body: unknown;
    const media = (response.headers.get("Content-Type") ?? "").split(";")[0]!.trim().toLowerCase();
    if (media === "application/json" || media.endsWith("+json")) {
      try {
        body = JSON.parse(text);
      } catch {
        body = undefined;
      }
    }
    return { status: response.status, body };
  } finally {
    attempt.dispose();
  }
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
      throw new AgentCapsuleError("invalid_response", "the identity provider's answer is too large");
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

/** True for a plain JSON object. */
export function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
