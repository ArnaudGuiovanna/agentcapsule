import { AgentCapsuleError } from "./errors.js";

export interface BaseUrlOptions {
  /**
   * Allows plain `http:` to a loopback address (127.0.0.0/8, ::1, localhost),
   * for tests and a development API. Every other base URL must be HTTPS.
   */
  allowInsecureLoopback?: boolean | undefined;
}

function configuration(message: string): AgentCapsuleError {
  return new AgentCapsuleError("invalid_configuration", message);
}

/** True for localhost, 127.0.0.0/8 and ::1. */
export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (host === "localhost" || host === "[::1]") return true;
  const octets = host.split(".");
  return octets.length === 4 && octets[0] === "127" && octets.every((o) => /^(0|[1-9][0-9]{0,2})$/.test(o) && Number(o) <= 255);
}

/**
 * Checks the installation's base URL and returns it without a trailing slash.
 * HTTPS is required; credentials, a query and a fragment are refused. A path
 * prefix is kept, for an API served under one.
 */
export function normalizeBaseUrl(baseUrl: string | URL, options: BaseUrlOptions = {}): string {
  let url: URL;
  try {
    url = new URL(String(baseUrl));
  } catch {
    throw configuration("the base URL is not an absolute URL");
  }
  if (url.protocol === "http:") {
    if (!options.allowInsecureLoopback || !isLoopbackHost(url.hostname)) {
      throw configuration("the base URL must use HTTPS; plain HTTP is allowed only to a loopback address, with allowInsecureLoopback");
    }
  } else if (url.protocol !== "https:") {
    throw configuration("the base URL must use HTTPS");
  }
  if (url.username || url.password || url.search || url.hash || String(baseUrl).includes("#") || String(baseUrl).includes("?")) {
    throw configuration("the base URL takes no credentials, query or fragment");
  }
  return url.origin + url.pathname.replace(/\/+$/, "");
}

/**
 * Builds an API path from a template, encoding each interpolated segment:
 * apiPath`/v1/agents/${id}/invocations`. A segment that is empty, `.`, `..`,
 * or holds a slash, a backslash or a control character is refused, so that an
 * identifier can never change the route.
 */
export function apiPath(strings: TemplateStringsArray, ...segments: Array<string | number>): string {
  let out = strings[0] ?? "";
  segments.forEach((segment, index) => {
    const value = String(segment);
    if (value === "" || value === "." || value === ".." || /[/\\\u0000-\u001f\u007f]/.test(value)) {
      throw new AgentCapsuleError("invalid_argument", "a path segment is empty, a dot segment, or holds a slash or a control character");
    }
    out += encodeURIComponent(value) + (strings[index + 1] ?? "");
  });
  checkApiPath(out);
  return out;
}

/**
 * Throws unless the path is a canonical API path under /v1/: no query,
 * fragment, empty or dot segment, trailing slash or encoded slash, which the
 * API refuses with 400 invalid_path.
 */
export function checkApiPath(path: string): string {
  const segments = path.split("/");
  if (
    !path.startsWith("/v1/") ||
    /[?#\\\s]/.test(path) ||
    /%2f|%5c/i.test(path) ||
    segments.slice(1).some((s) => s === "" || s === "." || s === "..")
  ) {
    throw new AgentCapsuleError("invalid_argument", "an API path is a clean path under /v1/, without query or fragment");
  }
  return path;
}
