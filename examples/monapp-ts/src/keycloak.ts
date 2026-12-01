/**
 * TEST ONLY: a minimal browser for the bundled Keycloak realm. It plays the
 * person's browser between OidcClient.startSignIn() and finishSignIn(): it
 * opens the authorization URL, fills the realm's password form with a test
 * member's credentials, and returns the redirect to the application's
 * callback without following it. The SDK does everything else (discovery,
 * state, nonce, PKCE, code exchange, ID token checks).
 *
 * A real application sends the person to the issuer's page instead; never
 * collect a person's password in an application.
 */

/** The fetch this browser uses; the global fetch by default. */
export type BrowserFetch = (input: string, init: RequestInit) => Promise<Response>;

export interface PasswordCredentials {
  username: string;
  password: string;
}

export interface LoginForm {
  /** The absolute URL the form posts to, entities decoded. */
  action: string;
  /** The form's hidden inputs, in order. */
  hidden: Array<[string, string]>;
}

const MAX_HOPS = 8;
const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", "#39": "'" };

/** Decodes the HTML character references an attribute value may hold. */
export function decodeEntities(text: string): string {
  return text.replace(/&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|[a-zA-Z]{2,8}|#39);/g, (match, name: string) => {
    if (name.startsWith("#x")) return String.fromCodePoint(Number.parseInt(name.slice(2), 16));
    if (name.startsWith("#") && name !== "#39") return String.fromCodePoint(Number.parseInt(name.slice(1), 10));
    return ENTITIES[name] ?? match;
  });
}

/** The attributes of one start tag (`<input ...>`), names lower-cased, values decoded. */
export function attributes(tag: string): Map<string, string> {
  const found = new Map<string, string>();
  const body = tag.replace(/^<\s*[a-zA-Z0-9-]+/, "").replace(/\/?>$/, "");
  const pattern = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  for (const m of body.matchAll(pattern)) {
    const name = m[1]!.toLowerCase();
    if (!found.has(name)) found.set(name, decodeEntities(m[2] ?? m[3] ?? m[4] ?? ""));
  }
  return found;
}

/**
 * Finds the realm's password form (`<form id="kc-form-login">`) in a page:
 * its action and hidden inputs. Undefined when the page has none.
 */
export function parseLoginForm(html: string, pageUrl: string): LoginForm | undefined {
  for (const open of html.matchAll(/<form\b[^>]*>/gi)) {
    const attrs = attributes(open[0]);
    if (attrs.get("id") !== "kc-form-login") continue;
    const actionText = attrs.get("action");
    if (!actionText) return undefined;
    const start = open.index! + open[0].length;
    const end = html.indexOf("</form>", start);
    const inner = html.slice(start, end < 0 ? undefined : end);
    const hidden: Array<[string, string]> = [];
    for (const input of inner.matchAll(/<input\b[^>]*>/gi)) {
      const a = attributes(input[0]);
      const name = a.get("name");
      if ((a.get("type") ?? "").toLowerCase() === "hidden" && name) hidden.push([name, a.get("value") ?? ""]);
    }
    return { action: new URL(actionText, pageUrl).href, hidden };
  }
  return undefined;
}

/** The page's title or Keycloak page ID, to name where a sign-in stopped (never its content). */
function pageName(html: string): string {
  const body = /<body\b[^>]*>/i.exec(html)?.[0];
  const id = body ? attributes(body).get("data-page-id") : undefined;
  return id && /^[A-Za-z0-9_-]{1,64}$/.test(id) ? `the page ${id}` : "an unknown page";
}

/** A cookie jar for one origin: the issuer's, all of whose paths share it. */
class CookieJar {
  readonly #cookies = new Map<string, string>();

  store(response: Response): void {
    const headers = response.headers as Headers & { getSetCookie?: () => string[] };
    const lines = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
    for (const line of lines) {
      const [pair, ...attrs] = line.split(";");
      const eq = pair!.indexOf("=");
      if (eq <= 0) continue;
      const name = pair!.slice(0, eq).trim();
      const value = pair!.slice(eq + 1).trim();
      const expired = attrs.some((a) => {
        const [k, v] = a.split("=").map((s) => s.trim());
        if (k?.toLowerCase() === "max-age") return Number(v) <= 0;
        if (k?.toLowerCase() === "expires") return v !== undefined && Date.parse(v) <= Date.now();
        return false;
      });
      if (expired || value === "") this.#cookies.delete(name);
      else this.#cookies.set(name, value);
    }
  }

  header(): string | undefined {
    if (this.#cookies.size === 0) return undefined;
    return [...this.#cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

/**
 * One browser: one cookie jar, so one Keycloak session. A new browser makes
 * a new, separate session (another `sid`).
 */
export class TestBrowser {
  readonly #issuerOrigin: string;
  readonly #callback: URL;
  readonly #fetch: BrowserFetch;
  readonly #timeoutMs: number;
  readonly #jar = new CookieJar();

  constructor(issuer: string, redirectUri: string, options: { fetch?: BrowserFetch | undefined; timeoutMs?: number | undefined } = {}) {
    const origin = new URL(issuer);
    if (origin.protocol !== "https:") throw new Error("the issuer is an HTTPS URL");
    this.#issuerOrigin = origin.origin;
    this.#callback = new URL(redirectUri);
    this.#fetch = options.fetch ?? ((input, init) => fetch(input, init));
    this.#timeoutMs = options.timeoutMs ?? 20_000;
  }

  /**
   * Opens the authorization URL from startSignIn(), signs in with the
   * password form, and returns the callback URL the issuer redirected to,
   * unfollowed, for finishSignIn().
   */
  async authorize(authorizationUrl: string, credentials: PasswordCredentials): Promise<string> {
    let answer = await this.#open(authorizationUrl, { method: "GET" });
    if (answer.callback) return answer.callback;
    const form = parseLoginForm(answer.html, answer.url);
    if (!form) throw new Error(`the sign-in did not show the realm's password form but ${pageName(answer.html)}`);
    if (new URL(form.action).origin !== this.#issuerOrigin) throw new Error("the password form posts to another origin than the issuer's");
    const body = new URLSearchParams(form.hidden);
    body.set("username", credentials.username);
    body.set("password", credentials.password);
    answer = await this.#open(form.action, { method: "POST", body: body.toString(), headers: { "Content-Type": "application/x-www-form-urlencoded" } });
    if (answer.callback) return answer.callback;
    if (parseLoginForm(answer.html, answer.url)) throw new Error("the identity provider did not accept the test member's credentials");
    throw new Error(`the sign-in stopped at ${pageName(answer.html)} instead of the callback`);
  }

  /**
   * Sends one request and follows redirects on the issuer's origin. A
   * redirect to the callback ends it, unfollowed; any other origin is
   * refused.
   */
  async #open(url: string, init: { method: string; body?: string; headers?: Record<string, string> }): Promise<{ url: string; html: string; callback?: string }> {
    let target = url;
    let request = init;
    for (let hop = 0; hop < MAX_HOPS; hop++) {
      if (new URL(target).origin !== this.#issuerOrigin) throw new Error("the sign-in tried to leave the issuer's origin");
      const headers: Record<string, string> = { Accept: "text/html", ...request.headers };
      const cookie = this.#jar.header();
      if (cookie) headers.Cookie = cookie;
      const response = await this.#fetch(target, {
        method: request.method,
        headers,
        body: request.body,
        redirect: "manual",
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
      this.#jar.store(response);
      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel();
        const location = response.headers.get("location");
        if (!location) throw new Error(`the issuer answered HTTP ${response.status} without a location`);
        const next = new URL(location, target);
        if (next.origin === this.#callback.origin && next.pathname === this.#callback.pathname) return { url: target, html: "", callback: next.href };
        target = next.href;
        request = { method: "GET" };
        continue;
      }
      if (response.status !== 200) {
        await response.body?.cancel();
        throw new Error(`the issuer answered HTTP ${response.status}`);
      }
      return { url: target, html: await response.text() };
    }
    throw new Error("the sign-in redirected too many times");
  }
}
