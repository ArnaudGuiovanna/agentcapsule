/**
 * The signed-in person's session: it holds the tokens in memory, saves them
 * where the application chooses (a SessionStore), refreshes the access token
 * before it expires, and serves as the API client's token provider.
 */
import { AgentCapsuleError } from "../core/errors.js";
import { abortable } from "../core/retry.js";
import type { TokenProvider, TokenRequest } from "../core/token.js";
import type { RequestControl } from "../core/transport.js";
import { type LogoutOptions, type OidcClient, type SignInResult, type SignInTransaction, type TokenSet } from "./client.js";
import { OidcError, SignInRequiredError } from "./errors.js";
import { isObject } from "./http.js";
import type { IdTokenClaims } from "./jwt.js";

/** What a SessionStore keeps. It holds secrets: the tokens. */
export interface StoredSession {
  version: 1;
  issuer: string;
  clientId: string;
  accessToken: string;
  /** In seconds since the epoch. */
  expiresAt: number;
  refreshToken?: string | undefined;
  idToken?: string | undefined;
  scope: string[];
  claims: IdTokenClaims;
}

/**
 * Where a session is kept between page loads, chosen by the application.
 * Without a store, the session lives in memory only. Each method may be
 * asynchronous.
 */
export interface SessionStore {
  load(): StoredSession | undefined | null | Promise<StoredSession | undefined | null>;
  save(session: StoredSession): void | Promise<void>;
  clear(): void | Promise<void>;
}

/** The part of the Web Storage API a store uses (sessionStorage fits). */
export interface WebStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

/**
 * A store over Web Storage. Use `sessionStorage`: it ends with the tab. Avoid
 * `localStorage` for a session with a refresh token: any script of the
 * origin can read it, and it outlives the tab.
 */
export function webStorageStore(storage: WebStorageLike, key = "agentcapsule.session"): SessionStore {
  return {
    load() {
      const text = storage.getItem(key);
      if (text === null) return undefined;
      try {
        return JSON.parse(text) as StoredSession;
      } catch {
        return undefined;
      }
    },
    save(session) {
      storage.setItem(key, JSON.stringify(session));
    },
    clear() {
      storage.removeItem(key);
    },
  };
}

export interface SessionOptions {
  /** The OIDC client of the application. */
  oidc: OidcClient;
  /** Where the session is saved; memory only by default. */
  store?: SessionStore | undefined;
  /** Refreshes the access token when less than this is left. Default 60 s. */
  refreshMarginSeconds?: number | undefined;
}

export interface AccessTokenOptions extends RequestControl {
  /** Refreshes now, even when the access token has time left. */
  forceRefresh?: boolean | undefined;
}

function validStored(value: unknown, oidc: OidcClient): value is StoredSession {
  if (!isObject(value)) return false;
  const claims = value.claims;
  return (
    value.version === 1 &&
    value.issuer === oidc.issuer &&
    value.clientId === oidc.clientId &&
    typeof value.accessToken === "string" &&
    value.accessToken !== "" &&
    typeof value.expiresAt === "number" &&
    Number.isFinite(value.expiresAt) &&
    (value.refreshToken === undefined || typeof value.refreshToken === "string") &&
    (value.idToken === undefined || typeof value.idToken === "string") &&
    Array.isArray(value.scope) &&
    value.scope.every((s) => typeof s === "string") &&
    isObject(claims) &&
    typeof claims.sub === "string"
  );
}

/** The signed-in person's tokens, refreshed on demand. */
export class Session {
  readonly oidc: OidcClient;
  readonly #store: SessionStore | undefined;
  readonly #margin: number;
  #state: StoredSession | undefined;
  #loaded: Promise<StoredSession | undefined> | undefined;
  #refreshing: Promise<StoredSession> | undefined;

  /**
   * The client's token provider: `new AgentCapsule({ ..., token: session.tokenProvider })`.
   * It refreshes a token close to expiry, and refreshes once when the API
   * refuses the token. A refused refresh throws SignInRequiredError.
   */
  readonly tokenProvider: TokenProvider;

  constructor(options: SessionOptions) {
    if (!options || typeof options.oidc?.refresh !== "function") throw new AgentCapsuleError("invalid_configuration", "a session needs its OidcClient");
    this.oidc = options.oidc;
    this.#store = options.store;
    this.#margin = options.refreshMarginSeconds ?? 60;
    if (!Number.isFinite(this.#margin) || this.#margin < 0) throw new AgentCapsuleError("invalid_configuration", "refreshMarginSeconds is a non-negative number");
    this.tokenProvider = (request: TokenRequest) => this.accessToken({ forceRefresh: request.refresh && request.reason === "rejected" });
  }

  /** True once a sign-in finished or a stored session was restored. */
  get signedIn(): boolean {
    return this.#state !== undefined;
  }

  /** The person's validated ID token claims (sub, email, name...). */
  get claims(): IdTokenClaims | undefined {
    return this.#state?.claims;
  }

  /** The scopes the issuer granted. */
  get scopes(): readonly string[] {
    return this.#state?.scope ?? [];
  }

  /** Reads the store; true when it held a session of this client. */
  async restore(): Promise<boolean> {
    return (await this.#current()) !== undefined;
  }

  /** Finishes a sign-in (see OidcClient.finishSignIn) and holds its tokens. */
  async finishSignIn(callbackUrl: string | URL, transaction: SignInTransaction, control: RequestControl = {}): Promise<IdTokenClaims> {
    const result = await this.oidc.finishSignIn(callbackUrl, transaction, control);
    await this.start(result);
    return result.claims;
  }

  /** Holds the tokens of a sign-in made with this session's OidcClient. */
  async start(result: SignInResult): Promise<void> {
    if (!isObject(result) || !isObject(result.claims) || typeof result.accessToken !== "string") {
      throw new AgentCapsuleError("invalid_argument", "start() takes the result of OidcClient.finishSignIn");
    }
    await this.#hold({
      version: 1,
      issuer: this.oidc.issuer,
      clientId: this.oidc.clientId,
      accessToken: result.accessToken,
      expiresAt: result.expiresAt,
      refreshToken: result.refreshToken,
      idToken: result.idToken,
      scope: [...result.scope],
      claims: result.claims,
    });
  }

  /**
   * The current access token, refreshed first when less than the margin is
   * left or when `forceRefresh` asks. Concurrent callers share one refresh.
   * When the issuer cannot be reached, a token that has not expired is
   * still returned, unless a refresh was forced.
   */
  async accessToken(options: AccessTokenOptions = {}): Promise<string> {
    const current = await this.#current();
    if (!current) throw new SignInRequiredError("nobody is signed in: start a sign-in");
    const now = Date.now() / 1000;
    if (!options.forceRefresh && current.expiresAt - now > this.#margin) return current.accessToken;
    if (!current.refreshToken) {
      if (!options.forceRefresh && current.expiresAt > now) return current.accessToken;
      await this.#forget();
      throw new SignInRequiredError("the session has no refresh token and its access token has expired: sign in again");
    }
    try {
      return (await this.#refresh(current, options)).accessToken;
    } catch (error) {
      if (!options.forceRefresh && !(error instanceof SignInRequiredError) && current.expiresAt - Date.now() / 1000 > 5 && !options.signal?.aborted) {
        return current.accessToken;
      }
      throw error;
    }
  }

  /**
   * Forgets the session here and in the store, and returns the issuer's
   * logout URL to send the person to (undefined when the issuer offers
   * none). The issuer then ends its session and its refresh tokens.
   */
  async signOut(options: Omit<LogoutOptions, "idTokenHint"> = {}, control: RequestControl = {}): Promise<string | undefined> {
    const idTokenHint = (await this.#current())?.idToken;
    await this.#forget();
    try {
      return await this.oidc.logoutUrl({ ...options, idTokenHint }, control);
    } catch (error) {
      if (error instanceof OidcError && error.code === "logout_unavailable") return undefined;
      throw error;
    }
  }

  #current(): Promise<StoredSession | undefined> {
    if (this.#state) return Promise.resolve(this.#state);
    if (!this.#loaded) this.#loaded = this.#load();
    return this.#loaded;
  }

  async #load(): Promise<StoredSession | undefined> {
    if (!this.#store) return undefined;
    let stored: unknown;
    try {
      stored = await this.#store.load();
    } catch {
      stored = undefined;
    }
    if (stored === undefined || stored === null) return undefined;
    if (!validStored(stored, this.oidc)) {
      await Promise.resolve()
        .then(() => this.#store?.clear())
        .catch(() => undefined);
      return undefined;
    }
    // A sign-in may have finished while the store was read.
    this.#state ??= stored;
    return this.#state;
  }

  #refresh(current: StoredSession, control: RequestControl): Promise<StoredSession> {
    if (!this.#refreshing) {
      const refreshing = (async () => {
        try {
          // Shared by every caller: one caller's signal does not cancel it.
          const tokens: TokenSet = await this.oidc.refresh(current.refreshToken!, { timeoutMs: control.timeoutMs, subject: current.claims.sub });
          const next: StoredSession = {
            ...current,
            accessToken: tokens.accessToken,
            expiresAt: tokens.expiresAt,
            refreshToken: tokens.refreshToken ?? current.refreshToken,
            idToken: tokens.idToken ?? current.idToken,
            scope: tokens.scope.length > 0 ? tokens.scope : current.scope,
            claims: tokens.claims ?? current.claims,
          };
          await this.#hold(next);
          return next;
        } catch (error) {
          if (error instanceof SignInRequiredError) await this.#forget();
          throw error;
        } finally {
          this.#refreshing = undefined;
        }
      })();
      this.#refreshing = refreshing;
    }
    return abortable(this.#refreshing, control.signal);
  }

  async #hold(session: StoredSession): Promise<void> {
    this.#state = session;
    this.#loaded = Promise.resolve(session);
    await this.#store?.save(session);
  }

  async #forget(): Promise<void> {
    this.#state = undefined;
    this.#loaded = Promise.resolve(undefined);
    await this.#store?.clear();
  }
}
