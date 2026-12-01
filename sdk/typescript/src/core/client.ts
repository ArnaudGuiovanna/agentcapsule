import { AgentCapsuleError } from "./errors.js";
import type { TokenProvider } from "./token.js";
import { Transport, type ApiVersion, type RequestControl, type TransportOptions } from "./transport.js";

/** The options of both clients. */
export interface ClientOptions extends Omit<TransportOptions, "token"> {
  /** The bearer token, or a function called before each attempt. */
  token: TokenProvider;
}

/**
 * What both clients share: one transport, built from the options. The
 * person client (src/person) and the application-server client (src/server)
 * extend it and call `this.transport`.
 */
export abstract class BaseClient {
  /** The transport the client's calls go through. */
  protected readonly transport: Transport;

  constructor(options: ClientOptions) {
    if (!options || (typeof options.token !== "string" && typeof options.token !== "function")) {
      throw new AgentCapsuleError("invalid_configuration", "a client needs a token: a string, or a function that returns one");
    }
    this.transport = new Transport(options);
  }

  /** The installation's base URL, without a trailing slash. */
  get baseUrl(): string {
    return this.transport.baseUrl;
  }

  /**
   * The absolute URL of an API path under the base URL, such as a download
   * link's `url` (`/v1/downloads/dl_…`), which opens without a token.
   */
  resolveUrl(path: string): string {
    return this.transport.resolveUrl(path);
  }

  /** Checks now that the API speaks this SDK's major version. */
  checkCompatibility(control?: RequestControl): Promise<ApiVersion> {
    return this.transport.checkCompatibility(control);
  }
}
