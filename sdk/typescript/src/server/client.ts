import { BaseClient, type ClientOptions } from "../core/client.js";
import { isBrowserLike } from "../core/environment.js";
import { AgentCapsuleError } from "../core/errors.js";

/** The options of the application-server client. */
export interface AgentCapsuleBackendOptions extends ClientOptions {}

/**
 * The client of the application's server: its token is the application's
 * provisioning token (scope application:sync), a secret of the server that
 * must never reach a browser. Building it in a browser throws
 * `browser_not_allowed`.
 */
export class AgentCapsuleBackend extends BaseClient {
  constructor(options: AgentCapsuleBackendOptions) {
    if (isBrowserLike()) {
      throw new AgentCapsuleError(
        "browser_not_allowed",
        "AgentCapsuleBackend holds the application's provisioning token and refuses to run in a browser; use AgentCapsule with the signed-in person's token there",
      );
    }
    super(options);
  }
}
