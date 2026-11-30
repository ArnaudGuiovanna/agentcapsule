import { BaseClient, type ClientOptions } from "../core/client.js";

/** The options of the signed-in person's client. */
export interface AgentCapsuleOptions extends ClientOptions {}

/**
 * The client of the person signed in to the application, in a browser or on
 * the application's server: its token is the person's OIDC access token, and
 * every call is checked by the platform against that person's rights.
 */
export class AgentCapsule extends BaseClient {
  constructor(options: AgentCapsuleOptions) {
    super(options);
  }
}
