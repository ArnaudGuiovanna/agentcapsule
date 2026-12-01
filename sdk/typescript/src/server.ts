/**
 * @agentcapsule/sdk/server: the application-server client, for the
 * application's backend only, and the core.
 */
export * from "./core/index.js";
export { AgentCapsuleBackend, type AgentCapsuleBackendOptions } from "./server/client.js";
// The application-server client's other exports (src/server/*) follow.
export type { AgentCapsuleBackendConnectionOptions } from "./server/client.js";
export { BackendTokenRejectedError, MemberNotManageableError, MembershipEventError, ReactivationRefusedError, StaleEventError } from "./server/errors.js";
export type * from "./server/types.js";
export { parseAppConnection, type AllowedTeam, type AppConnection, type AppConnectionPolicy } from "./person/connection.js";
