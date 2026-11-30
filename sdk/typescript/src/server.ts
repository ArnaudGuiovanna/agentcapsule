/**
 * @agentcapsule/sdk/server: the application-server client, for the
 * application's backend only, and the core.
 */
export * from "./core/index.js";
export { AgentCapsuleBackend, type AgentCapsuleBackendOptions } from "./server/client.js";
// The application-server client's other exports (src/server/*) follow.
