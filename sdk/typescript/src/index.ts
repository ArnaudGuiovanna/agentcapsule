/**
 * @agentcapsule/sdk: the signed-in person's client and the core.
 * The application-server client is in @agentcapsule/sdk/server, so that a
 * browser bundle never includes it.
 */
export * from "./core/index.js";
export { AgentCapsule, type AgentCapsuleOptions } from "./person/client.js";
// The person client's other exports (src/person/*) follow.
