/**
 * @agentcapsule/sdk: the signed-in person's client and the core.
 * The application-server client is in @agentcapsule/sdk/server, so that a
 * browser bundle never includes it.
 */
export * from "./core/index.js";
export { AgentCapsule, newConversationId, type AgentCapsuleOptions } from "./person/client.js";
// The person client's other exports (src/person/*) follow.
export type {
  ActivationWaitOptions,
  AgentCapsuleConnectionOptions,
  AppMutationControl,
  AppRequestControl,
  AttachmentFile,
  DirectoryFilter,
  InvocationFilter,
  InvocationWaitOptions,
  LinkOptions,
  ListOptions,
  ManagedListOptions,
  PageOptions,
  UploadOptions,
} from "./person/client.js";
export { parseAppConnection, type AllowedTeam, type AppConnection, type AppConnectionPolicy } from "./person/connection.js";
export { AccessRevokedError, ActivationFailedError, ActivationRequiredError, PersonErrorCode, type RevokedReason } from "./person/errors.js";
export {
  InvocationStream,
  type DeltaEvent,
  type EndEvent,
  type FollowOptions,
  type InvocationEvent,
  type InvocationOutcome,
  type ResetEvent,
  type StateEvent,
  type StepEvent,
  type TruncatedEvent,
} from "./person/follow.js";
export type * from "./person/types.js";
export * from "./oidc/index.js";
// Requests between agents, as each side sees them (ADR 026).
export { FINAL_REQUEST_STATES } from "./person/requests.js";
export type * from "./person/requests.js";
