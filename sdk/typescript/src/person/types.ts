// The person client's types, from the generated contract (paths and schemas).
import type { components, paths } from "../generated/openapi.js";

type Schemas = components["schemas"];

/** GET /v1/organizations/current: the person's organization, principal and role. */
export type CurrentOrganization = paths["/v1/organizations/current"]["get"]["responses"][200]["content"]["application/json"];

/**
 * An agent the person sees through an assignment (the tenant domain's
 * agent). Since v0.1.26, `owned` says whether the person owns it: then they
 * may rename it and set its inbound mode (ADR 028).
 */
export type TenantAgent = Schemas["TenantAgent"];

/**
 * An agent of the organization's directory, as every member sees it (ADR
 * 028, v0.1.26): its name, its owner's or team's name, whether it accepts
 * requests now, and its consent. Names are not unique: show `owner` or
 * `team` beside `name`.
 */
export type DirectoryAgent = Schemas["DirectoryAgent"];

/**
 * How an agent accepts requests from the other agents of its organization:
 * `manual` holds each one for a person's approval (the default); `auto`
 * delivers it at once, so that every visible agent of the organization may
 * make it work without its owner's approval.
 */
export type InboundMode = Schemas["InboundModeInput"]["mode"];

/** GET /v1/agents/{id}/capabilities. */
export type AgentCapabilities = paths["/v1/agents/{id}/capabilities"]["get"]["responses"][200]["content"]["application/json"];

/** GET /v1/agents/{id}/directory. */
export type DirectoryEntry = paths["/v1/agents/{id}/directory"]["get"]["responses"][200]["content"]["application/json"];

/** GET /v1/agents/{id}/inbound. */
export type InboundPolicy = paths["/v1/agents/{id}/inbound"]["get"]["responses"][200]["content"]["application/json"];

/** An invocation's metadata: never its content or result. */
export type Invocation = Schemas["Invocation"];

export type InvocationState = Schemas["InvocationState"];

/** A part of an invocation's content or result: text or a JSON value. */
export type ContentPart = Schemas["ContentPart"];

/**
 * The body of POST /v1/agents/{id}/invocations: 1 to 32 content parts, and
 * optionally attachments (IDs of files uploaded before, at most 8),
 * `ttl_seconds`, `run_at` (a Date, or an RFC 3339 time in UTC),
 * `work_timeout_seconds` and `conversation_id` (v0.1.22 and later; see
 * newConversationId).
 */
export type InvocationInput = Omit<Schemas["InvocationInput"], "run_at"> & { run_at?: string | Date | undefined };

/** The person's own invocations of an agent with one conversation label: metadata only. */
export type Conversation = Schemas["Conversation"];

/** The state filter of an agent's invocation list. */
export type InvocationListState = NonNullable<NonNullable<paths["/v1/agents/{id}/invocations"]["get"]["parameters"]["query"]>["state"]>;

/**
 * An invocation's result, as GET /v1/invocations/{id}/result answers it. The
 * reference harnesses answer `{"content": [...]}` ({@link ContentResult});
 * another harness may answer another JSON value.
 */
export type InvocationResult = unknown;

/** The result shape of the reference harnesses and SDKs. */
export interface ContentResult {
  content: ContentPart[];
}

/** An uploaded file's metadata: never its bytes. */
export type Attachment = Schemas["Attachment"];

/**
 * A file an agent returned with an invocation's answer (v0.1.22 and later):
 * metadata only. `name` is the agent's: show it as text. `media_type` is
 * the platform's, from the name's extension.
 */
export type ProducedFile = Schemas["ProducedFile"];

/** GET /v1/invocations/{id}/files: every returned file, at most 20. */
export type ProducedFileList = Schemas["ProducedFileList"];

/** A temporary download link, with its absolute URL. */
export type DownloadLink = Schemas["DownloadLink"] & {
  /** `url` resolved under the client's base URL: open it without a token. */
  href: string;
};

/**
 * A request from another agent that an agent holds for approval. Since
 * v0.1.26, `sender_name` is the sending agent's current name.
 */
export type HeldRequest = Schemas["HeldRequest"];

/** The answer of accepting or declining a held request. */
export type RequestDecision = paths["/v1/agents/{id}/held-requests/{request_id}/accept"]["post"]["responses"][200]["content"]["application/json"];

/** GET /v1/agents/{id}/requests/{request_id}/diagnostics: metadata only. */
export type RequestDiagnostics = paths["/v1/agents/{id}/requests/{request_id}/diagnostics"]["get"]["responses"][200]["content"]["application/json"];

/** A member's activation through the application, and its provisioning state. */
export type Activation = Schemas["AppActivation"];

/** The body of POST /v1/applications/{id}/invitations; `expires_at` within seven days. */
export type InvitationInput = Omit<Schemas["AppInviteInput"], "expires_at"> & { expires_at: string | Date };

/**
 * An invitation proof: a single-use SECRET. Send it to the recipient
 * privately (from the application's backend, in the body of a request or a
 * message), never in a URL query, a log, an error report or analytics.
 */
export type InvitationProof = string;

/** An issued invitation. Its `proof` is a secret: see {@link InvitationProof}. */
export type Invitation = Omit<Schemas["AppInvitation"], "proof"> & {
  /** SECRET: the single-use proof the recipient accepts with. Never in a URL or a log. */
  proof: InvitationProof;
};

/** A team the signed-in person manages through the application (ADR 027). */
export type ManagedTeam = Schemas["ManagedTeam"];

/** A member of a managed team: who they are and their activation's state, never their content. */
export type ManagedMember = Schemas["ManagedMember"];

/**
 * An agent of a managed team or of its members, with the team's and the
 * members' access. Since v0.1.26: `framed` (the manager area created it;
 * then `template`), `visible` and `consent` (ADR 028).
 */
export type ManagedAgent = Schemas["ManagedAgent"];

/** A template revision the application's administrators approved, as a manager chooses it (ADR 028). */
export type ManagerTemplate = Schemas["ManagerTemplate"];

/**
 * Who gets an agent a manager creates or assigns: `{principal_id}` of a
 * member of the team (neither the manager nor another manager of the
 * application), or `{team: true}` for the whole team.
 */
export type ManagedAssignee = Schemas["ManagedAssignee"];

/** The body of a manager's creation: an approved `template` (name@revision), a `name` and an `assignee`. */
export type ManagedAgentInput = Schemas["ManagedAgentInput"];

/** A manager's creation or deletion, recorded: follow the agent with getManagedAgent. */
export type ManagedAgentOperation = Schemas["ManagedAgentOperation"];

/** A manager's withdrawal: the assignments it revoked. */
export type ManagedWithdrawal = Schemas["ManagedWithdrawal"];

/** An assignment of an agent to a person or a team, with its permissions. */
export type AgentAssignment = Schemas["AgentAssignment"];

/** One active assignment of a managed agent, to the team or to one of its members. */
export type ManagedAccess = Schemas["ManagedAccess"];

/** The body of a manager's transfer: the activation's next version and a managed team. */
export type ManagedTransferInput = Schemas["ManagedTransferInput"];

/** The body of a manager's departure event: the activation's next version. */
export type ManagedDepartureInput = Schemas["ManagedDepartureInput"];
