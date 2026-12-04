import { BaseClient, type ClientOptions } from "../core/client.js";
import { webCrypto } from "../core/encoding.js";
import { AgentCapsuleError, InvalidResponseError } from "../core/errors.js";
import { DEFAULT_PAGE_SIZE, paginate, toPage, type Page, type PageResponse } from "../core/pagination.js";
import { sleep, throwIfAborted } from "../core/retry.js";
import { resolveToken, type TokenProvider } from "../core/token.js";
import type { ApiResponse, MutationControl, Query, RawBody, RequestControl, RequestOptions } from "../core/transport.js";
import { apiPath } from "../core/url.js";
import type { components } from "../generated/openapi.js";
import type { AppConnection } from "./connection.js";
import { ActivationFailedError, personError } from "./errors.js";
import { InvocationStream, type FollowOptions } from "./follow.js";
import {
  FINAL_REQUEST_STATES,
  type ActivityFollowOptions,
  type ActivityOptions,
  type BriefShare,
  type InvocationBriefShare,
  type ReceivedRequest,
  type RequestActivity,
  type SentRequest,
} from "./requests.js";
import type {
  Activation,
  AgentAssignment,
  AgentCapabilities,
  Attachment,
  Conversation,
  CurrentOrganization,
  DirectoryAgent,
  DirectoryEntry,
  DownloadLink,
  HeldRequest,
  InboundMode,
  InboundPolicy,
  Invitation,
  InvitationInput,
  InvitationProof,
  Invocation,
  InvocationInput,
  InvocationListState,
  ManagedAgent,
  ManagedAgentInput,
  ManagedAgentOperation,
  ManagedAssignee,
  ManagedDepartureInput,
  ManagedMember,
  ManagedTeam,
  ManagedTransferInput,
  ManagedWithdrawal,
  ManagerTemplate,
  ProducedFile,
  ProducedFileList,
  RequestDecision,
  RequestDiagnostics,
  TenantAgent,
} from "./types.js";

/** The release that first serves the files an agent returns (`x-since` of listInvocationFiles). */
const FILES_SINCE = "v0.1.22";
/** The release that first serves the organization's directory (`x-since` of listDirectoryAgents, ADR 028). */
const DIRECTORY_SINCE = "v0.1.26";
/**
 * The release that first serves an owner's settings to an application
 * token: renameAgent, and setInboundMode, whose route only administrators
 * used before (ADR 028).
 */
const OWNER_SETTINGS_SINCE = "v0.1.26";
/** The release that first serves the agents a manager creates and sets (ADR 028). */
const MANAGED_AGENTS_SINCE = "v0.1.26";
const DIRECTORY_PAGE = 100;

/** The options of the signed-in person's client. */
export interface AgentCapsuleOptions extends ClientOptions {
  /**
   * The application's ID (`application_id` of the app connection): the
   * default of the invitation and activation calls.
   */
  applicationId?: string | undefined;
}

/** What `fromConnection` takes besides the app connection. */
export type AgentCapsuleConnectionOptions = Omit<AgentCapsuleOptions, "baseUrl" | "applicationId">;

/** Reading a whole list, page after page. */
export interface ListOptions extends RequestControl {
  /** Items per request, 1 to 200. Default 100. */
  pageSize?: number | undefined;
  /** Start after this item's ID. */
  after?: string | undefined;
}

/** Reading one page of a list. */
export interface PageOptions {
  /** The previous page's `nextCursor`. */
  after?: string | undefined;
  /** Items in the page, 1 to 200. Default 100. */
  limit?: number | undefined;
}

/** A call scoped to the application. */
export interface AppRequestControl extends RequestControl {
  /** Default: the client's `applicationId`. */
  applicationId?: string | undefined;
}

export interface AppMutationControl extends MutationControl {
  /** Default: the client's `applicationId`. */
  applicationId?: string | undefined;
}

export interface LinkOptions extends RequestControl {
  /** How long the link works: 30 to 900 seconds; 300 by default. Never past the token's expiry. */
  ttlSeconds?: number | undefined;
}

/** A file to upload before the invocation that cites it. */
export interface AttachmentFile {
  /** The bytes: a Blob or File, an ArrayBuffer, a typed array, or text (UTF-8). At most 8 MiB. */
  data: Blob | ArrayBuffer | ArrayBufferView | string;
  /** The file name; default the File's name. No slash, backslash or control character; 200 bytes at most. */
  name?: string | undefined;
  /** The media type; default the Blob's type, text/plain for text, else application/octet-stream. */
  mediaType?: string | undefined;
  /** The SHA-256 of the bytes, in hex; computed by default. The API refuses a file that differs. */
  sha256?: string | undefined;
}

export interface UploadOptions extends MutationControl {
  /** How long the file waits for its invocation: 60 to 86,400 seconds; 3,600 by default. */
  ttlSeconds?: number | undefined;
  /** Computes the SHA-256 to send when `sha256` is not given. Default true. */
  computeSha256?: boolean | undefined;
}

export interface InvocationWaitOptions extends RequestControl {
  /** The first wait between two reads. Default 1,000 ms (the API's Retry-After). */
  initialDelayMs?: number | undefined;
  /** The longest wait between two reads. Default 10,000 ms. */
  maxDelayMs?: number | undefined;
  /** Called with each state read. */
  onUpdate?: ((invocation: Invocation) => void) | undefined;
}

export interface ActivationWaitOptions extends AppRequestControl {
  /** The shortest wait between two reads. Default 1,000 ms. */
  minDelayMs?: number | undefined;
  /** The longest wait between two reads. Default 60,000 ms. */
  maxDelayMs?: number | undefined;
  /** Called with each state read (preparing, waiting_capacity with its reason...). */
  onUpdate?: ((activation: Activation) => void) | undefined;
}

/** A page of a managed team's list: 1 to 100 items (ADR 027). */
export interface ManagedListOptions extends ListOptions {
  /** Default: the client's `applicationId`. */
  applicationId?: string | undefined;
}

/** The release that first serves the manager area (`x-since` of its operations). */
const MANAGER_AREA_SINCE = "v0.1.22";
const MANAGED_PAGE = 100;

const PROOF = /^[!-~]{1,512}$/;
/** The release that first serves the requests between agents' views (ADR 026). */
const REQUESTS_SINCE = "v0.1.22";
/** A conversation label (`conversation_id`): 1 to 64 ASCII letters, digits, _ and -. */
const CONVERSATION = /^[A-Za-z0-9_-]{1,64}$/;
/** A position in the conversation list (a conversation's `cursor`): opaque. */
const CONVERSATION_CURSOR = /^c\.[A-Za-z0-9_-]{1,198}$/;
/** The release that first serves conversation labels and lists (`x-since` of listAgentConversations). */
const CONVERSATIONS_SINCE = "v0.1.22";
const DIGEST = /^[0-9a-fA-F]{64}$/;
const MEDIA_TYPE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$/;
const DOWNLOAD = /^\/v1\/downloads\/[A-Za-z0-9_-]{1,8192}$/;

function argument(message: string): AgentCapsuleError {
  return new AgentCapsuleError("invalid_argument", message);
}

/**
 * A new conversation label: `conv_` and 128 random bits in hex. Give it as
 * `conversation_id` to each invocation of the conversation. Being random, it
 * keeps one conversation from continuing another by chance in an agent that
 * keeps one history per conversation (the Pi agent does).
 *
 * A label separates histories, not people. An agent's tools may read all it
 * remembers (Pi's read and bash tools can read every conversation's
 * session), so every person who may invoke a shared agent can reach every
 * conversation it holds. Only a personal agent keeps a person's
 * conversations from others.
 */
export function newConversationId(): string {
  const bytes = webCrypto().getRandomValues(new Uint8Array(16));
  return "conv_" + [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function checkConversation(value: unknown, name: string): string {
  if (typeof value !== "string" || !CONVERSATION.test(value)) throw argument(`${name} is 1 to 64 ASCII letters, digits, _ and -`);
  return value;
}

/** The conversation list's `after`: a conversation's `cursor`, or a label as before. */
function checkConversationAfter(value: unknown): string {
  if (typeof value === "string" && CONVERSATION_CURSOR.test(value)) return value;
  return checkConversation(value, "after");
}

/** Only what a caller may set on a request: never its method or path. */
function controlOf(control: RequestControl | undefined): RequestControl {
  return { signal: control?.signal, timeoutMs: control?.timeoutMs };
}

function mutationOf(control: MutationControl | undefined): MutationControl {
  return { ...controlOf(control), idempotencyKey: control?.idempotencyKey };
}

function checkVersion(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) throw argument("version is the activation's next version, a whole number from 1");
  return value;
}

function checkManagedLimit(limit: unknown): number {
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > MANAGED_PAGE) throw argument("a page of a managed team holds 1 to 100 items");
  return limit;
}

/**
 * A name set from v0.1.26 on, as the API checks it (ADR 028 §3.1): 1 to 60
 * characters (code points) and at most 240 bytes of UTF-8, without leading
 * or trailing white space, and without a character that changes how a name
 * shows: controls, format characters (bidi embeddings, overrides, isolates
 * and marks, zero-width characters, the byte-order mark), line and
 * paragraph separators. A lone surrogate is refused too: it has no UTF-8.
 */
function checkAgentName(name: unknown): string {
  if (typeof name !== "string" || name === "" || name.trim() !== name || /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(name) ||
    [...name].length > 60 || new TextEncoder().encode(name).length > 240) {
    throw argument("an agent name is 1 to 60 characters and 240 bytes of UTF-8, without leading or trailing space, and without control, format (bidi, zero-width) or line separator characters");
  }
  return name;
}

function checkInboundMode(mode: unknown): InboundMode {
  if (mode !== "auto" && mode !== "manual") throw argument("an inbound mode is 'auto' or 'manual'");
  return mode;
}

/** The body of an assignee: the fields the contract allows, and only them. */
function assigneeOf(assignee: unknown): ManagedAssignee {
  const a = (assignee !== null && typeof assignee === "object" ? assignee : {}) as { principal_id?: unknown; team?: unknown };
  const principal = a.principal_id;
  if (a.team === undefined && typeof principal === "string" && principal !== "" && principal.length <= 100) return { principal_id: principal };
  if (principal === undefined && a.team === true) return { team: true };
  throw argument("an assignee is {principal_id} of a member of the team (1 to 100 characters), or {team: true}");
}

function checkTemplateRevision(template: unknown): string {
  if (typeof template !== "string" || [...template].length < 3 || [...template].length > 112) {
    throw argument("template is an approved revision, name@revision, as listManagerTemplates gives it");
  }
  return template;
}

function checkDirectoryLimit(limit: unknown): number {
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > DIRECTORY_PAGE) throw argument("a page of the directory holds 1 to 100 items");
  return limit;
}

/** The directory's filter; an empty `q` keeps every agent. */
function directoryQuery(filter: DirectoryFilter | undefined): Query {
  const q = filter?.q;
  if (q === undefined || q === "") return {};
  if (typeof q !== "string" || [...q].length > 60) throw argument("q is 1 to 60 characters");
  return { q };
}

/** The directory's keyset cursor: the last item's `agent_id`. */
function directoryCursor(item: DirectoryAgent): string {
  const id = (item as { agent_id?: unknown } | null)?.agent_id;
  if (typeof id !== "string" || id === "") throw new InvalidResponseError("invalid_response", "a directory agent has no agent_id to continue after", 200);
  return id;
}

function checkSeconds(value: number | undefined, name: string): number | undefined {
  if (value !== undefined && (!Number.isSafeInteger(value) || value <= 0)) throw argument(`${name} is a positive whole number of seconds`);
  return value;
}

function utc(value: string | Date, name: string): string {
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) throw argument(`${name} is not a valid date`);
    return value.toISOString();
  }
  if (typeof value !== "string" || value === "") throw argument(`${name} is a Date or an RFC 3339 time`);
  return value;
}

/** The final states of an invocation; `lost` only once its rerun will not run. */
function finished(invocation: Invocation): boolean {
  switch (invocation.state) {
    case "completed":
    case "failed":
    case "expired":
    case "canceled":
      return true;
    case "lost":
      return invocation.error_code !== undefined;
    default:
      return false;
  }
}

function invocationBody(input: string | InvocationInput): Record<string, unknown> {
  if (typeof input === "string") {
    if (input === "") throw argument("an invocation's text is not empty");
    return { content: [{ type: "text", text: input }] };
  }
  if (input === null || typeof input !== "object" || !Array.isArray(input.content) || input.content.length === 0 || input.content.length > 32) {
    throw argument("an invocation has 1 to 32 content parts");
  }
  for (const part of input.content as unknown[]) {
    const p = part as { type?: unknown; text?: unknown; json?: unknown } | null;
    const ok = p !== null && typeof p === "object" && ((p.type === "text" && typeof p.text === "string" && p.text !== "") || (p.type === "json" && p.json !== undefined && p.json !== null));
    if (!ok) throw argument("a content part is {type: 'text', text} with non-empty text, or {type: 'json', json} with a value that is not null");
  }
  if (input.attachments !== undefined && (!Array.isArray(input.attachments) || input.attachments.length > 8 || input.attachments.some((a) => typeof a !== "string"))) {
    throw argument("attachments is a list of at most 8 attachment IDs");
  }
  const body: Record<string, unknown> = { ...input };
  if (input.run_at !== undefined) body.run_at = utc(input.run_at, "run_at");
  if (input.conversation_id !== undefined) checkConversation(input.conversation_id, "conversation_id");
  return body;
}

/** A Windows device name, with or without an extension: CON, PRN, AUX, NUL, COM1-9, LPT1-9. */
const DEVICE_NAME = /^(con|prn|aux|nul|com[1-9]|lpt[1-9]) *(\.|$)/i;

/**
 * A new file's name, as the server checks it (v0.1.22): no character that
 * changes how the name shows (controls, format characters such as bidi
 * overrides and zero-width characters, line and paragraph separators), no
 * trailing dot or space, no Windows device name.
 */
function checkAttachmentName(name: unknown): string {
  if (typeof name !== "string" || name === "" || name === "." || name === ".." || /[/\\\p{Cc}\p{Cf}\u2028\u2029]/u.test(name) ||
    /[. ]$/.test(name) || DEVICE_NAME.test(name) || new TextEncoder().encode(name).length > 200) {
    throw argument("an attachment name is 1 to 200 bytes of UTF-8, without slash, backslash, control or format character, not . or .., not ending with a dot or a space, and not a Windows device name");
  }
  return name;
}

function mediaTypeOf(value: string): string {
  const type = String(value).split(";")[0]!.trim().toLowerCase();
  if (!MEDIA_TYPE.test(type)) throw argument("the media type is type/subtype");
  return type;
}

async function bytesOf(data: AttachmentFile["data"]): Promise<Uint8Array<ArrayBuffer>> {
  if (typeof data === "string") return new TextEncoder().encode(data);
  if (typeof Blob !== "undefined" && data instanceof Blob) return new Uint8Array(await data.arrayBuffer());
  if (data instanceof ArrayBuffer) return new Uint8Array(data.slice(0));
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer);
  throw argument("an attachment's data is a Blob, an ArrayBuffer, a typed array or a string");
}

/**
 * The client of the person signed in to the application, in a browser or on
 * the application's server: its token is the person's OIDC access token, and
 * every call is checked by the platform against that person's rights. It
 * offers what an application token may do, and nothing that administers the
 * organization but an owner's settings of their own agents and a manager's
 * own teams and their agents (ADR 027, ADR 028).
 */
export class AgentCapsule extends BaseClient {
  /** The default application of the invitation and activation calls. */
  readonly applicationId: string | undefined;
  readonly #token: TokenProvider;

  constructor(options: AgentCapsuleOptions) {
    super(options);
    this.#token = options.token;
    if (options.applicationId !== undefined && (typeof options.applicationId !== "string" || options.applicationId === "")) {
      throw new AgentCapsuleError("invalid_configuration", "applicationId is the application's ID");
    }
    this.applicationId = options.applicationId;
  }

  /** A client for the application of a developer handoff (`app connection`). */
  static fromConnection(connection: AppConnection, options: AgentCapsuleConnectionOptions): AgentCapsule {
    return new AgentCapsule({ ...options, baseUrl: connection.apiUrl, applicationId: connection.applicationId });
  }

  // Organization

  /**
   * GET /v1/organizations/current: the person's organization, principal and
   * role. Call it once after sign-in: ActivationRequiredError (or 401 before
   * the release that answers 403 activation_required) means "accept your
   * invitation first".
   */
  async currentOrganization(control?: RequestControl): Promise<CurrentOrganization> {
    return this.#json({ ...controlOf(control), method: "GET", path: "/v1/organizations/current" });
  }

  // Agents

  /** GET /v1/agents: the agents the person is assigned, page after page. */
  listAgents(options?: ListOptions): AsyncIterableIterator<TenantAgent> {
    return this.#list<TenantAgent>("/v1/agents", {}, options);
  }

  /** GET /v1/agents: one page. */
  async listAgentsPage(page?: PageOptions, control?: RequestControl): Promise<Page<TenantAgent>> {
    return this.#page<TenantAgent>("/v1/agents", {}, page, control);
  }

  /** GET /v1/agents/{id}: 404 for an agent the person is not assigned. */
  async getAgent(agentId: string, control?: RequestControl): Promise<TenantAgent> {
    return this.#json({ ...controlOf(control), method: "GET", path: apiPath`/v1/agents/${agentId}` });
  }

  /** GET /v1/agents/{id}/capabilities: whether the agent streams its output (`stream.output`). */
  async getAgentCapabilities(agentId: string, control?: RequestControl): Promise<AgentCapabilities> {
    return this.#json({ ...controlOf(control), method: "GET", path: apiPath`/v1/agents/${agentId}/capabilities` });
  }

  /** GET /v1/agents/{id}/directory: the agent's description in the organization's directory. */
  async getAgentDirectory(agentId: string, control?: RequestControl): Promise<DirectoryEntry> {
    return this.#json({ ...controlOf(control), method: "GET", path: apiPath`/v1/agents/${agentId}/directory` });
  }

  /** GET /v1/agents/{id}/inbound: whether requests from other agents wait for approval (`manual`). */
  async getAgentInbound(agentId: string, control?: RequestControl): Promise<InboundPolicy> {
    return this.#json({ ...controlOf(control), method: "GET", path: apiPath`/v1/agents/${agentId}/inbound` });
  }

  /**
   * PUT /v1/agents/{id}/name: renames an agent the person owns (`owned` on
   * the agent: a direct assignment with `read_content`, and no team holds
   * it), with `owned-agent:configure` (v0.1.26, ADR 028). The name follows
   * the API's rule, checked before sending: 1 to 60 characters, no leading
   * or trailing space, no control, bidi, zero-width or line separator
   * character. Names are not unique. A team's agent answers 403 (its
   * managers rename it), an agent the person does not see 404, an agent not
   * live 409 `agent_unavailable`; the same name 200, unchanged.
   */
  async renameAgent(agentId: string, name: string, control?: MutationControl): Promise<TenantAgent> {
    const body = { name: checkAgentName(name) };
    return this.#json({ ...mutationOf(control), method: "PUT", path: apiPath`/v1/agents/${agentId}/name`, body, since: OWNER_SETTINGS_SINCE });
  }

  /**
   * PUT /v1/agents/{id}/inbound: sets how an agent the person owns accepts
   * requests from other agents, with `owned-agent:configure` (v0.1.26, ADR
   * 028). `auto` lets every visible agent of the organization make it work
   * at once, without the owner's approval: say so next to the choice.
   * `manual`, the default, holds each request for approval. A change
   * applies to the requests submitted afterwards. The answers of renameAgent.
   */
  async setInboundMode(agentId: string, mode: InboundMode, control?: MutationControl): Promise<InboundPolicy> {
    const body = { mode: checkInboundMode(mode) };
    return this.#json({ ...mutationOf(control), method: "PUT", path: apiPath`/v1/agents/${agentId}/inbound`, body, since: OWNER_SETTINGS_SINCE });
  }

  // The organization's directory (ADR 028): v0.1.26 and later

  /**
   * GET /v1/directory/agents: the organization's visible agents, the
   * person's own included, in ID order, page after page (1 to 100 a page):
   * each one's name, its owner's or team's name, whether it accepts requests
   * now (`accepts_requests`) and its consent. Never its state, harness,
   * description, assignments or any e-mail. `q` keeps the agents whose
   * name, owner's name or team's name contains it, ignoring case. Needs
   * `agent:read`. Seeing an agent here does not open GET /v1/agents/{id}.
   */
  listDirectoryAgents(options?: ListOptions & DirectoryFilter): AsyncIterableIterator<DirectoryAgent> {
    const query = directoryQuery(options);
    const pageSize = checkDirectoryLimit(options?.pageSize ?? DIRECTORY_PAGE);
    const control = controlOf(options);
    return paginate<DirectoryAgent>(
      (page) => this.#json<PageResponse<DirectoryAgent>>({ ...control, method: "GET", path: "/v1/directory/agents", query: { ...query, ...page }, since: DIRECTORY_SINCE }),
      { pageSize, after: options?.after, cursor: directoryCursor },
    );
  }

  /** GET /v1/directory/agents: one page; `nextCursor` is the last `agent_id`. */
  async listDirectoryAgentsPage(page?: PageOptions & DirectoryFilter, control?: RequestControl): Promise<Page<DirectoryAgent>> {
    const query = directoryQuery(page);
    const limit = checkDirectoryLimit(page?.limit ?? DIRECTORY_PAGE);
    const answer = await this.#json<PageResponse<DirectoryAgent>>({
      ...controlOf(control),
      method: "GET",
      path: "/v1/directory/agents",
      query: { ...query, after: page?.after, limit },
      since: DIRECTORY_SINCE,
    });
    return toPage(answer, limit, directoryCursor);
  }

  // Invocations

  /**
   * POST /v1/agents/{id}/invocations: text, or content parts with options.
   * 202 means durably accepted, never processed: follow() or
   * waitForInvocation() then. Needs an `invoke` assignment.
   */
  async invoke(agentId: string, input: string | InvocationInput, control?: MutationControl): Promise<Invocation> {
    const path = apiPath`/v1/agents/${agentId}/invocations`;
    const body = invocationBody(input);
    // An older release refuses the label (400): FeatureUnavailableError instead.
    const since = body.conversation_id === undefined ? undefined : CONVERSATIONS_SINCE;
    return this.#json({ ...mutationOf(control), method: "POST", path, body, since });
  }

  /** GET /v1/invocations/{id}: the state, never the content. */
  async getInvocation(invocationId: string, control?: RequestControl): Promise<Invocation> {
    return this.#json({ ...controlOf(control), method: "GET", path: apiPath`/v1/invocations/${invocationId}` });
  }

  /**
   * GET /v1/agents/{id}/invocations: the person's own invocations of an
   * agent, newest first; with `conversationId`, those of that conversation
   * (v0.1.22 and later: an older release gets FeatureUnavailableError, as it
   * would ignore the filter).
   */
  listInvocations(agentId: string, options?: ListOptions & InvocationFilter): AsyncIterableIterator<Invocation> {
    const filter = invocationFilter(options);
    return this.#list<Invocation>(apiPath`/v1/agents/${agentId}/invocations`, filter.query, options, undefined, filter.since);
  }

  /** GET /v1/agents/{id}/invocations: one page. */
  async listInvocationsPage(agentId: string, page?: PageOptions & InvocationFilter, control?: RequestControl): Promise<Page<Invocation>> {
    const filter = invocationFilter(page);
    return this.#page<Invocation>(apiPath`/v1/agents/${agentId}/invocations`, filter.query, page, control, undefined, filter.since);
  }

  /**
   * GET /v1/agents/{id}/conversations: the person's own conversations with
   * an agent, the most recently active first (v0.1.22 and later). Metadata
   * only: derive a title from an invocation the person may read.
   */
  listConversations(agentId: string, options?: ListOptions): AsyncIterableIterator<Conversation> {
    if (options?.after !== undefined) checkConversationAfter(options.after);
    return this.#list<Conversation>(apiPath`/v1/agents/${agentId}/conversations`, {}, options, conversationCursor, CONVERSATIONS_SINCE);
  }

  /**
   * GET /v1/agents/{id}/conversations: one page; `nextCursor` is the last
   * item's `cursor`, a position that stays valid when that conversation gets
   * new activity. A `conversation_id` is still accepted as `after`.
   */
  async listConversationsPage(agentId: string, page?: PageOptions, control?: RequestControl): Promise<Page<Conversation>> {
    if (page?.after !== undefined) checkConversationAfter(page.after);
    return this.#page<Conversation>(apiPath`/v1/agents/${agentId}/conversations`, {}, page, control, conversationCursor, CONVERSATIONS_SINCE);
  }

  /**
   * POST /v1/invocations/{id}/cancel: a scheduled invocation, a `working` one
   * whose result is not filed yet, or a `lost` one before its rerun; 409
   * otherwise.
   */
  async cancelInvocation(invocationId: string, control?: MutationControl): Promise<Invocation> {
    return this.#json({ ...mutationOf(control), method: "POST", path: apiPath`/v1/invocations/${invocationId}/cancel` });
  }

  /**
   * Reads the invocation until it ends (completed, failed, expired, canceled,
   * or lost for good), waiting longer between reads. It needs only
   * `agent:read`: use it when the person may not read the content, and
   * follow() otherwise. Stop it with `signal` (AbortSignal.timeout(ms)).
   */
  async waitForInvocation(invocationId: string, options: InvocationWaitOptions = {}): Promise<Invocation> {
    let delay = options.initialDelayMs ?? 1000;
    const max = options.maxDelayMs ?? 10_000;
    if (!(delay >= 0) || !(max >= delay)) throw argument("initialDelayMs and maxDelayMs are non-negative, the first at most the second");
    for (;;) {
      const invocation = await this.getInvocation(invocationId, options);
      options.onUpdate?.(invocation);
      if (finished(invocation)) return invocation;
      await sleep(delay, options.signal);
      delay = Math.min(max, Math.max(1, delay * 1.5));
    }
  }

  /**
   * GET /v1/invocations/{id}/result: the requester's private result, while
   * they hold `read_content`. 404 before a result exists, and for anyone
   * else. Reading it starts its retention.
   */
  async getResult<T = unknown>(invocationId: string, control?: RequestControl): Promise<T> {
    return this.#json({ ...controlOf(control), method: "GET", path: apiPath`/v1/invocations/${invocationId}/result` });
  }

  /** POST /v1/invocations/{id}/result/link: a link that opens the result without a token, for a few minutes. */
  async createResultLink(invocationId: string, options?: LinkOptions): Promise<DownloadLink> {
    return this.#link(apiPath`/v1/invocations/${invocationId}/result/link`, options);
  }

  /**
   * GET /v1/invocations/{id}/files: the files the agent returned with the
   * invocation's answer, in its order (v0.1.22 and later). For the
   * requester while they hold `read_content`, like the result; 404 for
   * anyone else. Metadata only: name, media type, size, SHA-256 and expiry.
   * An invocation that returned no file gives an empty list.
   */
  async listInvocationFiles(invocationId: string, control?: RequestControl): Promise<ProducedFile[]> {
    const path = apiPath`/v1/invocations/${invocationId}/files`;
    const answer = await this.#json<ProducedFileList>({ ...controlOf(control), method: "GET", path, since: FILES_SINCE });
    if (!answer || !Array.isArray(answer.items)) throw new InvalidResponseError("invalid_response", "a list answer has no items", 200);
    return answer.items;
  }

  /**
   * POST /v1/invocations/{id}/files/{fileId}/link: a link that downloads one
   * returned file without a token, for a few minutes (v0.1.22 and later).
   * Open its `href` as a navigation (`<a href download>`, or
   * `window.location.assign`): the browser saves the file under its name
   * and shows the progress. Mint the link when the person asks, not ahead.
   */
  async createFileLink(invocationId: string, fileId: string, options?: LinkOptions): Promise<DownloadLink> {
    const ttl = checkSeconds(options?.ttlSeconds, "ttlSeconds");
    const path = apiPath`/v1/invocations/${invocationId}/files/${fileId}/link`;
    const link = await this.#json<components["schemas"]["DownloadLink"]>({
      ...controlOf(options),
      method: "POST",
      path,
      query: { ttl_seconds: ttl },
      idempotencyKey: false,
      since: FILES_SINCE,
    });
    return { ...link, href: this.downloadUrl(link) };
  }

  /**
   * GET /v1/invocations/{id}/events: the invocation's live events, typed.
   * Needs `agent:content:read`, the requester, and `read_content`; a person
   * without it gets 404: use waitForInvocation(). Keep one stream per
   * invocation and share it (the API allows 4 per person and invocation).
   */
  follow(invocationId: string, options: FollowOptions = {}): InvocationStream {
    const path = apiPath`/v1/invocations/${invocationId}/events`;
    return new InvocationStream(
      invocationId,
      {
        open: (lastEventId) =>
          this.transport.events({
            path,
            lastEventId: lastEventId === "" ? undefined : lastEventId,
            isTerminal: (event) => event.type === "end" || event.type === "revoked",
            reconnect: options.reconnect,
            idleTimeoutMs: options.idleTimeoutMs,
            onComment: (text) => {
              if (text === "heartbeat") options.onHeartbeat?.();
            },
            signal: options.signal,
            timeoutMs: options.timeoutMs,
          }),
        refreshToken: () => (typeof this.#token === "function" ? resolveToken(this.#token, "rejected") : Promise.resolve(this.#token)),
        readResult: () => this.getResult(invocationId, options),
      },
      options,
    );
  }

  // Attachments

  /**
   * POST /v1/agents/{id}/attachments: uploads a file before the invocation
   * that cites it (`attachments: [file.id]`). Needs an `invoke` assignment.
   */
  async uploadAttachment(agentId: string, file: AttachmentFile, options: UploadOptions = {}): Promise<Attachment> {
    if (file === null || typeof file !== "object") throw argument("uploadAttachment takes {data, name?, mediaType?, sha256?}");
    const data = file.data;
    const blob = typeof Blob !== "undefined" && data instanceof Blob ? data : undefined;
    const fileName = blob && typeof (blob as Partial<File>).name === "string" ? (blob as File).name : undefined;
    const name = checkAttachmentName(file.name ?? fileName);
    const mediaType = mediaTypeOf(file.mediaType ?? (blob?.type || (typeof data === "string" ? "text/plain" : "application/octet-stream")));
    checkSeconds(options.ttlSeconds, "ttlSeconds");
    const path = apiPath`/v1/agents/${agentId}/attachments`;
    let body: RawBody["data"] = data;
    let digest = file.sha256;
    if (digest === undefined && options.computeSha256 !== false) {
      const bytes = await bytesOf(data);
      const sum = new Uint8Array(await webCrypto().subtle.digest("SHA-256", bytes));
      digest = [...sum].map((b) => b.toString(16).padStart(2, "0")).join("");
      body = bytes;
    } else if (typeof data !== "string" && !blob && !(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) {
      throw argument("an attachment's data is a Blob, an ArrayBuffer, a typed array or a string");
    }
    if (digest !== undefined && !DIGEST.test(digest)) throw argument("sha256 is 64 hexadecimal characters");
    const headers: Record<string, string> = { "X-Attachment-Name": encodeURIComponent(name) };
    if (digest !== undefined) headers["X-Content-SHA256"] = digest.toLowerCase();
    return this.#json({
      ...mutationOf(options),
      method: "POST",
      path,
      query: { ttl_seconds: options.ttlSeconds },
      headers,
      rawBody: { data: body, contentType: mediaType },
    });
  }

  /** GET /v1/attachments/{id}: a file's metadata, for its sender. */
  async getAttachment(attachmentId: string, control?: RequestControl): Promise<Attachment> {
    return this.#json({ ...controlOf(control), method: "GET", path: apiPath`/v1/attachments/${attachmentId}` });
  }

  /** DELETE /v1/attachments/{id}: erases a file still `pending`; 409 once attached. */
  async deleteAttachment(attachmentId: string, control?: MutationControl): Promise<Attachment> {
    return this.#json({ ...mutationOf(control), method: "DELETE", path: apiPath`/v1/attachments/${attachmentId}` });
  }

  /** POST /v1/attachments/{id}/link: a link that opens the file without a token, for a few minutes. */
  async createAttachmentLink(attachmentId: string, options?: LinkOptions): Promise<DownloadLink> {
    return this.#link(apiPath`/v1/attachments/${attachmentId}/link`, options);
  }

  /**
   * The absolute URL of a download link (`/v1/downloads/dl_…`), to open in a
   * new tab or an `<a download>`: it needs no token and no CORS. Never retry
   * one that answers 404: it expired or was revoked.
   */
  downloadUrl(link: string | { url: string }): string {
    const path = typeof link === "string" ? link : link?.url;
    if (typeof path !== "string" || !DOWNLOAD.test(path)) throw argument("a download link is a path /v1/downloads/<token>");
    return this.resolveUrl(path);
  }

  // Invitations and activations

  /**
   * POST /v1/applications/{id}/invitations, for a manager: a person listed in
   * the policy's `manager_ids` and signed in with `member:invite`. The
   * answer's `proof` is a SECRET: send it to the recipient privately, never
   * in a URL query, a log or analytics.
   */
  async invite(input: InvitationInput, options?: AppMutationControl): Promise<Invitation> {
    if (input === null || typeof input !== "object" || typeof input.email !== "string" || typeof input.policy_id !== "string") {
      throw argument("an invitation has an email, a policy_id and an expires_at");
    }
    const body: Record<string, unknown> = { ...input, expires_at: utc(input.expires_at, "expires_at") };
    const path = apiPath`/v1/applications/${this.#app(options)}/invitations`;
    return this.#json({ ...mutationOf(options), method: "POST", path, body });
  }

  /**
   * POST /v1/applications/{id}/accept: the signed-in person accepts an
   * invitation with its proof (sent in the body only). Needs `member:accept`
   * and the invitation's verified e-mail. Then waitForActivation().
   */
  async acceptInvitation(proof: InvitationProof, options?: AppMutationControl): Promise<Activation> {
    if (typeof proof !== "string" || !PROOF.test(proof)) throw argument("an invitation proof is 1 to 512 visible characters, without spaces");
    const path = apiPath`/v1/applications/${this.#app(options)}/accept`;
    return this.#json({ ...mutationOf(options), method: "POST", path, body: { proof } });
  }

  /** GET /v1/applications/{id}/activations/{aid}: the person's own activation. */
  async getActivation(activationId: string, options?: AppRequestControl): Promise<Activation> {
    const path = apiPath`/v1/applications/${this.#app(options)}/activations/${activationId}`;
    return this.#json({ ...controlOf(options), method: "GET", path });
  }

  /**
   * Reads the activation until it is `ready`, waiting the interval the API
   * gives while `preparing` or `waiting_capacity`. A `failed` or `disabled`
   * activation throws ActivationFailedError. Stop it with `signal`.
   */
  async waitForActivation(activationId: string, options: ActivationWaitOptions = {}): Promise<Activation> {
    const min = options.minDelayMs ?? 1000;
    const max = options.maxDelayMs ?? 60_000;
    if (!(min >= 0) || !(max >= min)) throw argument("minDelayMs and maxDelayMs are non-negative, the first at most the second");
    const path = apiPath`/v1/applications/${this.#app(options)}/activations/${activationId}`;
    for (;;) {
      throwIfAborted(options.signal);
      const response = await this.#request<Activation>({ ...controlOf(options), method: "GET", path });
      const activation = response.data;
      options.onUpdate?.(activation);
      if (activation.state === "ready") return activation;
      if (activation.state === "failed" || activation.state === "disabled") throw new ActivationFailedError(activation);
      const seconds = typeof activation.retry_after_seconds === "number" ? activation.retry_after_seconds : (response.retryAfterSeconds ?? 5);
      await sleep(Math.min(max, Math.max(min, seconds * 1000)), options.signal);
    }
  }

  // Manager area (ADR 027): v0.1.22 and later, after a sign-in with managerArea

  /**
   * GET /v1/applications/{id}/managed-teams: the teams the person manages
   * through the application, which the API reads at each request: the
   * active allowed teams of the applied policies that name the person in
   * `manager_ids`. Needs `managed-team:read`; 403 for a person who manages
   * none.
   */
  async listManagedTeams(options?: AppRequestControl): Promise<ManagedTeam[]> {
    const path = apiPath`/v1/applications/${this.#app(options)}/managed-teams`;
    const answer = await this.#json<{ items: ManagedTeam[] }>({ ...controlOf(options), method: "GET", path, since: MANAGER_AREA_SINCE });
    if (!answer || !Array.isArray(answer.items)) throw new InvalidResponseError("invalid_response", "a list answer has no items", 200);
    return answer.items;
  }

  /**
   * GET .../managed-teams/{team}/members: the application's members in a
   * managed team, page after page (1 to 100 a page): e-mail, state, and the
   * activation's `version` to send the next event with. Needs
   * `managed-member:read`; 404 for a team the person does not manage.
   */
  listManagedMembers(teamId: string, options?: ManagedListOptions): AsyncIterableIterator<ManagedMember> {
    return this.#managedList<ManagedMember>(teamId, "members", options, (m) => m.activation_id);
  }

  /** GET .../managed-teams/{team}/members: one page; `nextCursor` is the last `activation_id`. */
  async listManagedMembersPage(teamId: string, page?: PageOptions, control?: AppRequestControl): Promise<Page<ManagedMember>> {
    return this.#managedPage<ManagedMember>(teamId, "members", page, control, (m) => m.activation_id);
  }

  /**
   * GET .../managed-teams/{team}/agents: the agents of a managed team and of
   * its members, with the access the team and those members have, page
   * after page (1 to 100 a page). Metadata only. Needs `managed-team:read`.
   * Since v0.1.26 it also lists the agents the manager area created for the
   * team without an assignee, and gives `framed`, `template`, `visible` and
   * `consent`.
   */
  listManagedAgents(teamId: string, options?: ManagedListOptions): AsyncIterableIterator<ManagedAgent> {
    return this.#managedList<ManagedAgent>(teamId, "agents", options, (a) => a.id);
  }

  /** GET .../managed-teams/{team}/agents: one page. */
  async listManagedAgentsPage(teamId: string, page?: PageOptions, control?: AppRequestControl): Promise<Page<ManagedAgent>> {
    return this.#managedPage<ManagedAgent>(teamId, "agents", page, control, (a) => a.id);
  }

  /**
   * POST /v1/applications/{id}/activations/{aid}/transfer: moves a member of
   * a managed team to another team the person manages. Send the
   * activation's next `version`; 409 when another event came first: read
   * the members again. A transfer to the member's current team is 409 too
   * (since v0.1.22's review). Never the person themself or another manager
   * (403). The answer has no `admitted_work`: only a departure counts the
   * member's work. Needs `managed-member:manage`.
   */
  async transferMember(activationId: string, input: ManagedTransferInput, options?: AppMutationControl): Promise<Activation> {
    const version = checkVersion(input?.version);
    if (typeof input.team_id !== "string" || input.team_id === "" || input.team_id.length > 100) throw argument("team_id is a team ID of 1 to 100 characters");
    return this.#managedEvent(activationId, "transfer", { version, team_id: input.team_id }, options);
  }

  /**
   * POST /v1/applications/{id}/activations/{aid}/disable: records a managed
   * member's departure. Their organization membership ends, their sessions
   * get 401, and they cannot be activated again; `admitted_work` counts the
   * work that still finishes. Send the activation's next `version`. Needs
   * `managed-member:manage`.
   */
  async disableMember(activationId: string, input: ManagedDepartureInput, options?: AppMutationControl): Promise<Activation> {
    return this.#managedEvent(activationId, "disable", { version: checkVersion(input?.version) }, options);
  }

  // Agents a manager creates and sets (ADR 028): v0.1.26 and later. The
  // reads need `managed-team:read`, the changes `managed-agent:manage`. An
  // agent outside the manager's view answers 404.

  /**
   * GET /v1/applications/{id}/manager-templates: the template revisions the
   * application's administrators approved, which the manager may create
   * agents from: what each pins (resources, corpora, model alias,
   * capabilities), its `max_agents` and how many agents it holds. 403 for a
   * person who manages no team.
   */
  async listManagerTemplates(options?: AppRequestControl): Promise<ManagerTemplate[]> {
    const path = apiPath`/v1/applications/${this.#app(options)}/manager-templates`;
    const answer = await this.#json<{ items: ManagerTemplate[] }>({ ...controlOf(options), method: "GET", path, since: MANAGED_AGENTS_SINCE });
    if (!answer || !Array.isArray(answer.items)) throw new InvalidResponseError("invalid_response", "a list answer has no items", 200);
    return answer.items;
  }

  /**
   * POST .../managed-teams/{team}/agents: creates an agent of an approved
   * template revision for a team the person manages, and gives it to one
   * member of the team or to the whole team (read_metadata, invoke,
   * read_content). The agent is created asleep, visible, with `manual`
   * consent. 202 records it: follow it with getManagedAgent. 403: a
   * template not approved, or an assignee who is the manager, another
   * manager or not a member of the team. 409 `organization_quota_exceeded`
   * (`error.quota`), `approval_cap_reached`, `deployment_capacity_exceeded`;
   * 503 `storage_pressure`; 422 when the organization can no longer serve
   * the revision. Nothing is reserved when it fails.
   */
  async createManagedAgent(teamId: string, input: ManagedAgentInput, options?: AppMutationControl): Promise<ManagedAgentOperation> {
    if (input === null || typeof input !== "object") throw argument("a managed agent has a template, a name and an assignee");
    const body = { template: checkTemplateRevision(input.template), name: checkAgentName(input.name), assignee: assigneeOf(input.assignee) };
    const path = apiPath`/v1/applications/${this.#app(options)}/managed-teams/${teamId}/agents`;
    return this.#json({ ...mutationOf(options), method: "POST", path, body, since: MANAGED_AGENTS_SINCE });
  }

  /**
   * GET .../managed-agents/{agent}: one agent of the manager's view, with
   * its access in the managed teams and its settings. Follow a creation
   * here (`state`), and a deletion until it answers 404.
   */
  async getManagedAgent(agentId: string, options?: AppRequestControl): Promise<ManagedAgent> {
    return this.#json({ ...controlOf(options), method: "GET", path: this.#managedAgentPath(agentId, "", options), since: MANAGED_AGENTS_SINCE });
  }

  /**
   * POST .../managed-agents/{agent}/assign: gives an agent the manager area
   * created, and that has no assignee in its team, to one member of the
   * team or to the whole team. 403 for another agent or a refused assignee;
   * 409 `invalid_transition` when it already has an assignee (withdraw it
   * first).
   */
  async assignManagedAgent(agentId: string, assignee: ManagedAssignee, options?: AppMutationControl): Promise<AgentAssignment> {
    return this.#managedAgentChange("POST", agentId, "assign", assigneeOf(assignee), options);
  }

  /**
   * POST .../managed-agents/{agent}/withdraw: revokes every assignment of an
   * agent the manager area created to its team or to a member of it. The
   * agent stays in the team, unassigned and counted in the quotas, until it
   * is assigned again or deleted. 409 `invalid_transition` when it has no
   * assignee.
   */
  async withdrawManagedAgent(agentId: string, options?: AppMutationControl): Promise<ManagedWithdrawal> {
    return this.#managedAgentChange("POST", agentId, "withdraw", {}, options);
  }

  /**
   * DELETE .../managed-agents/{agent}: deletes an agent the manager area
   * created. Its workspace and volume are destroyed for good once the
   * deletion completes: ask the person to confirm first. 202 records it
   * (again for an agent already being deleted): follow it with
   * getManagedAgent until 404. 403 for another agent or one held from
   * outside the managed teams; 409 `agent_unavailable` while it is created,
   * `invalid_transition` when it holds a member's personal volume.
   */
  async deleteManagedAgent(agentId: string, options?: AppMutationControl): Promise<ManagedAgentOperation> {
    return this.#managedAgentChange("DELETE", agentId, "", undefined, options);
  }

  /**
   * PUT .../managed-agents/{agent}/name: renames an agent of the manager's
   * view, framed or not (a member's personal agent included), when nobody
   * outside the managed teams holds it (else 403). The name rule of
   * renameAgent, checked before sending.
   */
  async renameManagedAgent(agentId: string, name: string, options?: AppMutationControl): Promise<ManagedAgent> {
    return this.#managedAgentChange("PUT", agentId, "name", { name: checkAgentName(name) }, options);
  }

  /**
   * PUT .../managed-agents/{agent}/inbound: sets the consent of an agent of
   * the manager's view, on the terms of renameManagedAgent. `auto` lets
   * every visible agent of the organization make it work without approval.
   */
  async setManagedAgentConsent(agentId: string, mode: InboundMode, options?: AppMutationControl): Promise<ManagedAgent> {
    return this.#managedAgentChange("PUT", agentId, "inbound", { mode: checkInboundMode(mode) }, options);
  }

  /**
   * PUT .../managed-agents/{agent}/visibility: shows or hides an agent of
   * the manager's view, on the terms of renameManagedAgent. A hidden agent
   * leaves the directory and receives no new request; it may still send
   * requests.
   */
  async setManagedAgentVisibility(agentId: string, visible: boolean, options?: AppMutationControl): Promise<ManagedAgent> {
    if (typeof visible !== "boolean") throw argument("visible is true or false");
    return this.#managedAgentChange("PUT", agentId, "visibility", { visible }, options);
  }

  // Held requests

  /**
   * GET /v1/agents/{id}/held-requests: requests from other agents that this
   * agent holds for approval. Needs an `invoke` assignment. There is no list
   * across agents: read each agent the person may invoke.
   */
  listHeldRequests(agentId: string, options?: ListOptions): AsyncIterableIterator<HeldRequest> {
    return this.#list<HeldRequest>(apiPath`/v1/agents/${agentId}/held-requests`, {}, options);
  }

  /** GET /v1/agents/{id}/held-requests: one page. */
  async listHeldRequestsPage(agentId: string, page?: PageOptions, control?: RequestControl): Promise<Page<HeldRequest>> {
    return this.#page<HeldRequest>(apiPath`/v1/agents/${agentId}/held-requests`, {}, page, control);
  }

  /** POST .../held-requests/{rid}/accept: delivers the request, under the sender's mandate. */
  async acceptHeldRequest(agentId: string, requestId: string, control?: MutationControl): Promise<RequestDecision> {
    const path = apiPath`/v1/agents/${agentId}/held-requests/${requestId}/accept`;
    return this.#json({ ...mutationOf(control), method: "POST", path, body: {} });
  }

  /** POST .../held-requests/{rid}/decline: the sender is told; nothing is delivered. */
  async declineHeldRequest(agentId: string, requestId: string, control?: MutationControl): Promise<RequestDecision> {
    const path = apiPath`/v1/agents/${agentId}/held-requests/${requestId}/decline`;
    return this.#json({ ...mutationOf(control), method: "POST", path, body: {} });
  }

  /** GET /v1/agents/{id}/requests/{rid}/diagnostics: consent and delivery of a request, metadata only. */
  async getRequestDiagnostics(agentId: string, requestId: string, control?: RequestControl): Promise<RequestDiagnostics> {
    return this.#json({ ...controlOf(control), method: "GET", path: apiPath`/v1/agents/${agentId}/requests/${requestId}/diagnostics` });
  }

  // Requests between agents, as each side sees them (ADR 026, v0.1.22 and
  // later: an older release gets FeatureUnavailableError).

  /**
   * GET /v1/agents/{id}/received-requests: the requests the agent received,
   * the newest first, for its owner (read_content): sender, requester,
   * state, the brief once shared, and how far the agent's work went.
   */
  listReceivedRequests(agentId: string, options?: ListOptions): AsyncIterableIterator<ReceivedRequest> {
    return this.#requests<ReceivedRequest>(apiPath`/v1/agents/${agentId}/received-requests`, {}, options);
  }

  /** GET /v1/agents/{id}/received-requests: one page. */
  async listReceivedRequestsPage(agentId: string, page?: PageOptions, control?: RequestControl): Promise<Page<ReceivedRequest>> {
    return this.#requestsPage<ReceivedRequest>(apiPath`/v1/agents/${agentId}/received-requests`, {}, page, control);
  }

  /**
   * GET /v1/agents/{id}/received-requests/{rid}/activity: the agent's steps
   * on a request it received, after `after`, with their paths in its
   * workspace, and the journal of its workspace once posted.
   */
  async getReceivedRequestActivity(agentId: string, requestId: string, options?: ActivityOptions): Promise<RequestActivity> {
    return this.#activity(apiPath`/v1/agents/${agentId}/received-requests/${requestId}/activity`, options);
  }

  /**
   * Follows the agent's work on a request it received: yields each change
   * (new steps, a new state, the journal), reading at most once a second,
   * until the request is final and its journal came, or a few reads after.
   */
  followReceivedRequestActivity(agentId: string, requestId: string, options?: ActivityFollowOptions): AsyncGenerator<RequestActivity> {
    return this.#followActivity(apiPath`/v1/agents/${agentId}/received-requests/${requestId}/activity`, options, true);
  }

  /**
   * GET /v1/sent-requests: the requests the person's invocations sent, the
   * newest first, optionally those of one agent. Metadata only.
   */
  listSentRequests(options?: ListOptions & { agentId?: string | undefined }): AsyncIterableIterator<SentRequest> {
    return this.#requests<SentRequest>("/v1/sent-requests", { agent_id: options?.agentId }, options);
  }

  /** GET /v1/sent-requests: one page. */
  async listSentRequestsPage(page?: PageOptions & { agentId?: string | undefined }, control?: RequestControl): Promise<Page<SentRequest>> {
    return this.#requestsPage<SentRequest>("/v1/sent-requests", { agent_id: page?.agentId }, page, control);
  }

  /** GET /v1/sent-requests/{id}: one sent request, with its brief and its reply while kept. */
  async getSentRequest(requestId: string, control?: RequestControl): Promise<SentRequest> {
    return this.#json({ ...controlOf(control), method: "GET", path: apiPath`/v1/sent-requests/${requestId}`, since: REQUESTS_SINCE });
  }

  /** GET /v1/sent-requests/{id}/activity: the recipient's steps, without paths and without its journal. */
  async getSentRequestActivity(requestId: string, options?: ActivityOptions): Promise<RequestActivity> {
    return this.#activity(apiPath`/v1/sent-requests/${requestId}/activity`, options);
  }

  /** Follows the recipient's progress on a sent request until it is final. */
  followSentRequestActivity(requestId: string, options?: ActivityFollowOptions): AsyncGenerator<RequestActivity> {
    return this.#followActivity(apiPath`/v1/sent-requests/${requestId}/activity`, options, false);
  }

  /**
   * POST /v1/sent-requests/{id}/share-brief: shows the request's brief to
   * the recipient's owner. It cannot be withdrawn.
   */
  async shareRequestBrief(requestId: string, control?: MutationControl): Promise<BriefShare> {
    const path = apiPath`/v1/sent-requests/${requestId}/share-brief`;
    return this.#json({ ...mutationOf(control), method: "POST", path, body: {}, since: REQUESTS_SINCE });
  }

  /**
   * POST /v1/invocations/{id}/share-request-briefs: shows the briefs of every
   * request the invocation sends, before or after, to each recipient's
   * owner. It cannot be withdrawn.
   */
  async shareRequestBriefs(invocationId: string, control?: MutationControl): Promise<InvocationBriefShare> {
    const path = apiPath`/v1/invocations/${invocationId}/share-request-briefs`;
    return this.#json({ ...mutationOf(control), method: "POST", path, body: {}, since: REQUESTS_SINCE });
  }

  /**
   * Starts a task whose requests to other agents show their brief to each
   * recipient's owner: POST /v1/agents/{id}/invocations with
   * `share_request_briefs: true` (v0.1.22 and later). The task and its share
   * are admitted together, or neither, under one idempotency key: a retry
   * never starts a second task, and no task runs unshared. A brief is shared
   * only with the person's consent; this is it, given when the task starts.
   * Needs `agent:content:read` and `read_content` on the agent (else 403, and
   * no task starts). On an older release it throws FeatureUnavailableError
   * before sending anything.
   */
  async invokeSharingRequestBriefs(agentId: string, input: string | InvocationInput, control?: MutationControl): Promise<Invocation> {
    const path = apiPath`/v1/agents/${agentId}/invocations`;
    const body = { ...invocationBody(input), share_request_briefs: true };
    return this.#json({ ...mutationOf(control), method: "POST", path, body, since: REQUESTS_SINCE });
  }

  #requests<T extends { id: string }>(path: string, filters: Query, options: ListOptions | undefined): AsyncIterableIterator<T> {
    const control = controlOf(options);
    if (options?.pageSize !== undefined && (!Number.isInteger(options.pageSize) || options.pageSize > 100)) throw argument("the page size is an integer from 1 to 100");
    return paginate<T>((page) => this.#json<PageResponse<T>>({ ...control, method: "GET", path, query: { ...filters, ...page }, since: REQUESTS_SINCE }), {
      pageSize: options?.pageSize,
      after: options?.after,
    });
  }

  async #requestsPage<T extends { id: string }>(path: string, filters: Query, page: PageOptions | undefined, control: RequestControl | undefined): Promise<Page<T>> {
    const limit = page?.limit ?? DEFAULT_PAGE_SIZE;
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw argument("the page limit is an integer from 1 to 100");
    const query: Query = { ...filters, after: page?.after, limit };
    return toPage(await this.#json<PageResponse<T>>({ ...controlOf(control), method: "GET", path, query, since: REQUESTS_SINCE }), limit);
  }

  async #activity(path: string, options: ActivityOptions | undefined): Promise<RequestActivity> {
    const after = options?.after ?? 0;
    const limit = options?.limit ?? 1000;
    if (!Number.isSafeInteger(after) || after < 0) throw argument("after is a step seq, 0 or more");
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw argument("the step limit is an integer from 1 to 1000");
    return this.#json({ ...controlOf(options), method: "GET", path, query: { after, limit }, since: REQUESTS_SINCE });
  }

  async *#followActivity(path: string, options: ActivityFollowOptions | undefined, journal: boolean): AsyncGenerator<RequestActivity> {
    const interval = options?.intervalMs ?? 1000;
    if (!Number.isSafeInteger(interval) || interval < 1000) throw argument("intervalMs is at least 1000");
    let after = 0;
    let state = "";
    let journalAt = "";
    let finalReads = 0;
    for (;;) {
      throwIfAborted(options?.signal);
      const page = await this.#activity(path, { after, signal: options?.signal, timeoutMs: options?.timeoutMs });
      const last = page.steps[page.steps.length - 1];
      if (last) after = last.seq;
      const arrived = page.journal?.at ?? "";
      if (page.steps.length > 0 || page.state !== state || arrived !== journalAt) yield page;
      state = page.state;
      journalAt = arrived;
      if (page.steps.length >= 1000) continue; // more steps are waiting
      if (FINAL_REQUEST_STATES.includes(state)) {
        // The journal comes with the reply; a request that ended otherwise
        // may have none. A few reads after the end catch late steps.
        if (!journal || journalAt !== "" || ++finalReads > 5) return;
      }
      await sleep(interval, options?.signal);
    }
  }

  // Internals

  #managedList<T>(teamId: string, what: "members" | "agents", options: ManagedListOptions | undefined, cursor: (item: T) => string): AsyncIterableIterator<T> {
    const path = this.#managedPath(teamId, what, options);
    const pageSize = checkManagedLimit(options?.pageSize ?? MANAGED_PAGE);
    const control = controlOf(options);
    return paginate<T>((page) => this.#managedRead<T>(path, page, control), { pageSize, after: options?.after, cursor });
  }

  async #managedPage<T>(teamId: string, what: "members" | "agents", page: PageOptions | undefined, control: AppRequestControl | undefined, cursor: (item: T) => string): Promise<Page<T>> {
    const path = this.#managedPath(teamId, what, control);
    const limit = checkManagedLimit(page?.limit ?? MANAGED_PAGE);
    return toPage(await this.#managedRead<T>(path, { after: page?.after, limit }, controlOf(control)), limit, cursor);
  }

  #managedPath(teamId: string, what: "members" | "agents", options: { applicationId?: string | undefined } | undefined): string {
    const app = this.#app(options);
    return what === "members" ? apiPath`/v1/applications/${app}/managed-teams/${teamId}/members` : apiPath`/v1/applications/${app}/managed-teams/${teamId}/agents`;
  }

  async #managedRead<T>(path: string, page: { after?: string | undefined; limit: number }, control: RequestControl): Promise<PageResponse<T>> {
    return this.#json<PageResponse<T>>({ ...control, method: "GET", path, query: { after: page.after, limit: page.limit }, since: MANAGER_AREA_SINCE });
  }

  async #managedEvent(activationId: string, action: "transfer" | "disable", body: Record<string, unknown>, options: AppMutationControl | undefined): Promise<Activation> {
    const app = this.#app(options);
    const path = action === "transfer" ? apiPath`/v1/applications/${app}/activations/${activationId}/transfer` : apiPath`/v1/applications/${app}/activations/${activationId}/disable`;
    return this.#json({ ...mutationOf(options), method: "POST", path, body, since: MANAGER_AREA_SINCE });
  }

  #managedAgentPath(agentId: string, action: "" | "assign" | "withdraw" | "name" | "inbound" | "visibility", options: { applicationId?: string | undefined } | undefined): string {
    const agent = apiPath`/v1/applications/${this.#app(options)}/managed-agents/${agentId}`;
    return action === "" ? agent : `${agent}/${action}`;
  }

  async #managedAgentChange<T>(
    method: "POST" | "PUT" | "DELETE",
    agentId: string,
    action: "" | "assign" | "withdraw" | "name" | "inbound" | "visibility",
    body: Record<string, unknown> | undefined,
    options: AppMutationControl | undefined,
  ): Promise<T> {
    const path = this.#managedAgentPath(agentId, action, options);
    return this.#json<T>({ ...mutationOf(options), method, path, body, since: MANAGED_AGENTS_SINCE });
  }

  #app(options: { applicationId?: string | undefined } | undefined): string {
    const id = options?.applicationId ?? this.applicationId;
    if (!id) throw argument("no application: pass applicationId, or build the client with one (AgentCapsule.fromConnection)");
    return id;
  }

  async #request<T>(options: RequestOptions): Promise<ApiResponse<T>> {
    try {
      return await this.transport.request<T>(options);
    } catch (error) {
      throw personError(error);
    }
  }

  async #json<T>(options: RequestOptions): Promise<T> {
    return (await this.#request<T>(options)).data;
  }

  async #link(path: string, options: LinkOptions | undefined): Promise<DownloadLink> {
    const ttl = checkSeconds(options?.ttlSeconds, "ttlSeconds");
    const link = await this.#json<components["schemas"]["DownloadLink"]>({ ...controlOf(options), method: "POST", path, query: { ttl_seconds: ttl }, idempotencyKey: false });
    return { ...link, href: this.downloadUrl(link) };
  }

  #list<T>(path: string, filters: Query, options: ListOptions | undefined, cursor?: (item: T) => string, since?: string): AsyncIterableIterator<T> {
    const control = controlOf(options);
    return paginate<T>((page) => this.#json<PageResponse<T>>({ ...control, method: "GET", path, query: { ...filters, ...page }, since }), {
      pageSize: options?.pageSize,
      after: options?.after,
      cursor,
    });
  }

  async #page<T>(path: string, filters: Query, page: PageOptions | undefined, control: RequestControl | undefined, cursor?: (item: T) => string, since?: string): Promise<Page<T>> {
    const limit = page?.limit ?? DEFAULT_PAGE_SIZE;
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw argument("the page limit is an integer from 1 to 200");
    const query: Query = { ...filters, after: page?.after, limit };
    return toPage(await this.#json<PageResponse<T>>({ ...controlOf(control), method: "GET", path, query, since }), limit, cursor);
  }
}

/** The filters of an agent's invocation list. */
export interface InvocationFilter {
  state?: InvocationListState | undefined;
  /** Only the person's own invocations with this conversation label (v0.1.22 and later). */
  conversationId?: string | undefined;
}

/** The filter of the organization's directory (v0.1.26). */
export interface DirectoryFilter {
  /**
   * Keeps the agents whose name, owner's name or team's name contains it,
   * ignoring case: 1 to 60 characters, `%` and `_` taken literally. Empty or
   * absent: every agent.
   */
  q?: string | undefined;
}

function invocationFilter(options: InvocationFilter | undefined): { query: Query; since: string | undefined } {
  if (options?.conversationId === undefined) return { query: { state: options?.state }, since: undefined };
  const conversation = checkConversation(options.conversationId, "conversationId");
  return { query: { state: options.state, conversation_id: conversation }, since: CONVERSATIONS_SINCE };
}

/**
 * The keyset cursor of the conversation list: the last item's `cursor`, a
 * position (review R2 #8); its label only from an answer without one.
 */
function conversationCursor(item: Conversation): string {
  const cursor = (item as { cursor?: unknown } | null)?.cursor;
  if (typeof cursor === "string" && CONVERSATION_CURSOR.test(cursor)) return cursor;
  const id = (item as { conversation_id?: unknown } | null)?.conversation_id;
  if (typeof id !== "string" || !CONVERSATION.test(id)) {
    throw new InvalidResponseError("invalid_response", "a conversation has no conversation_id to continue after", 200);
  }
  return id;
}

export type { FollowOptions };
