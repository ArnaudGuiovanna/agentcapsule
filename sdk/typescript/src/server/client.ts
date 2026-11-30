import { BaseClient, type ClientOptions } from "../core/client.js";
import { isBrowserLike } from "../core/environment.js";
import { AgentCapsuleError, ApiError, FeatureUnavailableError, IncompatibleServerError, InvalidResponseError } from "../core/errors.js";
import { paginate, toPage, type Page, type PageQuery, type PageResponse } from "../core/pagination.js";
import { throwIfAborted } from "../core/retry.js";
import type { ApiResponse, MutationControl, RequestControl, RequestOptions } from "../core/transport.js";
import { apiPath } from "../core/url.js";
import type { AppConnection } from "../person/connection.js";
import { BackendTokenRejectedError, MemberNotManageableError, ReactivationRefusedError, StaleEventError, backendError, classifyRefusal } from "./errors.js";
import { checkActivation, checkDesired, eventBody, eventKey, normalizeEvent, plan } from "./membership.js";
import type {
  Activation,
  ActivationList,
  ActivationListOptions,
  ActivationPageOptions,
  DesiredMembership,
  MembershipEvent,
  ReconcileOptions,
  ReconcileOutcome,
  ReconcileReport,
  ReconcileStatus,
  SyncResult,
} from "./types.js";

/** The options of the application-server client. */
export interface AgentCapsuleBackendOptions extends ClientOptions {
  /**
   * The application's ID (`application_id` of `app register` or
   * `app connection`): the application the provisioning token belongs to.
   */
  applicationId: string;
}

/** What `fromConnection` takes besides the app connection: the token, chiefly. */
export type AgentCapsuleBackendConnectionOptions = Omit<AgentCapsuleBackendOptions, "baseUrl" | "applicationId">;

/** The release that first lists an application's activations (`x-since` of listActivations). */
const LIST_SINCE = "v0.1.19";
const MAX_PAGE = 100;
const SEGMENT = /^[^/\\\u0000-\u001f\u007f]+$/;

function argument(message: string): AgentCapsuleError {
  return new AgentCapsuleError("invalid_argument", message);
}

function controlOf(control: RequestControl | undefined): RequestControl {
  return { signal: control?.signal, timeoutMs: control?.timeoutMs };
}

function checkLimit(limit: unknown): number {
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > MAX_PAGE) throw argument("a page of activations holds 1 to 100 of them");
  return limit;
}

function checkCursor(value: unknown, name: string): string | undefined {
  if (value !== undefined && (typeof value !== "string" || value === "" || value.length > 100)) throw argument(`${name} is an ID of 1 to 100 characters`);
  return value;
}

/** Errors that end a reconciliation: nothing else can succeed after them. */
function fatal(error: unknown, signal: AbortSignal | undefined): boolean {
  return signal?.aborted === true || !(error instanceof AgentCapsuleError) || error instanceof BackendTokenRejectedError || error instanceof IncompatibleServerError;
}

/**
 * The client of the application's server: its token is the application's
 * provisioning token (scope application:sync), a secret of the server that
 * must never reach a browser. Building it in a browser throws
 * `browser_not_allowed`. It reads the application's activations and sends
 * the application's ordered membership events: team changes and
 * departures. It never reactivates a departed member: the API refuses.
 */
export class AgentCapsuleBackend extends BaseClient {
  /** The application the provisioning token belongs to. */
  readonly applicationId: string;

  constructor(options: AgentCapsuleBackendOptions) {
    if (isBrowserLike()) {
      throw new AgentCapsuleError(
        "browser_not_allowed",
        "AgentCapsuleBackend holds the application's provisioning token and refuses to run in a browser; use AgentCapsule with the signed-in person's token there",
      );
    }
    const id: unknown = options?.applicationId;
    if (typeof id !== "string" || id === "." || id === ".." || !SEGMENT.test(id)) {
      throw new AgentCapsuleError("invalid_configuration", "applicationId is the ID of the application the provisioning token belongs to");
    }
    super(options);
    this.applicationId = id;
  }

  /**
   * A client for the application of a developer handoff (`app connection`,
   * read with parseAppConnection). The handoff holds no secret: pass the
   * provisioning token from the server's secret store.
   */
  static fromConnection(connection: AppConnection, options: AgentCapsuleBackendConnectionOptions): AgentCapsuleBackend {
    if (connection === null || typeof connection !== "object") {
      throw new AgentCapsuleError("invalid_configuration", "fromConnection takes the result of parseAppConnection");
    }
    return new AgentCapsuleBackend({ ...options, baseUrl: connection.apiUrl, applicationId: connection.applicationId });
  }

  // Activations

  /** GET /v1/applications/{id}/activations/{activation_id}: one activation of the application. */
  async getActivation(activationId: string, control?: RequestControl): Promise<Activation> {
    return checkActivation(await this.#json({ ...controlOf(control), method: "GET", path: this.#activationPath(activationId) }));
  }

  /**
   * GET /v1/applications/{id}/activations: the application's activations in
   * ID order, page after page. Since v0.1.19: an older installation throws
   * FeatureUnavailableError at the first read, and is not sent the request.
   */
  listActivations(options: ActivationListOptions = {}): AsyncIterableIterator<Activation> {
    const control = controlOf(options);
    const read = (query: PageQuery) => this.#list(query, options.invitationId, control);
    async function* activations(): AsyncGenerator<Activation, void, undefined> {
      const pageSize = checkLimit(options.pageSize ?? MAX_PAGE);
      yield* paginate<Activation>(read, { pageSize, after: checkCursor(options.after, "after") });
    }
    return activations();
  }

  /** GET /v1/applications/{id}/activations: one page. Since v0.1.19. */
  async listActivationsPage(page: ActivationPageOptions = {}, control?: RequestControl): Promise<Page<Activation>> {
    const limit = checkLimit(page.limit ?? MAX_PAGE);
    const after = checkCursor(page.after, "after");
    const query: PageQuery = after === undefined ? { limit } : { after, limit };
    return toPage(await this.#list(query, page.invitationId, controlOf(control)), limit);
  }

  /**
   * The activation an invitation was accepted into, or undefined before its
   * acceptance. Keep the invitation's ID when it is issued: it finds the
   * activation after a cut. Since v0.1.19.
   */
  async findActivationByInvitation(invitationId: string, control?: RequestControl): Promise<Activation | undefined> {
    if (typeof invitationId !== "string" || invitationId === "") throw argument("an invitation ID is a non-empty string");
    return (await this.#list({ limit: 1 }, invitationId, controlOf(control))).items[0];
  }

  // Membership events

  /**
   * PUT /v1/applications/{id}/activations/{activation_id}: the application's
   * membership event for one activation. A higher version applies: `teamId`
   * moves the member to that team (an allowed team of the policy), no
   * `teamId` takes them out of their team, `disabled: true` is their
   * departure. The default Idempotency-Key derives from the activation and
   * the event: the same event sent again replays the first answer for 24
   * hours (`replayed`). Refusals: StaleEventError, ReactivationRefusedError,
   * MemberNotManageableError, read from the activation after the API's
   * 409 or 403; BackendTokenRejectedError for a 401.
   */
  async syncActivation(activationId: string, event: MembershipEvent, control?: MutationControl): Promise<SyncResult> {
    const normalized = normalizeEvent(event);
    const path = this.#activationPath(activationId);
    const idempotencyKey = control?.idempotencyKey ?? (await eventKey(activationId, normalized));
    let response: ApiResponse<unknown>;
    try {
      response = await this.transport.request<unknown>({ ...controlOf(control), method: "PUT", path, body: eventBody(normalized), idempotencyKey });
    } catch (error) {
      throw await this.#refusal(error, activationId, normalized, control);
    }
    const activation = checkActivation(response.data);
    return {
      activation,
      admittedWork: activation.admitted_work ?? { pending: 0, running: 0 },
      revocations: Array.isArray(activation.revocations) ? activation.revocations : [],
      replayed: response.replayed,
      idempotencyKey,
    };
  }

  /** Moves the member to another team of the policy: `syncActivation(id, {version, teamId})`. */
  async transfer(activationId: string, version: number, teamId: string, control?: MutationControl): Promise<SyncResult> {
    if (typeof teamId !== "string" || teamId === "") throw argument("a transfer names the team");
    return this.syncActivation(activationId, { version, teamId }, control);
  }

  /**
   * The member's departure: `syncActivation(id, {version, disabled: true})`.
   * Their tokens fail at their next request; their admitted work continues.
   */
  async depart(activationId: string, version: number, control?: MutationControl): Promise<SyncResult> {
    return this.syncActivation(activationId, { version, disabled: true }, control);
  }

  // Reconciliation

  /**
   * Brings the application's activations to the application's own record:
   * for each desired membership, reads the activation and sends its event
   * only when the desired version is above the activation's. Safe to run
   * again, after a lost answer too: an applied event reads as `in_sync`,
   * and the same event resent replays its first answer. Never sends an
   * older version or a return of a departed member. Reads the list since
   * v0.1.19, and each activation before. Throws only when nothing more can
   * succeed (a rejected token, an abort, the list's failure); every other
   * failure is an outcome.
   */
  async reconcile(desired: Iterable<DesiredMembership>, options: ReconcileOptions = {}): Promise<ReconcileReport> {
    const list = checkDesired(desired);
    for (const d of list) this.#activationPath(d.activationId);
    const control = controlOf(options);
    const pageSize = checkLimit(options.pageSize ?? MAX_PAGE);
    const current = new Map<string, Activation>();
    const unreadable = new Map<string, AgentCapsuleError>();
    let untracked: Activation[] | undefined;
    try {
      for await (const activation of this.listActivations({ ...control, pageSize })) current.set(activation.id, activation);
      const named = new Set(list.map((d) => d.activationId));
      untracked = [...current.values()].filter((activation) => !named.has(activation.id));
    } catch (error) {
      if (!(error instanceof FeatureUnavailableError)) throw error;
      for (const d of list) {
        try {
          current.set(d.activationId, await this.getActivation(d.activationId, control));
        } catch (failure) {
          if (fatal(failure, options.signal)) throw failure;
          if (!(failure instanceof ApiError && failure.status === 404)) unreadable.set(d.activationId, failure as AgentCapsuleError);
        }
      }
    }
    const outcomes: ReconcileOutcome[] = [];
    for (const d of list) {
      throwIfAborted(options.signal);
      const activation = current.get(d.activationId);
      const outcome = (status: ReconcileStatus, extra: Partial<ReconcileOutcome> = {}): ReconcileOutcome => ({
        activationId: d.activationId,
        status,
        desired: d,
        activation,
        event: undefined,
        result: undefined,
        error: undefined,
        ...extra,
      });
      const failure = unreadable.get(d.activationId);
      if (failure) {
        outcomes.push(outcome("failed", { error: failure }));
        continue;
      }
      const step = plan(d, activation);
      if (step.status !== "planned" || !step.event) {
        outcomes.push(outcome(step.status));
      } else if (options.dryRun) {
        outcomes.push(outcome("planned", { event: step.event }));
      } else {
        try {
          const result = await this.syncActivation(d.activationId, step.event, control);
          outcomes.push(outcome("applied", { event: step.event, result, activation: result.activation }));
        } catch (error) {
          if (fatal(error, options.signal)) throw error;
          outcomes.push(refusedOutcome(outcome, step.event, error as AgentCapsuleError));
        }
      }
    }
    return { outcomes, untracked };
  }

  // Internals

  #activationPath(activationId: string): string {
    return apiPath`/v1/applications/${this.applicationId}/activations/${activationId}`;
  }

  async #json<T>(options: RequestOptions): Promise<T> {
    try {
      return (await this.transport.request<T>(options)).data;
    } catch (error) {
      throw backendError(error);
    }
  }

  async #list(query: PageQuery, invitationId: string | undefined, control: RequestControl): Promise<PageResponse<Activation>> {
    checkCursor(invitationId, "invitationId");
    const answer = await this.#json<ActivationList>({
      ...control,
      method: "GET",
      path: apiPath`/v1/applications/${this.applicationId}/activations`,
      query: { after: query.after, limit: query.limit, invitation_id: invitationId },
      since: LIST_SINCE,
    });
    if (!answer || !Array.isArray(answer.items)) throw new InvalidResponseError("invalid_response", "a list answer has no items", 200);
    answer.items.forEach(checkActivation);
    return answer;
  }

  /**
   * The typed error of a refused event: a 401 is the token's; a 409
   * invalid_transition or a 403 forbidden is explained, when it can be, by
   * the activation read after it. Otherwise the API's error, as is.
   */
  async #refusal(error: unknown, activationId: string, event: MembershipEvent, control: RequestControl | undefined): Promise<unknown> {
    const mapped = backendError(error);
    if (!(mapped instanceof ApiError) || mapped instanceof BackendTokenRejectedError) return mapped;
    if (!((mapped.status === 409 && mapped.code === "invalid_transition") || (mapped.status === 403 && mapped.code === "forbidden"))) return mapped;
    let current: Activation;
    try {
      current = await this.getActivation(activationId, controlOf(control));
    } catch {
      return mapped;
    }
    return classifyRefusal(mapped, activationId, event, current) ?? mapped;
  }
}

type OutcomeOf = (status: ReconcileStatus, extra?: Partial<ReconcileOutcome>) => ReconcileOutcome;

/** The outcome of an event the API refused, or whose answer was lost. */
function refusedOutcome(outcome: OutcomeOf, event: MembershipEvent, error: AgentCapsuleError): ReconcileOutcome {
  if (error instanceof StaleEventError) return outcome(error.reason === "older_version" ? "stale" : "conflict", { event, error, activation: error.current });
  if (error instanceof ReactivationRefusedError) return outcome("departed", { event, error, activation: error.current });
  if (error instanceof MemberNotManageableError) return outcome("not_manageable", { event, error, activation: error.current });
  if (error instanceof ApiError && error.status === 404) return outcome("missing", { event, error, activation: undefined });
  return outcome("failed", { event, error });
}
