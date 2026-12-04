/**
 * Errors of the SDK. Every error it throws is an {@link AgentCapsuleError}
 * with a stable `code`, except an abort, which rejects with the reason of the
 * caller's `AbortSignal`. Messages never carry a token, a path, a body or
 * content: only the status, the code and the request ID.
 */

/**
 * The codes the API answers with in `application/problem+json`
 * (`internal/api/telemetry.go` lists them; a test keeps this object complete).
 */
export const ProblemCode = {
  /**
   * 403 to a signed-in person whose token is valid but who was never
   * activated through the application: accept an invitation first. Not
   * answered before the release that adds it; older ones answer 401.
   */
  ACTIVATION_REQUIRED: "activation_required",
  AGENT_ALREADY_EXISTS: "agent_already_exists",
  AGENT_UNAVAILABLE: "agent_unavailable",
  APPLICATION_CLIENT_NOT_APPROVED: "application_client_not_approved",
  /**
   * 409 to a manager's creation of an agent: the template approval's
   * `max_agents` is reached; nothing is reserved (ADR 028, v0.1.26).
   */
  APPROVAL_CAP_REACHED: "approval_cap_reached",
  ATTACHMENT_QUOTA_EXCEEDED: "attachment_quota_exceeded",
  ATTACHMENT_TOO_LARGE: "attachment_too_large",
  ATTACHMENT_UNAVAILABLE: "attachment_unavailable",
  ATTACHMENTS_PURGED: "attachments_purged",
  AUDIT_EXPORT_TOO_LARGE: "audit_export_too_large",
  AUTHENTICATION_RATE_LIMITED: "authentication_rate_limited",
  AUTHENTICATION_REQUIRED: "authentication_required",
  AUTHORITY_NOT_RECONCILED: "authority_not_reconciled",
  AUTHORITY_UNAVAILABLE: "authority_unavailable",
  CLOSURE_PENDING: "closure_pending",
  CORPUS_INCOMPATIBLE: "corpus_incompatible",
  CORPUS_NAME_TAKEN: "corpus_name_taken",
  CORPUS_UNAVAILABLE: "corpus_unavailable",
  /**
   * 403 to a browser preflight from an origin that is no redirect URI's of
   * an active application, or for a method or header the API does not read.
   * The browser reports it as a network error.
   */
  CORS_NOT_ALLOWED: "cors_not_allowed",
  DEPLOYMENT_CAPACITY_EXCEEDED: "deployment_capacity_exceeded",
  DOWNLOAD_CAPACITY: "download_capacity",
  EXPIRED: "expired",
  FORBIDDEN: "forbidden",
  HARNESS_UNAVAILABLE: "harness_unavailable",
  IDEMPOTENCY_KEY_IN_PROGRESS: "idempotency_key_in_progress",
  IDEMPOTENCY_KEY_REQUIRED: "idempotency_key_required",
  IDEMPOTENCY_KEY_REUSED: "idempotency_key_reused",
  IDEMPOTENCY_RECEIPT_UNREADABLE: "idempotency_receipt_unreadable",
  INCOMPLETE_BODY: "incomplete_body",
  INPUT_PURGED: "input_purged",
  INVALID_JSON: "invalid_json",
  INVALID_PATH: "invalid_path",
  INVALID_REQUEST: "invalid_request",
  INVALID_TRANSITION: "invalid_transition",
  JSON_REQUIRED: "json_required",
  MEDIA_TYPE_REQUIRED: "media_type_required",
  METHOD_NOT_ALLOWED: "method_not_allowed",
  NOT_FOUND: "not_found",
  ORGANIZATION_NAME_TAKEN: "organization_name_taken",
  ORGANIZATION_QUOTA_EXCEEDED: "organization_quota_exceeded",
  ORGANIZATION_RATE_LIMITED: "organization_rate_limited",
  OUTCOME_UNKNOWN: "outcome_unknown",
  POOL_EXHAUSTED: "pool_exhausted",
  PROVIDER_ADDRESS_NOT_ALLOWED: "provider_address_not_allowed",
  QUEUE_FULL: "queue_full",
  QUOTA_BELOW_AGENT: "quota_below_agent",
  RATE_LIMITED: "rate_limited",
  REQUEST_TOO_LARGE: "request_too_large",
  REQUESTER_REVOKED: "requester_revoked",
  SOURCE_CREDENTIAL_NAME_TAKEN: "source_credential_name_taken",
  SOURCE_CREDENTIAL_UNAVAILABLE: "source_credential_unavailable",
  STORAGE_CAPACITY_UNAVAILABLE: "storage_capacity_unavailable",
  STORAGE_PRESSURE: "storage_pressure",
  STREAM_CAPACITY: "stream_capacity",
  TEMPORARILY_UNAVAILABLE: "temporarily_unavailable",
  TOO_MANY_DOWNLOADS: "too_many_downloads",
  TOO_MANY_ORGANIZATION_DOWNLOADS: "too_many_organization_downloads",
  TOO_MANY_ORGANIZATION_STREAMS: "too_many_organization_streams",
  TOO_MANY_PRINCIPAL_STREAMS: "too_many_principal_streams",
  TOO_MANY_STREAMS: "too_many_streams",
  TOO_MANY_UPLOADS: "too_many_uploads",
  UPLOAD_CAPACITY: "upload_capacity",
  VERSION_CONFLICT: "version_conflict",
} as const;

/** A code the API answers with. New codes may appear: compare with strings. */
export type ProblemCode = (typeof ProblemCode)[keyof typeof ProblemCode];

/**
 * Codes of the errors the SDK raises itself. An error answer without a valid
 * problem code (a proxy's page, say) gets `http_<status>`, such as `http_502`.
 */
export const ClientErrorCode = {
  /** The request did not reach the API, or its answer was cut. */
  NETWORK_ERROR: "network_error",
  /** An attempt took longer than its timeout. */
  TIMEOUT: "timeout",
  /** A success that is not what the route answers (not JSON, a bad page). */
  INVALID_RESPONSE: "invalid_response",
  /** The API answered with a redirect; the SDK never follows one. */
  UNEXPECTED_REDIRECT: "unexpected_redirect",
  /** GET /v1/version names an API major version this SDK does not speak. */
  INCOMPATIBLE_SERVER: "incompatible_server",
  /** The client's options are unusable (base URL, fetch, retry...). */
  INVALID_CONFIGURATION: "invalid_configuration",
  /** An argument is unusable (an idempotency key, a path segment...). */
  INVALID_ARGUMENT: "invalid_argument",
  /** The token provider gave no usable bearer token. */
  INVALID_TOKEN: "invalid_token",
  /** The bearer token's `exp` has passed: the SDK did not send it. */
  TOKEN_EXPIRED: "token_expired",
  /** The installation's release predates the operation (its `x-since`). */
  FEATURE_UNAVAILABLE: "feature_unavailable",
  /** The application-server client was built in a browser. */
  BROWSER_NOT_ALLOWED: "browser_not_allowed",
  /** WebCrypto is missing (a browser page outside a secure context). */
  CRYPTO_UNAVAILABLE: "crypto_unavailable",
} as const;

export type ClientErrorCode = (typeof ClientErrorCode)[keyof typeof ClientErrorCode];

/** The base class of every error the SDK throws. */
export class AgentCapsuleError extends Error {
  readonly code: string;

  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "AgentCapsuleError";
    this.code = code;
  }
}

/** What the API said about a refused request. */
export interface ApiErrorDetails {
  status: number;
  code: string;
  title?: string | undefined;
  requestId?: string | undefined;
  retryAfterSeconds?: number | undefined;
  idempotencyKey?: string | undefined;
  problem?: Readonly<Record<string, unknown>> | undefined;
}

/**
 * An answer outside 2xx. `code` is the problem's code, or `http_<status>`
 * when the body had none (a proxy's error page, for instance).
 */
export class ApiError extends AgentCapsuleError {
  declare readonly code: ProblemCode | (string & {});
  readonly status: number;
  readonly title: string | undefined;
  /** The X-Request-ID the API gave the request, to quote to its operator. */
  readonly requestId: string | undefined;
  /** Retry-After, in seconds: the API says waiting that long may help. */
  readonly retryAfterSeconds: number | undefined;
  /** The key the mutation was sent with: send it again to resume it. */
  readonly idempotencyKey: string | undefined;
  /** The parsed problem document, with its extra fields such as `quota`. */
  readonly problem: Readonly<Record<string, unknown>>;

  constructor(details: ApiErrorDetails) {
    const request = details.requestId ? ` (request ${details.requestId})` : "";
    super(details.code, `AgentCapsule API answered ${details.status} ${details.code}${request}`);
    this.name = "ApiError";
    this.status = details.status;
    this.title = details.title;
    this.requestId = details.requestId;
    this.retryAfterSeconds = details.retryAfterSeconds;
    this.idempotencyKey = details.idempotencyKey;
    this.problem = details.problem ?? {};
  }

  /** With organization_quota_exceeded and quota_below_agent: the quota concerned. */
  get quota(): string | undefined {
    return typeof this.problem.quota === "string" ? this.problem.quota : undefined;
  }

  /** With deployment_capacity_exceeded: the resource that is short. */
  get resource(): string | undefined {
    return typeof this.problem.resource === "string" ? this.problem.resource : undefined;
  }

  /** With deployment_capacity_exceeded: how much of the resource is needed. */
  get required(): number | undefined {
    return typeof this.problem.required === "number" ? this.problem.required : undefined;
  }

  /** With deployment_capacity_exceeded: how much of the resource is left. */
  get available(): number | undefined {
    return typeof this.problem.available === "number" ? this.problem.available : undefined;
  }
}

/** The request did not complete: `network_error` or `timeout`. */
export class NetworkError extends AgentCapsuleError {
  /** The key the mutation was sent with: send it again to resume it. */
  readonly idempotencyKey: string | undefined;

  constructor(code: "network_error" | "timeout", message: string, options?: { cause?: unknown; idempotencyKey?: string | undefined }) {
    super(code, message, options);
    this.name = "NetworkError";
    this.idempotencyKey = options?.idempotencyKey;
  }
}

/** A success the SDK cannot use: `invalid_response` or `unexpected_redirect`. */
export class InvalidResponseError extends AgentCapsuleError {
  readonly status: number;
  readonly requestId: string | undefined;

  constructor(code: "invalid_response" | "unexpected_redirect", message: string, status: number, requestId?: string) {
    super(code, requestId ? `${message} (request ${requestId})` : message);
    this.name = "InvalidResponseError";
    this.status = status;
    this.requestId = requestId;
  }
}

/**
 * The installation's API major version is not the one this SDK speaks, or
 * the installation does not state it. Nothing else was sent to it.
 */
export class IncompatibleServerError extends AgentCapsuleError {
  /** The major version the API gave, if any. */
  readonly apiMajor: number | undefined;
  readonly supportedMajor: number;

  constructor(apiMajor: number | undefined, supportedMajor: number, options?: { cause?: unknown }) {
    const found = apiMajor === undefined ? "does not state its API major version" : `speaks API major version ${apiMajor}`;
    super("incompatible_server", `The AgentCapsule installation ${found}; this SDK supports version ${supportedMajor}. Use an SDK release made for this installation.`, options);
    this.name = "IncompatibleServerError";
    this.apiMajor = apiMajor;
    this.supportedMajor = supportedMajor;
  }
}

/**
 * The installation's release is older than the one that first serves the
 * operation. Nothing was sent: update the installation, or do without.
 */
export class FeatureUnavailableError extends AgentCapsuleError {
  /** The release that first serves the operation. */
  readonly since: string;
  /** The installation's release, when it states one. */
  readonly serverRelease: string | undefined;

  constructor(since: string, serverRelease: string | undefined, reason?: string) {
    const found = serverRelease === undefined ? "does not state its release (v0.1.18 or earlier)" : `runs ${serverRelease}`;
    super("feature_unavailable", reason ?? `This operation needs AgentCapsule ${since} or later; the installation ${found}.`);
    this.name = "FeatureUnavailableError";
    this.since = since;
    this.serverRelease = serverRelease;
  }
}

/** True for an {@link ApiError}, and for one of that code when given. */
export function isApiError(error: unknown, code?: ProblemCode | (string & {})): error is ApiError {
  return error instanceof ApiError && (code === undefined || error.code === code);
}

const REQUEST_ID = /^[A-Za-z0-9._:-]{1,128}$/;

/** The answer's X-Request-ID, when it is a plain identifier. */
export function responseRequestId(response: Response): string | undefined {
  const id = response.headers.get("X-Request-ID");
  return id !== null && REQUEST_ID.test(id) ? id : undefined;
}
