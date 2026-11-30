// The core shared by both entry points. Each export here is public API.
export type { components, paths } from "../generated/openapi.js";
export type { ClientOptions } from "./client.js";
export { base64UrlDecode, base64UrlEncode, randomBytes } from "./encoding.js";
export { isBrowserLike } from "./environment.js";
export {
  AgentCapsuleError,
  ApiError,
  ClientErrorCode,
  FeatureUnavailableError,
  IncompatibleServerError,
  InvalidResponseError,
  NetworkError,
  ProblemCode,
  isApiError,
  type ApiErrorDetails,
} from "./errors.js";
export { newIdempotencyKey } from "./idempotency.js";
export {
  DEFAULT_PAGE_SIZE,
  paginate,
  paginatePages,
  toPage,
  type CursorStrategy,
  type Page,
  type PageQuery,
  type PageResponse,
  type PaginateOptions,
} from "./pagination.js";
export { createCodeChallenge, createCodeVerifier, createNonce, createPkcePair, createState, type PkcePair } from "./pkce.js";
export type { RetryOptions } from "./retry.js";
export {
  EventStreamParser,
  type EventStream,
  type EventStreamOptions,
  type EventStreamParserOptions,
  type ReconnectOptions,
  type ServerSentEvent,
} from "./sse.js";
export type { TokenProvider, TokenRequest } from "./token.js";
export {
  Transport,
  type ApiResponse,
  type ApiVersion,
  type FetchLike,
  type HttpMethod,
  type MutationControl,
  type Query,
  type QueryValue,
  type RawBody,
  type RequestControl,
  type RequestOptions,
  type TransportOptions,
} from "./transport.js";
export { apiPath, isLoopbackHost, normalizeBaseUrl, type BaseUrlOptions } from "./url.js";
export { tokenExpiry } from "./jwt.js";
export { parseTimestamp } from "./time.js";
export { BASELINE_RELEASE, SUPPORTED_API_MAJOR, compareReleases } from "./version.js";

import type { components } from "../generated/openapi.js";

/** The contract's schemas: Schemas["Invocation"], Schemas["HeldRequest"]... */
export type Schemas = components["schemas"];
