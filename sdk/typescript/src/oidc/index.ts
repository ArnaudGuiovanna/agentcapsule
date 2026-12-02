// The signed-in person's OIDC sign-in and session. Each export here is public API.
export {
  MANAGER_AREA_SCOPES,
  MANAGER_SCOPE,
  OidcClient,
  PERSON_SCOPES,
  type IssuerMetadata,
  type LogoutOptions,
  type OidcClientOptions,
  type OidcConnectionOptions,
  type RefreshOptions,
  type SignInResult,
  type SignInTransaction,
  type StartSignInOptions,
  type TokenSet,
} from "./client.js";
export { OidcError, SignInErrorCode, SignInRequiredError } from "./errors.js";
export type { IdTokenClaims } from "./jwt.js";
export { Session, webStorageStore, type AccessTokenOptions, type SessionOptions, type SessionStore, type StoredSession, type WebStorageLike } from "./session.js";
