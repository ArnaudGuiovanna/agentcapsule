# @agentcapsule/sdk

The TypeScript SDK for applications whose users work with their AgentCapsule
agents. It runs in browsers and in Node.js 20 or later, and has no runtime
dependency. The platform stays the authority: it checks the identity,
membership, assignments and permissions of every call. The SDK decides no
right.

This SDK is for applications. The program that runs inside an agent's
microVM uses the [harness SDK](../python/README.md).

## Install

```sh
npm install @agentcapsule/sdk
```

The package is versioned with the platform: use the SDK release of your
installation's release. The version in this directory's `package.json`,
`0.0.0-development`, is a placeholder that the release replaces; the
package is marked `private` until then, so that nothing publishes it by
accident.

The SDK speaks API major version 1 (`SUPPORTED_API_MAJOR`). Before its
first request, each client reads `GET /v1/version` once, without a token,
and refuses an installation of another major version with
`IncompatibleServerError`. Within a major version the contract only grows:
the SDK ignores fields it does not know, and enum values and codes may be
added, so keep a default branch. An operation added by a later release
names that release (`since`); an older installation gets
`FeatureUnavailableError` and the request is not sent. An installation
whose `/v1/version` gives no `release` counts as v0.1.18.

TypeScript projects need `"moduleResolution"` set to `node16`, `nodenext` or
`bundler`, which read the package's `exports`.

## Two entry points

| Import | Client | Token | Where |
|---|---|---|---|
| `@agentcapsule/sdk` | `AgentCapsule`, the signed-in person | the person's OIDC access token | browser or application server |
| `@agentcapsule/sdk/server` | `AgentCapsuleBackend`, the application's server | the provisioning token (`application:sync`) | application server only |

The provisioning token is a secret of the application's server. A browser
bundle that imports only `@agentcapsule/sdk` never includes the server
client, and `AgentCapsuleBackend` throws `browser_not_allowed` when built in
a browser. Both entry points also export the core: errors, pagination,
event streams, PKCE helpers and the contract's types (`paths`,
`components`, `Schemas`).

```ts
import { AgentCapsule } from "@agentcapsule/sdk";

const client = new AgentCapsule({
  baseUrl: "https://paas.acme.test", // the installation's HTTPS URL
  token: () => session.accessToken(), // called before each request
});
```

```ts
import { AgentCapsuleBackend } from "@agentcapsule/sdk/server";

const backend = new AgentCapsuleBackend({
  baseUrl: "https://paas.acme.test",
  token: process.env.AGENTCAPSULE_PROVISIONING_TOKEN!,
});
```

Options common to both clients:

| Option | Default | Meaning |
|---|---|---|
| `baseUrl` | required | HTTPS only. Plain HTTP is accepted only for a loopback address with `allowInsecureLoopback: true` (tests, a development API). |
| `token` | required | A string, or a function returning one or a promise of one; see [Token provider](#token-provider). |
| `fetch` | `globalThis.fetch` | The fetch to use; see [TLS with a private CA](#tls-with-a-private-ca). |
| `timeoutMs` | 30,000 | The time one attempt may take. |
| `retry` | 3 retries | `{maxRetries, baseDelayMs, maxDelayMs, maxRetryAfterSeconds}`, or `false`. |
| `checkCompatibility` | `true` | Reads `GET /v1/version` once before the first request (an operation with `since` reads it anyway). |

Every call takes a `signal` (an `AbortSignal`) and a `timeoutMs`; an aborted
call rejects with the signal's reason.

## Token provider

The SDK calls the token function before each attempt of each request, with
`{refresh: false}`. It asks for a fresh token, with `{refresh: true}`, at
most once per call for each reason:

- `reason: "expiring"`: the token is a JWT whose `exp` is less than 60
  seconds away (the SDK reads `exp`, and verifies nothing);
- `reason: "rejected"`: the API answered 401. The SDK resends the call once,
  with the same idempotency key, only if the function gave another token.

Return the same token to decline. The SDK never sends a JWT whose `exp` has
passed by the machine's clock: the call fails with `token_expired`. It never
stores, logs or puts a token in an error, and never sends one to an
installation whose API major version it does not speak.

Each 401 counts against the source address's failed authentications
(60 a minute, shared by every person behind one NAT): refresh before
expiry rather than after a refusal. A person who signed in but was never
activated through the application gets 403 `activation_required` from the
releases that answer it (401 before): show the invitation step.

## Errors

Every error the SDK throws is an `AgentCapsuleError` with a stable `code`.

| Class | When | Fields |
|---|---|---|
| `ApiError` | The API answered outside 2xx | `status`, `code` (the problem's code, or `http_<status>` for a body without one, such as a proxy's page), `title`, `requestId` (`X-Request-ID`), `retryAfterSeconds`, `idempotencyKey`, `quota`, `resource`, `required`, `available`, `problem` (the whole document) |
| `NetworkError` | No answer: `network_error`, or `timeout` | `idempotencyKey` |
| `InvalidResponseError` | A success the SDK cannot use: `invalid_response`, `unexpected_redirect` (the SDK never follows a redirect) | `status`, `requestId` |
| `IncompatibleServerError` | `incompatible_server`: the installation's API major version is not the SDK's | `apiMajor`, `supportedMajor` |
| `FeatureUnavailableError` | `feature_unavailable`: the installation's release predates the operation | `since`, `serverRelease` |

Other codes of `AgentCapsuleError`: `invalid_configuration`,
`invalid_argument`, `invalid_token`, `token_expired`,
`browser_not_allowed`, `crypto_unavailable`.

`ProblemCode` names every code the API answers with, and `ClientErrorCode`
the SDK's own codes. Codes may be added: compare `error.code` with
strings, and keep a default branch.

```ts
import { ProblemCode, isApiError } from "@agentcapsule/sdk";

try {
  // a call
} catch (error) {
  if (isApiError(error, ProblemCode.NOT_FOUND)) {
    // not visible to this person, or gone
  } else throw error;
}
```

Quote `requestId` to the installation's operator: their logs carry it, and
never the content.

## Retries and idempotency

Every mutation carries an `Idempotency-Key`: the caller's, or a new random
one. The SDK retries, with the same key and the same body:

- a network error or a timed-out attempt;
- 502, 503 and 504, after `Retry-After` when the API sends one;
- 429, only with `Retry-After`, which the API sends when waiting helps
  (`attachment_quota_exceeded` comes without one: it is reported at once);
- 409 `idempotency_key_in_progress`, after a second: the first attempt of
  the same key still runs, and the retry replays its answer.

It retries at most 3 times, with exponential backoff and jitter, and never
waits longer than `maxRetryAfterSeconds` (30): a longer `Retry-After`, such
as `storage_pressure`'s 300, comes back to the caller in
`ApiError.retryAfterSeconds`. It never retries another 4xx, a 404 of a
download link included; a 401 only leads to one resend with a fresh token
(above). The same key with the same body replays the first answer for 24
hours (`ApiResponse.replayed`); the same key with another body is refused
with `422 idempotency_key_reused`. After 24 hours a key is forgotten:
never reuse one for another intent.

To resume an intent after your own process stops, choose the key yourself
and store it before the call: `{ idempotencyKey: "invite-alice-support" }`.
A failed call's error carries the key it used.

## TLS with a private CA

In a browser, the operating system's trust store decides. In Node.js, give
the installation's root certificate to the whole process:

```sh
NODE_EXTRA_CA_CERTS=/secure/installation-root.pem node server.js
```

Recent Node.js releases also offer `--use-system-ca` and
`tls.setDefaultCACertificates()`, process-wide as well. To trust the CA for
the SDK's requests only, pass a fetch built on
[undici](https://undici.nodejs.org/)'s `Agent`, a dependency of the
application, not of the SDK:

```ts
import { readFileSync } from "node:fs";
import { Agent, fetch } from "undici";
import { AgentCapsuleBackend, type FetchLike } from "@agentcapsule/sdk/server";

const dispatcher = new Agent({ connect: { ca: readFileSync("/secure/installation-root.pem") } });
const privateCaFetch: FetchLike = (url, init) =>
  fetch(url, { ...init, dispatcher } as Parameters<typeof fetch>[1]) as unknown as Promise<Response>;

const backend = new AgentCapsuleBackend({
  baseUrl: "https://paas.acme.test",
  token: process.env.AGENTCAPSULE_PROVISIONING_TOKEN!,
  fetch: privateCaFetch,
});
```

Never turn certificate verification off.

## Browser notes

- The API answers cross-origin requests only from the origins of the
  redirect URIs of registered, active applications. Register the
  application's origin through its redirect URI.
- The SDK sends the bearer token and never a cookie (`credentials: "omit"`).
  Keep tokens in memory rather than in `localStorage`.
- PKCE helpers (`createPkcePair`, `createState`, `createNonce`) use
  WebCrypto, which a browser offers only to a page served over HTTPS or from
  localhost.
- Event streams are read with `fetch`, not `EventSource`, so that the token
  goes in the `Authorization` header and never in a URL.

## Wire formats

- Times carry the API host's offset and up to microseconds
  (`2026-11-30T22:47:17.437592+01:00`): read them with `parseTimestamp`,
  compare `Date`s, never strings, and send `date.toISOString()`.
- Identifiers are opaque. Build paths with `apiPath`, which encodes each
  segment and refuses one that could change the route.
- A download link's `url` is a path: `client.resolveUrl(url)` gives the
  absolute URL under the base URL, path prefix included. It needs no token.
- Lists continue after the last item's identifier: `paginate` reads them
  page by page and stops on a short page.
