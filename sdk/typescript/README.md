# @agentcapsule/sdk

The TypeScript SDK for applications whose users work with their AgentCapsule
agents. It runs in browsers and in Node.js 20 or later, and has no runtime
dependency. The platform stays the authority: it checks the identity,
membership, assignments and permissions of every call. The SDK decides no
right.

This SDK is for applications. The program that runs inside an agent's
microVM uses the [harness SDK](../python/README.md).

## Install

The package is versioned with the platform: install the SDK of your
installation's release, `@agentcapsule/sdk@0.1.26` for v0.1.26. Each release
ships it as `agentcapsule-sdk-X.Y.Z.tgz`, covered by the release's signed
checksums and build provenance. When the maintainer publishes it to npm,
npm serves the same file, with npm provenance.

From npm:

```sh
npm install @agentcapsule/sdk@0.1.26
npm audit signatures # registry signatures and provenance of what is installed
```

From the release, once the file is verified
([Verify the SDK package](../../docs/release.md#the-typescript-sdk-package)):

```sh
npm install ./agentcapsule-sdk-0.1.26.tgz
```

The package has no runtime dependency: nothing else is installed. In the
repository, `sdk/typescript/package.json` keeps the placeholder version
`0.0.0-development` and `private`, so that nothing publishes it by
accident. The release writes the published `package.json` in a staged copy
(`scripts/build-sdk-package.py`).

The SDK speaks API major version 1 (`SUPPORTED_API_MAJOR`). Before its
first request, each client reads `GET /v1/version` once, without a token,
and refuses an installation of another major version with
`IncompatibleServerError`. Within a major version the contract only grows:
the SDK ignores fields it does not know, and enum values and codes may be
added, so keep a default branch. An operation added by a later release
names that release (`since`); an older installation gets
`FeatureUnavailableError` and the request is not sent. An installation
whose `/v1/version` gives no `release` counts as v0.1.18. A release
candidate (`v0.1.26-rc.1`) counts as the release it prepares, whose
contract it carries.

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
  applicationId: "app_…", // the application the token belongs to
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

## The signed-in person

`AgentCapsule` is the client of a person signed in to the application, in a
browser or on the application's server. Its token is the person's OIDC
access token. It reaches what an application token may reach: the person's
organization, the agents assigned to them, their invocations and files,
invitations, the requests their agents hold for approval, the
organization's directory, the settings of the agents the person owns, and,
for a manager, the teams they manage and their agents. Administration
(roles, permissions, teams, policies, templates, assignments outside a
manager's teams) stays in the CLI.

### Configuration

The administrator hands the developer the output of
`agentcapsule app connection APP_ID --output-file monapp-public.json`. It
holds no secret. `parseAppConnection` reads it (the CLI's envelope, its
`data`, or their JSON text). It refuses a field the sign-in cannot use
safely: plain HTTP, a redirect URI with a query or a fragment, another flow
than the authorization code with S256.

```ts
import { AgentCapsule, OidcClient, Session, parseAppConnection, webStorageStore } from "@agentcapsule/sdk";

const connection = parseAppConnection(handoff); // the JSON of app connection
const oidc = OidcClient.fromConnection(connection); // add { redirectUri } when several are registered
```

`AppConnection` gives `apiUrl`, `applicationId`, `organizationId`,
`issuer`, `discoveryUrl`, `clientId`, `audience`, `redirectUris`,
`policyIds` and `status`, and, when the handoff lists them, `scopes` and
each policy's `allowedTeams` and `managerIds` (`policies`).

### Scopes

| Scope | For |
|---|---|
| `openid` | the sign-in and its ID token |
| `email` | the verified e-mail an invitation is matched against |
| `org:read` | the organization, and the person's own activation |
| `agent:read` | agents, invocation states, file metadata |
| `agent:invoke` | invocations, uploads, cancellation, held requests |
| `agent:content:read` | results, live events, download links |
| `member:accept` | accepting an invitation |
| `owned-agent:configure` | renaming an agent the person owns, and setting its inbound mode (v0.1.26) |
| `member:invite` | inviting members: managers only |
| `managed-team:read` | a manager's teams, their agents and access, the approved templates (v0.1.22) |
| `managed-member:read` | the members of a manager's teams (v0.1.22) |
| `managed-member:manage` | moving a manager's member to another of their teams, or recording their departure (v0.1.22) |
| `managed-agent:manage` | creating, assigning, withdrawing, deleting and setting the agents of a manager's teams (v0.1.26) |

`PERSON_SCOPES` holds the first eight, and every sign-in asks for them.
`startSignIn({ manager: true })` adds `MANAGER_SCOPE`, `member:invite`; the
API also requires the manager in the policy's `manager_ids`.
`startSignIn({ managerArea: true })` adds `MANAGER_AREA_SCOPES`, the last
four, which the API honours only for a person an applied policy names in
`manager_ids`. Scopes listed in `scopes` or in the app connection wait for
those sign-ins. The identity provider must offer them to the client
(`host oidc realm update`, then `host oidc client create NAME --update`,
with the bundled realm): a sign-in that asks for a scope the client is not
offered fails there. `owned-agent:configure` and `managed-agent:manage` are
new in v0.1.26, so update the realm and the client with the installation
(or, for the first, pass `scopes` without it). Neither opens anything by
itself: the API checks the ownership or the management at each request.

### Sign-in in a browser

```ts
const session = new Session({ oidc, store: webStorageStore(sessionStorage) });

// The sign-in button.
async function signIn(): Promise<void> {
  const { url, transaction } = await oidc.startSignIn();
  sessionStorage.setItem("signin", JSON.stringify(transaction));
  location.assign(url);
}

// The page at the registered redirect URI.
async function callback(): Promise<void> {
  const saved = sessionStorage.getItem("signin");
  sessionStorage.removeItem("signin");
  if (saved === null) throw new Error("no sign-in in progress");
  await session.finishSignIn(location.href, JSON.parse(saved));
  history.replaceState(null, "", "/"); // drop the code from the address bar
}

// Every page.
await session.restore();
const client = AgentCapsule.fromConnection(connection, { token: session.tokenProvider });
```

`startSignIn` reads the issuer's `.well-known/openid-configuration` (HTTPS,
its `issuer` exactly the registered one) and draws a fresh state, nonce and
PKCE verifier. The transaction holds the verifier: keep it for this tab only,
and delete it at the callback. `finishSignIn` checks the exact redirect URI,
the issuer (`iss`, RFC 9207, required when the issuer advertises it) and the
state before anything is sent. It then exchanges the code and the verifier,
and checks the ID token: its RS256 signature against the issuer's key set
with WebCrypto, `iss`, `aud` and `azp` (the client ID), `exp`, `iat` and
`nbf` with 30 seconds of clock skew, the nonce, and `at_hash` when present.

### Sign-in on a Node.js server

When the application's server holds the tokens, the browser never sees
them. Keep one `Session` per person across requests: two sessions
refreshing the same refresh token at once make the issuer refuse the second.

```ts
import { AgentCapsule, Session, type SessionStore, type SignInTransaction, type StoredSession } from "@agentcapsule/sdk";

interface ServerSession { id: string; signIn?: SignInTransaction; tokens?: StoredSession }

const sessions = new Map<string, Session>(); // one per signed-in person

function sessionOf(server: ServerSession): Session {
  let session = sessions.get(server.id);
  if (!session) {
    const store: SessionStore = {
      load: () => server.tokens,
      save: (tokens) => void (server.tokens = tokens),
      clear: () => void delete server.tokens,
    };
    session = new Session({ oidc, store });
    sessions.set(server.id, session);
  }
  return session;
}

// GET /login: keep the transaction in the server session, redirect to url.
async function login(server: ServerSession): Promise<string> {
  const { url, transaction } = await oidc.startSignIn();
  server.signIn = transaction;
  return url;
}

// GET /callback, the registered redirect URI: requestUrl is the absolute URL.
async function callback(server: ServerSession, requestUrl: string): Promise<void> {
  const transaction = server.signIn;
  delete server.signIn;
  if (!transaction) throw new Error("no sign-in in progress");
  await sessionOf(server).finishSignIn(requestUrl, transaction);
}

// Any later request of that person.
function clientOf(server: ServerSession): AgentCapsule {
  return AgentCapsule.fromConnection(connection, { token: sessionOf(server).tokenProvider });
}
```

### Token storage

- Memory, without a store, is the safest: after a reload the person signs in
  again, usually without a password while the issuer's session lasts.
- `webStorageStore(sessionStorage)` survives reloads and ends with the tab.
  Any script of the origin can read it: keep a strict Content Security
  Policy.
- Do not keep a session with a refresh token in `localStorage` unless the
  application accepts the risk: it outlives the tab, and every tab shares
  it, so two tabs refreshing at once make the issuer refuse the second.
- On a server, keep the tokens in the server's session store.

The session refreshes the access token when less than 60 seconds are left
(`refreshMarginSeconds`), one refresh at a time. The issuer rotates refresh
tokens: each refresh gives a new one, and the old one fails. A refused
refresh token (expired, revoked or used twice) throws `SignInRequiredError`,
and the session forgets its tokens: start a sign-in again. When the API
refuses a token with 401, the session refreshes once and the call is sent
once more; nothing loops. `session.signOut({ postLogoutRedirectUri })`
forgets the tokens and returns the issuer's logout URL (RP-initiated
logout).

Never log a token, a sign-in transaction or an invitation proof. The SDK's
errors carry none of them.

### CORS

The API answers cross-origin calls only from the origins of the redirect
URIs of registered, active applications: serve the application from the
origin of its redirect URI. The token endpoint is the issuer's, which must
allow that origin too (the client's web origins). Download links open
without CORS.

### First call after sign-in

```ts
import { ActivationRequiredError } from "@agentcapsule/sdk";

try {
  await client.currentOrganization();
} catch (error) {
  if (error instanceof ActivationRequiredError) showInvitationStep();
  else throw error;
}
```

`ActivationRequiredError` is the API's 403 `activation_required`: the token
is valid, but the person was never activated through this application.
Releases that predate this code answer 401 `authentication_required`, like an
invalid token: after a fresh sign-in, show the invitation step then too, and
do not retry. Each 401 counts against the failed authentications of the
source address, shared by everyone behind one NAT.

### Calls

| Method | Route |
|---|---|
| `currentOrganization()` | `GET /v1/organizations/current` |
| `listAgents()`, `listAgentsPage()`, `getAgent(id)` | `GET /v1/agents`, `GET /v1/agents/{id}` |
| `getAgentCapabilities(id)`, `getAgentDirectory(id)`, `getAgentInbound(id)` | `GET /v1/agents/{id}/capabilities`, `/directory`, `/inbound` |
| `invoke(agentId, input)` | `POST /v1/agents/{id}/invocations` |
| `getInvocation(id)`, `listInvocations(agentId, {state, conversationId})`, `listInvocationsPage(...)` | `GET /v1/invocations/{id}`, `GET /v1/agents/{id}/invocations` |
| `listConversations(agentId)`, `listConversationsPage(...)` | `GET /v1/agents/{id}/conversations` (v0.1.22) |
| `cancelInvocation(id)` | `POST /v1/invocations/{id}/cancel` |
| `waitForInvocation(id)` | polls `GET /v1/invocations/{id}` |
| `getResult(id)`, `createResultLink(id)` | `GET /v1/invocations/{id}/result`, `POST .../result/link` |
| `follow(id)` | `GET /v1/invocations/{id}/events` |
| `listInvocationFiles(id)`, `createFileLink(id, fileId)` | `GET /v1/invocations/{id}/files`, `POST .../files/{file_id}/link` (v0.1.22) |
| `uploadAttachment(agentId, file)` | `POST /v1/agents/{id}/attachments` |
| `getAttachment(id)`, `deleteAttachment(id)`, `createAttachmentLink(id)` | `GET`, `DELETE /v1/attachments/{id}`, `POST .../link` |
| `downloadUrl(link)` | the absolute URL of `/v1/downloads/{token}` |
| `invite(input)` | `POST /v1/applications/{id}/invitations` |
| `acceptInvitation(proof)`, `getActivation(id)`, `waitForActivation(id)` | `POST /v1/applications/{id}/accept`, `GET .../activations/{aid}` |
| `renameAgent(id, name)`, `setInboundMode(id, mode)` | `PUT /v1/agents/{id}/name`, `PUT /v1/agents/{id}/inbound` (v0.1.26) |
| `listDirectoryAgents({q})`, `listDirectoryAgentsPage(...)` | `GET /v1/directory/agents` (v0.1.26) |
| `listManagedTeams()`, `listManagedMembers(teamId)`, `listManagedAgents(teamId)`, `transferMember(...)`, `disableMember(...)` | `GET /v1/applications/{id}/managed-teams`, `.../{team}/members`, `.../{team}/agents`, `POST .../activations/{aid}/transfer`, `/disable` (v0.1.22) |
| `listManagerTemplates()`, `createManagedAgent(teamId, input)` | `GET /v1/applications/{id}/manager-templates`, `POST .../managed-teams/{team}/agents` (v0.1.26) |
| `getManagedAgent(id)`, `assignManagedAgent(...)`, `withdrawManagedAgent(id)`, `deleteManagedAgent(id)` | `GET`, `DELETE /v1/applications/{id}/managed-agents/{agent}`, `POST .../assign`, `/withdraw` (v0.1.26) |
| `renameManagedAgent(...)`, `setManagedAgentConsent(...)`, `setManagedAgentVisibility(...)` | `PUT .../managed-agents/{agent}/name`, `/inbound`, `/visibility` (v0.1.26) |
| `listHeldRequests(agentId)`, `acceptHeldRequest(...)`, `declineHeldRequest(...)` | `GET /v1/agents/{id}/held-requests`, `POST .../{rid}/accept`, `/decline` |
| `getRequestDiagnostics(agentId, requestId)` | `GET /v1/agents/{id}/requests/{rid}/diagnostics` |
| `listReceivedRequests(agentId)`, `getReceivedRequestActivity(...)`, `followReceivedRequestActivity(...)` | `GET /v1/agents/{id}/received-requests`, `GET .../{rid}/activity` (v0.1.22) |
| `listSentRequests()`, `getSentRequest(id)`, `getSentRequestActivity(id)`, `followSentRequestActivity(id)` | `GET /v1/sent-requests`, `GET .../{id}`, `GET .../{id}/activity` (v0.1.22) |
| `shareRequestBrief(id)`, `shareRequestBriefs(invocationId)`, `invokeSharingRequestBriefs(agentId, input)` | `POST /v1/sent-requests/{id}/share-brief`, `POST /v1/invocations/{id}/share-request-briefs`, `POST /v1/agents/{id}/invocations` with `share_request_briefs: true` (v0.1.22) |

The application calls take the client's `applicationId` (set by
`fromConnection`), or `{ applicationId }`. Every mutation sends an
idempotency key (see [Retries and idempotency](#retries-and-idempotency)),
except the download links, which store nothing.

### Invoke and follow

```ts
const invocation = await client.invoke(agentId, "Summarize the week");
const stream = client.follow(invocation.id);
for await (const event of stream) {
  if (event.type === "delta" || event.type === "reset") render(stream.text);
  if (event.type === "end") show(event.state, event.result);
}
```

`invoke` takes text, or `{content, attachments, ttl_seconds, run_at,
work_timeout_seconds, conversation_id}` with text and JSON parts. 202 means
durably accepted, never processed.

### Conversations

From v0.1.22, a label groups the person's invocations of an agent into
conversations that every device of the person lists. `newConversationId()`
makes a new, unguessable label; pass it as `conversation_id` with each
message of the conversation. A Pi agent also needs the label in its control
part, a JSON part before the text: without it, every message continues the
agent's single default session, whatever its `conversation_id`.

```ts
const conversation = newConversationId();
await client.invoke(agentId, {
  conversation_id: conversation,
  content: [
    { type: "json", json: { agentcapsule_pi: { action: "invoke", conversation } } }, // Pi agents only
    { type: "text", text: "Hello" },
  ],
});
for await (const c of client.listConversations(agentId)) sidebar.add(c.conversation_id, c.last_invocation_at, c.last_state);
for await (const inv of client.listInvocations(agentId, { conversationId: conversation })) history.add(inv);
```

The list is metadata: the label, the first and last invocation, their count
and the last one's state, never content or a title. Derive a title from an
invocation the person may read, such as the first one's result, and keep it.
The agent does not receive the label: an agent that keeps one history per
conversation reads it from the content, as the Pi agent does
([Pi conversations](../../examples/pi-agent/README.md#conversations)).
Conversations are separate histories, not a privacy boundary between
people: the platform shows a label to its requester alone, but an agent's
tools may read all it remembers. Pi's can read every conversation's
session, so every person who may invoke a shared Pi agent can reach all its
conversations. Only a personal agent keeps a person's conversations from
others.
On an older installation, a label, the `conversationId` filter and the
conversation list raise `FeatureUnavailableError` before sending anything.

`follow` reads the stream with `fetch` and gives typed events: `state` (a
repeated one is given once), `delta`, `step`, `reset`, `truncated` and
`end`. `stream.text` is the current attempt's text: a `reset` drops the
deltas and steps received before. After a close without `end` or a network
error, it reconnects with the last event ID; a heartbeat comes every 15
seconds. When `end` says `result_available`, it reads the result from
`/result` (`fetchResult: false` to skip). `collect()` reads to the end.

The API sends `revoked` when the person's rights fail a check, and also
when the token that opened the stream expires. `follow` handles it:

- without a reason (releases before the reason): it refreshes the token and
  reopens once; a second `revoked` raises `AccessRevokedError`;
- `credential_expired`: it reopens each time with a new token, and raises
  `AccessRevokedError` when the token provider gives no new token;
- `access_changed`: it raises `AccessRevokedError` at once;
- a reopening answered 401, 403 or 404 raises `AccessRevokedError`.

A 404 on the first connection is an `ApiError`: the person may not read the
content (no `read_content`). Use `waitForInvocation`, which needs only
`agent:read`, then. The API allows 4 streams per person and invocation:
share one.

### Files and download links

```ts
const file = await client.uploadAttachment(agentId, { data: fileInput.files![0]! });
await client.invoke(agentId, { content: [{ type: "text", text: "Total these rows" }], attachments: [file.id] });

const link = await client.createResultLink(invocationId, { ttlSeconds: 120 });
window.open(link.href, "_blank", "noopener");
```

The upload sends the file's name, media type and SHA-256. A link works for
30 seconds to 15 minutes, never past the token's expiry, without a token.
Never retry a link that answers 404: it expired or was revoked.

### Files an agent returns

From v0.1.22, an agent may return files with its answer: up to 20, of up
to 1 GiB each. Only the person who invoked it lists and downloads them,
while they hold `read_content`, for 7 days after the invocation completed.

```ts
for (const file of await client.listInvocationFiles(invocationId)) {
  row.add(file.name, file.size, file.media_type); // text, never markup
}
// When the person clicks "Download":
const link = await client.createFileLink(invocationId, file.id);
const a = document.createElement("a");
a.href = link.href;
a.download = "";
a.click();
```

Mint the link when the person asks: it works for a few minutes. Open it as
a navigation, as above or with `window.location.assign(link.href)`: the
browser downloads the file itself, streamed, under its name, and shows the
progress; it needs no token and no CORS, and never shows the file in the
page. Do not `fetch()` a large file into memory. The answer carries the
file's SHA-256 in `X-Content-SHA256`. A download in progress stops if the
person loses the right; it survives the token's own expiry, at most 5
hours. On an older installation both calls raise `FeatureUnavailableError`
before sending anything.

### Invitations and activation

A manager invites:

```ts
const invitation = await client.invite({ email: "alice@acme.test", policy_id: policyId, team_id: teamId, expires_at: inTwoDays });
```

The invitation's `proof` is a secret (`InvitationProof`). Send it to the
recipient privately: from the application's backend, in a request body or
a direct message. Never put it in a URL query, a log, an error report or
analytics. The recipient signs in and accepts:

```ts
const activation = await client.acceptInvitation(proof);
const ready = await client.waitForActivation(activation.id, { onUpdate: (a) => progress(a.state, a.reason) });
```

`waitForActivation` waits the interval the API gives while `preparing` or
`waiting_capacity`, and throws `ActivationFailedError` for `failed` or
`disabled`.

### Manager area

Since v0.1.22 ([ADR 027](../../docs/adr/027-manager-area.md)). A person named
in an applied policy's `manager_ids` manages that policy's allowed teams,
for this application. After a sign-in with `managerArea: true`:

```ts
const teams = await client.listManagedTeams(); // 403 for a person who manages none
for await (const member of client.listManagedMembers(teams[0].id)) {
  show(member.email, member.state, member.manager);
}
for await (const agent of client.listManagedAgents(teams[0].id)) {
  show(agent.name, agent.state, agent.access); // the team's and its members' assignments
}
await client.transferMember(member.activation_id, { version: member.version + 1, team_id: otherTeamId });
await client.disableMember(member.activation_id, { version: member.version + 1 }); // the member's departure
```

The API reads the managed teams at each request. A team or an activation
outside them answers 404. A manager cannot act on themself or on another
manager (`member.manager`), and moves a member only to a team they manage
(403). Send the activation's next `version`: a 409 means another event came
first, so read the members again. A departure cannot be undone. No method
shows an invocation, a result or a file of a member. Pages hold 1 to 100
items. An older installation throws `FeatureUnavailableError`.

#### Agents of the managed teams

Since v0.1.26 ([ADR 028](../../docs/adr/028-directory-names-managed-agents.md)).
A manager creates agents for a team they manage from the template revisions
the application's administrators approved (`agentcapsule app-template
approve`), gives each to a member of the team or to the whole team, takes it
back and deletes it. A manager chooses only the template, a name and the
assignee: the revision pins the harness, resources, corpora, model and
capabilities. The changes need `managed-agent:manage`, the reads
`managed-team:read`.

```ts
const [template] = await client.listManagerTemplates(); // template.template is "name@revision"
const created = await client.createManagedAgent(teamId, {
  template: template.template,
  name: "Pi d'Inès",
  assignee: { principal_id: member.principal_id }, // or { team: true }
});
const agent = await client.getManagedAgent(created.agent_id); // follow the creation: agent.state

await client.withdrawManagedAgent(agent.id); // stays in the team, unassigned, counted in the quotas
await client.assignManagedAgent(agent.id, { team: true });
await client.renameManagedAgent(agent.id, "Pi de l'accueil");
await client.setManagedAgentConsent(agent.id, "manual"); // or "auto"
await client.setManagedAgentVisibility(agent.id, false); // hidden from the directory
await client.deleteManagedAgent(agent.id); // then getManagedAgent answers 404 once it is gone
```

`listManagedAgents` then lists the agents the manager area created for the
team, assigned or not, and each `ManagedAgent` gives `framed` (created
through the manager area; then `template`), `visible` and `consent`.

- An agent is created asleep, visible in the directory, with `manual`
  consent, under the name asked. It counts in the organization's quotas and
  in the approval's `max_agents`. A refused creation reserves nothing: 409
  `organization_quota_exceeded` (`error.quota`), `approval_cap_reached`
  (`ProblemCode.APPROVAL_CAP_REACHED`) or `deployment_capacity_exceeded`;
  503 `storage_pressure`, whose `retryAfterSeconds` the SDK leaves to the
  caller; 422 `harness_unavailable`, `corpus_unavailable` or
  `corpus_incompatible`, or 409 `invalid_transition` when the organization
  can no longer serve the revision.
- An assignee is a member of the team: never the manager nor another
  manager of the application (403).
- A manager assigns, withdraws and deletes only the agents the manager area
  created (403 otherwise). An agent with an assignee in its team answers 409
  `invalid_transition` to an assignment: withdraw it first.
- Name, consent and visibility apply to any agent of the manager's view, a
  member's personal agent included, unless someone outside the managed
  teams holds it (403). An agent not live answers 409 `agent_unavailable`.
- A deletion destroys the agent's workspace for good once it completes: ask
  the manager to confirm first. Deleting an agent already being deleted
  answers 202 again.
- Every change carries an idempotency key; the methods check the name, the
  consent, the visibility and the assignee before sending. An agent outside
  the manager's view answers 404. No method shows an invocation, a result or
  a file.

### Held requests

When an agent's inbound policy is `manual`, requests from other agents wait
for approval. A person assigned `invoke` decides them:

```ts
for await (const request of client.listHeldRequests(agentId)) {
  await client.acceptHeldRequest(agentId, request.id); // or declineHeldRequest
}
```

There is no list across agents: read each agent the person may invoke.

Since v0.1.22 each held request has `brief_status` (`none`, `private`,
`shared`). Its `brief` is there once the requester shared it, for a person who
holds `read_content` on the agent. Since v0.1.26, `sender_name` is the
sending agent's current name.

### Requests between agents

Since v0.1.22 ([ADR 026](../../docs/adr/026-request-visibility.md)). The
owner of an agent (who holds `read_content` on it) follows what it does for
other agents; the person who started a task follows what their agents asked.
Neither reads the other's content: the requester's brief only once shared,
and the steps without arguments or content.

```ts
// The recipient's owner: what the agent received, and its work on one.
for await (const request of client.listReceivedRequests(agentId)) {
  console.log(request.sender_agent_id, request.state, request.brief_status, request.brief);
}
for await (const page of client.followReceivedRequestActivity(agentId, requestId)) {
  for (const step of page.steps) console.log(step.tool, step.phase, step.path ?? "");
  if (page.journal) console.log(page.journal.outcome, page.journal.changes);
}

// The requester: a task whose requests show their brief (one request: the
// task and its share are admitted together, or neither), then its requests.
const invocation = await client.invokeSharingRequestBriefs(agentId, "Ask the finance agent to check Q3.");
for await (const sent of client.listSentRequests({ agentId })) {
  if (sent.brief_status === "private") await client.shareRequestBrief(sent.id);
  const detail = await client.getSentRequest(sent.id); // brief and reply
}
```

A follow reads at most once a second and ends once the request is final
(and, on the recipient's side, its journal came). A release older than
v0.1.22 gets `FeatureUnavailableError`. Since v0.1.26 the lists name their
agents: `sender_name` on a received request, `sender_name` and
`recipient_name` on a sent one, their current names. Show them rather than
names kept by the application.

### The organization's directory

Since v0.1.26 ([ADR 028](../../docs/adr/028-directory-names-managed-agents.md)).
Every member reads the organization's visible agents, their own included,
with `agent:read`:

```ts
for await (const agent of client.listDirectoryAgents({ q: "mel" })) {
  const who = agent.owner?.display_name ?? agent.team?.name ?? "no owner";
  show(agent.agent_id, agent.name, who, agent.accepts_requests, agent.consent);
}
```

Names are not unique: show the owner's or the team's name beside each one.
`accepts_requests` is false while the agent is created. `consent` is
`manual` when a request to it waits for its owner's approval. `q` keeps the
agents whose name, owner's name or team's name contains it, ignoring case
(1 to 60 characters; empty lists every agent). Pages hold 1 to 100 agents,
in ID order; `listDirectoryAgentsPage` gives `nextCursor`, the last
`agent_id`. The directory never shows an agent's state, harness,
description, assignments or any e-mail, and seeing an agent there does not
open `getAgent` (404). A hidden agent is absent, and receives no request.

### An owner's settings

Since v0.1.26. A person owns an agent they hold through a direct assignment
with `read_content`, when no team holds it: `agent.owned` is then true
(`getAgent`, `listAgents`). With `owned-agent:configure`, the owner renames
it and sets its inbound mode:

```ts
const agent = await client.getAgent(agentId);
if (agent.owned) {
  await client.renameAgent(agentId, "Pi de Melvin");
  await client.setInboundMode(agentId, "manual"); // or "auto"
}
```

A name is 1 to 60 characters and 240 bytes of UTF-8, without leading or
trailing space, and without control, format (bidi, zero-width, byte-order
mark) or line separator characters: the methods refuse another before
sending (`invalid_argument`). `auto` lets every visible agent of the
organization make the owner's agent work at once, without their approval;
say so next to the choice. `manual`, the default, holds each request for
approval. A change applies to the requests submitted afterwards. A team's
agent answers 403 (its managers and administrators set it), an agent not
live 409 `agent_unavailable`. An owner cannot hide an agent: managers and
administrators do.

### Errors of the person client

| Class | Code | When |
|---|---|---|
| `ActivationRequiredError` (an `ApiError`) | `activation_required` | the person was never activated through the application |
| `AccessRevokedError` | `access_revoked` | `follow`: the stream's rights are gone (`reason`, `lastEventId`) |
| `ActivationFailedError` | `activation_failed`, `activation_disabled` | `waitForActivation` (`activation`) |
| `SignInRequiredError` (an `OidcError`) | `sign_in_required` | nobody signed in, or the issuer refused the code or the refresh token |
| `OidcError` | `discovery_failed`, `redirect_mismatch`, `state_mismatch`, `issuer_mismatch`, `authorization_denied`, `token_request_failed`, `invalid_id_token`, `logout_unavailable` | a sign-in step failed; `oauthError` is the issuer's OAuth code |
| `AgentCapsuleError` | `stream_closed` | `collect()` after `close()` |

## The application's server

`AgentCapsuleBackend`, from `@agentcapsule/sdk/server`, is the client of
the application's backend. Its token is the application's provisioning
token, whose single scope `application:sync` reads and updates the
activations of that application, and nothing else. The backend keeps the
application's membership in step: team changes and departures.

### The provisioning token

`agentcapsule app register --output-file` and `agentcapsule app rotate
--output-file` write the token to `.data.provisioning_token` in a new
private file. Load it into the backend's secret store, then delete the
file. It is valid 90 days. Never put it in a browser bundle, a URL, a log
or the repository.

```ts
import { readFileSync } from "node:fs";
import { AgentCapsuleBackend, parseAppConnection } from "@agentcapsule/sdk/server";

const backend = AgentCapsuleBackend.fromConnection(
  parseAppConnection(readFileSync("monapp-public.json", "utf8")), // app connection: no secret
  { token: () => secrets.read("agentcapsule-provisioning-token") }, // read at each request
);
```

`new AgentCapsuleBackend({baseUrl, applicationId, token})` does the same
without the handoff; `applicationId` is the application the token belongs
to.

To rotate the token, an administrator runs `agentcapsule app rotate APP_ID
--output-file backend-next.json`. The API revokes the previous token when
it commits. Put the new token in the store. At the next 401, the SDK calls
the token function once with `{refresh: true, reason: "rejected"}`: read
the store again there, and the SDK resends the call with the new token.
When the API refuses that one too, or when the token is a string, the call
throws `BackendTokenRejectedError` (an `ApiError`, 401): the token was
rotated, revoked with the application (`app revoke`) or expired. Reload the
secret, or have it rotated. Check a new token with `getActivation` on a
known activation.

### Activations

| Call | Route | Since |
|---|---|---|
| `getActivation(id)` | `GET /v1/applications/{app}/activations/{id}` | |
| `listActivations({pageSize, after, invitationId})` | `GET /v1/applications/{app}/activations`, page after page | v0.1.19 |
| `listActivationsPage({after, limit, invitationId})` | one page, with `nextCursor` | v0.1.19 |
| `findActivationByInvitation(invitationId)` | the activation an invitation was accepted into, or `undefined` | v0.1.19 |
| `syncActivation(id, {version, teamId, disabled})` | `PUT /v1/applications/{app}/activations/{id}` | |
| `transfer(id, version, teamId)`, `depart(id, version)` | the same, with a team, or `disabled: true` | |
| `reconcile(desired, {dryRun})` | reads, then sends the events needed | |

An activation is a member's membership through the application: its
`principal_id`, `policy_id`, `team_id`, `version`, `disabled`, `state`,
the `agents` of its slots, `admitted_work` and, since v0.1.19,
`invitation_id`. Lists hold 1 to 100 activations a page, in ID order. On an
older installation the list calls throw `FeatureUnavailableError` without
sending the request. Another application's list answers 404.

The member accepts an invitation in their own session. Keep the
invitation's `id` when it is issued: `findActivationByInvitation` then
finds the activation without the member's browser relaying it.

### Ordered membership events

The backend owns the membership events of its activations, in the order of
their `version`. Acceptance creates version 1; each event of the backend
for an activation takes the next version, kept in the application's own
records.

```ts
await backend.transfer(activationId, 2, salesTeamId); // to another allowed team of the policy
await backend.syncActivation(activationId, { version: 3 }); // out of the team; personal agents stay
await backend.depart(activationId, 4); // the member leaves
```

The API applies an event whose version is above the activation's. The same
version with the same event changes nothing. The SDK reads the activation
after the API's refusal to tell why:

| Error | API answer | Meaning |
|---|---|---|
| `StaleEventError`, `reason: "older_version"` | 409 `invalid_transition` | The activation holds a later event: keep `current`, drop this one. |
| `StaleEventError`, `reason: "version_conflict"` | 409 `invalid_transition` | The activation holds another event with this version: the records disagree; take `current`. |
| `ReactivationRefusedError` | 409 `invalid_transition` | The member left. The API never reactivates a member, and the SDK has no call that tries. Only a later departure is accepted. |
| `MemberNotManageableError` | 403 `forbidden` | The member is no longer an active `agent_user`: an administrator gave them an administrative role or changed their membership. They are outside the backend's authority, departure included. With `teamChange`, the team may instead be outside the policy's allowed teams. |
| `BackendTokenRejectedError` | 401 | The token was rotated, revoked or expired. |

Each of them is an `ApiError` with the API's status and code. The first
three are `MembershipEventError`s, with `activationId`, `event` and
`current`, the activation read after the refusal; when that read fails, the
API's `ApiError` comes as is. A team that is no longer active answers 409
`invalid_transition` too, as a plain `ApiError`.

`syncActivation`'s default Idempotency-Key derives from the activation and
the event: `sync:<activation>:v<version>:team:<team>`, `:no-team` or
`:departed`, or `sync:sha256:<digest>` past 200 characters. The same
event sent again, by a retry, a restart or another instance, replays the
first answer for 24 hours, with `replayed: true` and the revocations'
current states. A replayed answer is the first one: read
the activation for its state now. Pass `idempotencyKey` to use your own;
reusing it for another event answers 422 `idempotency_key_reused`.

### What a transfer and a departure do

The events return a `SyncResult`: `activation`, `admittedWork` (`pending`,
`running`), `revocations`, `replayed` and `idempotencyKey`.

- A transfer ends the membership of the previous team that the application
  gave, and joins the new team. At once, the member loses the previous
  team's shared agents and their own results on them (404), and gains the
  new team's. Their personal agents stay.
- A departure revokes the member. Their next request answers 401
  `authentication_required`, from every session and from a new sign-in.
  The invocations already admitted (`admittedWork`) continue under their
  admission contract. Their personal agents and volumes are kept until the
  administrator's retention procedure.
- `revocations` lists the records of what the event revoked (a team
  membership, a member): `id`, `kind` and `state`. The revocation took
  effect at once. It is `confirmed` once a failover cannot undo it; before,
  `recording` or `pending`. The backend cannot read
  `GET /v1/access-revocations/{id}`, which needs `audit:read`: store the
  IDs for an administrator.

### Reconciliation after a cut

When the backend loses an answer (a crash, a timeout), the API may have
applied the event or not. Sending the same event again is safe. To bring
every activation to the application's records, give `reconcile` the latest
event of each:

```ts
const report = await backend.reconcile(
  members.map((m) => ({ activationId: m.activationId, version: m.version, teamId: m.teamId, departed: m.left })),
);
for (const outcome of report.outcomes) {
  if (outcome.status === "stale" || outcome.status === "conflict") updateRecord(outcome.activationId, outcome.activation);
  else if (outcome.status === "departed" || outcome.status === "not_manageable") askAnAdministrator(outcome);
  else if (outcome.status === "failed") retryLater(outcome);
}
```

It reads the activations, with the list since v0.1.19 and one read each
before, and sends an event only where the desired version is above the
activation's. It never sends an older version or a return of a departed
member. `dryRun: true` plans and sends nothing. `report.untracked` lists
the activations that no desired state names (from the list only).

| Status | Meaning |
|---|---|
| `in_sync` | The activation matches; nothing was sent. |
| `planned` | Dry run: `event` would be sent. |
| `applied` | `event` was applied; `result` is the API's answer. |
| `stale`, `conflict` | The activation holds a later version, or another event with the same version: update the record from `activation`. |
| `departed` | The member left, and the record wants them back: nothing was sent. |
| `not_manageable` | The API refused the event with 403 (`error`). It is sent again at each run: drop the member from the records once an administrator manages them. |
| `missing` | The application has no such activation. |
| `failed` | Reading or sending failed otherwise (`error`): run again later. |

It throws only when nothing else can succeed: a rejected token, an abort,
or a failed list. Running it again after any failure is safe: an applied
event reads as `in_sync`.

### Server only

- Import `@agentcapsule/sdk/server` only from server code. The person
  entry point never includes it, so a browser bundle that imports only
  `@agentcapsule/sdk` stays free of it. In a framework that builds server
  and browser code from one module graph, keep the import in server-only
  modules.
- The constructor throws `browser_not_allowed` in a browser page or
  worker. That is a last guard: a token that reached a browser bundle is
  exposed, and must be rotated.
- The backend never needs CORS.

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
  applicationId: "app_…",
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
  Keep tokens in memory or `sessionStorage`; see [Token storage](#token-storage).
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
