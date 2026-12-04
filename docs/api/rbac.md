# Authorization matrix

This page lists, for every route of the API, what each kind of caller gets.
The table is generated from the test that checks it,
[`internal/api/rbac_matrix_test.go`](../../internal/api/rbac_matrix_test.go)
(`TestRBACMatrix`): the test runs every route as every caller against
PostgreSQL, and `TestRBACMatrixIsDocumented` fails when this table differs
from the test's. `TestRBACMatrixCoversEveryRoute` fails when a route of the
server has no row.

## Rules

- **The organization comes from the credential.** No route reads an
  organization from a path, a query or a body. Every lookup is limited to the
  caller's organization, so an identifier of another organization answers
  404, like one that does not exist.
- **Roles administer, assignments give access.** The five roles
  (`org_owner`, `org_admin`, `agent_operator`, `agent_user`, `auditor`) decide
  administration. No role, not even `org_owner`, invokes an agent or reads a
  result: only an assignment with `invoke` or `read_content` does
  ([ADR 002](../adr/002-assignment-revocation.md)).
- **Both the role and the scope.** A route needs the scope of its action in
  the credential and a current role that allows the action. A technical
  account's token carries only the scopes it was issued with, and a
  technical account never manages identities.
- **Current state, in the transaction.** Status, role, membership, team and
  assignment are read in the transaction that acts, under the organization's
  shared lock. A revoked member, token, team membership or assignment fails
  the next request, including a replay of an idempotency key.
- **Results and files belong to their requester.** A private result is read
  only by the principal who asked, and only while it holds `read_content` on
  the agent. Its requester sees an invocation's, operation's or file's
  metadata only while it still sees the agent through an assignment. Roles
  that read agent metadata (`org_owner`, `org_admin`, `agent_operator`,
  `auditor`) see the metadata of every invocation and file, never the content.
- **A request's content belongs to its requester** (ADR 026). Its brief
  reaches the recipient's owner (`read_content` on the recipient) only once
  the requester shares it. The recipient's owner reads the recipient's steps
  and workspace journal; the requester reads the steps without paths, while
  the recipient is live. An invocation created with
  `"share_request_briefs": true` needs what the share needs as well
  (`read_content` on the agent, `agent:content:read`), else 403.
- **A caller that cannot see an agent learns nothing about it.** It gets 404
  on the agent and on everything under it, as if it did not exist. A caller
  that sees the agent but lacks the right gets 403.
- **The directory is the organization's; an agent's settings are its
  owner's or administrators'.** Every member and technical account with
  `agent:read` reads the organization's directory: the names, owner and team
  names and consent of the agents it shows, never anything else
  ([ADR 028](../adr/028-directory-names-managed-agents.md)). Only
  administrators and, for their teams' agents, managers hide or show an
  agent. An agent's owner, a person who holds
  it alone through a direct assignment with `read_content`, renames it and
  sets its consent with `owned-agent:configure`; a team's agent has no owner.
- **An application administers nothing but its managers' teams.** An
  application's token reaches no role, permission, assignment, team or
  policy route. A manager's token reaches the manager area only: the teams
  an applied policy names them to manage, read at each request
  ([ADR 027](../adr/027-manager-area.md)). With `managed-agent:manage`, a
  manager creates agents in those teams from the template revisions
  administrators approved for the application, gives them, takes them back,
  deletes them and sets their teams' agents' name, consent and visibility,
  never those that someone outside the teams holds
  ([ADR 028](../adr/028-directory-names-managed-agents.md)).

## Callers

| Column | Who |
|---|---|
| owner, admin, operator, auditor | A member with that role and every scope, assigned to nothing |
| user | An `agent_user` assigned to the agent with `read_metadata`, `invoke` and `read_content` |
| team | An `agent_user` holding the same permissions through a team |
| former | An `agent_user` who held them, invoked the agent and uploaded a file, then lost the assignment |
| unassigned | An `agent_user` never assigned to anything |
| service | A technical account with role `org_admin`, a token limited to `org:read member:read team:read agent:read agent:operate agent:invoke agent:content:read audit:read`, and a `read_metadata` + `invoke` assignment |
| foreign | The owner of another organization, with every scope, using the first organization's identifiers |
| revoked | A member who was assigned to the agent, then revoked |
| revoked-token | A revoked token of the technical account |
| platform | The platform operator |
| app-member | A member activated through an application ([applications.md](applications.md)), with that application's OIDC access token and its six person scopes; the application's policy gives the agent to its team with `read_metadata`, `invoke` and `read_content`. On the manager area's rows, a manager named by an application's policy, with that application's token adding the three manager scopes ([ADR 027](../adr/027-manager-area.md)), and `managed-agent:manage` on the rows of the agents managers create ([ADR 028](../adr/028-directory-names-managed-agents.md)). On the rows of an agent the caller owns, one it owns the same way, its token adding `owned-agent:configure` ([ADR 028](../adr/028-directory-names-managed-agents.md)) |
| app-backend | The application's backend, with its provisioning token (`application:sync`) |

The agent is the same for every caller, but on the rows of an agent the
caller owns: there the user's own agent, which only the user holds, and the
application member's own. Routes marked "the caller's own,
else the user's" read the caller's own invocation or file when it has one
(user, former, app-member), otherwise the user's. Routes marked "disposable"
act on a resource created for each call, so that one caller's success does
not change another's case. Where that resource is an application, the
app-member and app-backend columns are that application's member and backend.

The two application columns are the callers of the TypeScript SDK's two
clients. An operation of [openapi.yaml](../../openapi/openapi.yaml) marked
`x-agentcapsule-clients: [person]` succeeds for app-member, and one marked
`server` for app-backend; a test checks the contract against this matrix
([README](README.md#contract-and-versions)).

## Cells

- **yes**: the route's success status (200, 201 or 202);
- **filtered**: the success status, with only what the caller may see (its
  own invocations, the agents assigned to it, its own organization);
- **400, 401, 403, 404**: the status returned. 401 is an unknown, expired or
  revoked credential, or a revoked member. 403 is a missing scope or role.
  404 hides a resource the caller may not see. The platform operator gets 400
  on some organization routes, which refuse a non-organization credential
  before reading it; it gets no access either way.

The historical owner domain (`/v1/users`, `/v1/me...`, `/v1/agent-requests`)
answers only its own `acp_` credentials, never an organization's or the
platform's.

A success of a route that revokes access also carries the `revocations` it
recorded with the authority service after its commit
([README](README.md#revocations-pending-and-confirmed)); the test checks
their kinds route by route. `GET /v1/access-revocations/{id}` reads one of
the organization's with the rights of `GET /v1/audit`; the platform reads
only its own.

## Matrix

<!-- rbac-matrix:begin -->
| Route | owner | admin | operator | auditor | user | team | former | unassigned | service | foreign | revoked | revoked-token | platform | app-member | app-backend |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `GET /v1/version` (no authentication) | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `GET /v1/platform/diagnostics` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `GET /v1/platform/session` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `POST /v1/platform/sessions` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `POST /v1/platform/sessions/{id}/revoke` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `GET /v1/health/live` (no authentication) | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `GET /v1/health/ready` (no authentication) | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `GET /v1/organizations` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `POST /v1/organizations` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `GET /v1/organizations/{id}` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `POST /v1/organizations/{id}/disable` (a disposable organization) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `GET /v1/organizations/{id}/quotas` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `PUT /v1/organizations/{id}/quotas` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `POST /v1/harness-imports` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `GET /v1/harness-imports/{id}` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `GET /v1/harness-releases` (the platform's catalog) | yes | yes | yes | yes | 403 | 403 | 403 | 403 | yes | yes | 401 | 401 | yes | 403 | 403 |
| `POST /v1/harness-releases/{id}/deprecate` (a disposable release) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `GET /v1/system-images` | yes | yes | yes | yes | 403 | 403 | 403 | 403 | yes | yes | 401 | 401 | yes | 403 | 403 |
| `POST /v1/system-images` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `POST /v1/templates` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/deployment-plans` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/deployment-plans/{id}/apply` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/deployments/{id}` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/resize` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/volume-growth` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/volume-growth/{id}` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/deployments/{id}/rollouts` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/rollouts/{id}/members` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/rollouts/{id}` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/rollouts/{id}/resume` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/pools` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/pools/{id}` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/organizations/current` (the caller's own organization) | yes | yes | yes | yes | yes | yes | yes | yes | yes | filtered | 401 | 401 | 403 | yes | 403 |
| `GET /v1/members` | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | yes | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/members` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/members/{id}/role` (a disposable agent_user) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/members/{id}/revoke` (a disposable agent_user) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/teams` | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | yes | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/teams` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/teams/{id}` | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | yes | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/teams/{id}/disable` (a disposable team) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/teams/{id}/members` | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | yes | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/teams/{id}/members` (a disposable team and member) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/teams/{id}/members/{principal_id}/revoke` (a disposable team membership) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/service-accounts` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/service-accounts` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/service-accounts/{id}/disable` (a disposable agent_user account) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/service-accounts/{id}/tokens` (an agent_user account) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/service-accounts/{id}/tokens` (an agent_user account) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 400 | 403 | 400 |
| `POST /v1/service-accounts/{id}/tokens/{token_id}/revoke` (a disposable token) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/audit` | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | yes | filtered | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/audit/export` | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | yes | filtered | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/access-revocations/{id}` (a revocation of the organization) | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | yes | 404 | 401 | 401 | 404 | 403 | 403 |
| `GET /v1/llm/providers` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/providers` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/providers/{id}/rotate` (a disposable provider) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/providers/{id}/disable` (a disposable provider) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/llm/aliases` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpora` | yes | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/corpora` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpora/{id}` | yes | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/corpora/{id}/builds` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-builds` | yes | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-builds/{id}` | yes | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/corpus-builds/{id}/cancel` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-enrichers` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/corpus-enrichers` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-builds/{id}/extensions` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/corpus-builds/{id}/extensions` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-extensions/{id}` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-builds/{id}/review` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-builds/{id}/events` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-builds/{id}/review-file` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/corpus-builds/{id}/try` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/corpus-builds/{id}/publish` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-releases` | yes | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/corpus-releases/{id}` | yes | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/corpus-releases/{id}/deprecate` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/agents/{id}/corpora` | yes | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/corpora` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/source-credentials` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/source-credentials` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/source-credentials/{id}/rotate` (a disposable credential) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/source-credentials/{id}/disable` (a disposable credential) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/aliases` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/aliases/{alias}/disable` (a disposable alias) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/aliases/{alias}/access` (a disposable alias) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/aliases/{alias}/prices` (a disposable alias) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/aliases/{alias}/operations` (a disposable alias) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/aliases/{alias}/request-policy` (a disposable alias) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/llm/aliases/{alias}/grants` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/aliases/{alias}/grants` (a disposable alias, to the agent) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/aliases/{alias}/grants/{id}/revoke` (a disposable grant) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/llm/calls/unresolved` | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/calls/{id}/settle` (a disposable call of unknown outcome) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/calls/{id}/release` (a disposable call of unknown outcome) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/llm/budgets` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/budgets` (for a disposable alias) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/llm/budgets/{id}/disable` (a disposable budget) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/llm/usage` | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/queue` | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/organizations/current/quotas` (the caller's own organization) | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | 403 | filtered | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/queue/limits` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/agents` | yes | yes | yes | yes | yes | yes | filtered | filtered | yes | filtered | 401 | 401 | 403 | yes | 403 |
| `POST /v1/agents` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 400 | 403 | 403 |
| `GET /v1/agents/{id}` | yes | yes | yes | yes | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 403 | yes | 403 |
| `DELETE /v1/agents/{id}` (a disposable agent) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/wake` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | yes | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/sleep` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | yes | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/idle-policy` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | yes | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/release` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/agents/{id}/directory` | yes | yes | yes | yes | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 400 | yes | 403 |
| `PUT /v1/agents/{id}/directory` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 400 | 403 | 403 |
| `GET /v1/agents/{id}/capabilities` | yes | yes | yes | yes | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 400 | yes | 403 |
| `PUT /v1/agents/{id}/capabilities` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 400 | 403 | 403 |
| `GET /v1/organizations/current/capabilities` (the caller's own organization) | yes | yes | 403 | yes | 403 | 403 | 403 | 403 | yes | yes | 401 | 401 | 403 | 403 | 403 |
| `PUT /v1/organizations/current/capabilities` (the caller's own organization) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/agents/{id}/inbound` | yes | yes | yes | yes | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 400 | yes | 403 |
| `PUT /v1/agents/{id}/inbound` (a team holds the agent: it has no owner) | yes | yes | yes | 403 | 403 | 403 | 404 | 404 | 403 | 404 | 401 | 401 | 400 | 403 | 403 |
| `GET /v1/agents/{id}/assignments` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/assignments` (to a disposable member) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/assignments/{assignment_id}/revoke` (a disposable assignment) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/assignments/{assignment_id}/replace` (a disposable assignment) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/assignments/{assignment_id}/reassign` (a disposable assignment, to a disposable member) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agents/{id}/messages` | 403 | 403 | 403 | 403 | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 403 | yes | 403 |
| `POST /v1/agents/{id}/invocations` | 403 | 403 | 403 | 403 | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 400 | yes | 403 |
| `GET /v1/agents/{id}/invocations` (a requester sees only its own) | yes | yes | yes | yes | yes | filtered | 404 | 404 | yes | 404 | 401 | 401 | 400 | yes | 403 |
| `GET /v1/agents/{id}/conversations` (the caller's own only, whatever its role) | filtered | filtered | filtered | filtered | yes | filtered | 404 | 404 | filtered | 404 | 401 | 401 | 400 | yes | 403 |
| `GET /v1/invocations/{id}` (the caller's own, else the user's) | yes | yes | yes | yes | yes | 404 | 404 | 404 | yes | 404 | 401 | 401 | 404 | yes | 403 |
| `GET /v1/operations/{id}` (the caller's own, else the user's) | yes | yes | yes | yes | yes | 404 | 404 | 404 | yes | 404 | 401 | 401 | 403 | yes | 403 |
| `GET /v1/invocations/{id}/events` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 403 | yes | 403 |
| `GET /v1/operations/{id}/events` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/invocations/{id}/result` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 403 | yes | 403 |
| `GET /v1/operations/{id}/result` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 403 | yes | 403 |
| `POST /v1/invocations/{id}/cancel` (a disposable invocation of the user, the application member's own for it) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 403 |
| `POST /v1/invocations/{id}/replay` (a disposable dead letter of the user) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/agents/{id}/requests/{request_id}/diagnostics` | yes | yes | yes | 403 | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 400 | yes | 403 |
| `GET /v1/agents/{id}/held-requests` | yes | yes | yes | 403 | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 400 | yes | 403 |
| `POST /v1/agents/{id}/held-requests/{request_id}/accept` (a disposable held request) | yes | yes | yes | 403 | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 400 | yes | 403 |
| `POST /v1/agents/{id}/held-requests/{request_id}/decline` (a disposable held request) | yes | yes | yes | 403 | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 400 | yes | 403 |
| `GET /v1/agents/{id}/received-requests` | 403 | 403 | 403 | 403 | yes | yes | 404 | 404 | 403 | 404 | 401 | 401 | 400 | yes | 403 |
| `GET /v1/agents/{id}/received-requests/{request_id}/activity` | 403 | 403 | 403 | 403 | yes | yes | 404 | 404 | 403 | 404 | 401 | 401 | 400 | yes | 403 |
| `GET /v1/sent-requests` (the caller's own only, whatever its role) | filtered | filtered | filtered | filtered | yes | filtered | filtered | filtered | filtered | filtered | 401 | 401 | 400 | yes | 403 |
| `GET /v1/sent-requests/{id}` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 403 |
| `GET /v1/sent-requests/{id}/activity` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 403 |
| `POST /v1/sent-requests/{id}/share-brief` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 403 |
| `POST /v1/invocations/{id}/share-request-briefs` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 403 |
| `POST /v1/agents/{id}/attachments` | 403 | 403 | 403 | 403 | yes | yes | 404 | 404 | yes | 404 | 401 | 401 | 404 | yes | 403 |
| `GET /v1/attachments/{id}` (the caller's own, else the user's) | yes | yes | yes | yes | yes | 404 | 404 | 404 | yes | 404 | 401 | 401 | 404 | yes | 403 |
| `DELETE /v1/attachments/{id}` (a disposable file of the user, the application member's own for it) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 403 |
| `POST /v1/attachments/{id}/link` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 404 |
| `POST /v1/invocations/{id}/result/link` (the caller's own, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 404 |
| `GET /v1/invocations/{id}/files` (the caller's own invocation that returned a file, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 404 |
| `POST /v1/invocations/{id}/files/{file_id}/link` (the caller's own returned file, else the user's) | 404 | 404 | 404 | 404 | yes | 404 | 404 | 404 | 404 | 404 | 401 | 401 | 404 | yes | 404 |
| `GET /v1/downloads/{token}` (the link is the credential: a bearer opens nothing) | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 |
| `HEAD /v1/downloads/{token}` (the link is the credential: a bearer opens nothing) | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 | 404 |
| `GET /v1/users` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/users` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/users/{id}/tokens` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/me` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/me/messaging-settings` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `PUT /v1/me/messaging-settings` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/me/inbox` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/me/inbox/messages/{id}` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/me/inbox/requests/{id}/accept` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/me/inbox/requests/{id}/decline` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/agent-requests/{id}` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/agent-requests/{id}/cancel` (historical owner domain) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/organizations/{id}/application-clients` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `POST /v1/organizations/{id}/application-clients` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `POST /v1/organizations/{id}/application-clients/{approval_id}/withdraw` (disables the application registered for the client) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | yes | 403 | 403 |
| `POST /v1/pools/{id}/expand` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/applications` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | yes | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/applications` (the platform operator approved the client for the first organization only) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/applications/{id}` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/applications/{id}/rotate` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/applications/{id}/revoke` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/assignment-policies/plan` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/assignment-policies/{id}/apply` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/applications/{id}/invitations` (the application member is one of the policy's managers) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | yes | 403 |
| `POST /v1/applications/{id}/accept` (requires the recipient's OIDC access token and invitation proof: the application member is the recipient) | 401 | 401 | 401 | 401 | 401 | 401 | 401 | 401 | 401 | 401 | 401 | 401 | 401 | yes | 401 |
| `GET /v1/applications/{id}/activations/{activation_id}` (the application columns are its member and backend) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | yes | yes |
| `PUT /v1/applications/{id}/activations/{activation_id}` (the application columns are its member and backend) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | yes |
| `GET /v1/applications/{id}/activations` (the application's activations only; the application columns are its member and backend) | filtered | filtered | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | filtered |
| `GET /v1/access/explain` | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/applications/{id}/managed-teams` (the application member is a manager of the application, with the manager scopes) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `GET /v1/applications/{id}/managed-teams/{team_id}/members` (a team the application member manages) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `GET /v1/applications/{id}/managed-teams/{team_id}/agents` (a team the application member manages) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `POST /v1/applications/{id}/activations/{activation_id}/transfer` (a disposable member of a team the application member manages, to another one) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `POST /v1/applications/{id}/activations/{activation_id}/disable` (a disposable member of a team the application member manages) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `GET /v1/directory/agents` (the caller's organization's visible agents; a hidden one is absent) | filtered | filtered | filtered | filtered | filtered | filtered | filtered | filtered | filtered | filtered | 401 | 401 | 403 | filtered | 403 |
| `PUT /v1/agents/{id}/visibility` | yes | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 400 | 403 | 403 |
| `PUT /v1/agents/{id}/name` (a team holds the agent: it has no owner) | yes | yes | yes | 403 | 403 | 403 | 404 | 404 | 403 | 404 | 401 | 401 | 400 | 403 | 403 |
| `PUT /v1/agents/{id}/name` (an agent the caller owns: the user's, the application member's own with owned-agent:configure) | yes | yes | yes | 403 | yes | 404 | 404 | 404 | 403 | 404 | 401 | 401 | 400 | yes | 403 |
| `PUT /v1/agents/{id}/inbound` (an agent the caller owns: the user's, the application member's own with owned-agent:configure) | yes | yes | yes | 403 | yes | 404 | 404 | 404 | 403 | 404 | 401 | 401 | 400 | yes | 403 |
| `GET /v1/applications/{id}/template-approvals` (an approval of a disposable application) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/applications/{id}/template-approvals` (a disposable application) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `POST /v1/applications/{id}/template-approvals/{approval_id}/revoke` (a disposable approval) | yes | yes | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 404 | 401 | 401 | 403 | 403 | 403 |
| `GET /v1/applications/{id}/manager-templates` (the application member is a manager of the application) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `POST /v1/applications/{id}/managed-teams/{team_id}/agents` (a manager with managed-agent:manage, for a team they manage) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `GET /v1/applications/{id}/managed-agents/{agent_id}` (an agent the manager created) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `DELETE /v1/applications/{id}/managed-agents/{agent_id}` (a disposable agent the manager created) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `POST /v1/applications/{id}/managed-agents/{agent_id}/assign` (a disposable agent the manager created, then took back) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `POST /v1/applications/{id}/managed-agents/{agent_id}/withdraw` (a disposable agent the manager created) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `PUT /v1/applications/{id}/managed-agents/{agent_id}/name` (an agent the manager created) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `PUT /v1/applications/{id}/managed-agents/{agent_id}/inbound` (an agent the manager created) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
| `PUT /v1/applications/{id}/managed-agents/{agent_id}/visibility` (an agent the manager created) | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 401 | 401 | 403 | yes | 403 |
<!-- rbac-matrix:end -->

## What the matrix does not show

- Target policies inside a route: an administrator cannot change, revoke or
  create an owner or another administrator, the last owner cannot leave, and
  an administrator cannot manage an `org_admin` technical account
  ([members.md](members.md), [service-accounts.md](service-accounts.md)).
- The legacy owner domain's own credentials.
- What a harness remembers in its volume: the API filters do not prove the
  separation of a harness's memory between the people who used it
  ([ADR 002](../adr/002-assignment-revocation.md#reading-and-reassignment)).
