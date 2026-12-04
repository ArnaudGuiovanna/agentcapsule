# Manager area for applications

Date: December 1, 2026. **Status: accepted** on December 1, 2026, with the
product owner's decision of the [tooled Pi plan](../plan-pi-outille.md): a
manager area with (a) read-only views of the teams a person manages and (b)
the team-level actions the backend already allows, and never (c) role or
permission management from an application. Lot 9a builds the platform side;
lot 9b builds the screens of the owner's application. Five defaults are
pending the product owner (see [Questions](#questions-for-the-product-owner)).
**Amended by [ADR 028](028-directory-names-managed-agents.md)** on December
4, 2026: §1 (c) no longer excludes agents created in a frame that
administrators approve: a manager creates, assigns, withdraws, deletes and
configures them with a fourth scope, `managed-agent:manage`, so §3's ceiling
is eleven scopes and §8 loses those agents; question 4 is answered (members
take their name from the identity provider).
References: [ADR 001](001-organization-identity.md) (application clients,
"Changes for the SDK APP"), D-02 ([ADR 002](002-assignment-revocation.md),
private results), [ADR 014](014-operations-capacity-diagnostics-audit.md)
§10 (refused attempts), [applications.md](../api/applications.md),
[rbac.md](../api/rbac.md), [teams.md](../api/teams.md),
[members.md](../api/members.md).

## Context

On November 30, 2026 the TypeScript SDK's plan decided that administration
stays in the CLI ([plan-sdk.md](../plan-sdk.md), "L'administration reste au
CLI"): a token obtained through an application keeps six scopes (`org:read`,
`agent:read`, `agent:invoke`, `agent:content:read`, `member:accept`,
`member:invite`), and roles, teams, direct assignments, agents, pools,
templates and audit stay in the CLI. ADR 001 records the same ceiling.

What exists today (lines of `8d9aff4`):

| Subject | State | Where |
|---|---|---|
| Manager | A policy's `manager_ids`: principals activated through the application. With `member:invite` they invite with that policy into one of its `allowed_teams`. | `internal/controlplane/app_activations.go` (`Invite`) |
| Team lead or owner | None. A team membership is administrative metadata; teams are read with `team:read` and an owner, admin or auditor role. | [teams.md](../api/teams.md) |
| Backend token | `application:sync`: reads and changes its application's activations. A versioned event moves a member between the activation's policy's allowed teams, or records their departure. | `SyncActivation`, [applications.md](../api/applications.md) |
| Policies | Immutable once applied: no route changes `manager_ids` or `allowed_teams`. | `application_policies.go` |

The owner's application is a browser page with no backend of its own, so it
holds no backend token. A manager cannot see their team, or move a member,
without the CLI.

## Decision

### 1. The reversal, and its limits

The November 30 decision is reversed for managers only. An application's
token may carry three more scopes, and with them reach five new routes that
show and change the teams a person manages through that application. Nothing
else widens:

- (a) read-only views of a managed team: the team, its members, the agents
  of the team and of its members, and who has access to them. No content.
- (b) two actions the backend token already has, narrowed to the managed
  teams: move a member to another managed team, and record a member's
  departure. Invitations by a manager exist already and do not change.
- Never (c): no role, permission, assignment or direct grant management, no
  team or policy management, no organization-wide read, from an application.
  No step-up sign-in is needed, because (c) is excluded.

A manager's token never does more than the application's backend token, and
never more than the policy allows.

### 2. Who manages a team

A person manages team T through application A when, in the transaction of
the request:

1. the person's access token of A resolves: current activation of A,
   organization membership, application, client approval and key generation
   (as for every application token);
2. an applied policy of A lists the person in `manager_ids` and T in
   `allowed_teams`;
3. T is active.

The members of a managed team are the activations of A whose current team
is T, whatever policy of A created them: A put them in T, and the policy
named the person to manage T for A. A member that T got from the CLI or from
another application, and a member that left T, are not the manager's.

Rejected: a team membership that makes its holder the lead (no such notion
exists; any member would see the team); every member of T, whatever their
source (outside the application's authority); only the activations of the
policy that names the manager (an application usually activates its first
members, the managers among them, with a policy that names no manager, since
a policy can name only members already activated); the token's claims (they
cannot change when the policy does).

For the owner's demonstration: the application's first policy activated the
manager into the demonstration team; its second policy lists the manager's
principal in `manager_ids` and that team in `allowed_teams`; the member was
invited into that team with the second policy. The manager then sees that
team, the member and themself (marked as a manager), their personal agents
and the team's shared agent.

### 3. Scopes

| Scope | Reaches |
|---|---|
| `managed-team:read` | the managed teams, their agents and the access to them |
| `managed-member:read` | the members of a managed team, with their e-mail and state |
| `managed-member:manage` | transfer and departure of such a member |

An application token now carries at most nine scopes: the six of the SDK's
plan and these three. The verifier drops any other scope, as before.

The plan's working names were `team:read` and `member:read`. They already
name organization-wide scopes of delegated tokens ([teams.md](../api/teams.md),
[members.md](../api/members.md)): an application token carrying them would
reach `GET /v1/teams` and `GET /v1/members` as soon as its person held an
administrative role. The new names keep one meaning each, and no route
other than the five below accepts them.

The scopes are asked for at a manager's sign-in only
(`startSignIn({ managerArea: true })` in the SDK). The API accepts them only
from a person who manages at least one team through the application at the
time of the request; otherwise the list route answers 403.

### 4. Routes

Application tokens only; any other credential gets 403. `{id}` is the
token's application; another application's ID answers 404.

| Route | Scope | Answer |
|---|---|---|
| `GET /v1/applications/{id}/managed-teams` | `managed-team:read` | 200 `{"items":[ManagedTeam]}`, the managed teams in ID order |
| `GET /v1/applications/{id}/managed-teams/{team_id}/members` | `managed-member:read` | 200 `{"items":[ManagedMember]}`, a page in activation ID order |
| `GET /v1/applications/{id}/managed-teams/{team_id}/agents` | `managed-team:read` | 200 `{"items":[ManagedAgent]}`, a page in agent ID order |
| `POST /v1/applications/{id}/activations/{activation_id}/transfer` | `managed-member:manage` | 200 AppActivation, `{"version":n,"team_id":"team_…"}` |
| `POST /v1/applications/{id}/activations/{activation_id}/disable` | `managed-member:manage` | 200 AppActivation, `{"version":n}` |

A ManagedMember holds the activation ID, the principal ID, the display name,
the e-mail of the invitation the member accepted (the address the identity
provider verified at acceptance), the membership status, whether the person
is a manager of the application, the policy, the team, the activation's
version and state, and its slots. A ManagedAgent holds the agent's ID, name
and state, and `access`: its active assignments to the team or to a listed
member (assignment ID, principal or team, permissions, policy). Access the
agent has from elsewhere is not shown.

### 5. Server-side narrowing

Every route reads the policies, the teams and the activations in its own
transaction, after the token's resolution, under the organization's shared
lock (the actions take it exclusive first, as the backend's events do). The
team list never comes from the token. A change of a policy, a team, a
membership or an activation applies to the next request.

| Case | Answer |
|---|---|
| Not an application token; an application token without the route's scope | 403 |
| Another application's ID | 404 |
| A person who manages no team through the application | 403 |
| A team the person does not manage, or that does not exist | 404 |
| An activation outside the managed teams, of another application, or that does not exist | 404 |

No route returns content: no invocation, result, file, prompt or count of a
member's work in the views (D-02 unchanged). Of the actions, only a
departure's answer counts the member's admitted work (§6).

### 6. Actions

Both actions are events of the activation, on the backend's path: the same
version rule (a lower version, or the same version with another event,
answers 409; the same event again answers 200 without change, while the
member is in a managed team), the same `revocations` in the answer, the
same rule that a departed member is never reactivated. A departure's answer
has the `admitted_work` counts, which the manager needs to know what still
runs; a transfer's answer has none (review R2 #7): otherwise a manager could
read a member's work at any time with transfers. The backend and the managers share
the activation's version: read it (the members view gives it), then send
the next one. Each mutation needs an `Idempotency-Key`. The receipt
namespace is the manager's principal and the route; a key reused with
another body returns 422.

Before any receipt is read, the caller must still manage a team through the
application, and the activation must be one of the application's. A new
event then also requires:

- the member's current team is one the caller manages (else 404);
- the member is not the caller and is not a manager of any applied policy
  of the application (else 403): a manager cannot move or remove themself
  or a peer;
- the member's membership is active with the role `agent_user` (else 403),
  as for the backend;
- for a transfer, the destination is a team the caller manages, so an
  active one, and one of the allowed teams of the activation's own policy
  (else 403);
- for a transfer, the destination is not the member's current team (else
  409): such an event would only bump the version, which makes the
  backend's next event fail (review R2 #7).

A manager cannot take a member out of a team without a destination: the
member would leave the manager's view. A replay of the manager's own
receipt still answers after the member moved or departed. An event with a
new key does not: once the member left the managed teams, by a departure or
a move of the backend, it answers 404, the same event included, as for any
activation outside them (review R2 #12).

`disable` is the member's departure, as for the backend: their membership of
the organization ends with all their team memberships, their tokens get 401,
and they cannot be activated again.

### 7. Audit

A transfer writes `application.member_transferred`, a departure
`application.member_disabled`, to the application audit with the manager's
principal as actor and the activation as target, when the event is new. A
refused attempt at either route is recorded with the same action (ADR 014
§10). The backend's events keep `application.member_updated`. Reads are not
audited, as no read is.

### 8. What stays in the CLI

Roles and permissions, assignments and direct grants, teams (creation,
disabling, memberships outside the application's events), policies
(`allowed_teams`, `manager_ids`, slots), members (registration, role,
revocation), agents, pools, templates, audit, and every organization-wide
read. A manager's area shows nothing of the organization beyond the managed
teams.

### 9. Threat model

| Threat | Answer |
|---|---|
| A manager's token is stolen | It lives as long as the identity provider issues it (300 s in the bundled realm, one hour at most for the API). It reaches the managed teams' metadata and the members' e-mails, and can move or remove the non-manager members of those teams. Each action is audited with the manager's principal. A departure cannot be undone. Disable the manager's account at the identity provider, record the manager's departure, or revoke the application. |
| A manager is removed (departure, revocation, application revoked or client withdrawn) | Their next request answers 401. Policies cannot change once applied today; a future change of `manager_ids` takes effect at the next request, as the tests check by changing the policy in PostgreSQL. |
| A member is moved out of a managed team | The next read leaves them out; a new event answers 404. |
| Another organization | The organization comes from the token; every query is limited to it. |
| Another application | The path's application must be the token's (404); policies and activations are read for that application only. Each application's principals are distinct. |
| Enumeration | A team or an activation outside the managed scope answers 404, as one that does not exist; an agent outside it is not listed. A destination team outside the managed teams answers 403 before its existence is read. A non-manager learns only that they manage nothing, which the application connection's `manager_ids` already says. |
| A promoted administrator's application token | The manager routes ignore the role. The new scopes reach no organization-wide route. A member with an administrative role cannot be moved or removed (403), as by the backend. |
| One manager against another | A manager cannot act on themself or on any manager of the application. |
| Content | None of the routes reads invocations, results or files. |
| The backend's token | The manager routes refuse it (403); its own route is unchanged. |
| Applications that do not ask for the new scopes | Unchanged: their tokens reach what they reached. |

### 10. Identity provider and SDK

- The bundled realm declares the three scopes, and the `monapp` client
  offers them as optional scopes (`deploy/oidc/realm.json`).
- `host oidc realm update` creates the scopes a realm imported from an
  earlier release lacks. `host oidc client create NAME --redirect-uri URI
  --update` then offers them on an application's client.
- `app connection` lists them in `scopes`
  ([schema](../api/app-connection.schema.json)).
- The SDK's `MANAGER_AREA_SCOPES` holds them; `startSignIn({ managerArea:
  true })` asks for them. The person client gains `listManagedTeams`,
  `listManagedMembers`, `listManagedAgents`, `transferMember` and
  `disableMember`, which need a v0.1.22 server.

Another identity provider must offer the three scopes to the application's
client the same way, or a manager's sign-in that asks for them fails there.

### 11. Change notes

- [plan-sdk.md](../plan-sdk.md) is frozen and French: its decision
  "L'administration reste au CLI" is amended by this record for managers.
  The note is here and in [applications.md](../api/applications.md).
- [ADR 001](001-organization-identity.md) "Changes for the SDK APP": the
  ceiling of an application's token is nine scopes, of which three serve
  only the manager routes.
- Review R2 (before the v0.1.22 release): a transfer to the member's
  current team answers 409, a transfer's answer has no `admitted_work`, an
  event with a new key for a member who left the managed teams answers 404
  (§6), and a token without the scope or of another application is refused
  before the organization's exclusive lock.

## Consequences

- No migration: the routes read existing tables.
- The RBAC matrix gains five rows. Its application member column is, on
  those rows, a manager of the application whose token adds the three
  scopes.
- An application's backend and its managers both send events for the same
  activations: each must read the activation after a 409.

## Questions for the product owner

Defaults applied; each can change without a new contract.

1. **Self and peer managers.** A manager cannot move or remove themself or
   another manager of the application. Default: refused (403).
2. **Members from elsewhere.** A member that the team got from the CLI or
   another application is not shown. Default: hidden.
3. **Departed members.** A departure clears the activation's team, so the
   departed member leaves the views. Default: they leave; the audit keeps
   the action.
4. **Names.** A member activated through an application is registered with
   the display name `Member`; the invitation's e-mail identifies them.
   Default: no name taken from the token. Taking the `name` claim at
   acceptance is a later change.
5. **Removing a manager.** Policies are immutable once applied: a manager
   stops managing at their departure, their revocation, or the application's
   revocation. Default: no new route; a policy change route is a separate
   decision.
