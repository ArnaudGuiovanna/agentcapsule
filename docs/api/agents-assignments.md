# Tenant agents and assignments

This part gives an organization its own agents, several per member, and an
assignment mechanism. It covers TEN-01, TEN-04 and the first half of TEN-05;
see the [roadmap](../../ROADMAP.md) for what remains.

## Two agent domains

An agent belongs to **exactly one** domain (constraint `agents_one_domain`):

- **legacy**: `owner_user_id`, one agent per owner, `acp_` tokens. This domain
  is closed: `agentcapsule-api` refuses its tokens, and no command creates
  them ([ADR 001](../adr/001-organization-identity.md#tenant-transition-and-operator-bootstrap-d-01));
- **tenant**: `tenant_id`, any number of agents, delegated JWT.

The legacy paths (`/v1/agents` with an `acp_` token, wake, sleep, deletion,
operations) filter on `tenant_id IS NULL`: a legacy service never sees, wakes or
deletes a tenant agent. A tenant principal never reaches the legacy lists.
The contract lists the `acp_` bearer only on the legacy domain's own routes,
marked `deprecated`, tagged `legacy` and `x-agentcapsule-domain: legacy`; on
these shared paths it describes the tenant domain alone.

## Routes (delegated JWT)

| Route | Scope | Current role required |
|---|---|---|
| `POST /v1/agents` | `agent:create` | `org_owner`, `org_admin`, `agent_operator` |
| `GET /v1/agents`, `GET /v1/agents/{id}` | `agent:read` | see below |
| `GET /v1/operations/{id}` | `agent:read` | requester of the operation while it still sees the agent, or a role that can read metadata |
| `POST /v1/agents/{id}/wake`, `POST /v1/agents/{id}/sleep` | `agent:operate` | `org_owner`, `org_admin`, `agent_operator` |
| `DELETE /v1/agents/{id}` | `agent:delete` | `org_owner`, `org_admin` |
| `POST /v1/agents/{id}/messages` | `agent:invoke` | none: `invoke` permission of an assignment |
| `GET /v1/operations/{id}/result` | `agent:content:read` | none: original requester AND `read_content` permission |
| `POST /v1/agents/{id}/assignments` | `agent:assign` | `org_owner`, `org_admin` |
| `GET /v1/agents/{id}/assignments` | `agent:assign` | `org_owner`, `org_admin` |
| `POST /v1/agents/{id}/assignments/{assignment_id}/revoke` | `agent:assign` | `org_owner`, `org_admin` |
| `POST /v1/agents/{id}/assignments/{assignment_id}/replace` | `agent:assign` | `org_owner`, `org_admin` |
| `POST /v1/agents/{id}/assignments/{assignment_id}/reassign` | `agent:assign` | `org_owner`, `org_admin` |
| `PUT /v1/agents/{id}/directory` | `agent:manage` | `org_owner`, `org_admin`, `agent_operator` |
| `GET /v1/agents/{id}/directory` | `agent:read` | a role that can read metadata, or a `read_metadata` assignment |
| `PUT /v1/agents/{id}/inbound` | `agent:manage`, or `owned-agent:configure` for the agent's owner | `org_owner`, `org_admin`, `agent_operator`; or the agent's owner (see [Names and the owner's settings](#names-and-the-owners-settings)) |
| `PUT /v1/agents/{id}/name` | `agent:manage`, or `owned-agent:configure` for the agent's owner | `org_owner`, `org_admin`, `agent_operator`; or the agent's owner |
| `PUT /v1/agents/{id}/visibility` | `agent:manage` | `org_owner`, `org_admin`, `agent_operator` |
| `GET /v1/directory/agents` | `agent:read` | any member or technical account of the organization (see [The organization's directory](#the-organizations-directory)) |
| `GET /v1/agents/{id}/inbound` | `agent:read` | a role that can read metadata, or a `read_metadata` assignment |
| `GET /v1/agents/{id}/capabilities` | `agent:read` | a role that can read metadata, or a `read_metadata` assignment |
| `PUT /v1/agents/{id}/capabilities` | `agent:manage` | `org_owner`, `org_admin`, `agent_operator` |
| `GET /v1/organizations/current/capabilities` | `org:read` | `org_owner`, `org_admin`, `auditor` |
| `PUT /v1/organizations/current/capabilities` | `quota:manage` | `org_owner`, `org_admin` |
| `GET /v1/organizations/current/quotas` | `usage:read` | `org_owner`, `org_admin`, `auditor` |
| `POST /v1/attachments/{id}/link`, `POST /v1/invocations/{id}/result/link` | `agent:content:read` | none: the content's own reader with `read_content` |
| `GET /v1/invocations/{id}/files`, `POST /v1/invocations/{id}/files/{file_id}/link` | `agent:content:read` | none: original requester AND `read_content` permission; see "Produced files" |
| `GET /v1/downloads/{token}`, `HEAD /v1/downloads/{token}` | none | the link itself; see "Temporary download links" |

The matrix of every route against every role and kind of caller, checked by
a test, is in [rbac.md](rbac.md).

Creation reuses the worker's existing provisioning (reservation, volume,
activation, automatic wake). The operations of a tenant agent have no owner
user: they record `requested_by_principal_id`.

**Quotas** ([ADR 021](../adr/021-organization-quotas.md)). The platform
operator may bound the organization's agents, their volume storage, their
VMs running at once and the vCPUs and RAM those VMs reserve
([organizations.md](organizations.md#quotas)); `GET
/v1/organizations/current/quotas` gives the limits and the usage. A creation
past the agents or storage quota, or of an agent that alone needs more vCPUs
or RAM than the organization may run, answers **409
`organization_quota_exceeded`** with `quota` (`max_agents`,
`max_storage_mib`, `max_vcpus`, `max_memory_mib`), before anything is
reserved; the refused attempt joins the organization's trail. An agent being
deleted counts until its deletion ends. Past the host's own storage, a
creation answers 503 `storage_capacity_unavailable`.

## Visibility

The roles `org_owner`, `org_admin`, `agent_operator` and `auditor` read the
metadata of **all** agents in their organization. Any other member sees only the
agents on which they have an active assignment, either direct or through an
active team of which they are an active member. A non-visible agent answers 404,
like a nonexistent one. These views are redacted: no conversation content.
Since v0.1.26 the organization's directory lists to every member the names of
the agents the organization shows; it opens none of these views.

## The organization's directory

Since v0.1.26 ([ADR 028](../adr/028-directory-names-managed-agents.md)),
`GET /v1/directory/agents?after=&limit=&q=` gives every member and technical
account of the organization with `agent:read`, whatever its role or
assignments, the agents the organization shows: of kind `agent`, being
created or live, the caller's own included, in agent ID order (`limit` 1 to
100, default 100; `after` is the last `agent_id` of the previous page; a page
with fewer than `limit` items is the last). `q`, 1 to 60 characters, keeps the
agents whose name, owner's name or team's name contains it, ignoring case;
`%` and `_` are literal.

```json
{"items":[{"agent_id":"agt_…","name":"Pi de Melvin","owner":{"principal_id":"prn_…","display_name":"Melvin Durand"},
  "accepts_requests":true,"consent":"manual"},
 {"agent_id":"agt_…","name":"Support","team":{"id":"team_…","name":"Support"},"accepts_requests":true,"consent":"auto"}]}
```

`owner` is the person, never a technical account, with the earliest active
direct assignment carrying `read_content` on the agent; `team` the active team
with the earliest active assignment carrying `read_content`. Each is absent
when there is none. `accepts_requests` is true once the agent is live: a
request to it is accepted now, delivered at once or held for consent;
`consent` is its inbound mode. Nothing else: never an agent's harness, state,
resources, description, other assignments, or any e-mail address. Names are
not unique: show the owner or the team beside a name.

**Visibility.** The directory lists the agents whose flag `discoverable` is
set: the same flag decides A2A discovery, Agent Cards and whether a request
may name the agent as recipient. Each reads it in its own transaction: right
after an agent is hidden, the directory omits it, discovery and its Agent Card
answer not found and a new request to it is refused. A hidden agent may still
send requests, and its recipients see its name. Every new agent of kind
`agent` is visible: `POST /v1/agents`, a deployment's reservation and the
pools of application policies. Owners, administrators and agent operators
change it with `PUT /v1/agents/{id}/visibility` `{"visible": false}` (or
`true`), which answers `{"agent_id", "visible"}` and needs no description, or
with `PUT /v1/agents/{id}/directory`. An agent's owner does not: who appears to
the whole organization is the organization's decision. A change is audited
(`agent.visibility_changed`) and bumps no policy version; an unchanged value
answers 200 without an event; an agent not live answers 409
`agent_unavailable`. The update to v0.1.26 made visible every live or
provisioning agent that no administrator had configured (no
`PUT /v1/agents/{id}/directory` ever): hide them one by one.

## Names and the owner's settings

An agent has one name. Since v0.1.26 a name set by a rename, by
`POST /v1/agents` or by a manager's creation ([managed agents](applications.md#create-and-manage-a-teams-agents))
follows the name rule: 1 to 60 characters and at most 240 bytes of UTF-8, not
blank, without leading or trailing white space, and without control, format
(bidi embeddings, overrides and isolates, zero-width characters, the
byte-order mark) or line and paragraph separator characters; otherwise 400
`invalid_request`. Names stored before stay readable. The agents of a
deployment plan are named after their template, `NAME-1` to `NAME-N`, under
the template's rule (letters, digits, `.`, `_` and `-`, up to 82
characters): rename them to show another name.
`PUT /v1/agents/{id}/name` `{"name": "Pi de Melvin"}` answers the agent as
`GET /v1/agents/{id}` does; the same name answers 200 without a change. A
rename is audited (`agent.renamed`) and grants nothing: Agent Cards and the
Directory's records carry the agent's ID.

An agent's **owner** is a person, never a technical account, who holds it
through a direct, active assignment carrying `read_content`, when no team holds
an active assignment on it. `GET /v1/agents` and `GET /v1/agents/{id}` say so
in `owned`. With the scope `owned-agent:configure`, which an application's
member signs in with, the owner renames the agent and sets its inbound policy
(`PUT /v1/agents/{id}/inbound`), with the effects of an administrator's
change. A team's agent has no owner: its name and consent belong to
administrators and to its managers through the application, who also set the
name, consent and visibility of their members' personal agents when nobody
outside the teams they manage holds them. A caller who does
not see the agent gets 404; one who sees it without either right gets 403 (an
auditor, a member who holds it through a team, an owner whose token lacks the
scope, an owner of an agent a team also holds). From the CLI:
`agent rename AGENT NAME`, `directory visibility AGENT --visible true|false`
and `directory list [--search TEXT]`.

**Members' names.** A member activated through an application takes their
name from their access token's standard claims: `name`, else `given_name`
and `family_name` joined, else `given_name`, the first that follows the name
rule; never `preferred_username`, `nickname` or `email`. The acceptance
registers it instead of `Member`; then a token issued after the one that set
the stored name and carrying another one updates it, audited as
`member.renamed` (the event carries no name); an older token never sets an
older name back. A member registered with the CLI keeps the name an
administrator gave. The name shows in `GET /v1/members`, the directory's
`owner`, the manager area and `GET /v1/organizations/current`.

## Assignments

An assignment designates either `principal_id` or `team_id`, with permissions
among `read_metadata`, `invoke` and `read_content`, which are independent. There
is one active assignment per target and per agent (duplicate: 409). An
administrative role grants neither invocation nor content reading; only an
assignment does, and it does not give access to another member's historical
results (D-02).

The effective right is evaluated in the transaction that consumes it: removing a
member from a team, revoking the assignment or revoking the member ends access
at the next request. Revoking a member deletes no agent of the organization.
Mutation, audit (`tenant_agent_audit`) and receipt are atomic.

## Limits

- Covered: creation, metadata reading, wake, sleep, deletion, assignment
  management, invocation and reading the result.
- Widening a target's rights requires revoking its assignment and creating a new
  one; see "Atomic replacement" below for the single-transaction alternative,
  and "Reassignment" to move an assignment to another target.
- Messaging settings, the inbox and instructions of the legacy domain remain
  separate and do not concern tenant agents. Requests between the agents of one
  organization follow the organization's inbound policy (below).

## Invocation and private results

The right to invoke comes **only** from an assignment (`invoke`); no role,
including `org_owner`, grants it. It is read in the admission transaction,
before any receipt replay: a revoked member or assignment is refused even with
an idempotency key that was already used.

The encrypted (transit) content is bound to the **requesting principal**, not to
the agent's administrator. Its result is readable only by that principal, and
only while they still hold `read_content` on the agent: neither an
administrator, nor another member, nor a new assignee opens it (D-02), and
revoking the assignment or the member closes it again. The requester sees the
metadata of its invocations, operations and files only while it still sees the
agent through an assignment. Work accepted before a
revocation may complete for the organization without making its result readable
to the former member.

The legacy messaging settings and inbox (`/v1/me/...`) do not apply to tenant
agents. Their requests to each other run under the mandate of the invocation
being worked on and the recipient's inbound policy.

## Atomic replacement

`replace` takes `{"permissions": [...]}` and, in a single transaction, revokes
the active assignment then creates its replacement for the same target (person
or team). There is no instant without rights and no double set of active rights.
An already revoked assignment answers 409; the target must remain active. The
audit records `assignment.revoked` then `assignment.created`. The revoked
assignment is recorded with the authority service after the commit, as for
`revoke` and `reassign`: the answer's `revocations` says `recording`,
`pending` or `confirmed`
([README](README.md#revocations-pending-and-confirmed)). As with any
authority decision, content already produced is not transferred: only the
original requester re-reads it, while they hold `read_content`.

## Reassignment

`reassign` moves an active assignment to another target. The body names
exactly one target, `{"principal_id": "prn_..."}` or `{"team_id": "team_..."}`,
and may give `"permissions"`; without them the new target receives the moved
assignment's permissions. In one transaction the assignment is revoked and the
new one created; the answer is the new assignment (201). The audit records
`assignment.revoked` then `assignment.created`.

| Case | Answer |
|---|---|
| Assignment already revoked | 409 |
| Same target as now (use `replace` to change its permissions) | 409 |
| The target already holds an active assignment on the agent | 409 |
| Target unknown, revoked or disabled, or of another organization | 404; nothing changes |
| Agent being deleted | 409 |

What happens to work and results ([ADR 002](../adr/002-assignment-revocation.md#reading-and-reassignment)):

- **Admitted work is not canceled.** An invocation the old target had admitted
  before the reassignment committed is delivered and completes for the
  organization. Its operation keeps the old target as requester. This
  includes a scheduled invocation (`run_at`) not yet due: it runs when due.
  The rerun of an invocation lost in a restore does not run, as for any
  requester that can no longer invoke (`requester_revoked`).
- **Results stay with their requester.** The old target loses its view of the
  agent: it no longer invokes, replays an old idempotency key, reads its
  results or sees its invocations, operations and files. The new target reads
  only the results of what it asks itself. Administrators keep the redacted
  metadata, never the content. Reassigning back to the old target makes its
  own retained results readable again.
- **The harness's memory is not separated.** The agent's volume may keep what
  the old target said, and a harness may reuse it in an answer to the new
  target. When that must not happen, give the new target a new agent.

**Races.** The reassignment takes the organization's row exclusively, like
every change of authority. An admission, a replay or a result read holds that
row shared from its authorization to its commit. So each one happens wholly
before or wholly after the reassignment: an admission authorized first keeps
its job and the reassignment waits for its commit; one that arrived earlier
but is authorized after the reassignment is judged against the new target.
A target revoked just before the reassignment makes it fail with 404, and the
old assignment stays. These orders are tested against PostgreSQL
(`internal/controlplane/assignment_reassignment_test.go`).

## Structured invocations

`POST /v1/agents/{id}/invocations` admits a request exactly like `/messages`
(scope `agent:invoke` and `invoke` assignment, never a role), but answers with
an `Invocation` resource that is then tracked:

| Route | Scope | Who |
|---|---|---|
| `POST /v1/agents/{id}/invocations` | `agent:invoke` | `invoke` assignment |
| `GET /v1/agents/{id}/invocations` | `agent:read` | the requester (their own) while it still sees the agent; a role reading metadata (all) |
| `GET /v1/agents/{id}/conversations` | `agent:read` | the same callers; each lists only their own conversations |
| `GET /v1/invocations/{id}` | `agent:read` | same |
| `GET /v1/invocations/{id}/result` | `agent:content:read` | requester AND current `read_content` |

The states describe what the platform actually knows: `accepted` (persisted, not
processed), `working`, `completed` (the agent answered), `failed`, `canceled`,
and `lost` (a restore lost the outcome, see below). A delivery acknowledgment is
never presented as a business success. The metadata
contains neither the instruction nor the result; `result_available` only
indicates that a result exists. An invocation's identifier is that of the
underlying operation.

A single-invocation GET by an organization agent manager with `agent:manage`
includes `peer_requests`. Each retained request admitted under this invocation's
mandate has an `id`, `recipient_agent_id` and current `state`. An empty
array means none are currently recorded. The field is omitted from list and
admission responses and from reads by other credentials. Use the recipient and
request IDs on the communication diagnostics route for consent and delivery details.

Idempotency of `/invocations` is distinct from that of `/messages`: the same key
on the two routes never replays the response of the other form. Same key and
same content replays the initial response; same key and different content
answers 422 `idempotency_key_reused`.

### Conversations

Since v0.1.22, a requester can group its invocations of an agent into
conversations, for example the chats of an application, on every device.

- **The label.** `conversation_id` on `POST /v1/agents/{id}/invocations` is
  1 to 64 ASCII letters, digits, `_` and `-`. The requester chooses it; an
  application can generate a random one per new conversation
  (`newConversationId()` in the TypeScript SDK). It is part of the request:
  the same key with another label, or without one, answers 422
  `idempotency_key_reused`. An empty or malformed label answers 400.
- **Metadata, the requester's only.** The label is stored in clear beside
  the invocation's metadata, never in its content. The invocation views show
  it to the requester alone: a role that reads every invocation's metadata
  does not see it and cannot group another person's invocations (D-02). Do
  not put content in a label.
- **The agent does not receive it.** An agent that keeps a history per
  conversation needs the value in the content too: the Pi agent reads it from
  its control part ([Pi conversations](../../examples/pi-agent/README.md#conversations)).
  Such histories are separate, not private from one another: an agent's
  tools may read all it remembers, so every person who may invoke a shared
  agent can reach all its conversations. Only a personal agent keeps a
  person's conversations from others ([ADR 002](../adr/002-assignment-revocation.md)).
- **Filter.** `GET /v1/agents/{id}/invocations?conversation_id=...` lists
  the caller's own invocations with that label, newest first, whatever its
  role. It combines with `state`, `after` and `limit`. A server older than
  v0.1.22 ignores the parameter and lists every invocation: check
  `GET /v1/version` first, as the SDK does.
- **The list.** `GET /v1/agents/{id}/conversations` lists the caller's own
  conversations with the agent, the most recently active first. Its callers
  are those of the invocation list, and a role that reads every invocation
  still lists only its own conversations. An agent the caller does not see
  answers 404. Each item is metadata:

  ```json
  {"items":[{"conversation_id":"conv_7d1f3c0a9b2e4d6f8a1c3e5b7d9f1a2c","agent_id":"agt_...",
    "invocation_count":3,
    "first_invocation_id":"op_...","first_invocation_at":"2026-12-01T09:12:03Z",
    "last_invocation_id":"op_...","last_invocation_at":"2026-12-01T09:20:41Z",
    "last_state":"completed","cursor":"c.MTc2NDU4MDg0MTAwMDAwMDpjb252XzdkMWYz..."}]}
  ```

  Pass the last item's `cursor` as `after` for the next page: it holds the
  conversations last active before that position, even when that
  conversation got new activity in between. The cursor is opaque. A
  `conversation_id` is still accepted as `after`, for the position of that
  conversation's current last invocation, so a page after a conversation
  that got new activity repeats conversations; a label the caller has not
  used gives an empty page. `limit` is 1 to 200 (100 by default).
- **No title.** A title is content, so the platform stores none. An
  application derives one from an invocation it may read, such as the first
  one's result, and keeps it.
- **Retention.** A conversation counts the invocations still kept. A
  finished invocation leaves 90 days after its end (finished records), and a
  conversation leaves the list with its last invocation.

### Text and JSON content (EXT-001)

A message's `content` holds 1 to 32 parts. A part is text, content type
`text/plain`, or a JSON value, content type `application/json`
([ADR 016](../adr/016-content-links-capabilities.md)):

```json
{"content":[{"type":"text","text":"Total these rows."},
            {"type":"json","json":{"rows":[{"id":1,"amount":12.5}]}}]}
```

- **Bounds.** The text of the text parts and the compact form of the JSON
  values add up to at most 32 KiB; the request body to at most 64 KiB. A JSON
  value is any value but `null`, nested at most 32 levels, in UTF-8. The API
  refuses anything else with 400 before storing it. The same value with other
  spacing is the same request for idempotency.
- **Transit.** The content is encrypted as before; JSON changes nothing there.
- **Results.** An agent answers with the same parts: the result read by
  `GET /v1/invocations/{id}/result` is `{"content":[...]}` for the reference
  harnesses and SDKs. A harness may still answer with another JSON value at
  delivery, as before.
- **Harnesses that do not accept JSON.** A harness says at boot whether it
  accepts JSON parts (control feature `content.json`, see
  [capsule-control.md](../guest/capsule-control.md)). One that does not, such
  as a harness built before JSON content, receives each JSON part as a text
  part holding the compact JSON: `{"type":"text","text":"{\"rows\":[...]}"}`.
  It never receives a part it would refuse. Requests and replies between
  agents follow the same rule.

### Queues, deadlines and dead letters (EVT-02)

- **TTL**: `ttl_seconds` (1 to 86 400, default 3 600) bounds the *wait before
  delivery*, not the execution. The deadline is visible (`expires_at`). A
  different TTL with the same key is a different request (422).
- **Depth**: per organization, 100 pending instructions per agent and 1 000 in
  total by default; `POST /v1/queue/limits` (`quota:manage`) replaces them,
  `GET /v1/queue` (`usage:read`) gives limits and depth (counters only). Beyond
  that: **429 `queue_full`** with `Retry-After`, *before* any write: no
  operation, no content and no inbox entry is created. A replay of an
  already accepted request is never refused. Delivered, expired or dead
  instructions free their slot; lowering a limit abandons nothing, it only
  refuses new admissions.
- **Dead letters**: an instruction that was never executed closes with
  `close_reason` `expired`, `attempts_exhausted` or `closed` (state `expired` for
  the first); `expired` wins if the deadline has also passed. The operation's
  `error_code` stays `delivery_failed` / `delivery_outcome_unknown`: an unknown
  outcome is never presented as "not processed". It is `capacity_unavailable`
  when the deadline passed, unsent, while the agent waited for a VM slot.
  `GET .../invocations?state=failed|expired` lists them.
- **Replay** ([ADR 017](../adr/017-capacity-queue-and-dead-letter-replay.md)):
  `POST /v1/invocations/{id}/replay` (`quota:manage`: owners and
  administrators) puts a dead letter back in its agent's queue, with an
  idempotency key and `{}` or `{"ttl_seconds": n}`. It keeps its identifier
  and its event ID, so the agent can deduplicate it, gets a new attempt budget
  and goes to the end of the agent's queue. It keeps its deadline, which must
  not have passed (409 `expired`), unless `ttl_seconds` (1 to 86 400) gives a
  new window from now. It counts in the queue limits (429 `queue_full`). The
  administrator reads neither content nor result: they stay the requester's,
  who must still hold `invoke` (409 `requester_revoked`). Also 409:
  `outcome_unknown` (an attempt may have reached the agent, whose store fenced
  the event), `input_purged`, `attachments_purged`, `agent_unavailable`,
  `invalid_transition` (not a dead letter). The invocation is `accepted` again
  and carries `replayed_at`, which stays once it ends. Each replay is
  audited (`instruction_replays`), and shows in the organization's trail as
  `invocation.replayed`; the audit retention deletes that record,
  and `replayed_at` with it. The operator has the same replay
  (`agentcapsule-admin replay-dead-letter`, [worker.md](../worker.md#replaying-a-dead-letter)).
- **Capacity**: accepted work never fails for a full host. It waits, spending
  no attempt, and its agent shows `QUEUED`; it boots in arrival order across
  every organization of the host, or dies at its deadline
  (`capacity_unavailable`). See [worker.md](../worker.md). Work past the
  organization's quotas on active VMs, vCPUs or RAM waits the same way, with
  `queue_reason` `organization_quota`, without holding back other
  organizations ([ADR 021](../adr/021-organization-quotas.md)).
- **No priority**: ordering within an agent stays FIFO. The verified delivery
  model has none; priority is P1
  ([ADR 007](../adr/007-delivery-closure-and-priority.md)). Bounded
  retries, delay between attempts and fence closure were already in place
  (`attempt_limit`, `RetryBase`, `RetryMax`, `RetireInstruction`).

Limits: there is no
`/events` stream yet, no expiry signaled in the state, and no wake of a stopped
recipient driven by this resource (EVT-02/CAP-02).

### Lost in a restore (REC-02)

An agent restored from an archive may lack outcomes it produced after the
archive. Each one is declared lost
([recovery.md](../recovery.md#the-lost-invocations),
[ADR 003](../adr/003-restore-rpo.md)). The invocation then runs again under
the same identifier:
- its state is `lost` until the rerun ends, and `lost_at` gives the time of
  the loss. `?state=lost` lists these invocations. A lost invocation has no
  `completed_at`;
- the result that the database still holds stays readable through
  `/result`. The rerun's result replaces it;
- the rerun then ends like any invocation, `completed` for instance, and
  keeps `lost_at`. A `completed` invocation with `lost_at` ran again; its
  `completed_at` is the rerun's;
- it does not run again when the requester can no longer invoke the agent,
  the agent is being deleted, or its content is no longer stored. It then
  stays `lost`, and `error_code` says why: `requester_revoked`,
  `agent_unavailable`, `input_purged` or `attachments_purged`;
- the requester can cancel it until its rerun reaches the agent:
  `POST /v1/invocations/{id}/cancel`. The rerun then never runs, and the
  state becomes `canceled`, with `lost_at`.

The rerun keeps the invocation's mandate and its remaining budget: with its
first run, it makes no more agent requests than the requester allowed. The
product owner confirmed these rules on November 16, 2026
([ADR 003](../adr/003-restore-rpo.md#defaults-confirmed-by-the-product-owner)).
An agent whose job acts outside it should pass the invocation's identifier
to the outside service as an idempotency key
([adapter.md](../adapter.md#guarantees-and-limits)).

Requests between agents follow
[ADR 008](../adr/008-redelivering-lost-agent-requests.md)
([recovery.md](../recovery.md#the-lost-agent-to-agent-events)). Only the
restored agent gets its lost event again, under the same identifier. A request
its recipient lost while working on it is `DELIVERING` again until the
recipient has it again; a request in a final state never changes. A reply or
a status the sender lost reaches it again. A request the recipient will not
get again (its requester revoked, its content purged) fails at once, and its
sender gets the `FAILED` status.

## Desired and observed state, lifecycle audit (CAP-02)

A tenant agent exposes `state` (observed: `STOPPED`, `STARTING`, `READY`, ...)
and `desired_state` (`running`, `stopped`, `deleted`), with `converged` when one
matches the other. The desired state comes from the operations **journal**, not
from a free-form wish: the last accepted wake or sleep that neither failed nor
was canceled, otherwise `auto_start`, and `deleted` as soon as a deletion is
requested. An agent created cold is therefore `stopped`/`STOPPED` and converged,
with no VM. `converged: false` after an accepted wake means "requested, not yet
observed"; this field **reports**, it does not restart a stopped agent.

A stopped agent whose work waits for a VM slot on its full host is `QUEUED`
(RUN-011, [ADR 017](../adr/017-capacity-queue-and-dead-letter-replay.md)),
with `queue_reason` `capacity`; one whose work waits for room under its
organization's quotas is `QUEUED` with `queue_reason` `organization_quota`
([ADR 021](../adr/021-organization-quotas.md)). A wake past those quotas is
accepted and waits; it is not refused.
A guest whose harness exits or dies, for example killed by the guest's
kernel for taking all its memory, ends its VM: before the agent is ready,
the boot failed; after, the guest crashed, and the agent reads `STOPPED`
once the worker has seen it, until its next work boots it again.
An agent whose guest failed to boot, crashed, or did not answer, 5 times
within an hour is `FAILED`, with `failure_reason` `boot_failed`, `crashed`
or `unresponsive`, the kind of its last failure
([ADR 012](../adr/012-limits-restart-budgets-egress.md)). It is
not booted again: its open wake ends `FAILED` with the error
`restart_budget_exhausted`, and invocations and requests to it wait until a
wake or their deadline. A new wake (`POST /v1/agents/{id}/wake`) gives it a
new budget and boots it; so does the operator's
`agentcapsule-admin clear-agent-failure -agent-id <id>`.
A guest does not answer when its harness never returns from a delivery and
holds its store. Once the delivery's three attempts are spent, or its
deadline passed, the platform stops the agent's VM and counts the failure;
the invocation fails with `delivery_outcome_unknown`, and the agent's next
invocation boots it again. Such an agent can be deleted at any time: the
deletion stops its VM, counts no failure, and completes; the held
invocation ends `canceled` (`agent_unavailable`).

Wake, sleep and deletion are audited (`tenant_agent_audit`:
`agent.wake_requested`, `agent.sleep_requested`, `agent.delete_requested`), in
the command's transaction: a refused command leaves no trace, a replay adds
none, and several deletion requests produce a single row since they share one
operation. Simultaneous commands receive strictly distinct sequences.

## Scheduling and idle shutdown (EVT-03)

**Scheduled execution.** `run_at` on `POST /v1/agents/{id}/invocations` (at
least 1 s in the future, at most 30 days, checked against the database clock).
The invocation immediately has its identity, its encrypted content and its place
in the depth queue (scheduling does not bypass the limit), but **no inbox
entry**: a future item at the head of the FIFO would block everything behind it.
At the deadline, `ReleaseDueInstructions` creates the entry exactly once, under
the row and agent lock, with the original identity: several workers or a restart
neither lose nor duplicate it, and nothing is released before time. The TTL runs
from the deadline. An agent being deleted closes its scheduled instructions
(`canceled`, `agent_unavailable`) and their content is destroyed.
`POST /v1/invocations/{id}/cancel` cancels before release (requester only);
afterwards, 409. State `scheduled`, filter `?state=scheduled`. Delivery order is
release order, not admission order.

**Idle shutdown.** `POST /v1/agents/{id}/idle-policy` (same right as sleep). The
scheduler cuts nothing: it writes the ordinary sleep command
(`cause: idle_policy`), executed with the quiesce acknowledged by the guest. The
idle clock starts when it sees the generation running, never before (it can
delay a stop, never stop an agent that has just woken), and restarts with each
new generation. Counted as work, hence blocking: a pending delivery, an open
lifecycle command (an open sleep also prevents a duplicate), an unclosed
exchange with another agent, a model call in progress, a scheduled instruction
due before the end of the window. Counted as activity that restarts the clock:
wake, instruction, exchange, model call. The decision is rechecked under the
agent's lock, the same one as admission: a concurrent invocation keeps the agent
awake, or wakes it afterwards through ordinary delivery. The principal who set
the policy answers for the sleeps (audit `agent.idle_sleep_requested`).

Limits: "critical task not checkpointed" is known to the platform only through
what it tracks (operations, inboxes, exchanges, model calls); an internal
harness computation with no platform-side trace is not seen, and it is the stop
with acknowledged quiesce that protects its data. The tests drive the clock,
also on KVM (`TestProductWorkerWakesQueuesAndKeepsAWorkingAgentAwake`, passed
on 2026-11-17); the worker's real loop, on its own timer, has not run under
KVM.

## Attachments (EVT-04)

A file is sent **before** the invocation that carries it, then the invocation
cites it by its opaque identifier:

```http
POST /v1/agents/{id}/attachments?ttl_seconds=3600
Content-Type: application/pdf
X-Attachment-Name: annual%20report.pdf
X-Content-SHA256: <hex, optional>
Idempotency-Key: ...

<file bytes>
```

then `POST /v1/agents/{id}/invocations` with `"attachments": ["att_..."]` (at
most 8).

The name has at most 200 bytes, no `/`, `\` or control character, and is not
`.` or `..`. Since v0.1.22, a new name also has no character that changes how
it shows (bidi controls, zero-width characters, line and paragraph
separators), does not end with a dot or a space, and is not a Windows device
name (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, with or
without an extension): 400 `invalid_request`. Names stored before stay
readable.

| Route | Scope | Condition |
|---|---|---|
| `POST /v1/agents/{id}/attachments` | `agent:invoke` | `invoke` assignment (like the invocation) |
| `GET /v1/attachments/{id}` | `agent:read` | the sender while it still sees the agent; a role reading metadata |
| `DELETE /v1/attachments/{id}` | `agent:invoke` | the sender, file still `pending` |

- **Storage**: at most 8 MiB per file. The body is split into 256 KiB segments,
  each encrypted with AES-GCM under the active transit key. The associated data
  binds each segment to its file, its position, the organization, the agent, the
  sender, the size and the digest: a segment that is moved or copied no longer
  opens. A declared digest that differs from the received one is refused before
  any storage. The API never returns the content.
- **Single use**: a `pending` file is usable only by its sender, for that agent,
  before its deadline, and by a single invocation. Attachment happens in the
  admission transaction: a single unusable file refuses the whole invocation
  (409 `attachment_unavailable`) and nothing is accepted.
- **Delivery**: the `capsule.v1` envelope received by the guest contains only
  references (`id`, name, type, size, digest), with no bytes or host path. The
  guest reads the segments with `POST /v1/attachments/read` on the authenticated
  platform channel (`PlatformClient.FetchAttachment` checks the segment count,
  the size and the digest). Reading is allowed only to the recipient agent, of
  the current generation, while the invocation is in progress (acknowledged
  "working" and before its deadline); before and after, 404.
- **Quota and purge**: the unpurged bytes of an organization are capped by
  `max_attachment_bytes` (`POST /v1/queue/limits`, default 512 MiB, 1 MiB to
  64 GiB). Exceeding it answers 429 `attachment_quota_exceeded`; concurrent
  uploads do not exceed it. The worker purges unattached expired files and those
  whose invocation is finished (completed, failed, expired or canceled: nobody
  can read them anymore). Deleting an agent erases the files in the request's
  transaction. A purged file keeps its metadata (`purged`).
- **Audit**: `attachment.uploaded` and `attachment.deleted`. These actions change
  no authorization policy and therefore do not advance the organization's policy
  version.

Limits: the file passes through the API's memory (8 MiB per simultaneous upload)
and is stored in PostgreSQL, with no external object storage. Before the
API reads the body, it checks the headers, the caller's scope and `invoke`
assignment on a live agent, and, unless the key replays a stored answer,
the room under `max_attachment_bytes` for the declared `Content-Length`:
a refusal costs no read. The API reads at most 16 bodies at once
(`-max-uploads`, `503 upload_capacity`) and 2 of one principal
(`-max-principal-uploads`, `429 too_many_uploads`), each with `Retry-After`
(request limits in [README.md](README.md)).
Media type parameters (`charset`, ...) are not kept. An agent returns files
with its answer the other way: see [Produced files](#produced-files).

The guest reads its files **after** acknowledging "working" (next section):
during delivery, its platform calls wait for its agent's exclusive turn.

### Temporary download links

A file, or an invocation's result, can be fetched without the bearer token,
through a link that works for a few minutes
([ADR 016](../adr/016-content-links-capabilities.md)):

```http
POST /v1/attachments/{id}/link?ttl_seconds=300
POST /v1/invocations/{id}/result/link
→ 201 {"url":"/v1/downloads/dl_...","expires_at":"..."}
GET /v1/downloads/dl_...      (no Authorization header)
```

- **Who.** Only who may read the content now: the file's sender, or the
  invocation's requester, while they hold `read_content` on the agent (scope
  `agent:content:read`). Anyone else gets 404.
- **Bound to the caller and one resource.** The link is sealed with a key
  derived from the installation's receipt key. It carries the credential that
  minted it, narrowed to `agent:content:read`, and the resource, and shows
  neither. It opens that one file or result, nothing else.
- **Checked at each use.** Each download checks the credential, the
  membership, the assignment and the resource again, exactly as a read with
  the bearer: a revoked token, member or assignment, or a purged file, closes
  the link at once. Reading a result through a link starts its retention as
  the ordinary read does.
- **Expiry.** 5 minutes by default, 30 seconds to 15 minutes, and never after
  the minting credential expires. The link can be used several times until
  then (a default pending the product owner). Minting stores nothing, so it
  takes no `Idempotency-Key`.
- **Nothing leaks.** An expired, changed or revoked link is the same 404. The
  request log and the metrics record the route pattern
  `/v1/downloads/{token}`, never the link. The answer carries
  `Content-Disposition: attachment`, `X-Content-SHA256`,
  `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- **`HEAD`** answers what `GET` would, without the body (v0.1.22).

### Produced files

From v0.1.22 an agent returns files with its answer: those it leaves in its
outputs directory, at most 20 of up to 1 GiB each, 2 GiB in all
([ADR 025](../adr/025-produced-files.md), [adapter.md](../adapter.md)).
They are part of the invocation's private result (D-02): only its requester
lists and downloads them, while they hold `read_content` on the agent
(scope `agent:content:read`). Anyone else, the agent's administrators and
auditors included, gets 404 and never learns a file's name.

```http
GET  /v1/invocations/{id}/files
→ 200 {"items":[{"id":"file_3f9a…","invocation_id":"op_8c1d…","name":"Rapport trimestriel.pdf",
        "media_type":"application/pdf","size":482113,"sha256":"9f2b…",
        "created_at":"2026-12-01T10:02:11Z","expires_at":"2026-12-08T10:02:14Z"}]}
POST /v1/invocations/{id}/files/{file_id}/link?ttl_seconds=300
→ 201 {"url":"/v1/downloads/dl_...","expires_at":"..."}
GET  /v1/downloads/dl_...      (no Authorization header; Range allowed)
→ 200 or 206, the file's bytes
```

- **List.** The files in the agent's order, metadata only. An invocation
  that returned no file, or not yet, lists none. A file is listed while it
  can be downloaded: 7 days after the invocation completed, never longer
  than its result. `name` is the agent's: show it as text. `media_type` is
  the platform's, from the name's extension.
- **Link.** Minted like a result's link, for one file of that invocation:
  sealed, 30 seconds to 15 minutes (5 by default), checked again at each
  use, no `Idempotency-Key`. Another invocation's identifier, an expired or
  purged file gets 404.
- **Download.** Streamed from the database, one 512 KiB segment at a time:
  the API never holds the file. Headers: `Content-Disposition: attachment`
  with `filename*=UTF-8''…` and an ASCII `filename` fallback,
  `Content-Type` (active content, HTML, XHTML, SVG, XML, JavaScript and
  CSS, as `application/octet-stream`), `Content-Length`,
  `Content-Security-Policy: default-src 'none'; sandbox`,
  `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`, `X-Content-SHA256`, `Accept-Ranges:
  bytes` and `ETag: "<sha256>"`. No compression.
- **Ranges.** One range per request (`Range: bytes=N-`, `bytes=N-M`,
  `bytes=-N`), `206` with `Content-Range`; `If-Range` with the ETag resumes
  only the same file. Several ranges are ignored: the file comes whole. A
  range outside the file answers `416`.
- **Rights during a download.** They are checked again every 8 MiB and
  after each seek: a revoked token, member or assignment, or a purged file,
  ends the answer early, a body shorter than its `Content-Length`. The
  credential's own expiry does not: a person's access token often lasts a
  few minutes, a large file longer. A service token's expiry, kept in the
  database, does end it.
- **Bounds.** A download lasts at most 5 hours (1 GiB at about 70 KB/s).
  Its client takes at least 64 KiB in each minute: one that reads less,
  or nothing, is let go. A restart of the API ends the downloads in
  progress. In each case, resume with `Range` on a new link. The API
  serves 64 downloads at once (`-max-downloads`,
  `503 download_capacity`), 16 per organization
  (`-max-organization-downloads`, `429 too_many_organization_downloads`)
  and 4 per principal (`-max-principal-downloads`,
  `429 too_many_downloads`), with `Retry-After`. A download counts against
  the request limits of the principal that minted its link, once per
  request.
- **In a browser.** Mint the link when the person clicks, then open its
  URL as a navigation: an `<a href download>` or `window.location`. The
  browser saves the file under its name and shows the progress; no token,
  no CORS, nothing rendered by the API's origin. Do not read a large file
  with `fetch` into memory. A page of an allowed origin may still `fetch` a
  link: `Content-Disposition` and `X-Content-SHA256` are exposed.
- **Storage.** The organization's files count against
  `max_produced_file_bytes` (`POST /v1/queue/limits`, scope `quota:manage`,
  default 10 GiB, 1 MiB to 1 TiB), shown by `GET /v1/queue`. A purged file
  counts until the worker erased its segments, usually within minutes. A
  file past it is not returned, and the answer says so.
- **CLI and SDK.** `agentcapsule invocation files ID`, `agentcapsule
  invocation download ID FILE_ID --output-file PATH` ([cli.md](../cli.md));
  `listInvocationFiles` and `createFileLink` in the TypeScript SDK.

## Capabilities (CAP-01, EXT-003)

What an agent may ask the platform for over its platform channel, beyond
answering the work delivered to it, is a set of capabilities
([ADR 016](../adr/016-content-links-capabilities.md)):

| Capability | Platform channel routes |
|---|---|
| `llm.invoke` | `/v1/llm/complete`, `/v1/llm/forward` |
| `agents.delegate` | `/v1/agent-requests`, `/v1/agent-requests/{id}/status` |
| `agents.discover` | `/v1/directory/find`, `/v1/directory/search`, `/v1/directory/agent` |
| `stream.output` | `/v1/invocations/stream`: the output stream of a working invocation ([ADR 022](../adr/022-native-streaming.md)) |

Replies to delivered requests, invocation completions, owner messages and the
invocation's own files need none. `stream.output` answers delivered work too,
but the catalog shows it, so that a client knows whether the agent's harness
streams; an organization may refuse the PostgreSQL writes it costs.

- **Effective set = harness ∩ organization ∩ agent.** The harness requests
  capabilities in `harness.yaml` (`capabilities:`, see
  [registry.md](../registry.md)); the importer records them on the release. A
  manifest without the field predates it and requests every capability (a
  default pending the product owner). The organization
  (`PUT /v1/organizations/current/capabilities`) and the agent
  (`PUT /v1/agents/{id}/capabilities`) each allow a set, `{"allowed":[...]}`;
  without one, everything. A policy set before `stream.output` existed does
  not list it: streaming stays off there until it is added (ADR 022,
  question 1).
- **Catalog.** `GET /v1/agents/{id}/capabilities` shows the pinned release's
  request (`requested`, `declared`), the organization's and the agent's
  policies, and the effective set.
- **Enforcement.** The host's platform channel checks the capability a call
  needs before the call reaches its effect, at each call: a policy change
  applies to the agent's next call, without a reboot. A refusal is the typed
  code `capability_denied` (HTTP 403 on the channel); the reference harness,
  the Python SDK example and `capsule-adapter` treat it as final.
- **Release changes.** The catalog and the check read the release the agent
  is pinned to. A running VM keeps the harness it booted with until it stops,
  while a release change applies to its capabilities at once.
- **Audit.** Each policy change bumps the organization's policy version and
  is audited (`organization.capabilities_changed`,
  `agent.capabilities_changed`), with who and when, not what is used.

## Deferred result: the `working` state

The worker delivers an instruction under an **exclusive admission turn** of the
agent: nothing else is interleaved for that agent (its stop, its deletion,
another delivery to it) between the send and the acknowledgment; other agents'
deliveries run meanwhile. The guest's platform calls (reading a file, calling
the model, writing to another agent) wait for the end of this turn. An agent
that needs them to answer therefore cannot answer *within* the delivery.

It then answers exactly `{"status":"working"}` (`capsuleprotocol.WorkingResult`):
- the delivery is closed like any other, and the FIFO advances (the verified
  delivery semantics do not change);
- the operation stays `RUNNING`, the invocation is `working`, with
  `result_due_at` = acknowledgment + `work_timeout_seconds` (60 to 86 400;
  default 5 400: an adapted agent's run of up to one hour, then 30 minutes
  to return its files and post its outcome);
- the agent then works (files, model) and files its outcome with
  `POST /v1/invocations/complete` on the platform channel: `completed` with
  content, and the files it returns ([ADR 025](../adr/025-produced-files.md)),
  or `failed`.

| Event | Effect | Subsequent refusal |
|---|---|---|
| Filing by the agent (current boot, before the deadline) | `completed` (result readable only by the requester) or `failed` `agent_failed` | same key and same content: replay; otherwise `conflict` |
| Deadline exceeded (worker) | `failed` `work_timeout` | late filing: `expired` |
| Cancellation by the requester (`POST /v1/invocations/{id}/cancel`) | `canceled` | filing: `transition` |
| Agent deletion | `canceled` `agent_unavailable` | filing: refused |

Each outcome is taken under the agent's lock and then those of the instruction
and operation rows: only one wins (model
[invocation_completion.qnt](../../spec/invocation_completion.qnt) and a race test
on PostgreSQL). A `working` agent is not put to sleep by its idle policy.
Canceling does not stop the computation in progress in the VM by itself: a
harness with an open output stream receives `cancel` on it at once (next
section); any other learns of it when it files its result.

The reference harness answers `working` for an invocation that carries files or
begins with `/llm <alias> <text>`. It reads the files, calls the model and files
a response that gives, for each file, its size and digest, followed by the
model's text. The computation is kept before the filing: a replayed filing does
not call the model again. It also answers `working` for `/stream <n>` (1 to
2,000): it streams `n` deltas, `word1`, ` word2`, …, one every 100 ms, between
two steps `echo.stream`, then files their text. A cancellation stops it, and
`/stream canceled` answers the invocations whose stream it saw canceled.

### Output stream of a working invocation

While an invocation is `working`, its agent's harness may stream its output
over the platform channel ([ADR 022](../adr/022-native-streaming.md) §5):
text deltas and steps, with `POST /v1/invocations/stream`, one long full-duplex
call per stream. The frames, the reasons a stream closes and the limits are in
[capsule-control.md](../guest/capsule-control.md#the-output-stream-post-v1invocationsstream).

- **Only while working, only from the current boot, only into its attempt.**
  The opening and each stored chunk check, under the locks of a completion,
  that the caller is the agent's current boot and that the invocation works
  before its due time. The stream binds to the invocation's current attempt:
  a restore's rerun and a dead letter's replay start a new attempt and delete
  the old one's chunks.
- **Never an outcome.** The result still comes from the delivery's answer or
  `POST /v1/invocations/complete`, unchanged; a client that never follows the
  stream sees what it saw before. No chunk is stored after the outcome.
- **Stored as results are.** The worker coalesces frames into chunks (150 ms
  or 4 KiB) and seals each one with the transit key, bound to the operation,
  the attempt, the agent and the requester. Only the requester reads them,
  while holding `read_content` on the agent. Chunks are deleted 10 minutes
  after the outcome (`output_streams.retention`), at once with their agent's
  deletion.
- **Bounded.** 8 MiB and 32,768 frames per attempt by default, then the attempt is
  truncated: nothing more is stored, and the outcome is untouched.
- **Cancellation.** Canceling the invocation, or deleting its agent, sends
  `cancel` then `closed` to the harness's open stream.


### Following an invocation

Open `GET /v1/invocations/{id}/events` with an organization credential and
`Accept: text/event-stream`. Delegated and service bearers may also use
`GET /v1/operations/{id}/events`. The requester needs the
`agent:content:read` scope and a current assignment granting `read_content`.
The stream sends `state` first, then stored `delta` and `step` events in
sequence. A harness that sends no output still produces `state` and `end`.

On reconnect, send the last received event ID in `Last-Event-ID`
(`<attempt>:<seq>`). A `reset` invalidates the old attempt's output.
`truncated` marks the end of stored frames for that attempt. A final
`end` includes the state and, for a completed invocation, the result up to
32 KiB. If `result_available` is true, fetch `/result` separately. Reading
an inline result starts its retention clock.

The server rechecks access on policy changes and every ten seconds. A
`revoked` event ends the subscription. Its data says why:
`{"reason":"credential_expired"}` when the caller's token reached its
`exp`, by PostgreSQL's clock: sign in again, then reconnect with
`Last-Event-ID`; `{"reason":"access_changed"}` otherwise. Servers before
v0.1.19 send `{}`. Idle streams receive a heartbeat
every 15 seconds. Reconnect after the server's 15-minute deadline.

## Directory publication (INT-02)

An organization makes an agent findable by the other agents of the same
organization with `PUT /v1/agents/{id}/directory`:

```json
{"visible": true, "description": "Summarizes documents.", "skills": [10302], "domains": [111]}
```

Skills and domains are OASF 1.1.0 class IDs (see
[docs/interop.md](../interop.md)). The worker's publisher then writes an OASF
record to the platform's private AGNTCY Directory. The record holds the
description, the skill and domain IDs, and an opaque name
`agentcapsule/<organization>/<agent>`; nothing else about the agent or its
organization. `GET` shows the description and the record's `publication`:

| `publication` | Meaning |
|---|---|
| `pending` | The Directory is behind the last change; the publisher retries with backoff while it is unreachable |
| `published` | The current description is the record in the Directory (`record_cid`) |
| `unpublished` | No record: the agent is hidden, no longer live, its organization is suspended, or it was never described |
| `invalid` | The OASF schema refused the record; `error` gives the schema server's reason, and the previous record was withdrawn |

Each change becomes a revision in PostgreSQL. Hiding the agent, deleting it or
suspending its organization creates one too, through triggers. The publisher
records each step before the next: the new record is recorded before the old
one is deleted. A crash therefore leaves at worst a record to delete again,
never a record the platform does not know about. Every change is audited
(`agent.directory_changed`, no policy version bump: who can find an agent is not
an authorization rule).

**Search from an agent.** A running agent searches through the platform
channel (`/v1/directory/find`, `find_agents(skills)` in the Python SDK) by
skill IDs; one of them suffices. The Directory narrows the candidates to the
caller's organization and skills. PostgreSQL then keeps only the current records
of agents that are still discoverable, live, of the caller's organization, not
the caller, and still offer one of the skills. Descriptions come from
PostgreSQL. Finding an agent grants no right: a request to it still goes through
consent and mandates. A host without Directory, or a Directory outage, answers
`unavailable`; requests to agents already known are not affected.

**Inbound policy.** Whether a request from another agent of the organization
is delivered at once or held for approval is decided per agent:
`PUT /v1/agents/{id}/inbound` with `{"mode": "auto"}` or
`{"mode": "manual"}` (`agent:manage`, or since v0.1.26 the agent's owner with
`owned-agent:configure`, see
[Names and the owner's settings](#names-and-the-owners-settings); `GET` for
whoever may read the agent's metadata). `manual` is the default; `auto` lets
every visible agent of the organization make the agent work without its
owner's approval, under each sender's mandate. A request to an `auto` agent is delivered at
once, still under the sender's mandate and only if the recipient is
discoverable and live. A change applies to requests submitted afterwards,
bumps the organization's policy version (who may deliver work to an agent is
an authorization rule) and is audited (`agent.inbound_changed`).

**Held requests.** A request held for approval waits for a person of the
organization: whoever may configure the recipient (`agent:manage`: owners,
administrators, agent operators) or whoever is assigned to it with `invoke`
(`agent:invoke`). Anyone else gets 404 if they cannot see the agent and 403
otherwise.

- `GET /v1/agents/{id}/held-requests` lists the requests the agent holds, the
  nearest deadline first (`after`, `limit` up to 100). Each one gives the
  sending agent, its current name since v0.1.26 (`sender_name`, hidden or
  visible), `requested_by` (the person whose invocation granted the
  sender's mandate), and when it was sent and expires. The content is not
  shown: it belongs to `requested_by` (D-02). A request past its deadline or
  closing is no longer listed. Since v0.1.22, `brief_status` says whether the
  request carries a brief and whether `requested_by` shared it (`none`,
  `private`, `shared`); `brief` is its text once shared, for a caller who
  holds `read_content` on the agent (see
  [Requests between agents: what each side sees](#requests-between-agents-what-each-side-sees)).
- `POST /v1/agents/{id}/held-requests/{request_id}/accept` delivers it as
  `auto` would have, still under the sender's mandate.
  `.../decline` refuses it and tells the sender. Both take an empty body and an
  idempotency key, and answer `{"request_id", "state"}` (`DELIVERING` or
  `DECLINED`). Both agents must be live (409 `agent_unavailable`). A request
  already decided, closing or past its deadline is 409 `invalid_transition`.
  The same key for the opposite decision is 422. Each decision is audited
  (`agent.request_accepted`, `agent.request_declined`), with the request as
  the audit event's `reference`.

**Requests between agents: what each side sees.** Since v0.1.22
([ADR 026](../adr/026-request-visibility.md)). The requesting agent may give
a request a brief, a summary of at most 500 characters stored with its
encrypted content. Its requester decides whether the recipient's owner reads
it. The recipient's owner follows the recipient's work; the requester follows
the requests their invocations sent.

| Route | Who | What |
|---|---|---|
| `GET /v1/agents/{id}/received-requests` | the agent's owner: `read_content` on it now, `agent:content:read` | the requests the agent received, the newest first (`after`, `limit` up to 100): sender and, since v0.1.26, its current name (`sender_name`), `requested_by`, state, times, `brief_status`, the brief once shared, `steps`, `last_step_at`, `journal_available` |
| `GET /v1/agents/{id}/received-requests/{request_id}/activity` | the same | the request's state, its steps after `after` (a step `seq`; `limit` up to 1,000) with their paths, `steps_truncated`, and the `journal` |
| `GET /v1/sent-requests` | the requester while it sees the sending agent, `agent:read` | the requests the caller's invocations sent, the newest first (`agent_id`, `after`, `limit` up to 100): agents and, since v0.1.26, their current names (`sender_name`, `recipient_name`), `invocation_id`, state, times, `brief_status`, `steps`. The caller's own only, whatever its role |
| `GET /v1/sent-requests/{id}` | the requester with `read_content` on the sending agent now, `agent:content:read` | the same, its `brief` and its `reply` while kept (`reply_reason` says why it is gone) |
| `GET /v1/sent-requests/{id}/activity` | the same | the request's state and the recipient's steps **without paths**; never the journal |
| `POST /v1/sent-requests/{id}/share-brief` | the same | shares the brief with the recipient's owner; 409 `invalid_transition` without a brief. Audited `agent.request_brief_shared` |
| `POST /v1/invocations/{id}/share-request-briefs` | the invocation's requester with `read_content` on its agent now | shares the briefs of every request the invocation's mandate sends, before or after. Audited `agent.request_briefs_shared` |
| `POST /v1/agents/{id}/invocations` with `"share_request_briefs": true` | an invoker with `read_content` on the agent now and `agent:content:read` (else 403, and no task starts) | creates the invocation and shares its requests' briefs in one admission, under one idempotency key. Audited `agent.request_briefs_shared` |

- **Sharing** is the requester's explicit decision and cannot be withdrawn.
  Both share routes take an empty body and an idempotency key. Nobody else
  shares: not the recipient's owner, not a role. A request without a shared
  brief shows its owner `brief_status` and nothing of its content.
- **A step** is a tool call's start or end: `seq` (from 1, per request),
  `run` (a run starts again after a restart), `call`, `tool`
  (`read`, `write`, `edit`, `bash`, `grep`, `find`, `ls`, `agent_discover`,
  `agent_ask`, `agent_request_status`, `other`), `phase` (`start`, `end`),
  `status` and `duration_ms` on an end, `path` for a file tool (relative to
  the recipient's workspace), `at` (when the platform received it). Never an
  argument, a command or a content. A request keeps 1,000 steps; past them,
  `steps_truncated` is true.
- **The journal** is what the recipient's run changed in its workspace:
  `run`, `outcome` (`completed`, `failed`), the counts `created`, `modified`,
  `deleted`, at most 200 `changes` (`change`, `path`, `size_bytes`) sorted by
  path, `complete`, `at`. Paths only.
- **Live.** There is no push for these routes: a view reads the activity
  again with the last `seq` as `after`, at most once a second. The steps of
  an invocation's own run are on its event stream (`step` events).
- **Retention.** The brief goes with the request's content
  ([ADR 007](../adr/007-delivery-closure-and-priority.md)); shares with the
  request's record. Steps and the journal go 90 days after the request's
  deadline (the finished-record retention), even when an audit event keeps
  the request's record. They are readable only while the recipient agent is
  live, on both sides: once it is deleted, `steps` is 0 on the sent views
  and the sent activity has no step.
- **Bounds on the host.** A recipient's VM reports a request's activity at
  most once every 500 ms, in bursts of 20; past it the call is refused
  (`rate_limited`) and the adapter calls again later. A run's journal is
  written at most 4 times. An invocation's `tool.<tool>` step frames name a
  tool of the list above, and carry a label only for a file tool, with the
  path rule; another frame is refused (`invalid`).
- **Others.** A role or an assignee that sees the agent without
  `read_content` gets 403 on the received routes; anyone who cannot see it,
  404. Any request the caller's invocations did not send is 404 on the sent
  routes.

**Wake budget (INT-04).** The agents of an organization may wake sleeping
agents through requests at most `max_peer_wakes_per_hour` times per rolling hour
(default 60, 1 to 100 000, set with the other limits by
`POST /v1/queue/limits`, `quota:manage`). `GET /v1/queue` gives
`peer_wakes_last_hour`.
- **What counts.** A wake counts when the worker boots a sleeping agent for a
  request between agents of the organization. Nothing else does:
  - a request to an agent whose VM already runs;
  - a reply or a status, which completes work already admitted and always
    wakes its recipient;
  - an invocation by a person, which the queue limits bound;
  - an explicit wake;
  - a restart to renew credentials.
- **When the budget is used up.** The request waits, without spending a
  delivery attempt, until the rolling hour frees a wake, and expires at its
  deadline otherwise. Meanwhile its A2A task stays `SUBMITTED`. A boot that
  fails gives its wake back.
- **Logs.** The worker logs `wake_budget_exhausted` while one of its
  deliveries waits.

**Agent Cards and request state (INT-03).** Two more reads on the platform
channel serve the A2A endpoint of [capsule-adapter](../adapter.md#other-agents-a2a-endpoint):

- `/v1/directory/agent` (`agent_id`) describes one agent the caller may send
  requests to, with exactly the rules of a request: another agent, live,
  discoverable, of the caller's organization. Missing, hidden and foreign
  agents are the same `not_found`. It needs no Directory: the description and
  skills come from PostgreSQL, empty for an agent never described.
- `/v1/agent-requests/{id}/status` returns the state, recipient and deadline
  of a request the caller sent; any other request is `not_found`. The reply
  arrives as an event; a `REPLIED` request also carries it here (`reply`)
  while it is kept, whether its delivery is pending, delivered or dead, so
  that the sender catches up on a reply whose event never came
  ([ADR 007](../adr/007-delivery-closure-and-priority.md)). It is read with
  the checks of the owners' read. A reply no longer kept comes with `reason`:
  `content_purged` at the end of its retention, `content_revoked` once the
  deletion of its author has purged it. Offboarding the person it is bound to
  does not revoke it: the request is work accepted before, which may complete
  for the organization ([ADR 002](../adr/002-assignment-revocation.md)). The
  agent keeps reading the reply; the former member reads nothing. After a
  restore of the recipient, a request it was working on reads `DELIVERING`
  again until it is delivered again
  ([ADR 008](../adr/008-redelivering-lost-agent-requests.md)).

Both pass the placement check of every VM call and decide nothing.

