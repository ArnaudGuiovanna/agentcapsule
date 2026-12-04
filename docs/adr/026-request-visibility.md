# Visibility of requests between agents

Date: December 1, 2026. **Status: accepted**, following the product owner's
decisions of the same day for v0.1.22 (the plan's lot 8a); built on the same
branch. It amends D-02 ([ADR 002](002-assignment-revocation.md)) for requests
between the agents of an organization.
**Amended by [ADR 028](028-directory-names-managed-agents.md)** on December
4, 2026: the views of §4 name their agents (`sender_name` on held and
received requests, `sender_name` and `recipient_name` on sent requests);
what each side sees is otherwise unchanged. "B's owner" here keeps its
meaning; ADR 028's owner, who may rename an agent and set its consent, is
narrower.
References: [agents-assignments.md](../api/agents-assignments.md) (held
requests), [adapter.md](../adapter.md) (other agents),
[ADR 007](007-delivery-closure-and-priority.md) (retention of a request's
content), [ADR 022](022-native-streaming.md) (output stream steps),
[rbac.md](../api/rbac.md).

## Context

Agent A, assigned to Arnaud, sends a request to agent B, assigned to Melvin,
while it answers one of Arnaud's invocations (its mandate). B's inbound policy
is `manual`, so the request waits for a person of the organization.

| What | Before this record |
|---|---|
| Held request | `GET /v1/agents/{id}/held-requests` gives the sending agent, `requested_by` and the times. The content belongs to `requested_by` (D-02) and is not shown. |
| B at work | Nothing is visible: a request has no output stream ([ADR 022](022-native-streaming.md) streams invocations only). |
| After | The reply goes to A, bound to Arnaud. Nobody on B's side sees what B did in its own workspace. |
| Arnaud | No route lists the requests his invocations sent. An administrator with `agent:manage` sees their IDs and states on the invocation (`peer_requests`). |
| Pi | `stream.mjs` keeps tool calls in the guest; Pi 1.5.0's JSON mode emits `tool_execution_start` (`toolCallId`, `toolName`, `args`), `tool_execution_update` and `tool_execution_end` (`isError`, `durationMs`), checked with a real run against a local model. |

The product owner decided:

- **Before**: B's owner sees a summary that the requester explicitly shares,
  never the request's text.
- **During**: B's owner sees the live activity of B on the request: tool
  steps and files touched, not the request's content.
- **After**: B's owner sees a journal of B's workspace changes (created,
  modified, deleted files) and the outcome. The requester keeps the reply.
- **Requester**: the person who started the task sees the requests their
  agents sent on their behalf, their state, their progress and the reply.

"B's owner" is not a role: it is whoever holds `read_content` on B through a
current assignment (directly or through a team), the right that reads what B
produces for its own invocations. Roles administer; they read no content.

## Decision

### 1. The brief: a summary the requester shares explicitly

**What it is.** The requesting agent may attach a brief to a request: plain
text, 1 to 500 characters (Unicode code points), at most 2,000 bytes, valid
UTF-8, no control, format (bidi, zero-width) or line-separator character
except the line feed. It summarizes the request for a person; the agent
writes it. Pi's `agent_ask` takes it as `brief`; an
A2A client sets it in the message's metadata,
`{"agentcapsule":{"brief":"..."}}`; capsule-adapter passes it on the platform
channel's submission (`brief`).

**Where it is stored.** Inside the request's encrypted content: same transit
key, same parties (both agents, bound to `requested_by`), same retention and
purge as the request ([ADR 007](007-delivery-closure-and-priority.md) §7).
The recipient agent does not receive it: it receives the request itself. A
table `request_briefs` records only that a request carries a brief, and when
and by whom it was shared.

**Who shares it.** Only the requester: the principal whose invocation granted
the request's mandate, with `read_content` on the sending agent now and a
token holding `agent:content:read` (the rule that reads their result). Two
ways, both explicit:

- per request: `POST /v1/sent-requests/{id}/share-brief`;
- per invocation: `POST /v1/invocations/{id}/share-request-briefs`, for every
  request sent under that invocation's mandate, already sent or later; or
  `"share_request_briefs": true` on the invocation's creation, so that a
  person decides it when they start the task. The creation and the share are
  then one admission under one idempotency key: a retry never starts a second
  task, and no task runs unshared (review R3 #8). The SDK's
  `invokeSharingRequestBriefs` sends it.

Default: not shared. Sharing cannot be withdrawn: a shared brief may already
have been read. Each share is audited (`agent.request_brief_shared` with the
request, `agent.request_briefs_shared` with the invocation as the audit
event's `reference`).

**Who sees it.** `brief_status` tells whether a request carries a brief and
whether it is shared: `none`, `private` or `shared`. The text is shown:

- to the requester, on their sent request;
- to B's owner (current `read_content` on the recipient, `agent:content:read`),
  in the held requests and the received requests, once shared.

Whoever decides a held request without `read_content` (an administrator, an
agent operator, an assignee with `invoke` only) sees `brief_status` and never
the text. A brief no longer kept (the request's content purged or revoked) is
`brief_status: shared` without text.

**Alternatives.** (a) The recipient's owner reads the whole request once the
requester agrees: rejected, the owner asked for a summary. (b) A brief the
person writes at invocation time: the person does not know which agent will
be asked what. (c) Sharing by default with an opt-out: contradicts "explicit".
(d) A brief written by the platform (a model call): costs a model call per
request and still needs the requester's consent. The agent's own brief plus
the requester's consent is the smallest change that keeps D-02's rule that
content belongs to its requester.

### 2. Steps: what an agent does, without what it handles

**The step model.** One tool call of the agent is two steps, `start` and
`end`:

| Field | Value |
|---|---|
| `call` | the call's number in the run, from 1; a `start` and its `end` share it |
| `tool` | from a fixed list: `read`, `write`, `edit`, `bash`, `grep`, `find`, `ls`, `agent_discover`, `agent_ask`, `agent_request_status`; any other tool is `other` |
| `phase` | `start` or `end` |
| `status` | on `end` only: `ok` or `error` |
| `duration_ms` | on `end` only: 0 to 86,400,000 |
| `path` | for `read`, `write` and `edit` only, when the file is inside the workspace: its path relative to the workspace, at most 256 bytes, no `.` or `..` component, no control, format (bidi, zero-width) or line-separator character |

A step never carries a tool's arguments, a command line, a search pattern, a
file's content, a result or an error message. The platform refuses a step
outside these rules; capsule-adapter drops it before. The steps are what the
harness reports: the platform bounds them and checks their form, but cannot
prove them.

**From Pi.** `stream.mjs` turns Pi's `tool_execution_start` and
`tool_execution_end` into steps and writes them, one JSON object per line, to
the file descriptor that `AGENTCAPSULE_STEPS_FD` names (3), when it is set.
Any command run by capsule-adapter gets that descriptor. A process the agent
starts may inherit it and write a step there too: like any step, it passes
the same checks, and it describes the recipient's own work.

**Invocations.** The steps of an invocation's run go on its output stream, as
the `step` frames of [ADR 022](022-native-streaming.md):
`step` = `tool.<tool>`, `state` = `started`, `done` (`ok`) or `failed`
(`error`), `label` = the path or none. The requester reads them as SSE `step`
events (`GET /v1/invocations/{id}/events`, `stream.output`), so a chat can show
"Pi is running a command". No new route, no new storage: they share the
stream's 10-minute retention. Capsule-adapter sends at most 512 step frames
per run, and keeps room for the end of every start it sent: past the budget,
starts stop first.

**Requests.** The steps of a request's run go on a new platform channel call,
`POST /v1/agent-requests/{id}/activity` (`steps`, 1 to 50 per call), from the
recipient's VM only, for a request delivered to it and not closing. The
adapter batches them, at most one call a second. The platform stores at most
1,000 steps per request in `request_activity_steps`, numbers them (`seq`, from
1, in arrival order), and refuses the rest, which the activity then says
(`steps_truncated`). A step keeps the
adapter's `run` and the step's number in the run: a retried call stores
nothing twice, and a run started again after a VM restart is told apart.

### 3. The journal: what changed in the recipient's workspace

Capsule-adapter takes a snapshot of the workspace before it runs a request
(names, sizes, modification times of regular files; symbolic links are not
followed) and keeps it in the harness store until the work ends, so that a
run started again after a restart is still compared with the state before the
first run. After the run it compares a second snapshot with it and posts the
journal on the same call, before the reply:

- `outcome`: `completed` or `failed` (the command's own outcome);
- `created`, `modified`, `deleted`: the counts;
- `changes`: at most 200 entries `{change, path, size_bytes}`, sorted by path;
- `complete`: false when a snapshot stopped at its bound (10,000 entries,
  depth 32), a path could not be listed, or the list was cut; the counts then
  cover what was compared. A snapshot reads directories in chunks and never
  more than 10,000 entries in all: it stops at a directory wider than what
  is left, and compares only what came before it.

Paths only, never content. The workspace is the adapter's `workspace`
setting, relative to the agent's home (Pi: `workspace`); without it, the
home, less the adapter's own `.agentcapsule` directory. One journal per
request; a later run's journal replaces it.

### 4. Who reads what (the D-02 amendment for requests)

| Reader | Route | Sees |
|---|---|---|
| Deciders of B's held requests | `GET /v1/agents/{id}/held-requests` | as before, plus `brief_status`; the brief's text only with `read_content` on B |
| B's owner (`read_content` on B, `agent:content:read`) | `GET /v1/agents/{id}/received-requests` | every request B received: sender, `requested_by`, state, times, `brief_status`, shared brief, step count, whether a journal exists |
| B's owner | `GET /v1/agents/{id}/received-requests/{request_id}/activity` | the request's state, its steps with paths (`after`, `limit`), `steps_truncated`, the journal |
| The requester, while they see the sending agent (`agent:read`) | `GET /v1/sent-requests` | the requests their invocations' mandates sent: agents, invocation, state, times, `brief_status`, step count |
| The requester with `read_content` on the sending agent (`agent:content:read`) | `GET /v1/sent-requests/{id}` | the same, the brief's text and the reply (or `reply_reason`) |
| The same | `GET /v1/sent-requests/{id}/activity` | the request's state and its steps **without paths**; never the journal |
| The same | `POST /v1/sent-requests/{id}/share-brief`, `POST /v1/invocations/{id}/share-request-briefs` | shares |

Everyone else gets what [rbac.md](../api/rbac.md) states for the agent: 404
when they cannot see it, 403 when they see it without the right. No role
opens a brief, a step's path, a journal or a reply.

**The amendment.** D-02 stays: a request's content (its text, its reply, its
brief) belongs to `requested_by`, and only they read it. Two things are
added:

1. **A requester may disclose their brief** to the recipient's owner. Nothing
   else of the content crosses: not the text, not the reply.
2. **What the recipient agent does in its own workspace belongs to the
   recipient's side.** Its steps and journal describe B's workspace, which B's
   owner reaches anyway by invoking B. They may hint at the request (a file
   named after it): ADR 002 already says that a harness may keep an exchange
   in its volume and return it later, and the API filter does not prove the
   isolation of that memory. The platform shows paths and tool names, never
   arguments or content.

The requester sees B's tool steps without paths: how far B got, not what is in
B's workspace.

### 5. Retention and deletion

| What | Kept |
|---|---|
| Brief | with the request's content: purged with it ([ADR 007](007-delivery-closure-and-priority.md) §7), revoked with it when a party is deleted |
| Share records | with the request's record: deleted with it by the finished-record retention (default 90 days after its deadline; `ON DELETE CASCADE`) |
| Steps, journal | 90 days after the request's deadline (the finished-record retention), even when an audit event keeps the request's record (review R3 #1): the worker deletes them on their own |
| Per-invocation share | with the invocation's record |
| Invocation steps | on the output stream: 10 minutes after the outcome ([ADR 022](022-native-streaming.md), D-S4) |

Steps and journals are metadata, stored in clear like the names of
attachments: a step's path and a journal's paths are what the recipient's
owner reads, not the requester's content. They are readable only while the
recipient agent is live, on both sides: once it is deleted, the requester's
views count no step and the activity route gives none. Neither is ever
logged, traced or counted by name: traces carry the call (`request_activity`)
and its outcome only.

An audit event that names a request (its acceptance or decline, a share of
its brief) keeps the request's record, metadata only, as long as the audit
keeps the event ([worker.md](../worker.md)).

### 6. The guest protocol

New, in `internal/capsuleprotocol` (new files `activity.go`,
`wire/activity.go`; one field and one case in `platform.go`):

- `Submission.brief` (string, optional);
- `POST /v1/agent-requests/{id}/activity` with `activity`: `{"steps":[...]}` or
  `{"journal":{...}}`; no capability needed, like a reply.

The guest's bridge (capsule-init) decodes typed fields strictly, so both need
the guest image of v0.1.22, which ADR 025 already requires. Capsule-adapter
copes with an older guest: a submission refused as `invalid` because of its
brief is sent again without it (the brief is optional; not sharing is the
safe default), and an activity call refused as `invalid`, `not_found` or
`unsupported` stops the activity for that run. Neither ever holds back the
reply. A brief never fails its request either: the adapter makes carriage
returns and line separators line feeds and tabs spaces, removes other
control, format or line-separator characters, and drops a brief that is
still not valid. A failed activity call is tried again after 1 to 30
seconds, doubling, with jitter; sending the steps left stops 10 seconds
after the run.

### 7. Bounds

| Bound | Value |
|---|---|
| Brief | 500 characters, 2,000 bytes |
| Steps per activity call | 50 |
| Activity calls | at most one a second per run (adapter); on the host, one every 500 ms per request in bursts of 20, refused past it (`rate_limited`) before the agent's lock (review R3 #5) |
| Journals | one per run; the same run's written at most 4 times, a later write changing nothing |
| Steps per request | 1,000 stored, the rest refused (`steps_truncated`) |
| Step frames per invocation run | 512 (adapter); on the host, a `tool.<tool>` frame names a tool of the list, and a label only for a file tool, with the path rule (review R3 #12) |
| Reader lines | 1 KiB each, 1,000 per run read |
| Journal | 200 changes listed; snapshots of 10,000 entries, depth 32 |
| Lists | `limit` 1 to 100 (default 100); steps 1 to 1,000 (default 1,000) |

## Consequences

- Migration 0090 (`request_visibility`) adds `request_briefs`,
  `invocation_brief_shares`, `request_activity`, `request_activity_steps`,
  the two audit actions and the audit's `operation_id` reference.
- The application (lot 8b) shows: on the recipient's side, in "Demandes en
  attente", the shared brief or "résumé non partagé"; for a received request,
  the live steps ("lit `rapport.md`", "exécute une commande") and, once done,
  the journal and the outcome. On the requester's side: the sent requests,
  their state, a "Partager le résumé" action, the steps without paths, the
  reply.
- A live view polls the activity routes with `after`; there is no push for
  requests. One call a second per open view is enough.

## Changes after the review (R3)

Before the v0.1.22 release: steps and journals go with the retention even
when an audit event keeps their request (§5); the requester reads steps only
while the recipient is live (§5); the lists read shared briefs without
locking their content; the host bounds activity calls and journal writes
(§7) and checks the tool step frames of invocations (§2, §7); an invocation
shares its requests' briefs at its creation (§1). Migration 0091
(`request_activity_bounds`) adds `request_activity.journal_writes` and
`call_tat`, and lets the worker delete activity rows.

## Not decided here

- Files produced for the requester by the recipient (ADR 025 §8 leaves room).
- A journal for invocations.
- Push (SSE) for request activity.
