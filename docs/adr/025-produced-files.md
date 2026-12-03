# Files produced by agents

Date: December 1, 2026. **Status: accepted** on December 1, 2026, with the
product owner's decisions of the [tooled Pi plan](../plan-pi-outille.md)
(a produced file is at most 1 GiB and downloadable). Lot 2a builds the guest
side, the platform channel and the storage; lot 2b builds the public API,
the download links and the SDK on the interfaces below. Six defaults are
pending the product owner (see [Questions](#questions-for-the-product-owner)).
**Amended** on December 2, 2026: how an update delivers the guest to an
existing installation ([Delivering the guest](#delivering-the-guest-to-an-installation-amended-on-december-2-2026)).
References: EVT-04 of the [roadmap](../../ROADMAP.md),
[ADR 016](016-content-links-capabilities.md) (download links, transit
content), [ADR 018](018-key-lifecycle-and-archive-deletion.md) (transit
keys), [ADR 021](021-organization-quotas.md) (quotas),
[ADR 022](022-native-streaming.md) (attempts, the cost of a platform call),
D-02 ([ADR 002](002-assignment-revocation.md), private results),
[adapter.md](../adapter.md), [agents-assignments.md](../api/agents-assignments.md).

## Context

Files go one way only: a person uploads a file for an invocation, and the
agent reads it (lines of `8d9aff4`).

| Subject | State | Where |
|---|---|---|
| Attachments | person → agent; 8 MiB, 8 per invocation; stored in PostgreSQL as 256 KiB segments sealed with a transit key; read by the guest with `POST /v1/attachments/read` | `internal/capsuleprotocol/wire/attachment.go`, `internal/controlplane/attachments.go` |
| Agent → person | text and JSON parts only, at most 32 KiB; "files as results" listed as not covered | `wire/completion.go`, [adapter.md](../adapter.md) |
| Download links | sealed, short, checked at each use; the content is loaded whole in memory (`Download.Body []byte`) | `internal/controlplane/download_links.go` |
| Guest bridge | capsule-init relays only typed routes: it decodes each request strictly, checks it, and calls a typed method of the host | `internal/capsuleprotocol/platform.go`, `platform_local_linux.go` |
| Platform call cost | one vsock connection and one TLS handshake per call, and the host's admission per call | `internal/capsuleprotocol/control.go` (`newClient`), ADR 022 |

The owner decided that an agent returns files of up to 1 GiB each, which the
person who asked downloads. A tooled Pi agent has 10 GiB of disk and 2 GiB of
RAM; a task lasts at most one hour.

## Decision

### 1. The agent's side: the outputs directory

`capsule-adapter` gives each run of an invocation a new, empty directory and
names it in `AGENTCAPSULE_OUTPUTS_DIR`:
`$HOME/.agentcapsule/outputs/<operation>/`, on the agent's encrypted volume
(the operation's identifier, made a safe file name, as for attachments under
`~/.agentcapsule/files/`). A run that starts again after a restart gets the
directory empty again.

**When files are collected.** Only after a run that succeeded: exit status 0
within the timeout. A failed or timed-out run returns no file; its directory
is removed. A request from another agent (A2A) gets no directory and returns
no file (§8). An agent that runs as an A2A server (`server` in
`adapter.json`) gets no directory either: one long-running server has no
per-run environment. Not supported yet; documented.

**What counts.** The entries at the top of the directory, in byte order of
their names:

| Entry | Result |
|---|---|
| Regular file, 1 byte to 1 GiB, valid name | returned |
| Name starting with `.` (hidden files, `.~lock.*#` of LibreOffice) | ignored, not reported |
| Symbolic link, FIFO, socket, device | skipped, reported |
| Directory | skipped, reported: archive a folder (zip, tar) to return it |
| Empty file, or larger than 1 GiB | skipped, reported |
| Name not valid UTF-8, longer than 200 bytes, with `\`, a control, format (bidi, zero-width) or line-separator character, ending with a dot or a space, or a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, with any extension) | skipped, reported |
| Beyond 20 files, or beyond 2 GiB in all | skipped, reported |

Names follow the rule for a new file's name (`wire.ValidFileName`), which
the host also applies to every declaration: the agent chooses the name, and
a name such as `invoice` U+202E `fdp.exe`, shown as `invoiceexe.pdf`, must
not reach the person. Collisions cannot happen: names come from one
directory. A file is opened without following links (`O_NOFOLLOW`) and
without blocking (`O_NONBLOCK`: a FIFO put in its place does not wait for a
writer), and checked again as a regular file of the recorded size before
each read.

**Reported** means the answer gets one more text part, after the agent's own
answer: `Files not returned:` and the names (at most 10, the rest counted)
with a short reason. A control, bidi or zero-width character in a name is
shown as `?`. The adapter records only those 10 names and a count. The
answer is cut to keep the whole within the 32 KiB of a result. The person
therefore knows which file is missing and why.

**Recorded before it is sent.** When the run ends, the adapter reads each
file once, computes its SHA-256, calls `fsync` on it and on the directory,
and records the list (position, name, size, digest) in its SQLite store in
the transaction that records the run's output. A restart resumes from this
list: a finished run never runs again (unchanged rule), and its files are
sent from the same bytes. The directory and the list are removed when the
outcome is posted, or when the work stops.

### 2. Limits

| Limit | Value | Where checked |
|---|---|---|
| One file | 1 byte to 1 GiB (`wire.MaxProducedFileBytes`) | adapter, capsule-init, worker, database |
| Files per invocation | 20 (`wire.MaxProducedFiles`) | adapter, capsule-init, worker, database |
| Bytes per invocation | 2 GiB (`wire.MaxProducedBytes`) | adapter, worker |
| Organization's stored produced files | `max_produced_file_bytes`, default 10 GiB, 1 MiB to 1 TiB, the organization's own, like `max_attachment_bytes` | worker, when a file is declared |
| Segment | 512 KiB (`wire.ProducedSegmentBytes`) | everywhere |
| Retention | 7 days after the invocation completed, never longer than its result | purge pass |

The organization's limit is a new column of `queue_limits`. Lot 2b exposes it
in the queue limits of the API (`GET /v1/queue`, `PUT /v1/queue/limits`,
`x-since: 0.1.22`), set with `quota:manage` like `max_attachment_bytes`. It is
not an operator quota of ADR 021: like attachments, produced files protect an
organization from its own storage (question 3).

### 3. Transport: guest → host

Two typed routes join the platform channel. Neither needs a capability
(ADR 016: answering delivered work needs none).

```
POST /v1/invocations/files           {"produced_file": {"operation_id", "position", "name", "size", "sha256"}}
                                     → {"produced": {"file_id", "segments", "received", "state"}}
POST /v1/invocations/files/segment   {"produced_segment": {"file_id", "index", "data"}}
                                     → {"produced": {"file_id", "segments", "received", "state"}}
```

1. **Declare.** The adapter declares each file: its position in the list
   (0 to 19), name, size and digest. The host creates the file
   (`file_<32 hex>`), or finds the one already declared at that position for
   this attempt of the invocation (§3.4) with the same name, size and
   digest. Another file at the same position is `conflict`. The answer says
   how many segments the host already holds (`received`).
2. **Segments.** The adapter sends segments `received` to the last, one call
   at a time, 512 KiB each (the last one shorter), read from the file at its
   offset. A segment message is at most about 700 KB of JSON, under the
   channel's 1 MiB. The host commits each segment before it answers; the next
   call starts after that answer. That is the back-pressure: one segment in
   flight per invocation, and the 16 call slots of the guest's bridge.
3. **Order and idempotency.** A segment whose index is below `received` is
   acknowledged without writing it again; the one at `received` is stored;
   one above is `invalid`. A lost answer is therefore harmless: the adapter
   sends the same segment again, or declares the file again to learn
   `received`. After a restart of the VM, the adapter declares each file not
   yet finished again and resumes where the host stopped.
4. **Attempts.** A file belongs to one attempt of its invocation
   (`owner_instructions.attempt`, ADR 022): the rerun of an invocation that a
   restore lost, or the replay of a dead letter, is a new attempt whose files
   are new. Declaring and sending are allowed only to the invocation's
   agent, from its current boot, while the invocation is `working` on that
   attempt, before its due time and before its outcome; otherwise `expired`,
   `transition` or `not_found`, as for a completion.
5. **Integrity.** The host keeps the running SHA-256 state of the bytes it
   stored (the hash's own binary state, in the file's row). At the last
   segment it compares the digest with the declared one: equal, the file is
   `stored`; different (the file changed during the upload), the file is
   refused (`conflict`) and purged. The adapter reports it as changed.
6. **The outcome names its files.** `InvocationCompletion` gets `files`: the
   identifiers of the stored files, at most 20, without repetition, only with
   `completed`. In the completion's transaction the host makes each one
   `ready` (readable, retention started), and purges every other file of the
   invocation: not listed, not finished, or of an earlier attempt. A listed
   file that is not `stored` refuses the completion (`invalid`). A `failed`
   outcome purges every file of the invocation. The completion's replay
   (same key, same body) is unchanged; an outcome without `files` hashes as
   before.
7. **What the adapter does with refusals.** `quota_exceeded` (the
   organization's storage), `invalid` (a limit) and `conflict` skip that file
   and report it. `not_found` on a declaration means either a platform
   without these routes (an older guest image or worker) or an invocation
   that ended: the adapter skips every file, reports them, and posts the
   outcome without files, which then tells the two cases apart (it succeeds,
   or answers `not_found` and the work stops). `expired` and `transition` end
   the work, as for a completion. Anything else is retried later with the
   same calls.

The adapter never names a file in a log; the host never logs a name, a
digest or a byte (the trace names the route only).

### 4. Why a new guest image

capsule-init's bridge is typed: it accepts a route only with the fields that
route takes, checks them, and forwards a typed call (`LocalPlatformServer`,
`remotePlatform`). An unknown route answers `not_found`, and a completion
with an unknown field is refused by its strict decoder. The two routes and
the completion's `files` therefore need a new capsule-init: a change of
`internal/capsuleprotocol` and its `wire` package. A generic relay would
remove the guest's own check of what crosses it, which ADR 016 relies on; we
keep the bridge typed.

| Pair | Behaviour |
|---|---|
| New adapter, older capsule-init or worker | the declaration answers `not_found`; files are reported as not returned, the answer is posted without them |
| Older adapter, new capsule-init and worker | unchanged: no directory, no file |
| New adapter, capsule-init and worker | files returned |

The guest image ships with the platform (`v0.1.22`); a harness package (the
Pi image) carries its own adapter.

### 5. Storage

Like attachments, in PostgreSQL, the only store the API and every worker
share. External object storage stays P1.

- `produced_files`: one row per file: organization, agent, operation,
  attempt, position, requester, name, media type, size, digest, transit key
  ID, segment count, `received`, the running hash state while it uploads,
  state (`uploading`, `stored`, `ready`, `purged`), `erased` (its segments
  are gone), dates (created, stored, ready, expires, purged). Unique per
  operation, attempt and position.
- `produced_file_segments`: `(file_id, idx, ciphertext)`. Each segment is
  sealed with AES-256-GCM under the transit key active at the declaration,
  with associated data binding the domain
  (`agentcapsule.produced-file-segment`, version 1), the file, organization,
  agent, operation, attempt, requester, key ID, index, segment count, size
  and digest: a segment copied to another file, position or person, reordered
  or truncated, fails to open. The column is `STORAGE EXTERNAL`: ciphertext
  does not compress, so PostgreSQL does not try.
- **Media type.** The host derives it from the name's extension, with a fixed
  table (`controlplane.ProducedMediaType`); an unknown extension is
  `application/octet-stream`. The agent does not choose it.
- **Keys (ADR 018).** A transit key's coverage (`checkCoverage`, activation
  and startup) and `transit-key-usage` count the produced files not purged.
  A rotation keeps an old key until they are purged: at most 7 days after
  their invocation completed, or sooner.
- **Quota.** A declaration reserves its size under the organization's
  advisory lock: the sizes of its files not purged, plus this one, must fit
  in `max_produced_file_bytes`, otherwise `quota_exceeded`. A purged file
  counts until the purge pass erased its segments: the quota bounds what
  the organization holds on the host's disk, however fast its files are
  purged (review R1 #5).
- **Retention and purge.** The worker's purge pass, after the transit
  purge, marks `purged`: a `ready` file past its expiry or whose invocation's
  result was purged, or of an earlier attempt whose rerun ended without a
  result; an `uploading` or `stored` file whose invocation no
  longer works on its attempt (completed, failed, expired, canceled,
  queued again); every file of an agent being deleted. It then erases the
  segments of purged files, a bounded number per pass. Deleting an agent
  marks its files purged in the deletion's transaction (unreadable at once);
  their segments follow in the next passes. The retention of finished records
  deletes a file's row with its invocation, once its segments are erased.
  Metadata stays until then, as for attachments.

### 6. Rights (D-02)

A produced file is part of its invocation's private result. It belongs to the
invocation's requester and is read under exactly the result's rule:

- a tenant principal holding `agent:content:read`, who is the invocation's
  requester (`requested_by_principal_id`);
- holding `read_content` on the agent now (assignment, team or role);
- the invocation `completed` (or lost by a restore with its result still
  held, as for the result);
- the file `ready` and not expired.

Anything else is 404, the file is never listed: other members, the agent's
administrators and auditors see neither the file nor its name. A download
link (lot 2b) is minted under this rule and checked again at each use
(ADR 016).

### 7. Reading: a stream with ranges (for lot 2b)

```go
// internal/controlplane/produced_files.go
type ProducedFile struct { ID, OperationID, Name, MediaType, SHA256 string; Size int64; CreatedAt, ExpiresAt time.Time }
func (c *AgentCatalog) InvocationFiles(ctx context.Context, p Principal, operation string) ([]ProducedFile, error)
func (c *AgentCatalog) OpenProducedFile(ctx context.Context, p Principal, id string) (*ProducedFileReader, error)
// *ProducedFileReader: io.ReadSeekCloser and File() ProducedFile.
```

`OpenProducedFile` checks the rule of §6 and returns a reader that holds one
decrypted segment at a time: each segment is read and opened in its own short
transaction, never one transaction for the whole download. The rule is checked
again every 16 segments (8 MiB) and after each seek: a revoked token, member
or assignment stops a download in progress within 8 MiB. A file purged
meanwhile fails the next read. `http.ServeContent` serves `Range` and
`If-Range` on it. The file is checked against its digest as a whole only when
read from start to end; each segment is authenticated on its own.

**Serving (lot 2b).** `GET /v1/invocations/{id}/files` lists them (rule §6).
`POST /v1/invocations/{id}/files/{file_id}/link` mints a link to
`/v1/downloads/{token}`, which answers with `Content-Disposition: attachment`
and the file's name (`filename*` in UTF-8, an ASCII fallback),
`X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src
'none'; sandbox`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
`X-Content-SHA256`, `Accept-Ranges: bytes`, and an `ETag` from the digest.
The media type served is the recorded one, except active content (HTML, XHTML,
SVG, XML, JavaScript), served as `application/octet-stream`: never inline,
never rendered by the platform's origin. `Download.Body []byte` does not
carry a produced file; lot 2b serves it from the reader.

### 8. Requests between agents

Out of scope for `v0.1.22`: a request from another agent gets no outputs
directory, and a reply carries no file. The design leaves room for the
owner's lot 8, where the person who asked keeps the files of a peer's work:
the declaration would name a request instead of an operation; the owner of
such a file is the requester of the invocation that sent the request (its
mandate leads to it); the table would get a `request_id` beside
`operation_id`, exactly one of the two set. The wire format and the reader do
not change.

## Consequences

- A new guest image (`internal/capsuleprotocol` and `wire`, capsule-init), a
  new adapter in the harness packages, migration `0088_produced_files.sql`,
  and new worker and control plane code. No new Go module.
- Host disk: a 1 GiB file is written once in PostgreSQL's table and once in
  its write-ahead log; the WAL archive and the database backups keep it for
  their own retention. An organization's quota bounds what it holds at once,
  not the backups.
- Time: 2,048 calls for 1 GiB, each a new TLS connection over vsock and a
  transaction. The upload counts in the invocation's time; a slow host with
  a short `work_timeout` can end the invocation first, and the files are
  then purged. A streamed upload (one call, ADR 022 style) could replace the
  per-segment calls later without changing the storage.
- Memory: about 2 MiB per segment in flight in the worker and in
  capsule-init (the JSON body, the decoded bytes, the sealed copy); one
  segment and the HTTP buffers per download in the API.
- The answer may end with a `Files not returned:` part; an agent never gets
  a file of another invocation.

## Tests

Lot 2a: `internal/capsuleprotocol` (strict declarations, segments and
completions; the round trip through the host's handler and capsule-init's
bridge; mixed fields refused); `internal/agentadapter` (collection rules,
upload in segments, a lost answer replayed, a restart resumed, refusals
reported, the directory removed); `internal/controlplane` on PostgreSQL
(declaration, order, idempotency, digest, quota, completion binding, rights,
ranges, purge, deletion, key coverage, service roles); an in-process test from
a command that writes a file to the stored, decryptable bytes; the KVM test
`TestProductWorkerTenantAgentReturnsFiles` (`verify-product-guest.py
--files-harness`).

## Serving, as lot 2b built it

What §7 left to lot 2b, and the choices it made (December 1, 2026):

- **Routes.** `GET /v1/invocations/{id}/files` answers `{"items": [...]}`,
  at most 20, without pages. `POST /v1/invocations/{id}/files/{file_id}/link`
  seals the purpose `produced_file` and the file; the invocation in the
  path must be the file's. `GET` and `HEAD /v1/downloads/{token}` serve it.
  The organization's limit is read with `GET /v1/queue` and set with
  `POST /v1/queue/limits` (the queue limits' route is a `POST`, not a
  `PUT`). The invocation's view gets no count of files: administrators and
  auditors read it, and must not learn that files exist.
- **Streaming.** `http.ServeContent` on the reader, one segment in memory.
  One range per request: a request for several ranges gets the whole file,
  since each range would cost a seek, a check of the rights and a segment
  for a few bytes. An `ETag` from the digest makes `If-Range` safe; there is
  no `Last-Modified`.
- **The credential's expiry.** A link opens only while the credential that
  minted it is valid, as before. Once a download has started, the reader's
  checks every 8 MiB still refuse a revoked token, member, assignment,
  application or organization, but no longer the token's own expiry, up to
  the end of the download: a person's access token often lasts 5 minutes,
  and a 1 GiB file over a slow link takes longer. A service token's expiry
  is the database's and still ends it.
- **Time and capacity.** The API's write timeout (15 s) and request
  deadline (10 s) are sized for short answers. A produced file's download
  moves its write deadline as the body leaves: it ends when its client
  takes less than 64 KiB in a minute, and at 5 hours in all (1 GiB at
  about 70 KB/s). The process serves 64 such downloads at once, 16 per
  organization, 4 per principal (`-max-downloads`,
  `-max-organization-downloads`, `-max-principal-downloads`): about 1 MiB
  of memory and, per segment, one short transaction each. One
  organization takes at most a quarter of the slots, and a slow reader
  gives its slot back within a minute (review R1 #1). The API's shutdown ends
  them at once rather than wait for them. The other links keep their
  in-memory path and their 10-second bound.
- **Clients.** The TypeScript SDK's person client has `listInvocationFiles`
  and `createFileLink`; an application opens the link as a navigation. The
  CLI has `invocation files` and `invocation download`, which resumes with
  `Range` and checks the digest.

## Delivering the guest to an installation (amended on December 2, 2026)

§4 ships the new guest with the platform, but an update never gave an
installation a new guest. The installer wrote the worker's kernel, initrd,
Firecracker and jailer once, from the first release it installed
(`internal/hostops/setup.py`, `configure`), and the update procedure said
the worker keeps them. An installation first made with v0.1.18 still booted
the v0.1.18 guest under v0.1.21, and a Pi agent of v0.1.22 on it would
report its files as not returned.

**Why the files stayed.** The reason still holds for the default pair.

- An agent boots the kernel and initrd pair it is pinned to. The host
  registry records a template agent's system image by digest, and the agent
  boots `<root>/bin/kernel-<digest>` and `initrd-<digest>`
  (`internal/runtime/firecracker_jail_linux.go:35`,
  `internal/workerhelper/registry.go:173`). An agent without a system image
  (`POST /v1/agents`, such as the installation's probe) boots the default
  pair, `<root>/bin/kernel` and `initrd`. Its built-in harness release is
  that initrd's digest (`approve-local-harness` at installation), and the
  worker refuses to boot it on another (`internal/worker/harness_image_linux.go:36`).
- The worker copies the default pair under fixed names and refuses another
  digest at start (`internal/runtime/firecracker_linux.go:329`). The helper
  does the same for Firecracker and the jailer
  (`cmd/agentcapsule-worker-helper/main.go:148`).
- So a new default pair in `worker.json` stops the worker, and even with its
  copies replaced, every agent without a system image, the probe included,
  fails to boot: the update's last phase, an invocation, fails.
- A binary rollback already requires the same kernel, initrd, Firecracker
  and jailer in both releases (`check_binary_rollback`).
- Release directories (`/opt/agentcapsule-releases/<tag>`) are never
  deleted, and a pair once copied boots without its source.
- An older guest and a newer worker work together, as after every update so
  far: the worker negotiates the control contract at each boot
  (`RequireControlContract`), and a guest without the routes of §3 answers
  `not_found` (§4).

**Decision.**

1. An update gets a `guest` phase after `configure`, with the worker and its
   helper stopped. `worker.json` takes the release's Firecracker and jailer
   (path and SHA-256 from the extracted release's `bundle.json`). When the
   release's kernel and initrd have the default pair's digests, the default
   pair names the release's files; otherwise the release's pair is added to
   `system_images`, or an entry with its digests takes the release's paths.
   The default pair and every pair offered before stay. A pinned copy of
   another Firecracker or jailer is deleted; the helper copies the
   configured file at its start.
2. The worker copies and reports every pair at its start; the API lists an
   approved system image only on a host that reports its pair.
   `host pi enable` names the release's pair in `pi-linux@<release>` and
   offers it too, for an installation updated by an older helper.
3. No agent changes its guest at the update. A VM running at the switch
   keeps its guest and the VMM copy in its jail; the new worker adopts it
   (ADR 024 §8). A sleeping agent boots its own pair at its next start.
   This mixed state is the designed one: each agent stays on the pair its
   harness release and features were checked against. Agents move to the
   new guest with a rollout to a template on a system image of the new pair,
   which drains, stops and validates each agent with a boot, and keeps its
   volume. `agent release` and `agent resize` keep the agent's pair. Agents
   without a system image keep the default pair.
4. A rollback runs the same phase after the switch, for the release it
   returns to. Since a binary rollback needs the same guest and VMM, the
   phase only renames the files.
5. The operation records `guest.before`, `guest.after` and `guest.repinned`
   in its status, which `host operation show` prints. The first record is
   kept in the operation's directory (`guest-before.json`) for a resume.
6. No option keeps the old files. The update moves no agent, and the VMM
   serves every VM and comes from the signed release (Firecracker 1.17.0,
   checked by the preflight).

**Consequences.** Each guest change adds one pair, copied once more under
the runtime root. An agent without a system image never gets a new guest.
`worker.json` may name files of older releases, which therefore stay. An
update planned with an older CLI runs an older helper, without this phase.
`pi-linux@<release>` approved with the wrong pair cannot be changed: check
the receipt of `host pi enable` before `pi import`.

**Tests.** `scripts/test_host_guest.py` (the phase, its record, a resume,
pairs kept, the order of the phases, the qualification's checks);
`scripts/test_binary_rollback.py` (a real rollback renames the files);
`scripts/test_pi_host.py`; `scripts/test_host_capacity.py` (`host capacity
set` keeps the guest). KVM: `TestProductWorkerMovesAnAgentToTheReleaseGuest`
(a worker started again with a second pair; an agent kept on its pair across
the restart and a new boot, then moved by a rollout, its volume kept, its VM
on the new initrd) and `scripts/verify-cli-host.py` (an installed update's
record; `--rollback`).

## Questions for the product owner

1. **Retention.** (a) 7 days after the invocation completed, whether
   downloaded or not (built). (b) Like the result: kept until read, then 7
   days. Recommendation: (a): the files are large, and the quota alone would
   then decide.
2. **Failed runs.** (a) A run that fails returns no file (built). (b) Its
   files are kept with the failed invocation. Recommendation: (a): a failed
   invocation has no result to attach them to.
3. **Who bounds the storage.** (a) The organization, with
   `max_produced_file_bytes`, 10 GiB by default (built). (b) The platform
   operator, as an ADR 021 quota. Recommendation: (a) now; (b) when several
   organizations share one installation's database.
4. **Per invocation.** 20 files and 2 GiB in all (built). Recommendation:
   keep them; a larger deliverable is one archive.
5. **Folders.** (a) Only the top of the directory, a folder reported (built).
   (b) Folders kept as names with `/`. Recommendation: (a): names stay plain
   file names, safe to save on any system.
6. **A download and the token's expiry** (lot 2b). (a) A download in
   progress outlives the token's own expiry, up to 5 hours; a revocation
   still ends it within 8 MiB (built). (b) It ends when the token expires,
   like any later request: a 1 GiB file then needs a fast link or several
   resumed ranges. Recommendation: (a).
