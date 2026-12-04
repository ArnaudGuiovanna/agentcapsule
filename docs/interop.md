# Interoperability profile (INT-01)

Agent Capsule supports one pinned interoperability profile, `agentcapsule-int-1`
([profile.json](../runtime/interop/profile.json)), qualified on a single host.
It covers OASF records, a private AGNTCY Directory, A2A and SLIM. The platform
publishes and searches agent records through the Directory (INT-02, see
[Directory publication](api/agents-assignments.md#directory-publication-int-02)).
Inside each VM, [capsule-adapter](adapter.md#other-agents-a2a-endpoint) serves
the organization's agents as A2A agents, built on the A2A Go SDK v2.8.0 (INT-03).
Between the platform's endpoints, deliveries can cross SLIM through the
platform's [SLIM bridge](#the-slim-bridge-int-04) (INT-04, qualified against the
private node and on KVM). Gate G2 is reached: the flagship journey (INT-05)
passed on KVM on 2026-11-13, with the Directory and SLIM each down in turn.

## The profile

| Component | Pinned version | Role in Agent Capsule |
| --- | --- | --- |
| A2A | [Specification v1.0.1](https://github.com/a2aproject/A2A/releases/tag/v1.0.1), wire `1.0`, [Go SDK v2.8.0](https://github.com/a2aproject/a2a-go/releases/tag/v2.8.0) | Agent Cards and tasks between agents. Supported: JSON-RPC binding, `SendMessage`, `GetTask`, text and data parts and artifacts (data parts are JSON content, ADR 016). Not advertised: REST, gRPC, streaming, push notifications, resubscription, signed cards. |
| A2A over SLIM | [slim-a2a-go v0.5.2](https://github.com/agntcy/slim-a2a-go/tree/v0.5.2), binding `a2aslimrpc/v1` | The same A2A tasks carried over SLIM. Compiles only with A2A Go SDK v2.1.0–v2.2.0, so it lives in its own module ([a2aslim](../runtime/interop/a2aslim)), as does the platform's [SLIM bridge](../runtime/slimbridge); the platform keeps v2.8.0. |
| OASF | Schema 1.1.0 ([source v1.1.3](https://github.com/agntcy/oasf/releases/tag/v1.1.0)), [schema server v2.0.0](https://github.com/agntcy/oasf-server/releases/tag/v2.0.0) | Describes each visible agent. Skills `10301` (text completion) and `10302` (summarization), domain `111` (artificial intelligence). Validated by a private schema server, never the public one. |
| Directory | [v1.9.1](https://github.com/agntcy/dir/releases/tag/v1.9.1) API server, Go API v1.8.0 | Private search of agent records, including stopped agents. |
| SLIM | [Node 3.4.6](https://github.com/agntcy/slim/releases/tag/slim-v3.4.6), [Go bindings v3.3.9](https://github.com/agntcy/slim-bindings-go/tree/v3.3.9) with native core 3.4.6 | Transport between the platform's endpoints. |

The services run from images pinned by digest in
[deploy/interop/compose.yml](../deploy/interop/compose.yml). Go modules are
locked by their `go.sum`; the SLIM native archive is verified by SHA256, as its
published build metadata has an empty commit field.

## Decisions

### Directory server qualification on 19 November 2026

The v1.9.1 server works with the pinned v1.8.0 Go clients. The Linux amd64 manifest was `sha256:9cec1a875a16d1642a3c7dd603a9dc05a78af55352895135c88718ac3ce76f5b`. The tests used the release images for Directory, OASF 2.0.0 with the shipped 1.1.0 schema, and HAProxy 3.2.26. Each process used its image filesystem inside an isolated WSL Linux network with loopback connectivity.

The interop probe passed publication, search, deletion, schema validation, and rejection of plaintext and unauthorized mTLS clients. The platform publisher passed revision replacement, organization-scoped search, withdrawal after an invalid skill, republication and final deletion. The v1.9.1 configuration rejects the legacy `DIRECTORY_SERVER_POLICY_ENFORCEMENT_SEARCH` and `DIRECTORY_SERVER_POLICY_ENFORCEMENT_FETCH` variables. The profile uses the operation-based OASF policy in `directory.yaml` and the platform applies tenant visibility to search results. [Directory policy migration](https://github.com/agntcy/dir/blob/a8b704fac8982a319684dee136f6330187469c79/docs/content/dir/dir-content-policy-enforcement.md#migrating-from-policyenforcement)

**The platform stays the authority.** An OASF record, a Directory search
result, an Agent Card or a SLIM name grants no right. A search needs the
`agents.discover` capability, and every result is filtered again in
PostgreSQL: agents of the caller's organization that are visible and live,
never the caller itself. Every
request goes through the existing consent, mandate, quota and cross-organization
checks. Records hold only what the organization chose to publish: a
description and skill and domain IDs, under an opaque name (A2A-011).

**Directory is an index the platform can rebuild.** PostgreSQL remains the
source of truth and publishes each visible agent's record. The API server
therefore uses its embedded SQLite database and a local OCI layout, with no
PostgreSQL or registry of its own; losing it means publishing again, not losing
data. Directory has no notion of organization, so record names carry one
(`agentcapsule/<organization>/<agent>`): a search is confined to the caller's
organization on the server, then filtered again by the platform.

**The mailbox, not SLIM, guarantees delivery.** The qualification measured what
SLIM does and does not do:

- The node keeps nothing. A session to a name nobody subscribed fails after its
  retries; a message sent while the recipient is down is never delivered after
  it comes back.
- Acknowledgments are optional. Without them a publish succeeds even if nobody
  receives it. With them, exhausted retries are still reported as success, and
  later publishes on that session wait forever unless bounded by the caller.
- A client finds a node that restarts at the same address again, subscriptions
  included. It never follows a node that comes back at another address, and a
  call made while the node is away can outlive its deadline. A client that has
  lost its node for good is replaced by a new process.

The platform's durable mailbox therefore stays the only delivery guarantee:
a task is stored before the sender gets an answer, redelivered with the same
request ID until the recipient's side records it, and marked delivered on an
application-level receipt (the A2A task returned by the recipient's endpoint),
never on a SLIM acknowledgment.

**SLIM lives in a separate bridge process.** The bindings need CGO, a 336 MiB
static library, glibc 2.39 or later, and add about 77 MiB to a binary; their
client must be replaced when it loses its node; and the A2A transport pins an
older A2A SDK. The control plane, the worker and `capsule-init` stay pure Go
without CGO. Harnesses in the guest never see SLIM: they keep talking to the
platform over `capsule.v1`.

**Authentication.**

- **Directory.** The API server authenticates only through a SPIFFE Workload
  API (SPIRE), which would add two services to run and register. Instead:
  - the server runs alone on an internal network, unauthenticated;
  - in front of it, an HAProxy edge requires a client certificate from the
    Directory authority with the control plane's common name;
  - the edge listens on loopback only.
- **SLIM.** The node requires a client certificate from a separate SLIM
  authority, so a Directory credential cannot open SLIM and the reverse.
  - Inside SLIM, application identity is a shared secret, and any holder can
    claim any name.
  - Only the platform's bridge holds that secret; no agent connects to SLIM
    directly.

**Network.**

- **Directory and schema server.** They have no route out, so they cannot
  reach the internet. Directory v1.9.1 starts a libp2p host, so:
  - its routing is isolated: no bootstrap peer, loopback listener, no
    GossipSub, no automatic sync, no relay;
  - it must never run with host networking, because it announces itself over
    mDNS and asks the router for a UPnP mapping.
  - A packet capture of about four minutes of a lab variant (PostgreSQL and
    zot storage instead of SQLite) showed no DNS and no unicast traffic outside
    private ranges.
  - The schema server listens on HTTP port 8080 only: `compose.yml` turns off
    the Erlang distribution that its release starts by default, with the
    cookie of the public image and epmd on port 4369.
- **SLIM node.** It needs a normal Docker network to publish its port. It
  opens no outbound connection itself; blocking egress for it is the host
  firewall's job.

**A2A states.** Peer requests keep their internal states (A2A-008); the A2A
adapter projects them as follows and repeats the internal state in the task's
metadata (`agentcapsule.request_state`), since an A2A 1.0 task status has no
metadata of its own.

| Peer request state | A2A task state | Meaning |
| --- | --- | --- |
| `PENDING_APPROVAL` | `TASK_STATE_SUBMITTED` | Waiting for the recipient side's consent; nothing delivered |
| `DELIVERING` | `TASK_STATE_SUBMITTED` | Stored; waking or delivering. Delivery is not success |
| `PROCESSING` | `TASK_STATE_WORKING` | Delivered to the recipient's harness |
| `REPLIED` | `TASK_STATE_COMPLETED` | The reply is the task's artifact, from its event or, if that never comes, from the request's status read ([ADR 007](adr/007-delivery-closure-and-priority.md)). A reply no longer kept ends the task without an artifact, with `reason` in the metadata. Until either, the task stays `WORKING` |
| `DECLINED` | `TASK_STATE_REJECTED` | Refused by the recipient side |
| `CANCELED` | `TASK_STATE_CANCELED` | Canceled before an outcome |
| `EXPIRED`, `FAILED` | `TASK_STATE_FAILED` | A2A has no expired state; the metadata says which |

## The SLIM bridge (INT-04)

`agentcapsule-slim-bridge` ([runtime/slimbridge](../runtime/slimbridge), its own
module) is the platform's only SLIM client. Its worker
([configuration](worker.md)) talks to it over two local Unix sockets
([internal/slimlink](../internal/slimlink)); each side checks the other's user
on every connection.

**Path of a delivery.** The mailbox stays in charge:
1. The worker claims the recipient's mailbox head and wakes its VM, as without
   SLIM.
2. Before spending an attempt, it asks the bridge to answer on the recipient's
   SLIM name, `agentcapsule/<organization>/<agent>` (the Directory record name),
   or `agentcapsule/personal/<agent>`. An absent bridge or node delays the
   delivery without spending an attempt.
3. It spends the attempt and hands the event to the bridge with a single-use
   nonce. The bridge sends it, as its own name `agentcapsule/platform/<host>`,
   as one A2A 1.0 message to the recipient's name (a raw part with the nonce and
   the event).
4. The bridge answering on that name receives it from the node, with the
   sender's identity as SLIM verified it, and calls its worker back. On one host
   this is the same bridge. It sends and answers through two SLIM services, each
   with its own connection, because SLIM routes locally between the
   applications of one service; every delivery therefore crosses the node.
5. The worker accepts the call only for an attempt it is running, with the same
   name and the same event (digest of identifier, subjects and body), from a
   bridge's name. It delivers the event that crossed SLIM to the VM over vsock,
   in the attempt's own scope, and returns the guest's receipt.
6. The receipt comes back as the A2A task's artifact. The worker checks it is
   the one the guest gave, and only then acknowledges the mailbox.

Owner instructions do not cross SLIM. Holding the SLIM secret is not enough to
deliver anything: the worker answers only its own attempts.

**Supervision.** A SLIM client finds a node that restarts at the same address
again, but not one that stays away or comes back elsewhere. The bridge
therefore sends a message through the node to its own probe name
(`agentcapsule/platform/<host>.probe`) every 5 seconds, and exits (code 3,
`slim_node_lost`) after three failures in a row: a node away for more than about
15 seconds ends the process. A probe that the native call keeps past its
deadline counts as failed. systemd then starts a new process every 5 seconds
until the node is back ([Running on a host](#running-on-a-host)). Names nobody
delivered to for 10 minutes stop being served. Each A2A server keeps its tasks
for 10 to 20 minutes only. Probes share one SLIM session while they succeed; a
failed probe closes it and the next one opens another. Each delivery opens its
own session and closes it once answered.

**Limits.**
- On one host, a delivery leaves the worker and comes back to it through the
  node: SLIM adds a hop and checks nothing the mailbox does not.
- The node sees the event in clear, as the worker does; the hops are mutual TLS,
  without SLIM's end-to-end encryption (MLS).
- The callback check relies on the worker's memory of its running attempts. A
  bridge on another host would need the same check against PostgreSQL;
  multi-host workers are not supported yet.
- On KVM, the product campaign covers the bridge only with
  `--slim-bridge-build`, as described below. Its other journeys deliver straight
  over vsock.

**On KVM.** `scripts/build-slim-bridge.py` builds the bridge off-host, with the
pinned native library of the archive that `verify-interop.py` caches. It
records the digests of the binary and of its sources.
`verify-product-guest.py --slim-bridge-build <dir>` then checks them, starts a
private SLIM node with fresh lab certificates on a fixed loopback port, and
runs `TestProductWorkerTenantAgentsTalkOverSLIM`:
- **The layout.** The bridge runs as its own unprivileged user, in the layout
  of deploy/systemd, and the worker is wired as its `slim` section does.
- **Through the node.** Two A2A agents exchange a request and its reply across
  the node.
- **Without the bridge.** A request waits without spending an attempt, and is
  delivered once the bridge is back.
- **Waking.** A request wakes the sleeping recipient through SLIM.

The campaign removes the node afterwards. It passed on 2026-11-13, with all the
other product scenarios. The node's own log, at its INFO level, records its
start only. The traffic shows on the bridge's side: it served both agents'
names, and deliveries stopped while it was away. Since the bridge sends and
answers through two SLIM services, every delivery crosses the node.

To see the exchange in the node itself (A2A-005), the campaign now runs its
node with its message processing logged
(`log_level: "info,slim_datapath::message_processing=debug"`, a copy of
`slim.yaml` mounted by a compose override), and the test reads the node's log
through the campaign's control script: it must show a message forwarded to
the recipient's name (`match and forward message name=agentcapsule/<organization>/<agent>/...`),
then one to the sender's. This check passed on 2026-11-17. A host keeps INFO: with its message processing
logged, the node also writes each message's bytes to its log. `TestProductWorkerDeletionRemovesTheVolumeTheKeyAndTheDirectoryRecord`
uses the campaign's Directory too: a deleted agent's record leaves it.

## Running on a host

[deploy/systemd](../deploy/systemd) holds the units of one host. The worker and
the control plane have none yet. The authority service's files are described
in [recovery.md](recovery.md#install-the-authority-service).

| File | Install as | Role |
| --- | --- | --- |
| `agentcapsule-interop.service` | `/etc/systemd/system/` | The private services (OASF, Directory, SLIM node) under Docker Compose, started at boot after Docker and stopped with the host. Docker restarts a failed container. Images are pulled at installation, never at boot. |
| `agentcapsule-slim-bridge.service` | `/etc/systemd/system/` | The bridge, as the user `agentcapsule-slim`. systemd starts it again 5 seconds after any end, without limit, except after an invalid configuration (code 2). |
| `agentcapsule-slim.sysusers` | `/usr/lib/sysusers.d/agentcapsule-slim.conf` | The bridge's user. |
| `agentcapsule-slim.tmpfiles` | `/usr/lib/tmpfiles.d/agentcapsule-slim.conf` | `/run/agentcapsule-slim` for the bridge's socket. `/run/agentcapsule-worker` for the worker's: the bridge can reach that socket, not remove or replace it. |

To install them:
1. **Services.**
   - Copy `deploy/interop` to `/opt/agentcapsule/interop` and the certificates
     to `/etc/agentcapsule/interop`, in the layout of
     [make-certs.sh](../deploy/interop/make-certs.sh).
   - Pull the images:
     `docker compose -f /opt/agentcapsule/interop/compose.yml pull`.
   - Run `systemctl enable --now agentcapsule-interop`.
2. **Bridge binary.** Build it from its own module, with the SLIM library of
   the pinned archive (see [Reproduce](#reproduce)):
   `cd runtime/slimbridge && CGO_LDFLAGS=-L<dir> go build -trimpath -o /opt/agentcapsule/agentcapsule-slim-bridge .`.
3. **User and directories.** Install the two snippets, then run
   `systemd-sysusers` and `systemd-tmpfiles --create`.
4. **Credentials.** In `/etc/agentcapsule/slim-bridge/`:
   - `slim-ca.pem` and `client.crt`;
   - `client.key` and `secret`, owned by `agentcapsule-slim`, mode 0600. The
     secret is 32 or more random bytes, for example `openssl rand -hex 32`.
5. **Configuration.** Write `/etc/agentcapsule/slim-bridge.json` from
   [config.example.json](../runtime/slimbridge/config.example.json):
   - `name` is `agentcapsule/platform/<host_id>`;
   - `worker_uid` is the worker's account (`id -u agentcapsule-worker`,
     [ADR 024](adr/024-worker-privilege-separation.md)), which the installer
     writes; 0 only for a laboratory's root worker. Each SLIM directory is
     set-group-ID to the other side's group, so each socket is 0660 to it;
   - the file is owned by root and not writable by others.
6. **Start.** Add the worker's `slim` section ([worker.md](worker.md)), with
   `bridge_uid` set to `id -u agentcapsule-slim`, and restart the worker. Then
   run `systemctl enable --now agentcapsule-slim-bridge`. The worker and the
   bridge can start in either order.

The bridge's unit:
- grants it no privilege, capability or device;
- leaves the file system read-only, except its socket directory, and hides
  `/home` and `/tmp`;
- lets it reach loopback addresses only (`IPAddressAllow=localhost`). For a node
  on another host, add the node's address in a drop-in;
- allows the system calls of an ordinary service, without privileged or
  resource calls.

`systemd-analyze security` rates its exposure 1.1 ("OK").

## What the qualification checks

`scripts/verify-interop.py --services` starts the private services with fresh
lab certificates, then runs Go tests against them:

| Test | Checks |
| --- | --- |
| `TestDirectoryPublishesSearchesAndDeletes` | Push of two records; the server and the client compute the same content ID; search by skill ID and skill name confined to one name scope; pull; delete; a deleted record is neither pulled nor found |
| `TestDirectoryValidatesRecordsAgainstThePrivateSchema` | Unknown skill, missing description and missing skills are refused (`InvalidArgument` with the schema server's message) |
| `TestDirectoryEdgeAdmitsOnlyTheControlPlane` | Plaintext, no client certificate, another workload of the same authority and a foreign authority are all refused |
| `TestSLIMExchangeThroughThePrivateNode` | 100 requests and replies, in order, between two processes with their own mutual-TLS connections |
| `TestSLIMNodeAdmitsOnlyTheSLIMAuthority` | The bridge certificate connects; no certificate, a foreign authority and the Directory authority are refused |
| `TestSLIMKeepsNothingForAnAbsentRecipient` | A session to an absent name fails; a message sent while the recipient is down is never delivered after it returns |
| `TestA2AOverSLIMThroughThePrivateNode` | A2A `SendMessage` and `GetTask` over SLIM: completed task with its artifact, and the recipient sees the sender's verified identity |
| `TestBridgesCarryDeliveriesThroughTheNode` | The SLIM bridge: a delivery from one bridge to an agent's name served by another bridge, then by the same bridge (one host), reaches the fake worker unchanged with the sending bridge's verified identity, and the receipt comes back; the worker's refusal and failure come back as codes; an absent name answers `unreachable` within the call's bound; platform names and unknown fields are refused |
| `TestIdleProbesAndDeliveriesLeaveNoMemoryBehind` | 300 probes and 100 deliveries grow the bridge's anonymous memory by less than 32 KB per probe and 128 KB per delivery; a session left open costs about 280 KB |
| `TestABridgeEndsWhenTheNodeIsLostAndANewOneWorks` | After the node restarts, the bridge ends with `slim_node_lost` (code 3) and a new bridge delivers again |
| `TestPublisherAgainstThePrivateDirectory` | The platform's own publisher (`internal/directory`): its records pass the real schema, a new description replaces the old record, an unknown skill is refused and withdraws the record, a hidden agent is no longer found, and a neighbouring organization's scope finds nothing |

With `--systemd`, the script also checks [deploy/systemd](../deploy/systemd):
- **Static checks**, in a throwaway root:
  - `systemd-analyze verify` passes both units without a single warning. It
    exits 0 on an unknown key, so any output fails.
  - The bridge's exposure is at most 2.0.
  - sysusers creates separate accounts for the bridge and worker. tmpfiles
    creates each socket directory with its service as owner and the peer's
    group. The check requires mode 2750 for the bridge and 2710 for the worker.
    In an unprivileged run, the temporary account files map the expected
    owner and group of each directory to the caller for that check.

  CI runs these checks: `--systemd static`. They pass with systemd 255 (Ubuntu
  24.04) and 259.
- **Supervision**, with `--services` as well. The real bridge runs under its
  unit in the caller's systemd user manager, and the services under theirs,
  with a fake worker. The run checks:
  - a delivery round trip, with the worker's socket in a directory the bridge
    can only traverse;
  - a node restart at the same address: SLIM reconnects, and deliveries go on;
  - the services stopped through their unit: the bridge ends with code 3,
    systemd starts it again until the node is back, and deliveries resume;
  - a clean stop, which removes the socket;
  - an invalid configuration: it ends with code 2 and is not retried.

  The user manager does not apply `User=`, `Group=`, capability sets or IP
  filters, so those lines are not exercised.

The library tests also run, without Docker:
- the A2A JSON-RPC round trip;
- OASF decoding;
- Directory client construction;
- the SLIM native library's version.

To check that the tests detect real gaps, a mutation run removed three
protections from a copy of the deployment:
- the edge's name check;
- the node's client authority;
- Directory's schema validation.

Each made its test fail, while the positive tests still passed.

Footprint measured in the lab (Docker Desktop on WSL2, not VPS figures):

| Service | Idle | After the tests | Image |
| --- | --- | --- | --- |
| OASF schema server | 114 MiB | 114 MiB | 89 MB |
| Directory API server | 16 MiB | 23 MiB | 135 MB |
| Directory edge (HAProxy) | 16 MiB | 15 MiB | 58 MB |
| SLIM node | 3.4 MiB | 5.4 MiB | 88 MB |

About 150 MiB in total. In separate runs:
- a SLIM client holding a connection used about 30 MiB;
- 50 Directory pushes plus searches through the edge took about 39 ms per
  pair.

## Upstream limits found

- **Directory v1.8.0.**
  - Routing cannot be disabled.
  - At every start the server tries to publish a built-in record written for
    schema 1.0.0, which the 1.1.0 schema refuses. It is logged as a warning and
    has no effect.
  - The upstream Compose health check needs a shell the image does not have.
  - A read-only root needs a writable `/home/nonroot`.
- **SLIM bindings v3.3.9.**
  - The asynchronous app constructor panics outside a Tokio runtime; use the
    blocking one.
  - Every refusal surfaces as the same opaque `datapath error`.
  - The client reconnects only to the address it was given: a node that
    restarts there is found again, but a node that comes back on another port
    is not. An earlier reading of "no reconnection at all" came from tests whose
    node changed port on restart. Once the node is gone, a call can outlive its
    deadline.
  - An application that calls its own name over SLIM RPC never gets an answer;
    the bridge therefore probes a separate name.
  - Freeing an RPC channel does not end its session: the session and the tasks
    reading it stay on both ends until the process exits, about 280 KB per
    session. Close the channel first. Up to v0.1.25 the bridge did not, and
    grew by about 230 MB an hour while idle, one session per probe. A closed
    session still leaves a few KB in the server that accepted it until that
    server stops.
  - Between applications of one service, SLIM routes locally, without the node:
    the bridge sends and answers through two services.
  - The verified identity of an application is its name followed by `_` and an
    instance suffix (`agentcapsule/platform/host-1_9j3adqQG`).
  - A binary linked against the archive requires glibc 2.39.
- **slim-a2a-go v0.5.2.** It does not compile with A2A Go SDK v2.2.1 or later,
  because of API changes in that SDK (for example a push-notification request
  type it still references).

## Reproduce

Prerequisites:
- Linux amd64 with glibc 2.39 or later;
- Go 1.27.4 and a C compiler;
- Python 3.11 or later;
- for `--services`, Docker with Compose v2 and `openssl`.

The first run downloads the Go modules, the SLIM native archive (about 90 MB,
verified by SHA256) and the images (about 400 MB).

```sh
# Libraries only (no Docker): status passed_libraries_only.
python3 scripts/verify-interop.py --go /path/to/go1.27.4/bin/go --output <new-dir>
# With the private services: status passed, int01_complete true.
python3 scripts/verify-interop.py --go /path/to/go1.27.4/bin/go --services --output <new-dir>
# Also the systemd units, run under the caller's user manager
# ("--systemd static": only the checks that need no user manager, as in CI).
python3 scripts/verify-interop.py --go /path/to/go1.27.4/bin/go --services --systemd --output <new-dir>
```

The output directory keeps for every run:
- the logs;
- the source digests;
- the running image references, checked against the profile;
- the footprint before and after the tests;
- the services' own logs.

The script refuses:
- a missing, skipped or failed test;
- a module that Go would modify;
- a port published beyond loopback;
- an image that is not the pinned one.

It always removes the services, their volumes and networks. CI runs it with
`--services --systemd static` on every push.

To run the services on a host:
1. Run [make-certs.sh](../deploy/interop/make-certs.sh), or provide the same
   file layout from your own authorities.
2. Start them with `INTEROP_CERTS=<dir> docker compose -f deploy/interop/compose.yml up -d --wait`,
   or install their unit ([Running on a host](#running-on-a-host)).

The lab certificates expire after 30 days, and their keys are readable by the
container users. On a host:
- give each key to its container user (HAProxy 99, SLIM 65532) with mode 0400;
- keep the authorities' keys offline.

## Gate G2

| Item | Work |
| --- | --- |
| INT-02 | Done: one OASF record per described, discoverable agent, published from PostgreSQL by the worker and withdrawn when the agent is hidden, deleted or its organization suspended; search by skill from a running agent, filtered again in PostgreSQL; schema refusals shown to the organization; the search from a VM on KVM, in the flagship journey. |
| INT-03 | In the guest, done: an Agent Card per agent the caller may reach, `SendMessage` and `GetTask` mapped onto peer requests with the state table above, and agents that are A2A servers themselves, each job one message; qualified with the A2A Go SDK v2.8.0 on both sides. Between agents of one organization, the recipient's inbound policy (`auto` or `manual`) decides whether a request is delivered at once. The KVM journey of two example A2A agents (`verify-product-guest.py --a2a-harness`) passes since the transit fix. A held request is accepted or declined by whoever may configure the recipient or is assigned to it with invoke (`/v1/agents/{id}/held-requests`, migration 0025). |
| INT-04 | Done: the bridge process (SLIM names for the recipients, delivery from the mailbox through SLIM to the worker and the guest over vsock, receipts, supervision and restart), qualified against the private node; systemd units for the bridge and the services, qualified under systemd (`verify-interop.py --systemd`); a wake budget per organization on the requests that wake sleeping agents ([agents-assignments.md](api/agents-assignments.md#directory-publication-int-02)); a KVM journey of two A2A agents through a real bridge and node (`verify-product-guest.py --slim-bridge-build`). |
| INT-05 | Done: the flagship journey on KVM (`verify-product-guest.py --slim-bridge-build`, `TestProductWorkerTenantFlagshipJourney`). Agent a finds agent b by its skill from its own VM while b sleeps, and gets b's answer over A2A and SLIM, b waking for it. With the Directory down, a's search fails and says so, a still reaches b, whom it knows, and finds b again once the Directory is back. With the SLIM node down, the bridge ends with `slim_node_lost`, a's request waits, and the bridge started again delivers it once the node is back. |
