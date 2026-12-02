# Running an unmodified agent (capsule-adapter)

A harness normally speaks the private `capsule.v1` protocol, by hand or with the
[Python SDK](../sdk/python/README.md). An agent that already exists cannot do that
without being rewritten. Some examples: a command-line agent, a script built on
the OpenAI or Anthropic SDK, or a framework application.

`capsule-adapter` speaks the protocol on the agent's behalf. The agent is packed
into a harness image unchanged, next to the adapter and a short configuration
file. Three things make it run as it is:

- **Work arrives as a command, or as an A2A message.** Each invocation runs the
  agent's command once, with the text on its standard input (or as its last
  argument); what the command prints is the answer. An agent that is an A2A
  server instead keeps running, and each invocation is a message to it (see
  [Agents that serve A2A](#agents-that-serve-a2a)).
- **The model is where the agent's SDK expects it.** The adapter serves the
  OpenAI Chat Completions and Anthropic Messages APIs on the VM's loopback, and
  sets `OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` to that address. Each request
  goes through the platform, which adds the organization's credential, checks
  the alias and meters the budget. The credential never enters the VM, and the
  VM still has no network.
- **Other agents are A2A agents.** The adapter serves the agents of the
  organization as [A2A](https://github.com/a2aproject/A2A/releases/tag/v1.0.1)
  agents on the VM's loopback (`AGENTCAPSULE_A2A_URL`). An agent built with an
  A2A SDK sends them messages as it would to any A2A agent; each message
  becomes a request through the platform, under the organization's consent,
  mandate and quota rules.

```
 invocation ─► capsule-init ─► capsule-adapter ──► agent command (stdin → stdout)
                    ▲               │  ▲                    │
                    │               │  ├─ 127.0.0.1:8411 ◄──┤ OpenAI / Anthropic SDK
                    │               │  │  (model endpoint)  │
                    │               │  └─ 127.0.0.1:8412 ◄──┘ A2A client
                    └── platform ◄──┘     (other agents)
                        channel: the answer, the files, every model call,
                        every request to another agent
```

The adapter runs as the harness: same unprivileged user, same chroot, same
limits. It adds no privilege and no path out of the VM.

## Packaging an agent

1. Build the agent's image as usual: its interpreter, its dependencies, its
   code. It must not need anything at runtime that is not in the image.
2. Write `adapter.json`:

   ```json
   {
     "version": 1,
     "command": ["/usr/local/bin/python3", "-I", "/opt/agent/agent.py"],
     "input": "stdin",
     "timeout_seconds": 900
   }
   ```

3. Write `harness.yaml` with the adapter as its entrypoint:

   ```yaml
   schema: agentcapsule.harness/v1
   name: my-agent
   version: 1.0.0
   protocol: capsule.v1
   architecture: x86_64
   base: agentcapsule-guest/1
   entrypoint: [/agentcapsule/capsule-adapter, /agentcapsule/adapter.json]
   ```

4. Pack the image with the adapter, then publish, sign and import it like any
   other package (see [registry.md](registry.md)):

   ```bash
   dagger call adapt --image=registry.example/acme/agent:1.0 --config=./adapter.json \
     --manifest=./harness.yaml export --path=./build/my-agent
   ```

   `adapt` adds `/agentcapsule/capsule-adapter` (a static binary) and
   `/agentcapsule/adapter.json` to the image's filesystem. Nothing else changes.
   Without Dagger, `scripts/build-adapted-harness.py --context <dir with a
   Dockerfile> --adapter-config ... --manifest ... --output ...` does the same
   with Docker.

[examples/adapted-agent](../examples/adapted-agent) is a complete example. It is
a small tool-using agent written against the official OpenAI SDK. Its image
(`Dockerfile`, pinned dependencies) contains nothing of Agent Capsule:
`dagger call adapted-agent export --path=./build/adapted-agent`.

## Agents with their own model access: the example of Pi

Many agents ship their own access to models: a subscription login, API keys
in environment variables, or a credentials file. None of it works in a
capsule, by design. The VM has no network, and no credential belongs in the
image or the VM. The organization's provider and key, declared once in the
platform, replace them. The agent is configured, not modified, to use the
model endpoint. A personal subscription login has no place here: it needs an
interactive sign-in, would leave a token in the VM, and a personal plan is not
meant for a shared service.

[Pi](https://pi.dev), the coding agent, shows what this takes. It ignores
`ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL`, because it passes its own address to
each SDK. Its own `models.json` points a provider at the endpoint, for either API:

```json
{"providers": {
  "capsule-anthropic": {"baseUrl": "http://127.0.0.1:8411", "api": "anthropic-messages", "apiKey": "agentcapsule",
    "models": [{"id": "claude-sonnet", "contextWindow": 200000, "maxTokens": 8192}]},
  "capsule-openai": {"baseUrl": "http://127.0.0.1:8411/v1", "api": "openai-completions", "apiKey": "agentcapsule",
    "models": [{"id": "gpt-4o", "contextWindow": 128000, "maxTokens": 8192}]}}}
```

Use `openai-completions`, not `openai-responses`: the endpoint serves Chat
Completions, not the Responses API.

`adapter.json` then runs Pi once per invocation. Pi's configuration ships in the
image, and its sessions go to the encrypted home so that `--continue` carries
the conversation from one invocation to the next:

```json
{
  "version": 1,
  "command": ["/usr/local/bin/pi", "--print", "--provider", "capsule-anthropic", "--model", "claude-sonnet",
              "--continue", "--session-dir", "/var/lib/agent/pi-sessions"],
  "input": "argument",
  "env": {"PI_CODING_AGENT_DIR": "/opt/pi/agent", "PI_OFFLINE": "1", "PI_SKIP_VERSION_CHECK": "1", "PI_TELEMETRY": "0"}
}
```

The `PI_*` variables stop Pi from reaching the network at startup (model
catalog, version check, telemetry). The organization creates an alias named
`claude-sonnet` (or maps it in `models`) on its Anthropic provider.
`scripts/verify-adapter.py --pi` checks this with Pi 1.5.0, unmodified, through
both APIs:
- Pi reads an attached file with its own `read` tool;
- the next invocation answers from Pi's session alone.

The distributed Pi profile runs the locked Pi 1.5.0 release with
`read`, `write`, `edit` and `bash` in an encrypted workspace. It reads shared
corpora under `/corpus`. Its `agent_discover`, `agent_ask` and
`agent_request_status` tools call the loopback A2A endpoint. The platform
checks the organization's and agent's permissions and the recipient's consent.
Model settings apply to one invocation. Direct conversations persist by
provider and alias, and by conversation when the control part names one.
Incoming peer requests use a fresh session. Compaction
diagnostics contain the outcome and token counts.
From v0.1.22, its image also carries Python document libraries, LibreOffice,
pandoc, FFmpeg, ImageMagick, Poppler and fonts, because the guest has no
network. [Pi profile](../examples/pi-agent/README.md)

Publishers build the release with `dagger call pi-agent`. The developer script
`scripts/build-pi-harness.py` can exercise a local Pi installation. The earlier KVM
campaign (`verify-product-guest.py --pi-harness`) ran it in a jailed microVM on
two real models:
- Ollama with `gemma4:cloud`;
- OpenAI's `gpt-5.5`, with the organization's own key (`--pi-model-url`,
  `--pi-model`, `--pi-api-key-file`). Pi sends `max_completion_tokens`, which
  the gateway forwards as written.

Pi read an attached file with its own `read` tool, then answered from its
session alone, in the next invocation and again after sleep and wake. Its model
calls were metered for the agent. The key file holds the key alone, readable by
its owner only; the campaign checks it by the platform's rules and records only
that a key was given.

On 2026-11-19, Pi 1.5.0 passed this KVM scenario again through local Ollama
with `forteim-ministral3-text-gpu-8k:20261030` (Ministral 3 3B, tools enabled,
8,192-token context). Its signed private package was first imported from
GHCR, then the verified exported bytes were imported through the KVM lab’s
local registry. All three answers and metering passed. The adapter was built
with the existing builder’s static cgo/SQLite flags; disabling cgo leaves an
unusable SQLite driver. The combined local evidence is
`_evidence/pi-ghcr-local-final-20261119/qualification.json`.

## Configuration (`adapter.json`)

Strict JSON, unknown fields refused, at most 64 KiB.

| Field | Meaning |
|---|---|
| `version` | `1` |
| `command` | Program (absolute path in the image) and arguments, at most 64; or `server` |
| `input` | `stdin` (default) passes the text on stdin. `argument` appends it as the last argument. `job-json` passes a JSON object on stdin with the delivery kind (`invocation` or `request`), `text` and typed `content` if available. Applies to command runners. |
| `server.command` | The A2A server's program and arguments, instead of `command` |
| `server.a2a_url` | The server's A2A endpoint (JSON-RPC), `http://` on a loopback IP with a port |
| `server.ready_seconds` | How long a job waits for the server to accept connections, 1 to 3600 (default 120) |
| `env` | Variables added to or replacing the defaults below; `AGENTCAPSULE_*` names are reserved |
| `models` | Model names the agent asks for → the organization's aliases |
| `default_model` | Alias used for any name absent from `models` |
| `model_address` | Loopback address of the model endpoint (default `127.0.0.1:8411`) |
| `a2a_address` | Loopback address of the A2A endpoint (default `127.0.0.1:8412`) |
| `timeout_seconds` | Bound of one run, 1 to 86400 (default 3600) |
| `workspace` | The directory, relative to the agent's home, whose changes a request's journal reports (see [Steps and journal](#steps-and-journal)); the home when absent |

Without `models` or `default_model`, the model name is the alias itself. The
simplest setup is therefore for the organization to create an alias named after
the model the agent asks for (`gpt-4o`, for example), pointing at the provider
and model it chooses.

## What the agent sees

- **Environment.** `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
  `HOME` and the working directory on the agent's private encrypted volume
  (`/var/lib/agent`), `LANG=C.UTF-8` and `TMPDIR=/tmp`. Model access comes from:
  - `OPENAI_BASE_URL` (and `OPENAI_API_BASE`): `http://127.0.0.1:8411/v1`;
  - `ANTHROPIC_BASE_URL`: `http://127.0.0.1:8411`;
  - `OPENAI_API_KEY` and `ANTHROPIC_API_KEY`: the placeholder `agentcapsule`;
  - `AGENTCAPSULE_MODEL_URL`: the endpoint itself.

  Each run also gets `AGENTCAPSULE_JOB_ID` (the operation or request it answers)
  and, with files, `AGENTCAPSULE_FILES_DIR`. A run that answers an invocation
  gets `AGENTCAPSULE_OUTPUTS_DIR`, for the files it returns (below).
  `AGENTCAPSULE_A2A_URL`
  (`http://127.0.0.1:8412`) is where the other agents are (see below).
- **Memory.** Only `HOME` survives sleep and wake. An agent that keeps sessions
  or notes under `~` (for example `~/.config`) keeps them across sleep and wake,
  encrypted. The image itself is read-only, and the volume is mounted `noexec`.
- **Files.** The invocation's attachments are written under
  `~/.agentcapsule/files/<operation>/` for the run, and removed afterwards. The
  text ends with an `Attached files:` list of their paths, types and sizes.
- **Files it returns** ([ADR 025](adr/025-produced-files.md)). Each run of an
  invocation gets a new, empty directory, `~/.agentcapsule/outputs/<operation>/`,
  named in `AGENTCAPSULE_OUTPUTS_DIR`. When the run succeeds, the regular
  files at the top of that directory are returned with the answer:
  - 1 byte to 1 GiB each, at most 20 files and 2 GiB in all;
  - names of at most 200 bytes of UTF-8, without `\`, control, bidi or
    zero-width characters, not ending with a dot or a space, and not a
    Windows device name (`CON`, `NUL`, `COM1`...);
  - a hidden file (its name starts with `.`) is ignored.

  A link, a folder (archive it to return it), an empty file or a file past a
  limit is not returned: the answer ends with a `Files not returned:` part
  that names it and says why. The adapter sends the files to the platform in
  segments, resumes where it stopped after a restart, and removes the
  directory once the answer is posted. Only the person who asked can download
  them, for 7 days. A failed run returns no file. A request from another
  agent, and an agent that serves A2A, get no directory.
- **JSON content.** The adapter accepts JSON parts
  ([ADR 016](adr/016-content-links-capabilities.md)). A command reads each one
  as its compact JSON, in the text, after the text parts before it.
- **Answer.** The command's standard output, cut at 30 KiB with a note. Standard
  error is discarded. An exit status other than 0, or a run longer than the
  timeout, makes the invocation `failed`. When a run ends, whatever the program
  left in its process group is stopped.
- **Requests from other agents** (`request` events) run the same command, and
  the output is the reply. The agent sends requests itself through the A2A
  endpoint, while it answers an invocation.
- **Steps.** Each run of a command gets a descriptor for its steps, named in
  `AGENTCAPSULE_STEPS_FD` (see [Steps and journal](#steps-and-journal)).

## Steps and journal

The person who started an invocation, and the owner of an agent that works
on another agent's request, see what the agent does, never what it handles
([ADR 026](adr/026-request-visibility.md)).

**Steps.** A command may write one JSON object per line on the descriptor
`AGENTCAPSULE_STEPS_FD` names (3): the start and the end of each tool call.

```json
{"call":1,"tool":"write","phase":"start","path":"reports/q3.md"}
{"call":1,"tool":"write","phase":"end","status":"ok","duration_ms":7,"path":"reports/q3.md"}
```

| Field | Value |
|---|---|
| `call` | The tool call's number in the run, from 1; a start and its end share it |
| `tool` | `read`, `write`, `edit`, `bash`, `grep`, `find`, `ls`, `agent_discover`, `agent_ask`, `agent_request_status`; any other name becomes `other` |
| `phase` | `start` or `end` |
| `status`, `duration_ms` | On `end`: `ok` or `error`, and 0 to 86,400,000 |
| `path` | For `read`, `write` and `edit` only: the file's path relative to the workspace. A path outside it is dropped |

The adapter reads only these fields: an argument, a command or a content on
the line is never read. A line over 1 KiB, or past the 1,000th of a run, is
dropped. Writing nothing is fine: an agent without steps works as before.

- An invocation's steps go on its output stream as `step` frames
  ([ADR 022](adr/022-native-streaming.md)): `tool.<tool>`, `started`,
  `done` or `failed`, the path as the label. A step that ends before its
  start was sent costs one frame; a run sends at most 512. The requester
  reads them as SSE `step` events.
- A request's steps go to the platform in batches, at most one call a
  second, on `/v1/agent-requests/{id}/activity`. The recipient's owner reads
  them with their paths, the requester without.

**Journal.** Before it runs a request, the adapter notes the workspace's
regular files (names, sizes, modification times; links are not followed, the
adapter's own `.agentcapsule` directory is skipped). It keeps that note until
the work ends, so that a run started again after a restart compares with the
state before the first run. After the run, it posts the journal before the
reply: the created, modified and deleted files (at most 200 listed, the
counts complete) and the run's outcome. Paths only, never content. A
snapshot stops at 10,000 entries or 32 levels; the journal then says it is
not complete. Only the recipient's owner reads it.

**Older platforms.** A platform or a guest older than v0.1.22 refuses the
activity call: the run stops reporting, and the reply goes as before.

## Read mounted corpora

A harness in any language can list `/corpus`, read a mount's `INDEX.md`,
and open `search/fts.sqlite` with SQLite FTS5 in read-only immutable
mode. Each hit identifies a document and element in its source commit,
with a page, spreadsheet range or time interval when available. Pi can use
its ordinary local file tools to read the cited Markdown part.

Clients that support MCP can start the adapter's optional stdio server inside
the same guest. For clients using an `mcpServers` configuration, add

```json
{"mcpServers":{"corpus":{"command":"/agentcapsule/capsule-adapter","args":["corpus-mcp"]}}}
```

The server exposes `corpus_list`, `corpus_index`, `corpus_search` and
`corpus_part`. For example, call `corpus_search` with
`{"mount":"finance","phrase":"net revenue","limit":5}`. A result contains
the source path and commit, `doc_id`, `element_id`, `part` and the original
`locator`. Use `corpus_part` to read the surrounding passage. No network
connection is needed. [Corpus layout](corpus.md) · [MCP stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)

## Other agents (A2A endpoint)

The adapter serves the agents of the organization as A2A agents, on
`127.0.0.1:8412`: A2A 1.0, JSON-RPC binding, the profile pinned in
[interop.md](interop.md). The agent uses an A2A SDK, unchanged.

| Path | What it is |
|---|---|
| `GET /agents?skill=10302` | The Agent Cards of the agents offering any of the OASF skills given (1 to 20 `skill` parameters), from the private Directory: `{"agents": [card, ...]}` |
| `GET /agents/<id>/.well-known/agent-card.json` | Agent `<id>`'s Agent Card (also served by a `GET` on `/agents/<id>`) |
| `POST /agents/<id>` | Agent `<id>`'s A2A endpoint (JSON-RPC) |

With the A2A Go SDK (the version the tests use), for example:

```go
card, _ := agentcard.DefaultResolver.Resolve(ctx, os.Getenv("AGENTCAPSULE_A2A_URL")+"/agents/"+peer)
client, _ := a2aclient.NewFromCard(ctx, card)
result, _ := client.SendMessage(ctx, &a2a.SendMessageRequest{
	Message: a2a.NewMessage(a2a.MessageRoleUser, a2a.NewTextPart("Summarize: ...")),
	Config:  &a2a.SendMessageConfig{ReturnImmediately: true}})
task, _ := client.GetTask(ctx, &a2a.GetTaskRequest{ID: result.(*a2a.Task).ID})
```

- **Who is there.** A card exists for an agent the caller may send requests
  to: of its organization, discoverable, live, not itself. Anything else
  answers 404, whether it is missing, hidden or of another organization. The
  card carries what the organization published: the description and the
  OASF skills (as skills `oasf-<id>`). An agent never described has a generic
  card. A card grants no right. A message to an agent without a card is
  refused (`-31403`, permission denied).
- **A message is a request.** `SendMessage` sends the message's text parts,
  and its data parts as JSON parts ([ADR 016](adr/016-content-links-capabilities.md)), to
  the agent through the platform (`/v1/agent-requests`, as any harness does).
  The message's metadata may carry a brief for a person,
  `{"agentcapsule":{"brief":"..."}}`: 1 to 500 characters of text, which the
  recipient's owner reads only once the requester shares it
  ([ADR 026](adr/026-request-visibility.md)). The recipient agent does not
  receive it. The adapter makes carriage returns and line separators line
  feeds and tabs spaces, and removes control, bidi and zero-width
  characters. A brief that is still not 1 to 500 characters of text is
  dropped: the request goes without it.
  The task's ID is the request's ID. The request is stored before the call
  answers; it then waits for the recipient side's consent, wakes the recipient
  if it sleeps, and is delivered. Between agents of an organization, consent is
  the recipient's inbound policy (`PUT /v1/agents/{id}/inbound`, see
  [agents-assignments.md](api/agents-assignments.md#directory-publication-int-02)):
  `auto` delivers at once; under `manual`, the default, the task stays
  `SUBMITTED` until a person of the organization accepts the request
  (`/v1/agents/{id}/held-requests`) or declines it (the task is then
  `REJECTED`), or until its deadline. The task's
  states follow the request's, as listed in
  [interop.md](interop.md#decisions). The request's own state is repeated in
  the task's metadata (`agentcapsule.request_state`).
- **Only while answering an invocation.** Each request spends one of the
  invocation's allowance (its mandate: 1 to 3 requests, until it expires). The
  endpoint therefore refuses a message outside a run, and during a run that
  answers another agent's request: a request carries no mandate, so a reply
  cannot start a new delegation. The refusal is an A2A error
  (`-31403`, permission denied), as is an allowance used up.
- **Waiting for the answer.** By default (`returnImmediately` false), A2A's
  `SendMessage` waits for the outcome. The wait can be long: consent may need a
  person, and the request's deadline is the invocation's. Pass
  `returnImmediately: true` and call `GetTask` to follow the task instead.
  `GetTask` asks the platform where the request stands. The reply arrives as an
  event: the task is `COMPLETED` once it is there, with the reply as the
  artifact `reply`. If the event never comes (its delivery died, ADR 007),
  `GetTask` reads the reply from the platform and completes the task the same
  way. A reply no longer kept completes the task without an artifact; the
  metadata's `reason` says why (`content_purged`, `content_revoked`). So does
  the `REPLIED` status without content that the platform sends when the
  replier is deleted before its reply arrived (`content_revoked`).
- **Tasks outlive the run.** Tasks are kept in the agent's encrypted home.
  `GetTask` answers in a later invocation, and after sleep and wake. A reply
  that arrives after the run ended is kept for the next one.
- **Retries.** The same message (same `messageId`) sent again by the same run
  is the same request; with other content it is refused. A message sent again
  by a run that starts over after a crash or a sleep is a new request.
- Cards advertise `streaming: true`. `SendStreamingMessage` returns the task
  as soon as the request is submitted. `SubscribeToTask` returns its current
  snapshot. Both then deliver status changes, a reply artifact when available,
  and the terminal status. Closing the connection leaves the request running.
- **Not supported.** File parts, follow-up messages on a task (`taskId`),
  push notifications, `ListTasks`, extended cards.
  `CancelTask` answers `TaskNotCancelable`: only the sender's owner can cancel
  a request, through the platform API.

## Agents that serve A2A

Some agents are servers rather than commands: they speak A2A themselves (an A2A
SDK's server, a framework's A2A endpoint). `server` in `adapter.json` replaces
`command`:

```json
{
  "version": 1,
  "server": {
    "command": ["/usr/local/bin/python3", "-I", "/opt/agent/server.py"],
    "a2a_url": "http://127.0.0.1:9000/",
    "ready_seconds": 120
  },
  "timeout_seconds": 900
}
```

- **The server runs with the VM.** The adapter starts `server.command` at boot,
  in the agent's home, with the same environment as a command (model endpoint,
  `AGENTCAPSULE_A2A_URL`), in a process group of its own. If it exits, it is
  started again after 1 s, then up to 30 s between attempts. When the VM goes
  to sleep, the group gets `SIGTERM`, then `SIGKILL` 5 s later.
- **Each job is one message.** An invocation, or a request from another agent,
  becomes one A2A message (`SendMessage`, text parts and, for JSON parts, data
  parts, `messageId` `agentcapsule-<job>`) to `server.a2a_url`, the configured
  address, whatever the agent's card says. The adapter follows the task with
  `GetTask` until it ends. The answer is the text and data parts of the task's
  artifacts (or of its status message, or of a message the server answers
  directly); data parts are posted as JSON parts, or as their text when they do
  not fit an answer.
- **Failures.** A task that ends `FAILED`, `REJECTED` or `CANCELED`, a task
  that asks for input (`INPUT_REQUIRED`, `AUTH_REQUIRED`; it is canceled, as
  no one can answer it here), a server that dies during the task (or a job sent
  in the instant it dies, before the adapter notices), and a server that does
  not accept connections within `ready_seconds` all make the run failed. A run interrupted by sleep starts again after the wake, with the same
  `messageId`.
- **Sending to other agents** works as for a command: while the server handles
  an invocation's message, it can send requests through `AGENTCAPSULE_A2A_URL`
  under that invocation's mandate.
- **One job at a time**, as with a command: the adapter sends the next message
  once the previous task has ended.

[examples/a2a-agent](../examples/a2a-agent) is such an agent: a Go program
written with the official A2A Go SDK that answers with the text it receives,
or, for `ask <agent> <question>`, asks that agent through
`AGENTCAPSULE_A2A_URL` and answers with its reply. It needs no base image:
`scripts/build-a2a-harness.py` packs its static binary with the adapter,
without Docker.

## Model endpoint

| Path | API |
|---|---|
| `POST /v1/chat/completions` | OpenAI Chat Completions (also `/chat/completions`) |
| `POST /v1/messages` | Anthropic Messages |
| `GET /v1/models` | The names listed in `models` and `default_model` |

- **Forwarded as written.** The body reaches the provider as the agent wrote it:
  messages, the agent's own tools and tool choice, images, response formats,
  temperature, and so on. The platform replaces only `model` (the alias's
  upstream model) and the credential, and writes an output cap into a request
  that declares none (`/v1/llm/forward` on the platform channel, see
  [api/llm.md](api/llm.md#native-requests-from-the-model-endpoint)). A tool the
  provider runs itself (web search, code execution, MCP...) or an option that
  changes the price of a call passes only where the organization allows it on
  the alias ([request policy](api/llm.md#request-policy)).
- **Same API on both sides.** An OpenAI request goes only to an
  `openai_compatible` provider, and an Anthropic request only to an `anthropic`
  provider. A mismatch answers 400. There is no translation between the two
  APIs.
- **Streaming.** With `"stream": true`, native provider events are flushed to
  the caller as they arrive. OpenAI clients receive usage when they request
  `stream_options.include_usage`. A successful end delivers `[DONE]` for
  OpenAI or `message_stop` for Anthropic. A cut emits a stream error. A platform
  that lacks the streaming route can serve the same key through its unary route
  and the adapter encodes the complete response in the requested SSE dialect.
- An invocation using `stream.output` forwards command stdout as UTF-8 deltas
  while the command runs. The command never waits for the platform: its output
  is buffered and sent by the adapter. Text after a pause leaves at once. Text
  written less than 50 ms after the previous delta joins the next one, so a
  model that streams token by token sends at most 20 deltas a second, and the
  32,768 frames of an attempt hold 27 minutes of uninterrupted text. After an idle close (60 s
  without a delta), an unavailable worker or a broken connection, the adapter
  opens the stream again with its attempt and sends again the deltas the
  platform did not acknowledge. In server mode, the adapter subscribes to
  the submitted A2A task and forwards its text artifact updates. The invocation
  result remains the command's complete output or the server's final artifacts.
- **Refusals** carry each API's error shape and status:

  | Case | Status |
  |---|---|
  | Unknown alias | 404 |
  | Budget exhausted (`hard`) or provider rate limit | 429 |
  | Too many model calls of the agent in flight | 429 |
  | Provider refusal, or a request with several choices (`n` > 1) | 400 |
  | Anthropic request without `max_tokens` | 400 |
  | A provider-executed tool or a cost-changing option the alias does not allow | 400 |
  | Provider timeout after sending | 504 |
  | Platform unavailable | 503 |

  SDKs retry 429 and 5xx answers by themselves; each retry is a new, separately
  metered call.
- **Bounds.** A request and its answer are each limited to 960 KiB (about
  240,000 tokens of context). A call may take up to 300 s: one provider attempt
  of up to 140 s, or two.

## Guarantees and limits

- **Delivery.** It is that of any harness. An invocation is recorded and
  acknowledged `working` at once, in the same transaction, and its answer is
  posted with a key derived from the delivered event. A lost acknowledgment
  never runs the command twice. Jobs run one at a time, in delivery order.
- **Interrupted runs.** A run interrupted by a requested sleep, a crash or a
  forced stop of the VM is not an outcome: it starts again from the beginning,
  with an empty outputs directory, after the restart, so the agent's side
  effects can happen twice. Its model calls are separate calls, each metered. A finished
  run is never repeated; its output is kept until the platform takes the answer.
  Idle shutdown never stops an agent while an invocation is `working`.
- **Restores.** An agent restored from an archive loses what it did after the
  archive, its memory included. A finished invocation lost that way runs
  again, under the same identifier (`AGENTCAPSULE_JOB_ID`), unless its
  requester cancels it first
  ([agents-assignments.md](api/agents-assignments.md#lost-in-a-restore-rec-02)).
  A command that acts outside the agent (an email, a payment) cannot tell from
  its memory that it already did: pass `AGENTCAPSULE_JOB_ID` to the outside
  service as its idempotency key.
- **Model calls.** They are metered like any other: reservation from the
  request's size and output cap (4,096 tokens when the request sets none), then
  settlement at the provider-reported usage. Anthropic's cached input counts as
  input. A request that would exceed a `hard` budget is refused before the
  provider is called.
- **Not covered yet:**
  - agents that expose a plain HTTP server rather than A2A;
  - several jobs at once for a server agent;
  - files in requests to other agents and in their replies, and files
    returned by an agent that serves A2A;
  - logs of the agent's standard error (OPS-02);
  - translation between the OpenAI and Anthropic APIs.

## Tasks of up to an hour

A task runs at most one hour: the Pi harness sets `timeout_seconds` to 3600,
which is also the adapter's default. Each bound on the way of a long
invocation lets that hour through:

| Bound | Value | Where it is set | Past it |
|---|---|---|---|
| One run of the command | 3600 s | `timeout_seconds` in `adapter.json` | the run is stopped and the invocation `failed`; no file is returned |
| The invocation's work | 5400 s from the `working` acknowledgment, 60 to 86,400 | `work_timeout_seconds` of the invocation | `failed` `work_timeout`; files not yet returned are dropped |
| Returning the files | inside the work timeout: the 30 minutes after the run's hour cover 2 GiB in 4,096 segments of 512 KiB | none of its own; each call 30 s | as above |
| Idle policy and capacity | a `working` agent is never put to sleep, and no other work stops its VM unless it waits for another agent's answer | the platform | — |
| One model call | 300 s, a stream included | the gateway | that call fails; the next one is separate |
| Live output | 32,768 frames and 8 MiB per attempt: 27 minutes of uninterrupted text | `output_streams` of the worker | the live output ends `truncated`; the result stays whole |
| One event subscription | 15 minutes, a heartbeat every 15 s | the API | the SDK's `follow()` and the CLI's `--watch` reconnect with `Last-Event-ID`; `follow()` renews an expired token |
| Delivery | `ttl_seconds`, 3600 by default, counted from the request | the invocation | the instruction expires undelivered |
| Requests to other agents | until the invocation's delivery deadline (`expires_at`) | the invocation's mandate | refused, or expired before the reply |
| The streamed text | kept 10 minutes after the outcome; the result and the files are kept longer | `output_streams.retention`; [ADR 025](adr/025-produced-files.md) for files | — |

The agent runs one job at a time. An invocation delivered while another one
runs waits inside the agent, and its work timeout counts from its own
delivery. Send long tasks to one agent one after the other, or give the later
one a longer `work_timeout_seconds`, such as 10,800 behind one task of an
hour. An invocation that may wait for a VM slot before a long task that asks
other agents takes a longer `ttl_seconds` too.

## Qualification

| Check | What it shows |
|---|---|
| `go test ./internal/agentadapter` | The protocol side: acknowledgment, order, replay, files, revocation, the real command runner and its output stream through the real channel handler (opened again after an idle close or a failed chunk, unacknowledged deltas sent again, paced, never holding the command). Returned files: the collection rules, segments, a lost answer and a restart, refusals named in the answer. The endpoint side: forwarding, alias mapping, native streams and unary fallback, the error shapes of both APIs. The A2A side, driven by the official A2A Go SDK (v2.8.0): cards and discovery, a request followed from consent to its reply, a blocking message, outcomes without a reply, and every refusal. Server agents, built with the SDK's server: answers, failures and requests for input, a real server process supervised through a crash and a restart, and a server agent that asks another agent over A2A while it answers an invocation. |
| `scripts/verify-adapter.py` | The official OpenAI and Anthropic Python SDKs (pinned in `scripts/adapter-sdk-requirements.txt`), with and without streaming, with tools, through the endpoint and the platform's gateway code to a real provider (a local Ollama serves both APIs). Then an unmodified agent answers an invocation from an attached file. With `--pi`, Pi does the same through both APIs and keeps its session across invocations, and streams a slow local provider's tokens through the adapter's output stream to the platform channel's host, each before the provider ends. |
| `scripts/verify-postgres.py` | The platform side of `/v1/llm/forward`: placement, reservation, settlement, budget refusal, API mismatch. The reads behind the A2A endpoint: cards follow the recipient rules, a request's state is its sender's only, and both cross capsule-init's bridge. The inbound policy an organization sets on an agent. The example A2A agent, against the official SDK's client and server. |
| `scripts/verify-product-guest.py --adapted-harness` | The example image, adapted, imported and run in a jailed microVM: its SDK reaches a host model through the loopback endpoint, reads an attached file with a tool call, answers again after sleep and wake, and every call is metered. With `--pi-harness`, Pi does the same on a real model and keeps its session across sleep and wake. With `--files-harness`, a command agent returns files from its microVM. With `--a2a-harness`, two example A2A agents in their own microVMs: one asks the other over A2A, refused while the other is hidden, answered once it is discoverable under the `auto` policy, and again after it went to sleep, which the request wakes. |

```bash
python -m venv /tmp/sdk && /tmp/sdk/bin/pip install --require-hashes --only-binary=:all: -r scripts/adapter-sdk-requirements.txt
python3 scripts/verify-adapter.py --model <a local model with tool calling> --python /tmp/sdk/bin/python \
  --output ./evidence/adapter-live
```


### Streaming qualification on November 21, 2026

The Pi example uses its JSON-mode executable and a Node.js reader that
publishes assistant text deltas. Pi receives the provider's tool events and
stores its session on its data volume. The manifest requests `stream.output`
and `llm.invoke`.

In `TestProductPiStreamsBeforeTheProviderFinishes`, real Pi inside
Firecracker used local Ollama with `forteim-ministral3-text-gpu-8k:20261030`.
The provider connection stayed open after the first text until the SSE client
received the guest's delta. The first public delta arrived after 536 ms. All
21 deltas, concatenated, matched both the result in the final event and the
persisted invocation result. [KVM test](../internal/worker/product_pi_stream_integration_test.go).

The long-model KVM scenario delivered the first fragment before releasing the
provider to finish its 290-second generation and settled the exact usage once.
Another KVM scenario kept sixteen model streams open from one boot. Its
seventeenth call received HTTP 503 with the platform code `unavailable`.
A separate KVM scenario restored the volume during an invocation. Its original
SSE subscriber saw the reset, the second attempt's deltas and the final outcome.
[Long model stream](../internal/worker/product_model_stream_integration_test.go) ·
[Restore during streaming](../internal/worker/product_restore_stream_integration_test.go).

Two local runs of `TestInvocationEventsLoad` on PostgreSQL 18.6 used seven
authenticated boot identities, 100 concurrent model-independent output producers
and 100 concurrent SSE readers. Each run committed 1,000 deltas in 100 sealed
chunks and observed 100 opaque operation notifications. First-delta latency from
the producer release barrier to SSE receipt was 364/392/398 ms and 799/869/871 ms
(p50/p95/max). PostgreSQL wrote 330,912 and 308,200 bytes of WAL during the two
runs. The qualification uses the 150 ms coalescing window and an isolated
database with the product's migrations. The PostgreSQL verifier runs the load
qualification separately from the race-detector suite. To reproduce it, run
`AGENTCAPSULE_STREAM_LOAD=1 go test -count=1 -run=^TestInvocationEventsLoad$ ./internal/api`
against a dedicated PostgreSQL test database. [Load test](../internal/api/events_load_test.go).
