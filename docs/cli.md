# Administer AgentCapsule from a terminal

Use the portable `agentcapsule` binary on the administrator's workstation. A platform operator installs the PaaS on the Linux host, enrolls a named operator and gives Acme its initial owner. The owner can then administer Acme over HTTPS. MonApp's backend and each signed-in member use their own API credentials.

| Responsibility | Entry point | Where authorization is checked |
|---|---|---|
| Install, upgrade, inspect host services, archive and restore | `install`, `update`, `host`, `archive`, `restore` | On the Linux host. `install`, `host pi enable`, `host oidc` and `host enrollment` can request sudo in a local terminal. Run other host operations as root locally or through `--ssh USER@HOST` with noninteractive sudo |
| Enroll an operator, create an organization, set quotas, approve a system image | Platform context over HTTPS | Platform credential and current revocation state |
| Manage Acme, providers, deployments, MonApp and permissions | Organization context over HTTPS | Organization, role, scopes and effective assignments |
| Accept an invitation, invoke an agent, read a result | MonApp's public HTTP contract | Member's verified OIDC identity and current rights |
| Replace the workstation binary | `self update` | Signature, release digest and local filesystem access |

Install the CLI with `curl -fsSL https://github.com/ArnaudGuiovanna/agentcapsule/releases/latest/download/install.sh | sh`, or choose the CLI for your OS and architecture and verify the downloaded binary against the signed checksums yourself. The install guide describes the host profile, offline assets, checkpointed operations, systemd restart and service, invocation and backup checks. [Release verification](release.md#verify-a-release) · [Host installation](cli-host.md)

## Enroll the platform operator and hand Acme to its owner

The host installer writes a single-use, time-limited enrollment file. Transfer it privately to the intended operator and supply the trusted API CA when the installation uses private PKI. Run the following on the operator's workstation. The example uses a separate context for each environment.

```sh
agentcapsule context add platform-dev --url https://agents.acme.example:9443 \
  --kind platform --ca api-ca.pem
agentcapsule --context platform-dev login --enrollment-file first-enrollment.token
agentcapsule --context platform-dev session show
agentcapsule --context platform-dev doctor
```

On the **owner's** workstation, generate a personal Ed25519 key and send the public identity file to the platform operator. The owner retains the private PEM file. The API binds this public key to Acme and checks current membership on every request.

```sh
agentcapsule identity create --key-file owner.pem --display-name "Acme owner" \
  --output-file acme-owner.json
```

On the **operator's** workstation, create Acme and set its quotas. These shell examples use `jq` to read the JSON responses. Persist returned identifiers and reuse the same idempotency key when retrying a mutation.

```sh
org=$(agentcapsule --context platform-dev organization create --name Acme \
  --owner-file acme-owner.json --idempotency-key create-acme | jq -er '.data.id')
agentcapsule --context platform-dev quota set "$org" --file - --idempotency-key quota-acme-1 <<'JSON'
{"max_agents":20,"max_active_vms":3,"max_vcpus":6,"max_memory_mib":2048,"max_storage_mib":4096}
JSON
```

On the owner's workstation set `org` to the returned organization ID, add Acme and log in. A signing-key context mints short-lived proofs as needed. Organization contexts also accept a private access-token file containing an API token with `org:read`. The client verifies its organization before using it.

```sh
agentcapsule context add acme-dev --url https://agents.acme.example:9443 \
  --kind organization --organization "$org" --ca api-ca.pem
agentcapsule context use acme-dev
agentcapsule login --key-file owner.pem
agentcapsule team create --name Support --idempotency-key create-support
```

A platform operator can rotate their session with `session renew` and invalidate it with `logout`. If an exchange response is lost, repeating the command recovers the credential already persisted privately on the workstation. Sessions renewed from one enrollment form a chain: revoking one (`session revoke ID`) revokes the sessions renewed from it, and no session of the chain lasts beyond 30 days after the enrollment. Then `session renew` answers 409 `expired`: issue a new enrollment with `agentcapsule host enrollment issue --ssh admin@host --output-file enrollment.token` and log in again with `login --enrollment-file enrollment.token` within 15 minutes. The command runs `agentcapsule-admin issue-enrollment` on the host for the installation's platform account and writes the single-use proof only to that new private file. Organization logout clears the local login. Membership and issuer revocation are separate server operations.

## Follow an invocation as it streams

```sh
agentcapsule agent invoke "$agent" --file request.json --watch
agentcapsule invocation watch "$invocation" --text
```

The first command submits once and follows the returned invocation. The
second attaches to existing work. Both write one JSON object per event
to stdout, for example `{"version":1,"event":"delta","data":{"seq":1,"text":"Hello"}}`.
Add `--text` for the deltas' text alone. Use JSON lines to handle a
`reset`, which discards the previous attempt's output.

The client reconnects after a cut using the last complete event ID. Idle
connections time out after 45 seconds. Completion exits with 0, a failed,
expired, canceled or permanently lost invocation or a revoked subscription
with 5, and an interrupt with 130. HTTP refusals retain the usual exit
codes 3 (authentication or authorization) and 4 (other HTTP errors).

For the signed Pi harness, the PDF converter, per-model settings and a peer request with manual consent, follow the [two-agent CLI walkthrough](pi.md).

## Download the files an agent returned

From v0.1.22 an agent may return files with its answer, up to 1 GiB each ([produced files](api/agents-assignments.md#produced-files)). The member who invoked it lists them and saves one:

```sh
agentcapsule invocation files "$invocation"
agentcapsule invocation download "$invocation" file_3f9a0c2e7b1d4a6f8e2c5b7a9d0f1e3c --output-file report.pdf
```

`invocation files` prints each file's `id`, `name`, `media_type`, `size`, `sha256` and `expires_at`. `invocation download` reads the file's size and SHA-256 from that list, mints a download link, and streams the body to a new private file (mode 0600): it never overwrites a file, and never prints the file's bytes or the link. A cut or stalled connection (2 minutes without a byte) resumes on a new link with a `Range` request from the bytes already saved. At the end the CLI checks the size and the SHA-256, then prints `{"invocation_id","id","name","media_type","size","sha256","path"}`. A digest that differs, a 4xx answer or four attempts in a row without progress remove the partial file and exit non-zero. The partial file is removed only while the destination path still names it: a file moved or put there meanwhile is left alone, and the command fails. Run it again to start over.

## Select inference and provision a pool

1. From the verified release manifest, publish the kernel and initrd pair that the organization will use. The reference in this example is `ubuntu@1`. Check that the worker reports the approved image.

   ```sh
   jq -e '{reference:"ubuntu@1",kernel_digest:("sha256:" + .sha256.vmlinux),initrd_digest:("sha256:" + .sha256["product.initrd"])}' agentcapsule-bundle.json > image.json
   agentcapsule --context platform-dev system-image publish --file image.json
   agentcapsule --context platform-dev system-image list
   ```

   The installed starter harness is named `starter`, version `1.0.0`. Import an additional signed harness with `registry import --reference REGISTRY/REPOSITORY@sha256:DIGEST`, then `operation wait --type harness-import IMPORT_ID`. [Image and template bodies](api/deployments.md) · [Registry](registry.md)
2. Create the provider, alias and budget under Acme. Supply a provider's secret with `--auth-mode secret --secret-file PATH`, or choose `--auth-mode none` for an endpoint that accepts unauthenticated calls. The production worker requires TLS and uses its configured egress allowlist for internal endpoints. [LLM API](api/llm.md) · [Transport and worker policy](install.md#model-providers-on-internal-addresses)
3. Publish a template and apply a capacity plan. The example keeps one VM warm and reserves persistent storage for all three. Save the same plan ID across retries. Inspect the plan's `admitted` flag and per-resource quantities before applying.

```sh
provider=$(agentcapsule provider create --name internal --kind openai_compatible \
  --base-url https://models.acme.example/v1 --auth-mode none | jq -er '.data.id')
agentcapsule alias create --alias support-model --upstream-model acme-support \
  --provider-id "$provider" --file - <<'JSON'
{"access":"listed"}
JSON
agentcapsule budget create --file - <<'JSON'
{"alias":"support-model","period":"day","limit_tokens":50000,"mode":"hard"}
JSON
agentcapsule template publish --file - --idempotency-key support-rev-1 <<'YAML'
name: support
system_image: ubuntu@1
harness: {name: starter, version: 1.0.0}
resources: {vcpus: 1, memory_mib: 256, data_volume_mib: 128}
capabilities: []
YAML
plan=$(agentcapsule deployment plan --template support@1 --count 3 --active-count 1 \
  --idempotency-key support-batch-1 | jq -er '.data | select(.admitted) | .id')
agentcapsule deployment apply --plan "$plan" --idempotency-key apply-support-1
agentcapsule operation wait --type deployment "$plan"
agentcapsule pool create assistants --deployment "$plan" --idempotency-key pool-assistants
```

In this example the deployment creates three private volumes and maintains one active application VM when capacity permits. Inspect `active_count` and `active` with `agentcapsule deployment show "$plan"`.

The starter echoes text. For inference use an imported model-capable harness, request `llm.invoke` in its template's `capabilities` and select `llm_profile: support-model`. The worker resolves the alias, checks the agent grant and budget, then contacts the selected endpoint. Use `alias grant` or `alias revoke` for an individual agent. A forwarded request may use only its API's plain fields and the agent's own tools; `alias request-policy support-model --file policy.json` names the provider-executed tools and cost-changing options the alias allows, and its output cap (`{"allowed_tool_types":["web_search_20250305"],"max_output_tokens":8192}`). `provider rotate PROVIDER_ID --secret-file PATH` replaces that provider's private key. Give a dedicated provider its own alias when it needs an independent key. Check the catalog with `host diagnose llm --organization ORG_ID --alias support-model`, then verify a generation with an assigned member's `agent invoke AGENT_ID --file request.json`, `operation wait --type invocation INVOCATION_ID`, `invocation result INVOCATION_ID` and `llm usage`.

## Register MonApp and verify Alice's access

MonApp is the example client application for the fictional organization Acme. In this scenario a member signs in to MonApp and can use a personal assistant and the team's shared Support assistant. Substitute your application's name, issuer and callback URI when configuring your own environment. The command-line acceptance client exercises this user journey over HTTPS. [Acceptance client](../examples/monapp/verify.py)

With the bundled identity provider, the platform operator creates MonApp's client and its members from the workstation, without the Keycloak console. The client gets the settings of the bundled `monapp` client: a public client, code flow with S256 PKCE, the eleven application scopes, the members' names in the access token (`profile`), the `agentcapsule-api` audience, and the exact redirect URIs. Their origins may call the token endpoint from a browser. `user create` gives the member an enabled account and a verified email; `--temporary-password` asks for a new password at first sign-in. The CLI reads passwords on the workstation from a private file or standard input, never from the command line. Rerunning either command with the same settings reports `unchanged`. [Host commands](cli-host.md#identity-provider)

```sh
agentcapsule host oidc client create monapp --redirect-uri https://monapp.acme.test/signin/callback \
  --ssh admin@host > monapp-client.json
agentcapsule host oidc user create alice --email alice@acme.test --first-name Alice --last-name Martin \
  --temporary-password --password-file alice-initial.txt --ssh admin@host
fingerprint=$(jq -er '.signing_keys[0].key_fingerprint' monapp-client.json)
```

The client's answer gives the issuer and the fingerprint of each signing key in `signing_keys`. Hand the fingerprints to Acme's owner through a trusted channel. The platform operator approves the issuer and client ID for Acme first; until then registration answers 403 `application_client_not_approved`:

```sh
agentcapsule --context platform-dev organization approve-client "$org" --file - --idempotency-key approve-monapp <<'JSON'
{"issuer":"https://identity.acme.test/realms/agentcapsule","client_id":"monapp"}
JSON
```

Put the registration document in `monapp.yaml` and the policy in `arrival.yaml`. Use the real pool, shared agent and team IDs. Leave `verification_keys` out of `monapp.yaml`: `app register` then reads the issuer's discovery document and keys over HTTPS, with `--issuer-ca` for a private CA. It prints the key ID and RFC 7638 fingerprint of each RS256 signing key and asks for confirmation in a terminal. Elsewhere, pass each fingerprint with `--key-fingerprint SHA256:...`. A missing, extra or unpublished fingerprint refuses the registration. A file with `verification_keys` is registered as written. Give the backend access to the private registration output. Hand the developer the output of `app connection` after applying the policy. It includes the API origin, discovery URL, audience, client ID, redirects, PKCE method, the scopes to request and each applied policy with its allowed teams and managers. A manager needs a policy ID and one of its teams to invite. [Registration and policy examples](api/applications.md) · [Handoff schema](api/app-connection.schema.json) · [Installation realm](../deploy/oidc/README.md)

```sh
agentcapsule app register monapp --config monapp.yaml --issuer-ca oidc-ca.pem \
  --key-fingerprint "$fingerprint" --output-file monapp-backend.json
app=$(jq -er '.data.id' monapp-backend.json)
policy=$(agentcapsule assignment-policy plan --file arrival.yaml | jq -er '.data.id')
agentcapsule assignment-policy apply --plan "$policy"
agentcapsule app verify "$app" --issuer-ca oidc-ca.pem
agentcapsule app connection "$app" --output-file monapp-public.json
agentcapsule access explain --member "$alice" --agent "$shared_agent"
```

Run `app verify APP_ID` in the organization's context after registration or rotation. It reads the registration from that installation, fetches the issuer's HTTPS discovery document and checks each pinned RS256 signing key against the published JWKS. A disabled registration, a changed key or an explicitly incompatible code flow or PKCE method fails the check. Supply `--issuer-ca` for a private issuer CA, or omit it for the operating system's trust store. The API and issuer may use different CAs. A provider can omit its optional PKCE metadata, in which case the result reports `advertised_pkce: unadvertised`. Use the member sign-in scenario below to verify an actual token's audience, claims and the client's registered callback. `app show` and `app connection` remain available for inspecting a disabled registration.

The HTTP guide covers inviting Alice and Bob, concurrent acceptance, private results, changing teams, and departure. A new activation can be followed with `operation wait --type activation --app APP_ID ACTIVATION_ID`. On departure, read the admitted-work counts. Use an audit-authorized identity to inspect each returned revocation ID with `revocation show ID` or wait for its confirmation with `operation wait --type revocation ID`. The primary enforces the revocation immediately. For a membership revocation with a configured standby, `pending` means the replica has yet to record it. Once the replica catches up, the CLI returns the `confirmed` receipt and its timestamp. A single authority can confirm locally, and bearer-token revocations can also be confirmed under the degraded-mode policy. Rotate the backend token with `app rotate APP_ID --output-file monapp-next.json` or revoke the whole integration with `app revoke APP_ID`. [HTTP scenario and runner](api/applications.md) · [Revocation semantics](api/README.md#revocations-pending-and-confirmed)

## Prepare a corpus repository

A content author keeps documents for a corpus in a Git repository, with the manifest `agentcapsule-corpus.yaml` at the corpus's path. Two commands check that directory on the author's machine. Like `identity`, they need no context and call no API. They send nothing over the network and run no other program. [Corpus formats](corpus.md)

```sh
agentcapsule corpus init ./finance-l3 --title "Corporate finance, year 3" --language fr
agentcapsule corpus lint ./finance-l3
```

`corpus init DIR` writes a commented manifest into `DIR` and creates `DIR` when needed. The manifest keeps every file and turns on no processing step. The command never replaces an existing manifest. `--title` defaults to the directory's name and `--language` to `en`.

`corpus lint DIR` reads the manifest and the files below `DIR` as a build would. Its `data` gives:

- `files`: the kept files, each with its `kind`, `bytes` and measures (`pages`, `slides`, `sheets`, `seconds`, `tokens`); `lfs` for a Git LFS pointer;
- `ignored`: every other file with its `reason`, and the `step` that a `step_disabled` file needs;
- `totals`: files seen, kept and ignored, bytes, files by kind, pages, slides, sheets, images, seconds of audio and of video, estimated text tokens, `unmeasured` files and Git LFS objects;
- `aliases` named by the manifest, `warnings`, and `errors` with their closed `code` and `field`.

Lint reads only headers and indexes. A measure it cannot read cheaply counts as `unmeasured`. When a build would refuse the directory, `valid` is `false`. The command prints its report and then exits with code 1.

## Diagnose and maintain

| Observation | Command | What to check |
|---|---|---|
| Readiness, queue and storage | `status --watch`, `doctor` in a platform context | Host sample age, storage pressure, failing jobs and the next check |
| Host-level service state | `host diagnose alerts`, `host diagnose metrics --service worker` | systemd transitions and current Prometheus samples |
| Container images after an install or update | `host diagnose images` | Check `verified` and each service's container state, immutable image ID and expected OCI configuration digest. The schema initializer must have exited with code zero. |
| Filtered service events | `host diagnose journal --service api --request-id ID` | Timestamp and event names for the request |
| Find a failed invocation | `invocation list AGENT --state failed`, then `invocation show ID` | Recorded error code and, for organization agent managers, peer requests submitted during that invocation |
| Follow your conversations with an agent | `conversation list AGENT`, then `invocation list AGENT --conversation ID` | Your own conversations, the most recently active first, and the invocations of one. `agent invoke AGENT --conversation ID` adds a message to it ([conversations](api/agents-assignments.md#conversations)) |
| Held or delayed exchange | `communication explain RECIPIENT_AGENT REQUEST_ID` | Directory state, visibility at submission, current mandate, consent, outward delivery, attempts and return delivery |
| The organization's directory | `directory list [--search TEXT]`, then `directory visibility AGENT --visible false` to hide one | The agents every member sees, with their owner or team and consent; a hidden agent is not listed, not found by other agents and receives no new request ([directory](api/agents-assignments.md#the-organizations-directory)) |
| Let an application's managers create agents | `app-template approve APP --template support@3 [--max-agents 20]`, `app-template list APP`, `app-template revoke APP APPROVAL` | The template revisions the managers create their teams' agents from, and how many agents each holds; a revoked approval allows no new agent, those created stay ([managed agents](api/applications.md#create-and-manage-a-teams-agents)) |
| Rename an agent | `agent rename AGENT "Pi de Melvin"` | 1 to 60 characters, no invisible or bidi characters; names are not unique. Set its consent with `communication configure AGENT --file inbound.json` ([names](api/agents-assignments.md#names-and-the-owners-settings)) |
| Backup status | `host diagnose backups` | Repository status and latest successful backup time |
| Export for support | `support export --output-file report.tar.gz` | Versioned aggregate `diagnostics.json` with an observation timestamp |
| Resize one agent | `agent resize AGENT --vcpus 2 --memory-mib 512` | Follow its authenticated validation boot with `rollout show ID` or `operation wait --type rollout ID` |
| Deploy a new guest revision | `rollout start DEPLOYMENT --template support@2 --max-unavailable 1` | `rollout members ID` reports requested and last verified revisions. Fix a canary failure and run `rollout resume ID` |
| Change data volume size | `agent grow AGENT_ID --size-mib 192` | Follow `operation show --type volume-growth ID` for the archive, restore and stage |
| Change the host's capacity | `host capacity show`, `host capacity set --max-active 3 --storage-mib 40960`, as root on the host | VMs that fit the host's vCPUs and memory, then `host operation show host_ID`. [Host capacity](cli-host.md#change-the-capacity-of-an-installation) |
| Update the server or recover | `update plan`, `update apply`, `host operation wait`, `restore test`, `restore apply` | Verify the backup repositories and maintenance results in the host operation |

## Script contract

`agent invoke AGENT --file FILE --watch --text` streams the agent's words to standard output. Standard error gives the invocation ID as soon as the server accepts it. A terminal failure exits with code 5 and reports a reason. `agent_failed` means the harness reported failure and supplied no further detail. `unknown` means the CLI has no recognized reason for this outcome.

To trace a handoff, run `agentcapsule invocation show ID` with an organization agent-manager credential. Each item of `data.peer_requests` gives the recipient, the request ID and its current state. `PENDING_APPROVAL` awaits consent, `DECLINED` records a refusal and `REPLIED` records the recipient's reply. Pass the recipient and request IDs to `agentcapsule communication explain` to check delivery of the reply. An empty array means that no admitted request is currently retained for this invocation. Attempts rejected before admission create no request. Older servers and credentials without agent-management rights omit the field.

Remote commands emit one JSON object with `version: 1`, `observed_at`, `data` and, when available, the context and HTTP request ID. Watch mode emits one object per line. The host helper uses the separate `agentcapsule.host/v1` schema. `--json` and `--non-interactive` are suitable for unattended jobs. `agentcapsule help` lists the named routes. A raw JSON API request uses `api METHOD /v1/path`. The release binary checks the API major version and CLI wire protocol before sending a credential.

Use `--file PATH`, `--config PATH` or `--file -` for JSON or a single YAML object. Store private inputs in a restricted file or send them on standard input. Commands issuing credentials require an unused `--output-file`. Mutations identify their destination and idempotency key on standard error. Retain that key to retry the same operation after a network interruption. Personal keys and context files belong to the local user. Set `AGENTCAPSULE_CONFIG_DIR` to an absolute private directory to isolate an automation environment.

| Exit code | Meaning |
|---|---|
| 0 | Command completed successfully, or a requested read returned the recorded state |
| 1 | Local configuration, transport or host helper failed, or `corpus lint` found a source that a build would refuse |
| 2 | Invalid remote CLI syntax |
| 3 | API returned 401 or 403 |
| 4 | Other HTTP refusal, including quota conflict or an invisible resource |
| 5 | A followed operation failed, expired or paused |
| 130 | Interrupted while waiting |

After a volume restore, `operation wait --type invocation ID` continues polling the same invocation if the server queued a rerun. A `lost` response with an `error_code` means the server skipped the rerun. The CLI prints that response and exits with code 5.

The storage, wire protocol and binary release each carry their own version. The server verifies the complete PostgreSQL migration ledger on startup. The host update operation performs schema migration within its maintenance window. Use the tested restore path when an older binary cannot read the installed schema. [Host update](cli-host.md#update-and-recovery) · [Recovery](recovery.md)

## Acceptance checks

| Actor and transport | Commands or HTTP action | Observable result |
|---|---|---|
| Linux host administrator, locally or over SSH | `install`, `host operation resume`, `host operation wait` | An invalid signature stops activation. Resumption keeps the existing authorities. The installed worker returns the starter's echo after a restart. [Host guide](cli-host.md) |
| Content author, locally | `corpus init`, `corpus lint` | Lint recognizes each type, lists ignored files with their reason and estimates the volumes, with no context or network. [CLI corpus test](../cmd/agentcapsule/corpus_test.go) · [Scan test](../internal/corpuspkg/source/scan_test.go) |
| Platform operator, HTTPS | `login`, `session renew`, `organization create`, `quota set` | The enrollment works once, renewal invalidates the old token, and Acme's owner can sign into a separate context. [CLI entry-point test](../cmd/agentcapsule/session_linux_test.go) |
| Organization administrator, HTTPS | `template publish`, `deployment plan`, `deployment apply`, `pool create` | Over-quota batches reserve nothing. An interrupted admitted batch resumes with one encrypted volume per agent. [Database and KVM measurements](api/deployments.md#measured-deployment-on-wsl2-with-kvm) |
| Organization administrator and assigned member, HTTPS | `registry import`, `alias grant`, `agent invoke`, `invocation result` | Import reaches READY. The member gets a response from the chosen model and the provider usage reflects it. [LLM API](api/llm.md) |
| Application owner, backend and members, HTTPS | `app register`, `assignment-policy apply`, then invite, accept, invoke and change membership | Alice and Bob retain distinct personal agents across retries. Bob cannot read Alice's response, and Alice loses team access after transfer. [Reference client and expected results](api/applications.md) |
| Organization administrator and platform operator, separate HTTPS contexts | `communication explain`, `doctor`, `support export` | The organization sees the reason for a held request. The platform archive contains aggregate worker observations and respects the content boundary. [Support archive test](../cmd/agentcapsule/status_test.go) |
| Organization administrator, HTTPS | `rollout start`, `rollout resume`, `agent grow` | A bad canary pauses the update. Resumption reports authenticated boots on the new revision, and restored data survives an offline disk expansion. [Rollouts and volume growth](api/deployments.md#updating-a-deployed-template) |
| Linux host administrator and CLI operator | `update apply`, `restore test`, `restore apply`, `self update` | The updated services can invoke an agent. Recovery preserves revocations and personal volume ownership. The CLI reports its new version after replacement. [Recovery procedure](cli-host.md#update-and-recovery) |


## Build and publish a corpus

Prepare a source repository with `agentcapsule corpus init DIR`, edit its
manifest and inspect the selection with `agentcapsule corpus lint DIR`.
Use an organization context with `corpus:manage` for the build.

```sh
agentcapsule source-credential create --name school --kind gitlab \
  --host gitlab.example.org --secret-file - < school-readonly.token
agentcapsule corpus create finance --git https://gitlab.example.org/school/finance \
  --ref main --path cours --credential school --idempotency-key finance-create
build=$(agentcapsule corpus build finance --idempotency-key finance-build-7 | jq -er '.data.id')
agentcapsule operation wait --type corpus-build "$build"
agentcapsule corpus-build files "$build" --status failed
agentcapsule corpus-build index "$build" --output-file INDEX.md
agentcapsule corpus-build try "$build" --agent "$test_agent" --mount finance
agentcapsule corpus-build publish "$build" --version 3 --idempotency-key finance-v3
agentcapsule corpus versions finance --include-deprecated
```

Corpus names and source credential names are resolved in the current
organization. You can also pass their IDs. For a public custom forge include
`--kind github` or `--kind gitlab`. A build can override the source ref
with `--ref` or pin a commit with `--commit`. Use `corpus-build show`
for counters and costs and `corpus-build review` for available review
files. Exporting the index creates a new private Markdown file. Without
`--output-file` the CLI returns its text in the JSON envelope.

The wait exits with 0 at REVIEW or PUBLISHED, 5 at FAILED, CANCELED or
EXPIRED, and 130 on interrupt. Bind a published release in the template's
`corpora` array or use `agent set-corpora AGENT --file bindings.json`.
The guest applies the binding at its next boot. Use `agent corpora AGENT`
to inspect it and `corpus-release deprecate RELEASE_ID` to close a
release to new bindings. [Corpora](corpus.md) · [HTTP API](api/corpora.md)

### Follow a corpus build as it converts files

```sh
agentcapsule corpus-build watch "$build"
```

The command writes JSON lines for phase changes and the start or end of
each conversion. The step `file-12`, for example, identifies the same
file at both points. Its label carries the source-relative path. The
client resumes after the last step it printed if a connection breaks.
REVIEW and PUBLISHED exit with 0. FAILED, CANCELED, EXPIRED or a revoked
subscription exit with 5. An interrupt exits with 130. The caller needs
the same authorization as a review reader. Use
`operation wait --type corpus-build` when phase-level metadata is sufficient.
