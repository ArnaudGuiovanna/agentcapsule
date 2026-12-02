# Run two Pi agents with a shared corpus

The CLI installs the PaaS on the server. The Pi commands require matching CLI and server builds from the v0.1.6 series with a signed Pi catalog. Upgrade a v0.1.5 installation before using them. Pi and the PDF converter are optional signed packages. Each Pi gets a private writable workspace and a read-only view of the selected corpus version. The commands below use Bash and jq.

## Install the host and enable its optional packages

Run these commands on the Linux/KVM server. An existing host can follow the signed update procedure. Keep its current organization and agent IDs when upgrading. [Installation and upgrades](cli-host.md)

```sh
curl -fsSL https://github.com/ArnaudGuiovanna/agentcapsule/releases/latest/download/install.sh | sh
agentcapsule install
agentcapsule host pi enable --corpus-repo ArnaudGuiovanna/compagnon > pi-host.json
```

The last command asks for sudo in a local terminal and writes the receipt to the redirected file. For unattended runs, execute it as root or use `--ssh USER@HOST` with noninteractive sudo. It reads the catalog in the installed release, authorizes the two exact package digests from GHCR and allows the named GitHub repository as a corpus source. It configures the builder and restarts the worker when its settings change. It waits up to 2 minutes for the worker to log that it started, and puts the previous settings back if it does not. The official packages can each use up to 2 GiB. Other registry rules retain their own keys and size limits. Rerun the command with another repository to add a source. Existing agents keep their private volumes. The receipt's `system_image` (`pi-linux@` and the release's version) names the release's guest kernel and initrd, which the worker then offers beside the pairs its agents boot. `pi import` approves that image for good: run `host pi enable` with the CLI of the installed release, whose older versions named the pair of the first installation. From v0.1.22, `host pi enable` refuses a CLI of another release, the receipt names the CLI's release (`cli_release`), and `pi import` refuses a receipt that the CLI of its release did not make. Both errors say to run `agentcapsule self update --to` the installed release first. [The guest after an update](cli-host.md#the-guest-after-an-update) · [A Pi image approved with another guest](#a-pi-image-approved-with-another-guest)

Enroll a platform operator and create an organization with an owner as described in the CLI guide. The commands below use `platform` for the operator context and `learning` for the organization context. Set quotas for two simultaneously active Pi VMs, the temporary builder and their storage (next section). From v0.1.22, the default Pi template gives each agent 2 vCPUs, 2 GiB of RAM and a 10 GiB disk; before, 1 vCPU, 1 GiB and 1 GiB. Build the corpus before starting the two Pi agents on a small host. [Contexts, enrollment and quotas](cli.md#enroll-the-platform-operator-and-hand-acme-to-its-owner)

```sh
agentcapsule --context platform pi import --file pi-host.json
release=$(jq -er .release pi-host.json)
agentcapsule context use learning
```

The import prints the two import IDs and waits until both signed packages are ready. An interrupted import can be resumed by repeating the command. Use `registry show IMPORT_ID` in the platform context to inspect one download.

## Make room for two tooled Pi agents

A tooled Pi agent counts 2 vCPUs and 2,048 MiB of RAM while it runs, plus 256 MiB for its VMM on the host, and reserves a 10,240 MiB disk. LibreOffice needs about 260 MiB during a conversion, and `/tmp` holds a quarter of the agent's memory (512 MiB). A task runs at most one hour. [Tasks of up to an hour](adapter.md#tasks-of-up-to-an-hour)

**The host.** `max_active` is how many VMs run at once on the host: both Pi agents, the other agents that run at the same time, and the corpus builder while it builds. `storage_mib` is the disk that all the agents' volumes of the host may reserve. A new installation reserves 32,768 MiB; one made before v0.1.22 reserved 8,192 MiB unless its profile said otherwise. Run as root on the host:

```sh
sudo agentcapsule host capacity show
sudo agentcapsule host capacity set --max-active 3 --storage-mib 40960
```

`show` prints both values, the vCPUs and memory `set` checks against, and how many VMs of 2 vCPUs and 2,048 MiB fit in them (`--vm-vcpus` and `--vm-memory-mib` choose another size). Without a configured budget, that memory is the memory available now less 10 % of the host's memory; the worker itself gives VMs the whole memory available when it starts. `set` refuses a `max_active` whose VMs of that size would not fit the host's vCPUs and its available memory less 10 % of the host's memory, and a `storage_mib` larger than the file system of the volumes or smaller than what the volumes already reserve. It restarts the worker for `max_active`, and records both values in the installed profile. The worker measures the available memory when it starts: change `max_active` while the agents sleep. [Host capacity](cli-host.md#change-the-capacity-of-an-installation)

**The organization.** For two Pi agents running at once, the organization's quotas need at least `max_active_vms` 2, `max_vcpus` 4, `max_memory_mib` 4,096 and `max_storage_mib` 20,480, on top of what its other agents and the corpus builder use (the builder: 1 vCPU, 2,048 MiB and 512 MiB of disk while it builds). A quota left `null` has no limit. The platform operator reads the current quotas and sets new ones; `quota set` replaces them all. To move two Pi agents from the former size (1 vCPU, 1,024 MiB, 1,024 MiB of disk) to the tooled one, add the difference to each limit that is set:

```sh
agentcapsule --context platform quota show "$ORG" |
  jq '.data.limits
      | .max_vcpus |= (if . == null then null else . + 2 end)
      | .max_memory_mib |= (if . == null then null else . + 2048 end)
      | .max_storage_mib |= (if . == null then null else . + 18432 end)' |
  agentcapsule --context platform quota set "$ORG" --file - --idempotency-key pi-tooled-quotas-1
```

Files the agents return count against the organization's own `max_produced_file_bytes`, 10 GiB by default ([ADR 025](adr/025-produced-files.md)).

## Connect the model and publish the PDF corpus

Supply the API key in a private file containing only its value. Replace the endpoint and model with those provisioned for your account. Reuse the returned alias for both agents.

```sh
provider=$(agentcapsule provider create --name ovh --kind openai_compatible \
  --base-url "$MODEL_ENDPOINT" --auth-mode secret --secret-file "$MODEL_KEY_FILE" \
  --idempotency-key learning-provider-1 | jq -er .data.id)
agentcapsule alias create --alias pi-model --upstream-model "$MODEL_NAME" --provider-id "$provider" \
  --idempotency-key learning-alias-1 --file - <<'JSON'
{"access":"listed"}
JSON
agentcapsule corpus create compagnon --git https://github.com/ArnaudGuiovanna/compagnon \
  --ref main --idempotency-key learning-corpus-1
build=$(agentcapsule corpus build compagnon --ref main --idempotency-key learning-build-1 | jq -er .data.id)
agentcapsule operation wait --type corpus-build "$build"
agentcapsule corpus-build files "$build"
agentcapsule corpus-build index "$build"
agentcapsule corpus-build publish "$build" --version 1 --idempotency-key learning-publish-1
```

Review the conversion results before publishing. A new source repository needs an `agentcapsule-corpus.yaml` at its root. The author can create it with `agentcapsule corpus init DIR` and check it with `agentcapsule corpus lint DIR`. [Corpus format](corpus.md)

## Create the agents and grant access

Use `--a2a` to allow this template to request peer discovery and delegation, subject to the organization's capability policy. Omit the flag for agents that only need the corpus and model. `--vcpus` (1 to 8), `--memory-mib` (128 to 8,192) and `--disk-mib` (64 to 32,768) choose another size than 2 vCPUs, 2,048 MiB and 10,240 MiB.

```sh
template=$(agentcapsule pi template lesson --release "$release" --alias pi-model \
  --corpus compagnon --corpus-version 1 --a2a --idempotency-key lesson-template-1 | jq -er .data.reference)
plan=$(agentcapsule deployment plan --template "$template" --count 2 --active-count 2 \
  --idempotency-key lesson-plan-1 | jq -er '.data | select(.admitted) | .id')
agentcapsule deployment apply --plan "$plan" --idempotency-key lesson-apply-1
agentcapsule operation wait --type deployment "$plan"
agentcapsule agent list
agentcapsule member list
```

Set `PI1` and `PI2` to the two agent IDs, and `MEMBER` to the invoking member's principal ID. Grant the member access. The organization owner also needs an assignment to invoke an agent and read its content.

```sh
for agent in "$PI1" "$PI2"; do
  jq -n --arg p "$MEMBER" '{principal_id:$p,permissions:["invoke","read_content","read_metadata"]}' |
    agentcapsule assignment grant "$agent" --file - --idempotency-key "lesson-access-$agent"
done
agentcapsule agent corpora "$PI1"
agentcapsule agent invoke "$PI1" --file - --watch --text <<'JSON'
{"content":[{"type":"text","text":"Read the Compagnon corpus and write a summary to compagnon.md in your workspace, then read it back."}]}
JSON
```

Each agent can read, write, edit and remove its own workspace files. Deleting a file in PI1's workspace affects only PI1.

## Tools and returned files

From v0.1.22, the Pi package includes Python 3.14 with python-docx, python-pptx, openpyxl, XlsxWriter, reportlab, pypdf, matplotlib, pandas and Pillow, LibreOffice without a display (Writer, Calc and Impress), pandoc, FFmpeg, ImageMagick and Poppler. Its fonts are DejaVu, Liberation, Carlito, Caladea, Noto and Noto Color Emoji. Pi can write Word, PowerPoint, Excel and PDF documents, charts, images and short videos. The agent's machine has no network, so Pi cannot install anything else. Workspace files cannot be executed: Pi runs its scripts through their interpreter. [Pi image](../examples/pi-agent/README.md#tools-and-returned-files)

From v0.1.22, Pi writes each file meant for the requester into the directory named by `AGENTCAPSULE_OUTPUTS_DIR`. Each invocation gets a new, empty directory. The platform returns the files left there with the invocation, up to 1 GiB per file. Working files stay in the workspace. When the variable is unset, Pi says that the file cannot be returned.

The package's `harness.ext4` is 1,920 MiB, within the 2 GiB limit of official packages. Its files use about 1,710 MiB. A LibreOffice conversion of a 30-slide presentation used about 260 MiB of memory.

## Upgrade two existing Pi agents

After the host update, run `host pi enable` and `pi import` as above. Existing agents keep their harness and their guest until an operator moves them. If PI1 and PI2 already have a published corpus, their model grant and member assignments, keep their IDs and bindings. Back up their volumes and finish any active work before restarting them. [Backup and recovery](recovery.md)

From v0.1.22, the Pi package returns files only on the v0.1.22 guest. `agent release` and `agent resize` keep an agent's guest. Move the agents of a deployment with a rollout to a template on the release's `pi-linux` image instead. The template's disk must be the agents' current disk (1,024 MiB for agents created before v0.1.22); grow the disk afterwards (below). Set `PLAN` to the ID of the deployment plan that created PI1 and PI2, and give the corpus, its version and the alias the agents use. The rollout gives each agent the template's harness, guest, vCPUs, memory, corpus versions and model grant; it keeps the agent's volume, workspace and Pi sessions. It stops and boots one agent at a time, and pauses on a failed boot.

```sh
(
  set -euo pipefail
  release=$(jq -er .release pi-host.json)
  template=$(agentcapsule pi template lesson --release "$release" --alias pi-model \
    --corpus compagnon --corpus-version 1 --a2a --disk-mib 1024 \
    --idempotency-key "lesson-template-$release" | jq -er .data.reference)
  roll=$(agentcapsule rollout start "$PLAN" --template "$template" --max-unavailable 1 \
    --idempotency-key "lesson-rollout-$release" | jq -er .data.id)
  agentcapsule operation wait --type rollout "$roll"
  agentcapsule rollout members "$roll"
)
```

On a release that keeps the guest, changing only the harness is enough. Use an organization context authorized to manage and operate the agents. The example upgrades one agent at a time. The release command prints a receipt with the previous harness and the harness selected for the next boot. The sleep and wake commands each return an operation ID.

```sh
(
  set -euo pipefail
  release=$(jq -er .release pi-host.json)
  for agent in "$PI1" "$PI2"; do
    jq -n --arg v "${release#v}" '{harness:{name:"pi-agent",version:$v}}' |
      agentcapsule agent release "$agent" --file - > "upgrade-$agent.json"
    for action in sleep wake; do
      op=$(agentcapsule agent "$action" "$agent" | jq -er .data.operation_id)
      agentcapsule operation wait "$op"
    done
    agentcapsule agent corpora "$agent"
    agentcapsule pi status "$agent"
  done
)
```

From v0.1.22, give the upgraded agents the tooled size: 2 vCPUs, 2,048 MiB of RAM and a 10,240 MiB disk. After the rollout above, the agents already have the vCPUs and the memory, and `agent resize` answers 409: only `agent grow` remains. First make room on the host and in the organization (above). `agent resize` changes the vCPUs and the memory: the worker waits for the agent's work in progress, stops it, and checks the new size with a boot, which also takes the release selected above. `agent grow` then enlarges the disk: the worker archives the volume, restores it at the new size, and expands its file system. Both keep the agent's volume, workspace and Pi sessions, its corpus bindings, grants and assignments. A growth waits for the resize to finish, and a resize for a growth. An agent already at that size answers 409 to the same request. Each command returns an ID to follow.

```sh
(
  set -euo pipefail
  for agent in "$PI1" "$PI2"; do
    roll=$(agentcapsule agent resize "$agent" --vcpus 2 --memory-mib 2048 \
      --idempotency-key "pi-resize-$agent" | jq -er .data.id)
    agentcapsule operation wait --type rollout "$roll"
    grow=$(agentcapsule agent grow "$agent" --size-mib 10240 \
      --idempotency-key "pi-grow-$agent" | jq -er .data.id)
    agentcapsule operation wait --type volume-growth "$grow"
    agentcapsule agent show "$agent" | jq '.data.resources'
    agentcapsule pi status "$agent"
  done
)
```

The growth needs an organization administrator and the host's volume archives, which an installation configures. A guest image without offline expansion ends the growth `refused` with `guest_incompatible`, and the agent keeps its disk. [Resize](api/deployments.md#resizing-one-agent) · [Grow a private volume](api/deployments.md#grow-a-private-volume)

To enable delegation on an older agent that was limited to model and streaming calls, first review `agentcapsule agent capabilities "$PI1"`. The following command adds the two peer capabilities to PI1's own policy. Repeat for PI2 if it should initiate requests too. A receiver can review requests under manual consent.

```sh
agentcapsule agent capabilities "$PI1" |
  jq -e '.data.agent | select(type == "array") | {allowed: (. + ["agents.discover","agents.delegate"] | unique)}' |
  agentcapsule agent set-capabilities "$PI1" --file -
```

## A Pi image approved with another guest

Before v0.1.22, nothing stopped `host pi enable` with an older CLI. Its receipt named the first installation's kernel and initrd as `pi-linux@` and the release's version, and `pi import` approved that image for good. Agents of a template on that image boot the old guest, where Pi returns no files. A later `pi import` of the right receipt answers that the image is already approved with another kernel and initrd (HTTP 409 or 422). Approve the release's pair under another name, then publish the template on that name with `--system-image`:

```sh
(
  set -euo pipefail
  # On the host: the CLI of the installed release writes the right receipt.
  release=$(jq -er .release pi-host.json)
  agentcapsule self update --to "$release"
  agentcapsule host pi enable --corpus-repo ArnaudGuiovanna/compagnon > pi-host.json
  # The platform operator approves the receipt's pair under another name.
  jq -e '.system_image | .reference = "pi-linux-guest@" + (.reference | ltrimstr("pi-linux@"))' pi-host.json |
    agentcapsule --context platform system-image publish --file -
  # The organization publishes its template on that image.
  agentcapsule pi template lesson --release "$release" --system-image "pi-linux-guest@${release#v}" \
    --alias pi-model --corpus compagnon --corpus-version 1 --a2a \
    --idempotency-key "lesson-template-guest-$release" | jq -er .data.reference
)
```

Move existing agents to that template with a rollout, as in [Upgrade two existing Pi agents](#upgrade-two-existing-pi-agents). The first `pi import` requested both package imports just after it approved the image. If one failed or was never requested, import each reference of the receipt's `packages` with `registry import --reference` in the platform context, and follow it with `operation wait --type harness-import IMPORT_ID`.

## Send a question to the second agent

Make PI2 visible to the organization and choose manual consent. Inspect the effective capabilities of PI1. Its organization, template and harness all need to allow the capabilities used by the request. On a host with a restricted organization policy, the owner can inspect the allowed list with `agentcapsule organization capabilities`. To add peer discovery and delegation for that organization while retaining its current permissions, run the following in its owner context.

```sh
agentcapsule organization capabilities |
  jq -e '.data.allowed | select(type == "array") | {allowed: (. + ["agents.discover","agents.delegate"] | unique)}' |
  agentcapsule organization set-capabilities --file -
```

```sh
agentcapsule agent capabilities "$PI1"
agentcapsule directory set "$PI2" --file - <<'JSON'
{"visible":true,"description":"Reviews learning material","skills":[10302],"domains":[111]}
JSON
agentcapsule communication configure "$PI2" --file - <<'JSON'
{"mode":"manual"}
JSON
jq -n --arg id "$PI2" '{content:[{type:"text",text:("Ask agent "+$id+" to review the first point of the Compagnon corpus. Give me the request ID.")}]}' |
  agentcapsule agent invoke "$PI1" --file - --watch --text
agentcapsule communication held "$PI2"
```

Copy the request ID into `REQUEST`. Consent can be given while PI1 is still watching, from a second terminal. To refuse the request, use `communication decline` in place of `accept`.

```sh
agentcapsule communication accept "$PI2" "$REQUEST"
agentcapsule communication explain "$PI2" "$REQUEST"
jq -n --arg id "$PI2" --arg req "$REQUEST" '{content:[{type:"text",text:("Read the reply from "+$id+" for request "+$req+" using agent_request_status.")}]}' |
  agentcapsule agent invoke "$PI1" --file - --watch --text
```

An invocation ID is printed to stderr when watching text. A manager can run `invocation show INVOCATION_ID` to see requests linked to that invocation. An empty `peer_requests` means that the PaaS has recorded no request under its mandate. Use `invocation list "$PI1" --state failed` to recover an earlier ID.

From v0.1.22, PI1's `agent_ask` attaches a brief to its request. PI2's owner sees it only once the person who invoked PI1 shares it, per request or for the whole invocation. PI2's owner then follows PI2's tool steps on the request, and the journal of the files PI2 created, modified or deleted in its workspace. The person who invoked PI1 follows the request's state, PI2's steps without paths, and the reply. These views are API routes for applications; the CLI has no command for them. [What each side sees](api/agents-assignments.md#requests-between-agents-what-each-side-sees)

## Choose a context window

The supplied harness uses the `pi-model` alias for incoming peer requests and for direct invocations without a profile. Its defaults are 32,000 context tokens and 1,024 output tokens. The following example stores a local profile in the selected organization context. Choose values supported by the upstream model and its deployment. Pass the profile on each direct invocation that should use those settings. A different alias also needs a model grant for that agent.

```sh
agentcapsule pi profile set pi-model --provider capsule-openai --context-window 64000 --max-output-tokens 2048
agentcapsule pi profile show pi-model
agentcapsule agent invoke "$PI1" --pi-profile pi-model --file request.json --watch --text
agentcapsule pi status "$PI1"
```

Pi compacts older history automatically. The status command waits for the harness and reads the latest observed compaction and available token counts. It needs the member's `invoke` and `read_content` assignments and works when streaming is disabled. Use `--text` for the raw JSON document. A fresh session can report `null`. The gateway also limits a forwarded request to 960 KiB of encoded data. A token window and a byte limit measure different things.

## Keep separate conversations

Each conversation with a Pi agent has its own session and its own compaction. `--conversation` labels the invocation for the platform's conversation list and names the same conversation in the Pi control part. Use it with `--pi-profile`. Without `--conversation`, invocations continue the agent's single session for that provider and alias, as before. A label is 1 to 64 ASCII letters, digits, `_` and `-`. Anyone who may invoke the agent and gives the same label continues that session; a random label, as below, keeps one conversation from continuing another by chance.

Conversations are separate histories, not a privacy boundary between people. Every conversation's session is a file in the agent's volume, and Pi's `read` and `bash` tools can read them all: anyone who may invoke the agent can have it print another person's prompts and answers, without knowing the label. Only a personal agent, which one person alone may invoke, keeps that person's conversations from others. On a shared agent, every person who may invoke it can reach what it remembers ([ADR 002](adr/002-assignment-revocation.md)).

```sh
conversation=conv_$(openssl rand -hex 16)
agentcapsule agent invoke "$PI1" --pi-profile pi-model --conversation "$conversation" --file request.json --watch --text
agentcapsule conversation list "$PI1"
agentcapsule invocation list "$PI1" --conversation "$conversation"
agentcapsule pi status "$PI1" --conversation "$conversation"
```

`conversation list` shows only your own conversations, even to an administrator. It needs v0.1.22 on the server. [Conversations](api/agents-assignments.md#conversations) · [Pi control part](../examples/pi-agent/README.md#conversations)

To read a conversation on another device, send a `history` control. The platform never returns your prompts and keeps a result 7 days, but Pi's session keeps the whole conversation. The read starts no Pi process and makes no model call. It answers with the prompts and answers as one JSON object, newest page first. Send it without `--conversation` or `--pi-profile`: the control alone names the conversation, so the read does not show up in the conversation's invocation list. The provider and alias select the session: give the conversation's four profile fields, or none for the default `capsule-openai` and `pi-model`, as below. A stopped agent first wakes its VM, and a read waits for an invocation the agent is running. [Paging and answer format](../examples/pi-agent/README.md#history-on-another-device)

```sh
jq -n --arg c "$conversation" '{content:[{type:"json",json:{agentcapsule_pi:{action:"history",conversation:$c,limit:20}}}]}' |
  agentcapsule agent invoke "$PI1" --file - --watch --text | jq .
```
