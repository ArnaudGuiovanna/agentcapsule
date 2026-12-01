# Pi for Agent Capsule

This guest/2 harness runs Pi 1.5.0 with a writable workspace in the agent's
encrypted volume. Pi reads mounted corpora under `/corpus`. The four workspace
tools are `read`, `write`, `edit` and `bash`. A model can delete workspace
files through bash. Agent Capsule checks the organization's and agent's
permissions on every call to a peer or model. [Administrator CLI](../../docs/cli.md)

An organization supplies the model provider, its credentials and model aliases.
The default profile uses the OpenAI-compatible adapter, alias `pi-model`, a
32,000-token context window and a 1,024-token maximum output. Set the window
to one the upstream model actually supports. The gateway accepts up to 960 KiB
of serialized request data. This limit counts bytes.

## Tools and returned files

The guest has no network, so the image carries every tool Pi can use. Pi
writes Word, PowerPoint, Excel and PDF documents, charts, images and short
videos with them. `instructions.md` is appended to Pi's system prompt: it
lists the tools, the machine's rules and the convention for returned files.

| Tool | Source |
|---|---|
| Python 3.14 with python-docx, openpyxl, XlsxWriter, reportlab, pypdf, matplotlib, pandas, Pillow and lxml | Ubuntu 26.04 packages |
| python-pptx 1.0.2 | `requirements.txt`: Ubuntu does not package it. pip installs this one wheel by hash, without dependencies, in a separate build stage |
| LibreOffice 26.2 without a display (Writer, Calc, Impress), pandoc 3.7, ImageMagick 7.1, Poppler 26.01 | Ubuntu 26.04 packages |
| FFmpeg 9.1 | `build-ffmpeg.sh`, from the signed upstream release |
| DejaVu, Liberation, Carlito, Caladea, Noto and Noto Color Emoji fonts | Ubuntu 26.04 packages |

Ubuntu packages come from the dated snapshot in `ubuntu.sources`. APT checks
the archive signature and each file's hash. The build uses Node's built-in
root certificates for TLS to the snapshot and ships no certificate store.
Ubuntu's FFmpeg package would add 141 packages and 389 MiB, including Mesa,
LLVM and SDL for its player. This build adds 85 MiB with its six codec
libraries. It has no network protocol, no capture device except the lavfi
generators, and no hardware probing. With x264 this build is
GPL-2.0-or-later, and its source archive is in `/usr/share/doc/ffmpeg`.
Chinese, Japanese and Korean fonts (89 MiB) are not included. The files use
about 1,710 MiB of the 1,920 MiB `harness.ext4` (`.dagger/pi_agent.go`).

The workspace volume is mounted `noexec`, so Pi runs scripts through their
interpreter: `python3 script.py`. The image root is read-only. LibreOffice,
fontconfig and matplotlib keep their settings and caches under `HOME`, on the
agent's volume, and ImageMagick uses `TMPDIR`. Packing sets every timestamp to
1 s after the epoch. The image build compiles Python byte code that skips the
source time check and builds the font cache for that directory time, so
neither is rebuilt at run time. ImageMagick keeps Ubuntu's policy: 1 GiB of
pixel memory, 2 GiB of map and disk cache, 256 megapixels, 32,000 pixels in
each dimension, no indirect `@file` reads and no URL, HTTP or HTTPS delegate.
It has no Ghostscript or SVG delegate, so it reads neither PDF nor SVG.

From v0.1.22, Pi hands a file to the requester by writing it into the
directory named by `AGENTCAPSULE_OUTPUTS_DIR`. Each invocation gets a new,
empty directory, and the platform returns each file left there, up to 1 GiB
per file. Working files stay in the workspace. When the variable is unset,
Pi says that the file cannot be returned.

`agent_discover` finds peers by OASF skill. `agent_ask` submits a question once.
A pending result contains the request ID. After the recipient accepts and
answers, `agent_request_status` retrieves the reply. A later invocation can read
the same task. Agent Capsule's manual inbound consent remains the default.
[Peer requests and permissions](../../docs/adapter.md#other-agents-a2a-endpoint)

## Model profile and compaction

The CLI can attach a typed control part to a direct invocation. The next parts
carry the ordinary prompt and any file information.

```json
{"content":[{"type":"json","json":{"agentcapsule_pi":{"action":"invoke","provider":"capsule-openai","alias":"pi-model","context_window":64000,"max_output_tokens":4096}}},{"type":"text","text":"Read the corpus index and summarize the first document."}]}
```

The provider is `capsule-openai` or `capsule-anthropic`. Settings live in a
temporary directory for this invocation. A direct conversation resumes the
selected provider and alias's session across invocations. The default alias
retains sessions created in v0.1.5. An incoming peer request runs in its own
ephemeral session. Each agent has its own volume.

Pi automatically compacts history when its estimated size crosses the model
window less a reserve of one quarter of that window, capped at 16,384 tokens.
It keeps recent messages up to one third of the window, capped at 20,000.
To read the most recent direct-invocation compaction, send
`{"content":[{"type":"json","json":{"agentcapsule_pi":{"action":"status"}}}]}`.
Add `"conversation":"..."` to the control to read that conversation's
compaction instead.
The command executes locally in the guest. It returns `last_compaction: null`
until a compaction has occurred. A recorded result contains the reason,
outcome and available token counts. Summary text remains in the Pi session.

## Conversations

A control part can name a conversation: 1 to 64 characters among letters,
digits, `_` and `-`. Each conversation has its own Pi session and its own
compaction, separately for each provider and alias. Without a conversation,
the sessions above continue unchanged. The four profile fields are given
together or not at all; without them, the default profile applies.

```json
{"conversation_id":"conv_5f0c2a9e41b7d8c3a6e2f1b0c9d8e7a6","content":[{"type":"json","json":{"agentcapsule_pi":{"action":"invoke","conversation":"conv_5f0c2a9e41b7d8c3a6e2f1b0c9d8e7a6"}}},{"type":"text","text":"Summarize the first document."}]}
```

The platform does not pass the invocation's `conversation_id` label to the
harness. Give the same value in both places: the label lists the
conversation for its requester on every device
([conversations](../../docs/api/agents-assignments.md#conversations)), and
the control selects Pi's session. The session lives in the agent's volume,
under a directory named by a SHA-256 digest of the provider, alias and
conversation. Anyone who may invoke the agent and gives the same value
continues that session. Use an unguessable value, such as the SDK's
`newConversationId()`, on an agent that several people invoke.

## Build and verify

The release publisher builds the locked npm dependency tree from the pinned
Node image. The image build exercises real Pi against loopback model and peer
fixtures, including a complete compaction and a subsequent response.
`instructions.test.mjs` checks that Pi receives `instructions.md`.
`tools.test.sh` runs every tool once as an unprivileged user with an empty
home: Python libraries, LibreOffice conversions of a DOCX, PPTX and XLSX to
PDF, pandoc, FFmpeg (MP4, WebM, GIF and MP3), ImageMagick, Poppler and the
fonts. It runs in the step that builds the font cache, because an image layer
drops a directory's time when nothing else in it changed. It checks that no
tool rebuilds the byte code or the font cache. None of these tests is shipped.
Build both packages from the repository root.

```sh
dagger call pi-agent --release-version 0.1.6 export --path=./build/pi-agent
dagger call corpus-builder --release-version 0.1.6 export --path=./build/corpus-builder
```

For a local development test, set `PI_TEST_BIN` to the absolute path of a Pi
1.5.0 executable and run `node --test examples/pi-agent/profile.test.mjs
examples/pi-agent/instructions.test.mjs`.
[Harness registry and signature verification](../../docs/registry.md)
