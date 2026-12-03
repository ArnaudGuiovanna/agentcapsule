# Scripts: builds, checks and campaigns

Current Go code lives in `cmd/` and `internal/`. Runners work on a frozen copy
of the sources and write their evidence (logs, `summary.json`, digests) to a
fresh `--output` directory, never overwritten. When `--output` is omitted, the
default is `./_evidence/<timestamp>` (git-ignored; Go tooling skips `_` directories, so the frozen source copies never reach `go test ./...`). Replace the `<...>`
placeholders below with paths from your environment.

## Prerequisites

- Linux amd64.
- **Go 1.27.4**, Python 3.10+ (3.11+ for `verify-interop.py`) and a C compiler
  (CGO and the race detector are on).
- libcryptsetup headers (`libcryptsetup-dev`) and the shared library
  `libcryptsetup.so.12`. If the headers are not installed system-wide, extract
  them into a private tools directory and pass it with `--native-tools`
  (`<tools-dir>` below). `internal/volumestore` links the library by file name
  (`-l:libcryptsetup.so.12`), a flag Go refuses in a `#cgo` directive unless
  `CGO_LDFLAGS_ALLOW` allows it. The scripts that compile it set
  `CGO_LDFLAGS_ALLOW='-l:libcryptsetup\.so\.12'` themselves, since `sudo` drops
  the caller's environment; for your own `go` commands, run
  `go env -w CGO_LDFLAGS_ALLOW='-l:libcryptsetup\.so\.12'` once.
- PostgreSQL (server binaries), for `verify-postgres.py` and the PostgreSQL
  phases of the KVM runners.
- For the backup qualifications: Docker, OpenSSL, OpenSSH's client,
  pgBackRest 2.50 and rclone 1.60.1. `fetch-backup-tools.py` gets the last two
  without root ([below](#backup-qualifications)). The shipping run also needs
  `systemd-analyze` and `systemd-sysusers`.
- For KVM campaigns: access to `/dev/kvm`, Firecracker 1.17.0 (the downstream
  build produced by `build-firecracker.py` plus the upstream binary used as a
  negative control), a guest kernel (`build-guest-kernel.py`) and a guest image
  (`build-product-guest.py` or `build-control-guest.py`). The jailer and cgroups
  require **root**.

Do not run `go test ./...` at the repository root with sources outside
`cmd/` and `internal/`; use the runners below.

## Scripts

| Script | Purpose |
|---|---|
| `check-go.py` | Go tests with race detector, no PostgreSQL or KVM |
| `test_check_go.py` | Unit tests of `check-go.py` |
| `check-repo-hygiene.py` | Rejects new tracked files with a personal absolute path or Go sources committed under `_evidence/` (baseline: `hygiene-baseline.json`); runs `check-model-projections.py` and `check-acceptance.py` |
| `check-model-projections.py` | Fails when a run or witness of `spec/*.qnt` is missing from [spec/projections.md](../spec/projections.md), when the table names a Go test that does not exist, when an ITF case it names is not replayed from the pinned trace and model copy, or when a copy of a model is stale ([spec/pinned-models.json](../spec/pinned-models.json)) |
| `test_check_model_projections.py` | Unit tests of `check-model-projections.py` |
| `check-model-runs.py` | Needs Quint (`npm ci --prefix spec`): `quint test` of every run of the models, and every fixed schedule of the ITF fixtures replayed on the current model with the pinned states and refusals; run by CI |
| `test_check_model_runs.py` | Unit tests of `check-model-runs.py`, with a fake Quint |
| `check-models.py` | The bounded and exhaustive checks of the formal models, one at a time: Apalache and TLC through `quint verify`, each against the result the repository expects (a witness schedule and a broken configuration must fail); refuses to pass on a timeout or a missing tool; see [spec/README.md](../spec/README.md#bounded-and-exhaustive-checks) |
| `test_check_models.py` | Unit tests of `check-models.py`: every witness schedule and every module of the checkers' files has a check, the reading of Quint's output, the refusal of a missing or changed tool |
| `check-acceptance.py` | Fails when an MVP requirement of [docs/product.md](../docs/product.md) has no row in [docs/acceptance.md](../docs/acceptance.md), when a met row cites no test, or when a cited test or file does not exist |
| `test_check_acceptance.py` | Unit tests of `check-acceptance.py` |
| `verify-install.py` | The install from scratch, without root: builds every binary, installs them into a throwaway prefix, then follows [docs/bootstrap.md](../docs/bootstrap.md) and [docs/install.md](../docs/install.md) (PostgreSQL, migration, platform credential, the API over HTTPS, an organization and its trust, the authority service, the worker's preflight) and ends with a call by the organization's owner; see [below](#install-from-scratch) |
| `test_verify_install.py` | Unit tests of `verify-install.py`'s reading of the worker's preflight |
| `verify-postgres.py` | Go/race tests against a private, owned PostgreSQL cluster, with crash/WAL recovery; optional live LLM phase |
| `load-test.py` | Load test of the API and the worker against a private PostgreSQL (or `--dsn`), without KVM or root: invocations at each rate in turn, delivered by real worker passes to the mock runtime; admission latency, queue age, backlog, dead letters, refusals and the limit observed; see [docs/worker.md](../docs/worker.md#load-test) |
| `fetch-backup-tools.py` | Fetches the pinned pgBackRest 2.50 and rclone 1.60.1 packages from Ubuntu mirrors, with the fixed snapshot as fallback. Checks each SHA-256, extracts the tools and runs them. See [backup qualifications](#backup-qualifications). |
| `test_fetch_backup_tools.py` | Unit tests of `fetch-backup-tools.py`, with small packages built on the spot and no network |
| `verify-backups.py` | Continuous WAL archiving with pgBackRest to S3 and SFTP (Docker, pinned images): loss bound, restore from each store, no clear text, and the base-backup freshness written for node_exporter; then the standby: replay from the SFTP directory and from S3, a disaster and a promotion (rows lost, promotion time), the new primary's own repository |
| `test_backup_metrics.py` | Unit tests of `deploy/backup/agentcapsule-backup-metrics.py` (base-backup freshness for node_exporter) |
| `verify-archive-shipping.py` | Shipping the volume archives with rclone 1.60.1 to S3 and SFTP (Docker, the images of `verify-backups.py`), archives captured by the platform's code (`--go`): first ship, a second run that writes nothing, a killed upload and a network cut, a changed archive, the metrics with a store stopped, a fetch from each store alone (byte-identical, opened by the restore authority), no clear text in either store (with a control), retention by age; then the standby's replay metric on a real standby (`--pg-bin`), and `systemd-analyze verify` of the units; with `--restore-from-copies --native-tools <dir>`, a lost host's agent restored from the stores' copies (ADR 020); see [docs/recovery.md](../docs/recovery.md#qualify-the-shipping) |
| `test_archive_ship.py` | Unit tests of `deploy/backup/agentcapsule-archive-ship.py`, with a fake rclone standing for the stores |
| `verify-failover.py` | The failover exercise of ADR 004 for the database and the API, on one machine (Docker, the images and the stores of `verify-backups.py`, which it shares): a client writes through `agentcapsule-api` (`--go`, production mode over HTTPS), the primary is killed, then the failover is timed from the decision to the first authenticated write on the standby (RTO), and the acknowledged writes lost are measured against the window to announce (RPO); then the standby takes the lost host over (`take-over-host`, ADR 020); see [docs/recovery.md](../docs/recovery.md#qualify-the-failover) |
| `test_verify_failover.py` | Unit tests of the failover exercise's loss assessment: what the standby lacks against the announced window |
| `test_standby_metrics.py` | Unit tests of `deploy/standby/agentcapsule-standby-metrics.py` (the standby's replay for node_exporter) |
| `verify-alerts.py` | The alert rules: every metric they use is registered by the code or declared by a textfile script (base backups, archive shipping, the standby's replay), with its label values; every rule has a promtool case where it fires and one where it stays silent; with a pinned Prometheus image, `promtool check rules` and `promtool test rules` |
| `verify-runtime.py` | Real Go host-driver/KVM tests (root orchestration; optional PostgreSQL placement checks): the tests of `internal/runtime`, then only the KVM tests of `internal/worker`, each listed by the script; see [below](#kvm-campaigns-root) |
| `test_verify_runtime.py` | Unit tests of `verify-runtime.py`: every KVM test of `internal/worker` is listed, the selection leaves the ordinary tests out, the evidence goes back to the user who ran `sudo` |
| `verify-product-guest.py` | Reusable encrypted guest under jailed Firecracker (root, KVM) |
| `verify-vm-isolation.py` | Disposable jailer isolation tests (root) |
| `verify-vm-storage.py` | Disposable Firecracker/KVM storage lab |
| `verify-adapter.py` | Live qualification of `capsule-adapter`'s model endpoint: the official OpenAI and Anthropic SDKs (`adapter-sdk-requirements.txt`), an unmodified agent and, with `--pi`, Pi, through the platform's gateway code to a real provider (a local Ollama); see [docs/adapter.md](../docs/adapter.md) |
| `verify-interop.py` | Qualifies the pinned A2A/OASF/Directory/SLIM profile: the libraries, and with `--services` the private services of `deploy/interop` (Docker Compose) and the platform's SLIM bridge (`runtime/slimbridge`) against them; see [docs/interop.md](../docs/interop.md) |
| `build-firecracker.py` | Builds the pinned Firecracker variant with VMM-owned file locks |
| `build-guest-kernel.py` | Builds the pinned guest kernel with device-mapper/dm-crypt, without root |
| `test_build_inputs.py` | Unit tests of the input checks of `build-firecracker.py` and `build-guest-kernel.py`, also under `python -O`, and that no script checks with `assert` (which `python -O` drops) |
| `test_build_firecracker.py`, `test_build_guest_kernel.py` | Unit tests of the two builds, run from a copy with their own pins and a recorder in place of Cargo, patch and make: the commands and environment of each phase, the pins checked before any use, what each records, and the stop on a wrong input or a failed phase |
| `build-product-guest.py` | Builds capsule-init and the echo harness into a pinned initramfs |
| `build-control-guest.py` | Builds the disposable authenticated SQL harness fixture |
| `build-python-harness.py` | Builds the python-echo harness package with plain Docker (pinned base image, then `pack`); the reference build is the Dagger module (`dagger call python-echo`). Its `package/` directory is required by `verify-product-guest.py --python-harness` |
| `build-adapted-harness.py` | Packs an ordinary agent image (examples/adapted-agent by default) with `capsule-adapter`, using plain Docker; the reference build is `dagger call adapted-agent` (any image: `dagger call adapt`). Its `package/` directory is required by `verify-product-guest.py --adapted-harness` |
| `build-a2a-harness.py` | Packs examples/a2a-agent (an A2A server agent written with the official A2A Go SDK) with `capsule-adapter`, without Docker: two static binaries and the adapter's configuration. Its `package/` directory is required by `verify-product-guest.py --a2a-harness` |
| `build-pi-harness.py` | Packs an installed Pi release and the Node.js it runs on as examples/pi-agent (Debian base, then `build-adapted-harness.py`); a test build that depends on the local installation. Its `adapted/package` directory feeds `verify-product-guest.py --pi-harness` |
| `audit-dependencies.py` | Release audit: govulncheck on every Go module (fails on a vulnerability the code calls), the licenses of every shipped dependency against `license-policy.json`, and `third-party-licenses.txt`; see [docs/release.md](../docs/release.md) |
| `build-release.py` | The release binaries (and with `--guest-cryptsetup` the guest image) of one commit, from a clean clone, reproducibly; `--twice` builds again in a second clean environment and compares every digest |
| `release-sbom.py` | One SPDX SBOM per binary, guest image or harness package (syft, pinned); the guest's native files attributed to their Debian packages |
| `scan-artifacts.py` | grype (pinned) on SBOMs, the deploy images (by digest) and lock files: fails on High or Critical unless `vulnerability-allowlist.json` covers it; with `--verify-runtime-images`, also the runtime images' check of `runtime_images.py` |
| `runtime_images.py`, `test_runtime_images.py` | The three runtime images with the OpenSSL backports: `build` (run by the runtime-images workflow: build, push under a new tag, record the digests), `verify` (each pinned image is its upstream base plus one layer and carries the workflow's provenance), and their unit tests without Docker or network; see [docs/release.md](../docs/release.md#runtime-images) |
| `release_tools.py`, `release-tools.json`, `tools/` | The audit's tools, pinned by SHA-256 (syft, grype, cosign, actionlint) or `go.sum` (govulncheck), fetched into `~/.cache/agentcapsule-release-tools`; `--check-allowlist` warns 21 days before an allowlist entry expires and fails once it has |
| `vulnerability-allowlist.json`, `license-policy.json` | Reviewed exceptions of the vulnerability gates (each expires within 90 days), and the allowed licenses |
| `test_release_audit.py` | Unit tests of the release audit's rules, without network or tools |
| `test_build_server_bundle.py` | Unit tests of `build-server-bundle.py`, without network, root, APT or skopeo: reproducible archives, the digests checked before a build is trusted, the pinned images and packages, the skopeo, apt-get and dpkg commands, the split of the source archives, and a bundle without Go source |
| `test_release_sources.py` | Unit tests of `release_sources.py`, without network: the Git references and Cargo sources it accepts, its commands, its retries, and nothing kept without its digest |
| `openapi-requirements.txt` | Python requirements for validating the OpenAPI specification |
| `adapter-sdk-requirements.txt` | Model SDKs for `verify-adapter.py`, pinned by hash |

## Local Go check (no PostgreSQL)

```bash
python3 scripts/check-go.py --go <path-to-go> --native-tools <tools-dir>/guest-build
```

Omit `--native-tools` to use the system headers. The script freezes `go.mod`,
`go.sum`, `cmd/` and `internal/`, then runs
`go test -race -json -count=1 -timeout=180s ./cmd/... ./internal/...`. It
enforces the Go version, disables implicit toolchain selection and inherited Go
flags. Child tests use the same Go executable through `PATH`. PostgreSQL
connection variables and crash-helper subprocess variables are removed so that
no existing database or helper is touched.

`summary.json` holds digests, command, version, passed cases and tests not run.
A result of `passed_local_only` only means the local check passes. Known skips
that need `verify-postgres.py` are listed in
`required_postgres_tests_not_run`; PostgreSQL and KVM validation stays
`required_not_run`. An unexpected skip, a non-terminal output, zero tests run, a
change to the frozen sources or a failure fails the check. `--fail-on-skip`
also rejects the PostgreSQL skips; it does not provide a database and does not
replace the integration runner. Case counts include subtests and helpers run by
Go; they are not a coverage measure.

Tests of the script itself, with no Go or database needed:

```bash
python3 -m unittest discover -s scripts -p test_check_go.py -v
```

## Repository hygiene

```bash
python3 scripts/check-repo-hygiene.py
```

Files that predate the rules are listed in `scripts/hygiene-baseline.json`;
fixing one never fails the check. Use `--update` only to record a reviewed
decision, never to hide a new offending file. CI runs this check before the
PostgreSQL campaign.

## Model checks (Apalache, TLC)

```bash
(cd spec && npm ci)
python3 scripts/check-models.py --list            # the checks, their bounds and time limits
python3 scripts/check-models.py --quick            # those limited to 15 minutes (about 1 hour)
python3 scripts/check-models.py --only 'concurrentProtocol|serviceProgress'
python3 scripts/check-models.py                    # all of them (about 16 hours here, 7 in the three that do not finish)
```

It needs a Java runtime and Apalache, installed without root as
[spec/README.md](../spec/README.md#bounded-and-exhaustive-checks) says, and
recorded in `~/.local/share/agentcapsule-tools/model-checkers.json`
(`--tools` names another directory). The evidence goes to
`quint/results/check-models-<timestamp>` (git-ignored) unless `--output`
names a new directory. The checks run one at a time; TLC uses four workers
(`--workers`). A run passes only when every check ends as expected: a timeout
or a tool error fails it.

## Install from scratch

```bash
python3 scripts/verify-install.py --go <path-to-go> --pg-bin <postgres-bin-dir> \
  [--pg-library-path <dir>] [--native-tools <tools-dir>/guest-build] \
  [--firecracker <fc> --jailer <jailer> --kernel <vmlinux> --initrd <guest-image>] \
  --output <output-dir>/install
```

It runs as an ordinary user, with `openssl`, `curl` and `unshare`, in about a
minute once Go's cache is warm. The worker refuses a configuration that root
does not own, and the authority service admits only root on the worker's
socket: the run starts both in a user namespace where its account is root
(`unshare -r`). On Ubuntu 24.04, allow it first with
`sysctl kernel.apparmor_restrict_unprivileged_userns=0`. Without the
artifacts, the worker's preflight reports them as failed and the run checks
that the worker refuses to start; `/dev/kvm` is reported as this account sees
it. `summary.json` lists each step with the document it follows, what it
checked and the deviations from the docs. The run removes the database, the
binaries and every secret, then searches its evidence for each secret.

## PostgreSQL integration (required)

```bash
python3 scripts/verify-postgres.py \
  --pg-bin /usr/lib/postgresql/16/bin \
  --native-tools / \
  --output <output-dir>/postgres
```

This example uses Ubuntu 24.04 packages and the system headers. The runner
creates its own cluster on a private Unix socket and uses no existing database.
It freezes the sources before the Go/race tests, enforces
`AGENTCAPSULE_REQUIRE_POSTGRES=1`, refuses any skipped test and checks WAL
recovery after an immediate shutdown (not a physical power cut). All phases
(nine, ten with `llm-live`) must succeed; a test run without PostgreSQL is not a
substitute. For a PostgreSQL install that is not system-wide, use
`--pg-bin` and `--library-path`.

`--integration-timeout-seconds SECONDS` sets the deadline for the full Go/race
integration run, including compilation, and for each package in that run.
It accepts a positive integer and defaults to 3600 seconds.

`--llm-base-url URL --llm-model MODEL` adds a `llm-live` phase after the
integration: `TestLive*` tests compiled with `-tags=llmlive` against a real
OpenAI-compatible endpoint, for example a local Ollama
(`http://127.0.0.1:11434/v1`, `tinyllama:latest`). Without these options the
phase does not exist and `environment.json` reports `llm_live: not_run`.
Inherited `AGENTCAPSULE_TEST_LLM_*` variables are removed, except the optional
secret, which is never written to the evidence.

## Backup qualifications

`verify-backups.py` qualifies pgBackRest 2.50, the package the server bundle
installs (Ubuntu 24.04's), and `verify-archive-shipping.py` rclone 1.60.1,
Ubuntu 26.04's build. `verify-failover.py` runs the failover exercise with the
same pgBackRest. Fetch both first:

```bash
python3 scripts/fetch-backup-tools.py --output <tools-dir> \
  [--cache <deb-cache-dir>] [--library-path <dir-with-libpq.so.5>]
```

The script downloads the exact .deb files, including the libssh2 1.11.0 used
by pgBackRest, from `archive.ubuntu.com`. If a download is unavailable, it
tries independent Ubuntu mirrors, then the fixed snapshot used by `build-server-bundle.py`.
It records the URL that supplied each file and checks the SHA-256 written in
the script, which is the one in Ubuntu's signed package index. It extracts
them with `dpkg-deb -x`, without root or apt, then runs `pgbackrest version`
and `rclone version`. Any other SHA-256 or version stops it, and it leaves no
directory behind. `--cache` keeps the .deb files between runs; each is checked
again when used. pgBackRest needs `libpq.so.5`: install `libpq5`, or pass its
directory with `--library-path`.

The binaries need glibc 2.38 at most. They run on Ubuntu 24.04 (glibc 2.39)
and later.

```bash
python3 scripts/verify-backups.py --pg-bin <postgres-bin-dir> \
  --pgbackrest <tools-dir>/pgbackrest/usr/bin/pgbackrest \
  [--pg-library-path <dir>] --output <output-dir>/backups
python3 scripts/verify-archive-shipping.py --rclone <tools-dir>/rclone/usr/bin/rclone \
  --go <path-to-go> --pg-bin <postgres-bin-dir> \
  [--pg-library-path <dir>] --output <output-dir>/archive-shipping
python3 scripts/verify-failover.py --pg-bin <postgres-bin-dir> \
  --pgbackrest <tools-dir>/pgbackrest/usr/bin/pgbackrest --go <path-to-go> \
  [--pg-library-path <dir>] --output <output-dir>/failover
```

The first two take about 7 minutes each, the failover about 2.5, with Docker
and without root. Each searches its evidence for every secret it generated:
`secrets_in_evidence` in `summary.json` lists the files that hold one. See
[docs/recovery.md](../docs/recovery.md#qualify) for what they check, and
[Qualify the failover](../docs/recovery.md#qualify-the-failover) for the
failover's measures. The failover's `summary.json` gives the RTO with each
step's time, the RPO (`rpo`: the acknowledged writes lost, the oldest one's
age, the window to announce) and the scaled settings.

## KVM campaigns (root)

These runners need root for the jailer, namespaces and cgroups, and access to
`/dev/kvm`. They create only their own temporary directories, cgroups, volumes,
keys and VMMs, and touch no existing volume, host network setting or unrelated
process. Run each with `--help` for the full option list.

```bash
# Runtime: Go host-driver tests under KVM. --native-headers is required with
# the PostgreSQL checks (--pg-bin), because the worker links libcryptsetup.
# With --pg-bin, the KVM tests of internal/worker: the placement tests, and
# with --control-guest (build-control-guest.py) the control tests. Only those:
# the ordinary tests of the package run in verify-postgres.py as an ordinary
# user. The evidence goes back to the user who ran sudo.
sudo python3 scripts/verify-runtime.py --go <path-to-go> \
  --firecracker-build <firecracker-build-dir> \
  --upstream-firecracker <upstream-firecracker> \
  --kernel <guest-kernel> --guest <guest-image> \
  --pg-bin <postgres-bin-dir> --pg-user <non-root-user> \
  [--pg-library-path <postgres-lib-dir>] \
  --control-guest <control-guest-build-dir>/init \
  --native-headers <tools-dir>/guest-build/usr/include \
  --output <output-dir>/runtime

# Encrypted product guest, two owners and two VMs
sudo python3 scripts/verify-product-guest.py --go <path-to-go> \
  --firecracker-build <firecracker-build-dir> \
  --upstream-firecracker <upstream-firecracker> \
  --kernel <guest-kernel> --guest-build <product-guest-build-dir> \
  --native-headers <tools-dir>/guest-build/usr/include \
  --python-harness <python-harness-build-dir>/package \
  --adapted-harness <adapted-harness-build-dir>/package \
  --a2a-harness <a2a-harness-build-dir>/package \
  [--pi-harness <pi-harness-build-dir>/adapted/package \
   --ollama-url http://127.0.0.1:11434/v1 --ollama-model <model with tool calling>] \
  --pg-bin <postgres-bin-dir> --pg-user <non-root-user> \
  --output <output-dir>/product-guest

# Jailer isolation and storage labs
sudo python3 scripts/verify-vm-isolation.py --firecracker <firecracker> \
  --jailer <jailer> --kernel <guest-kernel> --guest <guest> \
  --output <output-dir>/isolation
python3 scripts/verify-vm-storage.py --firecracker <firecracker> \
  --kernel <guest-kernel> --guest <guest> --output <output-dir>/storage
```

With `--pi-harness`, the model server runs on the same host as the campaign. A
local model competes with it for memory: on a 15 GiB host, a 3B model loaded
by Ollama caused swapping, and calls and queries stalled for minutes. A remote
model (for example `gemma4:cloud` through Ollama) avoids that.

`verify-vm-storage.py` runs the VMM as a non-root user (`--vmm-user` is
required when orchestrating as root); `--inject-io-errors` uses an owned
loop/dm-error device and requires root. None of these runners claims production
isolation beyond what each documents in its `--help`.

## Renew the Pi and corpus builder disks

The release workflow runs `pi_release.py prepare --qualified-base scripts/pi-qualified-base.json`.
The harness client fetches both public packages by OCI digest, verifies their
publisher and inspects the ext4 files. The release changes the version in
`harness.yaml` and its checksum, then signs the resulting packages with a new
release key. Each ext4 keeps the digest recorded at qualification.

When guest code or a build recipe changes, build a candidate from the checkout
that will be qualified. Save the source inputs that actually went into Dagger
in a tar archive with paths relative to the repository root.

```sh
mkdir -p build/pi-candidate
CGO_ENABLED=0 go build -trimpath -o build/agentcapsule-harness ./cmd/agentcapsule-harness
python3 scripts/pi_release.py prepare --dagger dagger --tag "$CANDIDATE_TAG" \
  --tool build/agentcapsule-harness --catalog build/pi-candidate/pi-catalog.json \
  --packages build/pi-candidate
python3 scripts/pi_release.py fingerprint --sources "$QUALIFIED_SOURCE_ARCHIVE"
```

Qualify and scan both candidate disks. Publish the signed candidate packages
with the normal `pi_release.py publish` command and verify their anonymous
import. Update the lock with the candidate catalog's two OCI references and
public key, the two verified ext4 digests, the source fingerprints, and the
qualification receipt digests. Remove the previous `host_compatibility` entry
when replacing the base with disks built from the current checkout.

The recorded December 2026 qualification used disks from `v0.1.22-dev.1`,
built at commit `84424c59180601c1fb679d5a7bc0ba7a1db11edc` and qualified on
KVM on 3 December 2026. After it, `.dagger/main.go` changed in one line: the
pinned `runtime:python-3.13` image, rebuilt with Alpine's fixed busybox, which
only the python-echo reference harness uses. The Pi and corpus builder disks
are not built from it. The lock records the precise qualified and tested hashes
of `.dagger/main.go` (`host_compatibility`, commit
`7fc3dc61235c6901279c2596e9a57955a16250bf`) and checks all remaining source
inputs against the original build.

## GitHub Actions

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs the local-check
tests, then the real PostgreSQL runner, on pull requests, pushes to `main` and
manual triggers. The job does not replace the runner with a suite that could
skip every database test. Native dependencies are installed, the PostgreSQL path
is taken from the installed package, and reports are kept seven days, including
on failure. Only top-level reports are uploaded, not the database or the test
volumes/keys.

The `backups` job runs `verify-backups.py`, `verify-archive-shipping.py` and
`verify-failover.py`, with the tools of `fetch-backup-tools.py` and PostgreSQL
16 from Ubuntu 24.04.

The `release-audit` job lints the workflows (actionlint), runs
`audit-dependencies.py`, `build-release.py --twice` with the guest image,
`build-a2a-harness.py`, `release-sbom.py` and `scan-artifacts.py`; the
harness job writes the SBOMs of the Dagger-built packages and scans them.
[`.github/workflows/release.yml`](../.github/workflows/release.yml) runs the
same on a version tag, then signs and publishes a draft release; see
[docs/release.md](../docs/release.md).
Ubuntu 26.04's PostgreSQL 18 needs glibc 2.43, newer than the runner's 2.39,
so it does not run there. The job keeps a run's evidence for seven days only
when the run's own search found no secret in it and no file holds a private
key.

Go is pinned to **1.27.4**. The `go 1.27.4` line of every `go.mod` is the
minimum: with `GOTOOLCHAIN=local`, an older Go refuses to build. It is not a
promise of validation on later Go versions. The Dagger module's `go.mod` says
1.27.3, the highest its Go SDK (Dagger v0.21.11) accepts; its code does not
ship, and the image it builds the harness tools in is Go 1.27.4. CI uses PostgreSQL **16** from
Ubuntu 24.04; the patch number and the native versions are recorded on each
run. The Ubuntu image and its patches evolve, so this is not a hermetic system
build.

Actions are pinned by full SHA
([checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1),
[setup-go v7.0.0](https://github.com/actions/setup-go/releases/tag/v7.0.0),
[upload-artifact v7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2));
Go availability can be checked in the [official catalog](https://go.dev/dl/?mode=json).
The job explicitly uses [Ubuntu 24.04](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md).
An action or toolchain update must change the pins and re-run the tests; do not
replace the SHAs with a floating branch.

GitHub permissions are limited to reading the repository, with no credentials
persisted by checkout. No deployment, LLM provider or KVM secret is needed. The
workflow does not use `pull_request_target` and deploys nothing.

CI does **not** run the models' bounded and exhaustive checks
(`check-models.py`, hours of TLC and Apalache; a release check, see
[docs/release.md](../docs/release.md)), nor validate Firecracker/jailer on the target host, physical
storage cuts, complete product isolation, the platform's use of the AGNTCY
services (INT-02 to INT-05) or an external restore. It does qualify the pinned
interoperability profile against its private services (`verify-interop.py
--services`), and the backups: WAL archiving, the standby, the shipping of
the volume archives and the failover of the database and the API on one
machine, against stand-in stores (SeaweedFS for S3, OpenSSH for SFTP). The KVM/production campaigns of the [roadmap](../ROADMAP.md)
remain mandatory for the relevant work packages. The workflow configuration
alone is not proof of a green run on GitHub.
