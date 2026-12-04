# OpenSSL and Alpine updates for the runtime images

The Dockerfile builds the Alpine OpenSSL 3.5.10 package with Agent Capsule revision `r20261204`, which outranks Alpine's `3.5.10-r0`. It uses Alpine's recipe for 3.5.10 with its one patch, `auxv.patch`, and runs the package's OpenSSL test suite before installing the rebuilt packages. The runtime stage upgrades `libcrypto3`, `libssl3` and, where already installed, the `openssl` command. It also upgrades `busybox`, `busybox-binsh`, `ssl_client` and `zlib`, where the base has them, to the current packages of the build stage's Alpine branch, fetched and signed by Alpine. The pinned upstream bases ship busybox 1.37.0-r31 (Alpine 3.24) and -r30 (Alpine 3.23), affected by CVE-2026-140044 and fixed in -r32 and -r31. They also ship zlib 1.3.2-r1, affected by CVE-2026-4738 and fixed in 1.4-r0 on both branches (aports [bdf501c](https://github.com/alpinelinux/aports/commit/bdf501c870a92a05c097857401f69c48c4810384) on 3.24-stable, [0436c6d](https://github.com/alpinelinux/aports/commit/0436c6d655a04cbfd7987202a970f5aa7870a901) on 3.23-stable). Package signing keys are generated in the build stage. Only the public key is used to verify the local APKs during installation. [Alpine packaging source](https://github.com/alpinelinux/aports/tree/cfb6d6707229d0229667025f983ba271d3c02bec/main/openssl)

OpenSSL 3.5.10 (1 December 2026) contains the five fixes that the previous build, `3.5.9-r20261121`, backported, so the recipe carries no backport. The same release also contains the fixes of OpenSSL's advisory of 10 November, which Alpine had patched into 3.5.9-r1, and three fixes that the previous build lacked: CVE-2026-35190 ([9491b0d](https://github.com/openssl/openssl/commit/9491b0d9cc7950af1f3dc89499bd5433b9cd4f43)), CVE-2026-84785 ([7a14b6e](https://github.com/openssl/openssl/commit/7a14b6e410c881365881596231ea6f88e7d27c6e)) and CVE-2026-120666 ([d48c5f1](https://github.com/openssl/openssl/commit/d48c5f13ade12430eb6ada25224ba04261310c41)).

| Advisory | Previously backported from | Fix in OpenSSL 3.5.10 |
|---|---|---|
| CVE-2026-107493 | [c8f6d04](https://github.com/openssl/openssl/commit/c8f6d04f8e6d40b1bf83334e4a2ec9daf5943a3d) | The same commit |
| CVE-2026-124709 | [f3acb0a](https://github.com/openssl/openssl/commit/f3acb0a3328046741479482c51cec815839e1b05) | The same commit |
| CVE-2026-121482 | [468c287](https://github.com/openssl/openssl/commit/468c287cf451a834b370b69ab321b8ffdfac23aa) | The same commit |
| CVE-2026-107494 | Proposed change [33544](https://github.com/openssl/openssl/pull/33544), [cc6ddac](https://github.com/openssl/openssl/commit/cc6ddac0e961798d351f86919d488d53be16960e) | [734c6cd](https://github.com/openssl/openssl/commit/734c6cd7444bdbf589bfec917e47598c1b21ddd3), the same production change |
| CVE-2026-84786 | Proposed change [33634](https://github.com/openssl/openssl/pull/33634), [d54155a](https://github.com/openssl/openssl/commit/d54155a80a4fa8d2ebc2a5a850e7ea8270818217) | [1ad8513](https://github.com/openssl/openssl/commit/1ad851363d5b8588b0d40edcc045fd633e93f0c2), the same production change |

Until the images built from this Dockerfile are pinned, [qualification.json](qualification.json) still describes the pinned images of 3 December: OpenSSL `3.5.9-r20261121` and its five backports. The [re-pin checklist](../../../docs/release.md#runtime-images) lists what changes when they are.

## Build the images

The [runtime-images workflow](../../../.github/workflows/runtime-images.yml) builds the three shipped images in CI, pushes them to `ghcr.io/arnaudguiovanna/agentcapsule/runtime` and attests their SLSA build provenance. [images.json](images.json) is its build plan: for each image, the Dockerfile's three arguments and its qualification profile. A maintainer runs it by hand from `main` (Actions, Runtime images, Run workflow), with the build date `YYYYMMDD` as tag suffix. It refuses a tag that exists already, and an image without the OpenSSL version of the Dockerfile's `openssl` APK. Its job summary lists the references to pin and the digests of the OpenSSL files and APKs for `qualification.json`. [Runtime images](../../../docs/release.md#runtime-images)

The Python runtime supplies the base filesystem for both example harnesses. HAProxy and OASF keep the users and entry points of their upstream images. OASF needs the build for Alpine 3.23.

### Reproduce a build locally

These commands build the same images on a machine with Docker BuildKit, from the root of the Agent Capsule repository. They serve to test a change of the Dockerfile. An image built this way is never pinned: the release refuses an image without the workflow's provenance.

```sh
docker build --platform linux/amd64 -t agentcapsule-local/python:openssl-backport deploy/images/openssl

docker build --platform linux/amd64 \
  --build-arg RUNTIME_BASE=docker.io/library/haproxy:3.2-alpine@sha256:96ec3c75a9264ba94e733eeacb44051ed6e7b79bb77a73c2c36f236b6423f1f0 \
  --build-arg RUNTIME_USER=haproxy \
  -t agentcapsule-local/haproxy:openssl-backport deploy/images/openssl

docker build --platform linux/amd64 \
  --build-arg BUILD_BASE=alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 \
  --build-arg RUNTIME_BASE=ghcr.io/agntcy/oasf-server@sha256:4ef8f82f1c2a5b9dc703e208ef8764a558ec0301f7459a7073d2d8758d3d5f9f \
  --build-arg RUNTIME_USER=app \
  -t agentcapsule-local/oasf:openssl-backport deploy/images/openssl
```

After an upstream update, compare its fixes with the advisories that the qualification lists, update the bases in the Dockerfile, `images.json` and these commands, run the workflow, rebuild the two harnesses and run the interoperability and release checks before updating deployment digests. [Release qualification](../../../docs/release.md)

## Release verification

The release includes `openssl-qualification.json`, the original Grype reports in `vulnerability-reports.tar.gz`, and the decisions in `vulnerability-scan.json`. Their checksums are signed with the release. The qualification records the Git revision of each backported fix, the digest of each runtime image, and the SHA-256 of the installed binaries and their Alpine packages.

The release also checks each pinned runtime image itself (`scan-artifacts.py --verify-runtime-images`, which runs `scripts/runtime_images.py verify`). The image must be its pinned upstream base plus the one layer of the runtime stage, with the base's entry point and command and the plan's user. It must carry a SLSA provenance attestation signed for the runtime-images workflow of this repository on `main`. Either failure blocks the release.

A backported fix keeps the upstream version number, so Grype can still report its advisory. The release scanner records such a match under `verified_backports` only when the target, advisory, Alpine package identity, file ownership and file checksum match the qualification. Both reference harnesses also undergo a direct checksum comparison on files extracted from their guest filesystem. The scanner preserves the original severity and every other finding. Once the OpenSSL 3.5.10 images are pinned, the qualification lists no advisory: the scanner verifies no backport and reports every finding. [Qualification manifest](qualification.json)
