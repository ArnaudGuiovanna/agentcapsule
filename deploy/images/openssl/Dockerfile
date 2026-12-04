# syntax=docker/dockerfile:1
ARG BUILD_BASE=python:3.13-alpine@sha256:1e1f6334529d1fb26a2ef619d7cffb30a7c7d7cc1cc7338ebee283a58d1aeaca
ARG RUNTIME_BASE=python:3.13-alpine@sha256:1e1f6334529d1fb26a2ef619d7cffb30a7c7d7cc1cc7338ebee283a58d1aeaca
FROM ${BUILD_BASE} AS build
RUN apk add --no-cache alpine-sdk linux-headers perl
RUN adduser -D builder && addgroup builder abuild && mkdir -p /work/main/openssl /out && chown -R builder:builder /work /out
WORKDIR /work/main/openssl
ADD --chown=builder:builder --chmod=0644 --checksum=sha256:1d8a6a569287a2b528721af4efcd1f7fb692cf445a8c35c7562e14774adb3b19 https://raw.githubusercontent.com/alpinelinux/aports/cfb6d6707229d0229667025f983ba271d3c02bec/main/openssl/APKBUILD ./APKBUILD
ADD --chown=builder:builder --chmod=0644 --checksum=sha256:0b3a36c0f1b3d8e0adcf02c251374ce4d2578b0c9f4b88207bf85c5c1b58c7d8 https://raw.githubusercontent.com/alpinelinux/aports/cfb6d6707229d0229667025f983ba271d3c02bec/main/openssl/auxv.patch ./auxv.patch
ADD --chown=builder:builder --chmod=0644 --checksum=sha256:441311401af66e9f1b4b38730827ade609669196f91c56b82351a7226b903755 https://raw.githubusercontent.com/alpinelinux/aports/cfb6d6707229d0229667025f983ba271d3c02bec/main/openssl/openssl-fips.post-install ./openssl-fips.post-install
ADD --chown=builder:builder --chmod=0644 --checksum=sha256:809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 https://distfiles.alpinelinux.org/distfiles/v3.24/openssl-3.5.10.tar.gz ./openssl-3.5.10.tar.gz
COPY --chown=builder:builder alpine-recipe.patch ./
USER builder
ENV JOBS=6 MAKEFLAGS=-j6 REPODEST=/out
RUN patch -p1 < alpine-recipe.patch && abuild-keygen -n -a
USER root
RUN cp ~builder/.abuild/*.rsa.pub /etc/apk/keys/
USER builder
RUN if ! abuild -r > /tmp/openssl-build.log 2>&1; then tail -70 /tmp/openssl-build.log; exit 1; fi \
    && grep -E "All tests successful|Result: PASS|Build complete|Updating .*repository index" /tmp/openssl-build.log \
    && cp "$HOME"/.abuild/*.rsa.pub /out/
USER root
# busybox 1.37.0 before -r32 on Alpine 3.24 and -r31 on Alpine 3.23 (CVE-2026-140044),
# zlib before 1.4-r0 on both (CVE-2026-4738): the upstream runtime bases still ship the
# vulnerable packages. The build stage fetches its Alpine branch's current busybox,
# busybox-binsh, ssl_client and zlib (signed by Alpine); the runtime stage installs those
# its base has next to OpenSSL, in its single layer.
RUN mkdir -p /out/alpine && apk fetch --no-cache --output /out/alpine busybox busybox-binsh ssl_client zlib

FROM ${RUNTIME_BASE} AS runtime
USER root
ARG RUNTIME_USER=root
RUN --mount=type=bind,from=build,source=/out,target=/packages \
    set -eu; set -- /packages/*.rsa.pub; key=${1##*/}; cp "/packages/$key" "/etc/apk/keys/$key"; \
    set -- /packages/main/x86_64/libcrypto3-*.apk /packages/main/x86_64/libssl3-*.apk; \
    if apk info -e openssl; then set -- "$@" /packages/main/x86_64/openssl-3.5.10-r20261204.apk; fi; \
    for p in busybox busybox-binsh ssl_client zlib; do if apk info -e "$p"; then set -- "$@" /packages/alpine/"$p"-[0-9]*.apk; fi; done; \
    apk --no-network add "$@"; rm "/etc/apk/keys/$key"
USER ${RUNTIME_USER}
