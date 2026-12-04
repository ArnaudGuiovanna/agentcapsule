# Pi with document, image and video tools. The guest has no network, so every
# tool is installed here. Both bases are pinned for linux/amd64. Ubuntu
# packages come from the dated snapshot in ubuntu.sources. APT retries each
# download with a growing delay: the snapshot can answer 5xx for hours.
FROM node:26.13.1-bookworm-slim@sha256:40168539433ce47c04c4106f8ca42aee6f493cff42c08dede9e1f2ca0398b05b AS build
WORKDIR /opt/pi/release
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
# Node's built-in root certificates, for TLS to the snapshot during the build
# only. APT trusts the packages through the archive signature and hashes.
RUN node -p 'require("node:tls").rootCertificates.join("\n")' > /opt/pi/root-certificates.pem

FROM ubuntu:26.04@sha256:0d5255be560e2d2ddcfbfda88549e9e815ef29e7cd7fc62183d5709e6e2963c6 AS ubuntu
ENV DEBIAN_FRONTEND=noninteractive
COPY ubuntu.sources /etc/apt/sources.list.d/ubuntu.sources
# An update that misses an index fails (Error-Mode any) and runs again, for
# up to about half an hour: APT would otherwise go on with packages missing.
RUN --mount=type=bind,from=build,source=/opt/pi/root-certificates.pem,target=/tmp/root-certificates.pem \
    for attempt in 1 2 3 4 5 6 7 8 9 10; do \
      apt-get -o Acquire::Retries=8 -o APT::Update::Error-Mode=any -o Acquire::https::CaInfo=/tmp/root-certificates.pem update && exit 0; \
      sleep 60; \
    done; exit 1

# python-pptx, the one library Ubuntu does not package, from its hash-pinned wheel.
FROM ubuntu AS python
COPY requirements.txt /tmp/requirements.txt
RUN --mount=type=bind,from=build,source=/opt/pi/root-certificates.pem,target=/tmp/root-certificates.pem \
    apt-get -o Acquire::Retries=8 -o Acquire::https::CaInfo=/tmp/root-certificates.pem install -y --no-install-recommends python3-pip \
 && python3 -m pip install --no-deps --require-hashes --only-binary=:all: --no-compile --no-cache-dir \
    --disable-pip-version-check --root-user-action=ignore --target /opt/python -r /tmp/requirements.txt

# FFmpeg from the signed upstream release (build-ffmpeg.sh), as one package.
FROM ubuntu AS ffmpeg
WORKDIR /build
# build-ffmpeg.sh checks the SHA-256 of these files, then the signature.
ADD https://ffmpeg.org/releases/ffmpeg-9.1.tar.xz ./
ADD https://ffmpeg.org/releases/ffmpeg-9.1.tar.xz.asc ./
ADD https://ffmpeg.org/ffmpeg-devel.asc ./
COPY build-ffmpeg.sh ./
RUN --mount=type=bind,from=build,source=/opt/pi/root-certificates.pem,target=/tmp/root-certificates.pem \
    apt-get -o Acquire::Retries=8 -o Acquire::https::CaInfo=/tmp/root-certificates.pem install -y --no-install-recommends \
      build-essential pkg-config nasm xz-utils gpg gpgv libx264-dev libvpx-dev libmp3lame-dev libopus-dev \
      libdav1d-dev libfreetype-dev libharfbuzz-dev libfontconfig-dev zlib1g-dev liblzma-dev libbz2-dev \
 && sh build-ffmpeg.sh

FROM ubuntu
RUN --mount=type=bind,from=build,source=/opt/pi/root-certificates.pem,target=/tmp/root-certificates.pem \
    --mount=type=bind,from=ffmpeg,source=/build/ffmpeg.deb,target=/tmp/ffmpeg.deb \
    apt-get -o Acquire::Retries=8 -o Acquire::https::CaInfo=/tmp/root-certificates.pem upgrade -y \
 && apt-get -o Acquire::Retries=8 -o Acquire::https::CaInfo=/tmp/root-certificates.pem install -y --no-install-recommends \
      bash libstdc++6 libatomic1 python3 python3-docx python3-openpyxl python3-xlsxwriter python3-reportlab \
      python3-pypdf python3-matplotlib python3-pandas python3-pil python3-lxml python3-typing-extensions \
      libreoffice-writer-nogui libreoffice-calc-nogui libreoffice-impress-nogui pandoc imagemagick poppler-utils \
      /tmp/ffmpeg.deb fontconfig fonts-dejavu-core fonts-liberation fonts-crosextra-carlito \
      fonts-crosextra-caladea fonts-noto-core fonts-noto-mono fonts-noto-color-emoji \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --from=python /opt/python/ /usr/local/lib/python3.14/dist-packages/
# Packing sets every timestamp to 1 s after the epoch on a read-only disk.
# Byte code that skips the source time check and font caches built for that
# directory time stay valid there, so nothing is rebuilt at run time.
# LibreOffice adds two font directories of its own. An image layer drops a
# directory's time when nothing else in it changed, so every tool runs once in
# this same step, as an unprivileged user with an empty home (tools.test.sh).
RUN --mount=type=bind,source=tools.test.sh,target=/tmp/tools.test.sh \
    python3 -m compileall -q -f --invalidation-mode unchecked-hash \
      /usr/lib/python3/dist-packages /usr/lib/python3.14 /usr/local/lib/python3.14/dist-packages \
 && fonts="/usr/share/fonts /usr/local/share/fonts /usr/lib/libreoffice/share/fonts \
      /usr/lib/libreoffice/program/resource/common/fonts" \
 && find $fonts -type d -exec touch -d @1 {} + && fc-cache -f $fonts \
 && setpriv --reuid=65534 --regid=65534 --clear-groups sh /tmp/tools.test.sh
COPY --from=build /usr/local/bin/node /usr/local/bin/node
COPY --from=build /opt/pi/release /opt/pi/release
COPY models.json start stream.mjs profile.mjs peers.mjs instructions.md /opt/pi/
RUN chmod 0755 /opt/pi/start && /usr/local/bin/node --version

# Exercise Pi in its final runtime without shipping the test fixtures.
RUN --mount=type=bind,source=profile.test.mjs,target=/opt/pi/profile.test.mjs \
    --mount=type=bind,source=instructions.test.mjs,target=/opt/pi/instructions.test.mjs \
    PI_TEST_BIN=/opt/pi/release/node_modules/.bin/pi node --test /opt/pi/profile.test.mjs /opt/pi/instructions.test.mjs
