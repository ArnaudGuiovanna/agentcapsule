# Filesystem of the python-echo harness. scripts/build-python-harness.py builds
# it, exports it and packs it into harness.ext4: it never runs as a container.
# The base is pinned by digest; the harness runs chrooted in this filesystem as
# an unprivileged user, read-only, with /dev, /proc, /run, /tmp and
# /var/lib/agent provided by the guest.
FROM ghcr.io/arnaudguiovanna/agentcapsule/runtime:python-3.13-20261204@sha256:c4c2fc09bd613ce6596986f0b056362941b4dc54defbb1d6438404f1a7e31317
COPY agentcapsule_harness.py harness.py /opt/harness/
RUN python3 -m compileall -q /opt/harness && chmod -R a+rX /opt/harness && mkdir -p /var/lib/agent
