# Filesystem of the python-echo harness. scripts/build-python-harness.py builds
# it, exports it and packs it into harness.ext4: it never runs as a container.
# The base is pinned by digest; the harness runs chrooted in this filesystem as
# an unprivileged user, read-only, with /dev, /proc, /run, /tmp and
# /var/lib/agent provided by the guest.
FROM ghcr.io/arnaudguiovanna/agentcapsule/runtime:python-3.13-20261203@sha256:e7d81ee4e7a69fc59e3c7a2292904855e6f366472f94f3302f666844285051f1
COPY agentcapsule_harness.py harness.py /opt/harness/
RUN python3 -m compileall -q /opt/harness && chmod -R a+rX /opt/harness && mkdir -p /var/lib/agent
