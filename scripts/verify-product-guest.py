#!/usr/bin/env python3
"""Run the reusable encrypted guest under jailed Firecracker, in owned fixtures.

Requires root for jailer/cgroups and access to /dev/kvm. Never mounts a guest
filesystem on the host. Two private volumes/VMs, temporary keys and a negative
unpatched-VMM control are exercised. No user database, network setting, existing
volume, or unrelated process is changed. Evidence excludes boot credentials and
private volumes/keys. Optional worker checks create a private PostgreSQL cluster
and require the complete two-owner API path: provisioning, consented private
exchange, sleep/wake persistence and deletion with a request queued for delivery.
The privileged P1 seal projection separately replays one frozen model scenario
using local mTLS/SQLite and the real host registry, without claiming a VM replay.
These checks do not replace the remaining model-to-Go scenarios.
"""
import argparse
import hashlib
import json
import os
import pwd
import re
from pathlib import Path
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
# internal/volumestore links "-l:libcryptsetup.so.12", which Go refuses in a
# #cgo directive unless this pattern allows it.
CGO_LDFLAGS_ALLOW = r"-l:libcryptsetup\.so\.12"

# Include the worker product scenarios and the KVM deployment and storage
# journeys. Pi, SLIM and remote stores have additional inputs.
REQUIRED_WORKER = {"TestProductWorkerProvisioningAndEncryptedWake", "TestProductWorkerTwoOwnersPrivateExchange",
    "TestProductDeploymentCampaignKVM", "TestProductVolumeGrowthKVM",
    "TestProductWorkerContractOutagePreservesCensusAndMaintenance", "TestProductWorkerTenantAsyncInvocationWithFileAndModel",
    "TestProductWorkerTenantRunsAnImportedHarness", "TestProductWorkerTenantUpgradesAndRollsBackAnImportedHarness",
    "TestProductWorkerTenantRunsAPythonHarness", "TestProductWorkerTenantRunsAnAdaptedAgent", "TestProductWorkerTwoOrganizationsStayIsolated",
    "TestProductWorkerTenantAgentsTalkOverA2A", "TestProductWorkerNightlyVolumeArchives", "TestProductWorkerRestoresAgentFromArchive",
    "TestProductWorkerCarriesTheOutputStreamAndTheCancellation",
    "TestProductWorkerCarriesALongModelStreamToTheGuest",
    "TestProductWorkerBoundsModelStreamsAtSixteen",
    "TestProductRestoreResetsALiveSubscriber",
    "TestProductWorkerBoundsTheGuestTmp", "TestProductWorkerDeliversJSONContent", "TestProductWorkerEnforcesCapabilities",
    "TestProductWorkerDriveCeilingsHoldAgainstAFloodingGuest", "TestProductWorkerStopsBootingAGuestThatCrashesAtBoot",
    "TestProductWorkerCPUCeilingHoldsAgainstABurningGuest", "TestProductWorkerMemoryCeilingHoldsAgainstAGuestThatEatsMemory",
    "TestProductWorkerProcessCeilingsHoldAgainstAForkBomb", "TestProductWorkerWorkTimeoutBoundsAGuestThatNeverFiles",
    "TestProductWorkerFailsAnAgentWhoseGuestKeepsCrashing",
    "TestProductWorkerRestoresAgentToAgentExchange", "TestProductWorkerJailsEachVMAndLeavesNothingBehind",
    "TestProductWorkerWakesQueuesAndKeepsAWorkingAgentAwake", "TestProductWorkerSenderWakesForTheReply",
    "TestProductWorkerRefetchesTheHarnessOfARestoredAgent", "TestProductWorkerStopsAGuestThatNeverAnswersAnInvocation",
    "TestProductWorkerDeletesAnAgentWhoseHarnessNeverAnswers",
    # An updated worker offers the release's guest; a rollout moves an agent to it (ADR 025).
    "TestProductWorkerMovesAnAgentToTheReleaseGuest"}
PI_WORKER = {"TestProductWorkerTenantRunsPiOnARealModel", "TestProductPiStreamsBeforeTheProviderFinishes",
             "TestProductPiAgentsShowARequestsBriefStepsAndJournal"}
# The private services of deploy/interop (Directory, SLIM node) and the SLIM
# bridge: run when --slim-bridge-build is given.
SLIM_WORKER = {"TestProductWorkerTenantAgentsTalkOverSLIM", "TestProductWorkerTenantFlagshipJourney",
               "TestProductWorkerDeletionRemovesTheVolumeTheKeyAndTheDirectoryRecord"}
# Ships archives to stores with rclone before restoring them on another host (ADR 020): run when --rclone is given.
RCLONE_WORKER = {"TestProductWorkerRestoresAgentFromShippedArchiveOnAnotherHost"}
# A command agent that returns files (ADR 025): run when --files-harness is given.
FILES_WORKER = {"TestProductWorkerTenantAgentReturnsFiles"}


def require(condition, message):
    """Stop unless condition holds; unlike assert, python -O keeps the check."""
    if not condition:
        raise RuntimeError(message)


def declared_worker_tests(worker_dir):
    """Discover Go tests named TestProduct followed by a capitalized scenario."""
    return {name for path in sorted(worker_dir.glob("*_test.go"))
            for name in re.findall(r"^func (TestProduct[A-Z]\w*)\(", path.read_text(), re.M)}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


# The capacity benchmark (DEP-5): TestCapacityBenchmark in internal/worker,
# run with --capacity-agents; its report's format.
CAPACITY_SCHEMA = "agentcapsule-capacity-benchmark/1"
CAPACITY_MEASURED = ("boot_seconds", "wake_to_running_seconds", "vmm_rss_mib", "first_answer_seconds",
                     "wake_from_stopped_answer_seconds")


def capacity_sizes(text):
    """The numbers of agents of --capacity-agents: 1 to 64 each, sorted, once each."""
    sizes = set()
    for part in text.split(","):
        part = part.strip()
        if not part.isdigit() or not 1 <= int(part) <= 64:
            raise ValueError(f"--capacity-agents: {part!r} is not a number from 1 to 64")
        sizes.add(int(part))
    return sorted(sizes)


def check_capacity_report(report, sizes):
    """Check the benchmark's report and return its summary for verification.json.

    Every requested number of agents has a step, in order. A measured step
    has each measurement, for as many VMs as agents, and the host's memory
    and CPU; a step not run says why.
    """
    if report.get("schema") != CAPACITY_SCHEMA:
        raise ValueError("capacity report: unknown schema")
    if report.get("config", {}).get("agents") != sizes or not report.get("finished_at"):
        raise ValueError("capacity report: not the requested agents, or unfinished")
    steps = report.get("steps", [])
    if [s.get("agents") for s in steps] != sizes:
        raise ValueError("capacity report: a step is missing")
    summary = []
    for s in steps:
        n = s["agents"]
        if s.get("status") == "not_run":
            if not s.get("reason"):
                raise ValueError(f"capacity report: the step of {n} agents was not run and says not why")
            summary.append({"agents": n, "status": "not_run", "reason": s["reason"]})
            continue
        if s.get("status") != "measured":
            raise ValueError(f"capacity report: the step of {n} agents has no status")
        for name in CAPACITY_MEASURED:
            counted = (s.get(name) or {}).get("count", 0)
            if counted < n and not (name == "boot_seconds" and counted >= 1):
                raise ValueError(f"capacity report: {name} of {n} agents has {counted} values")
        for name in ("host_used_by_vms_mib", "host_cpu_busy_ratio_idle", "vmm_cpu_seconds_per_second_idle", "all_running_seconds"):
            if not isinstance(s.get(name), (int, float)):
                raise ValueError(f"capacity report: the step of {n} agents lacks {name}")
        summary.append({"agents": n, "status": "measured", "boot_p50_seconds": s["boot_seconds"]["p50"],
                        "first_answer_p50_seconds": s["first_answer_seconds"]["p50"],
                        "wake_from_stopped_p50_seconds": s["wake_from_stopped_answer_seconds"]["p50"],
                        "vmm_rss_p50_mib": s["vmm_rss_mib"]["p50"], "host_used_by_vms_mib": s["host_used_by_vms_mib"]})
    return summary


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ["go", "firecracker-build", "upstream-firecracker", "kernel", "guest-build", "native-headers", "output"]:
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--python-harness", type=Path, required=True,
                   help="python-echo package directory written by scripts/build-python-harness.py (<output>/package)")
    p.add_argument("--adapted-harness", type=Path, required=True,
                   help="adapted-agent package directory written by scripts/build-adapted-harness.py (<output>/package)")
    p.add_argument("--a2a-harness", type=Path, required=True,
                   help="a2a-agent package directory written by scripts/build-a2a-harness.py (<output>/package)")
    p.add_argument("--corpus-builder", type=Path, help="package exported by dagger call corpus-builder for the PostgreSQL/KVM scenario")
    p.add_argument("--github-corpus-fixture", type=Path, help="JSON metadata of a captured GitHub archive for --corpus-builder")
    p.add_argument("--corpus-metering-fixture", type=Path, help="JSON descriptors of the two synthetic media corpus archives")
    p.add_argument("--corpus-media-url", help="loopback origin serving OCR and audio transcription for the corpus metering test")
    p.add_argument("--github-corpus-token-file", type=Path, help="read-only GitHub token in a private file to fetch the live fixture repository")
    p.add_argument("--course-enricher", type=Path, help="package exported by dagger call course-enricher; exercises both microVMs")
    p.add_argument("--files-harness", type=Path,
                   help="optional files-agent package written by scripts/build-a2a-harness.py --example files-agent (<output>/package): "
                        "an agent in a VM returns files over the platform channel (ADR 025)")
    p.add_argument("--pi-harness", type=Path,
                   help="optional pi-agent package written by scripts/build-pi-harness.py (<output>/adapted/package): Pi in a VM on a real model")
    p.add_argument("--pi-model-url", "--ollama-url", dest="pi_model_url",
                   help="OpenAI-compatible base URL of the real model for --pi-harness: the host's Ollama (http://127.0.0.1:11434/v1) or a provider (https://api.openai.com/v1)")
    p.add_argument("--pi-model", "--ollama-model", dest="pi_model", help="model with tool calling served there, for --pi-harness (gemma4:cloud, gpt-4.1-mini)")
    p.add_argument("--pi-api-key-file", type=Path,
                   help="file holding the provider's API key on one line, readable by its owner only; none for a local Ollama. The key reaches the test's environment, never the evidence")
    p.add_argument("--slim-bridge-build", type=Path,
                   help="optional directory written by scripts/build-slim-bridge.py: also start the private services of deploy/interop (Docker: "
                        "OASF, Directory, SLIM node), carry deliveries between agents through a real SLIM bridge, and run the flagship journey (INT-05)")
    p.add_argument("--rclone", type=Path,
                   help="optional rclone 1.60 binary: also restore an agent from a shipped archive on another host (ADR 020)")
    p.add_argument("--capacity-agents",
                   help="optional numbers of agents, such as 1,5,10,20: also run the capacity benchmark (DEP-5), which boots that many VMs "
                        "in turn and writes capacity.json: boot time, each VMM's memory, the host's memory and CPU, the time to a first "
                        "answer and the wake from STOPPED. Needs --pg-bin; a step that does not fit in the host's memory is not run")
    p.add_argument("--capacity-memory-mib", type=int, default=256, help="memory of each VM of the capacity benchmark (128 to 8192)")
    p.add_argument("--pg-bin", type=Path)
    p.add_argument("--pg-library-path", type=Path)
    p.add_argument("--pg-user", help="Non-root owner of the temporary PostgreSQL cluster")
    a = p.parse_args()
    if os.geteuid() != 0:
        p.error("root is required for the private jailer/cgroup test")
    for name in vars(a):
        if isinstance(getattr(a, name), Path):
            setattr(a, name, getattr(a, name).resolve())
    if len({bool(a.pi_harness), bool(a.pi_model_url), bool(a.pi_model)}) != 1:
        p.error("--pi-harness, --pi-model-url and --pi-model go together")
    pi_api_key = None
    if a.pi_api_key_file:
        if not a.pi_harness:
            p.error("--pi-api-key-file goes with --pi-harness")
        try:
            fd = os.open(a.pi_api_key_file, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            p.error(f"--pi-api-key-file: {e.strerror}")
        with os.fdopen(fd) as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 4096:
                p.error("--pi-api-key-file must be a regular file of at most 4 KiB that only its owner can read (chmod 600)")
            pi_api_key = f.read().strip()
        # The platform refuses a provider secret with a control character; a
        # terminal may have wrapped a pasted key in ESC[200~ ... ESC[201~.
        # The platform's rules for a provider secret: 8 to 4096 bytes, no space
        # or control character. A terminal paste may add ESC[200~ and ESC[201~.
        if not 8 <= len(pi_api_key.encode()) <= 4096 or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7f for c in pi_api_key):
            p.error(f"--pi-api-key-file must hold the key alone, on one line: 8 to 4096 bytes without spaces or control characters "
                    f"(a terminal paste may add ESC[200~ and ESC[201~ around it); it holds {len(pi_api_key.encode())} bytes")
    if a.github_corpus_token_file and not a.corpus_builder:
        p.error("--github-corpus-token-file requires --corpus-builder and --github-corpus-fixture")
    if bool(a.corpus_metering_fixture) != bool(a.corpus_media_url) or a.corpus_metering_fixture and not a.corpus_builder:
        p.error("--corpus-metering-fixture and --corpus-media-url require each other and --corpus-builder")
    if bool(a.corpus_builder) != bool(a.github_corpus_fixture) or a.corpus_builder and not a.pg_bin:
        p.error("--corpus-builder and --github-corpus-fixture require each other and PostgreSQL")
    if bool(a.pg_bin) != bool(a.pg_user):
        p.error("--pg-bin and --pg-user must be supplied together")
    capacity = None
    if a.capacity_agents:
        if not a.pg_bin:
            p.error("--capacity-agents needs the worker scenarios (--pg-bin and --pg-user)")
        try:
            capacity = capacity_sizes(a.capacity_agents)
        except ValueError as e:
            p.error(str(e))
        if not 128 <= a.capacity_memory_mib <= 8192:
            p.error("--capacity-memory-mib: 128 to 8192")
    slim_build = None
    if a.slim_bridge_build:
        if not a.pg_bin:
            p.error("--slim-bridge-build needs the worker scenarios (--pg-bin and --pg-user)")
        if not (shutil.which("docker") and shutil.which("openssl")):
            p.error("--slim-bridge-build needs Docker with Compose and openssl")
        slim_build = json.loads((a.slim_bridge_build / "artifacts.json").read_text())
        require(sha(a.slim_bridge_build / slim_build["binary"]) == slim_build["binary_sha256"], "SLIM bridge binary")
        for name, expected in slim_build["source_sha256"].items():
            require(sha(ROOT / name) == expected, "rebuild the SLIM bridge after source changes: " + name)
    if a.pg_user and pwd.getpwnam(a.pg_user).pw_uid == 0:
        p.error("PostgreSQL must run as a non-root user")
    fc = json.loads((a.firecracker_build / "artifacts.json").read_text())
    require(fc["variant"] == "agentcapsule-volume-lock-v1", "the Firecracker build is not the volume-lock variant")
    require(all(r["passed"] for r in json.loads((a.firecracker_build / "summary.json").read_text())), "the Firecracker build has a failed phase")
    for name, expected in fc["sha256"].items():
        require(sha(a.firecracker_build / name) == expected, name)
    guest = json.loads((a.guest_build / "artifacts.json").read_text())
    for name, expected in guest["artifacts"].items():
        require(sha(a.guest_build / name) == expected, name)
    for name, expected in guest["source_sha256"].items():
        require(sha(ROOT / name) == expected, "rebuild guest after source changes: " + name)
    python_package = {name: sha(a.python_harness / name) for name in ["harness.yaml", "checksums.json", "harness.ext4"]}
    adapted_package = {name: sha(a.adapted_harness / name) for name in ["harness.yaml", "checksums.json", "harness.ext4"]}
    a2a_package = {name: sha(a.a2a_harness / name) for name in ["harness.yaml", "checksums.json", "harness.ext4"]}
    pi_package = {name: sha(a.pi_harness / name) for name in ["harness.yaml", "checksums.json", "harness.ext4"]} if a.pi_harness else None
    files_package = {name: sha(a.files_harness / name) for name in ["harness.yaml", "checksums.json", "harness.ext4"]} if a.files_harness else None
    out = a.output
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    src = out / "sources"
    src.mkdir()
    for name in ["go.mod", "go.sum"]:
        shutil.copy2(ROOT / name, src / name)
    for name in ["internal", "cmd", "scripts", "runtime", "sdk", "examples", "deploy"]:
        shutil.copytree(ROOT / name, src / name, ignore=shutil.ignore_patterns("__pycache__"))
    native = out / "native"
    native.mkdir()
    shutil.copy2(a.native_headers / "libcryptsetup.h", native / "libcryptsetup.h")
    parent = Path(tempfile.mkdtemp(prefix="acpg-", dir="/var/tmp"))
    config = {"Firecracker": str(a.firecracker_build / "firecracker"), "Jailer": str(a.firecracker_build / "jailer"),
              "Kernel": str(a.kernel), "Initrd": str(a.guest_build / "product.initrd"),
              "UpstreamFirecracker": str(a.upstream_firecracker), "Output": str(out / "observations"), "RootParent": str(parent)}
    (out / "config.json").write_text(json.dumps(config, indent=2) + "\n")
    environment = {"source_sha256": {str(f.relative_to(src)): sha(f) for f in src.rglob("*") if f.is_file()},
                   "firecracker_build": fc, "guest_build": guest, "kernel_sha256": sha(a.kernel),
                   "upstream_sha256": sha(a.upstream_firecracker), "native_header_sha256": sha(native / "libcryptsetup.h"),
                   "python_harness_sha256": python_package,
                   "adapted_harness_sha256": adapted_package,
                   "a2a_harness_sha256": a2a_package,
                   "files_harness_sha256": files_package,
                   "pi_harness_sha256": pi_package, "pi_model_server": {"url": a.pi_model_url, "model": a.pi_model, "api_key_given": bool(pi_api_key)} if a.pi_harness else None,
                   "slim_bridge_build": slim_build,
                   "scope": __doc__}
    library = Path("/usr/lib/x86_64-linux-gnu/libcryptsetup.so.12")
    environment["libcryptsetup_sha256"] = sha(library)
    (out / "environment.json").write_text(json.dumps(environment, indent=2) + "\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGENTCAPSULE_", "AC_RUNTIME_CHILD_", "CAPSULE_CRASH_"))}
    env.update(AGENTCAPSULE_KVM_CONFIG=str(out / "config.json"), AGENTCAPSULE_KVM_PYTHON_HARNESS=str(a.python_harness),
               AGENTCAPSULE_KVM_ADAPTED_HARNESS=str(a.adapted_harness), AGENTCAPSULE_KVM_A2A_HARNESS=str(a.a2a_harness),
               CPATH=str(native), CGO_ENABLED="1", CGO_LDFLAGS_ALLOW=CGO_LDFLAGS_ALLOW,
               GOPATH=str(out / "go-path"), GOCACHE=str(out / "go-cache"), TMPDIR=str(out / "tmp"))
    if a.rclone:
        env.update(AGENTCAPSULE_KVM_RCLONE=str(a.rclone.resolve()))
    if a.files_harness:
        env.update(AGENTCAPSULE_KVM_FILES_HARNESS=str(a.files_harness))
    if a.pi_harness:
        env.update(AGENTCAPSULE_KVM_PI_HARNESS=str(a.pi_harness), AGENTCAPSULE_KVM_PI_MODEL_URL=a.pi_model_url, AGENTCAPSULE_KVM_PI_MODEL=a.pi_model)
        if pi_api_key:
            env["AGENTCAPSULE_KVM_PI_API_KEY"] = pi_api_key
    (out / "tmp").mkdir()
    records = []
    pgroot = None
    pgcommand = None
    slim_compose = None
    slim_env = None

    def run(label, command, timeout, cwd=None):
        start = time.monotonic()
        record = {"phase": label, "command": [str(x) for x in command], "cwd": str(cwd or src), "status": "running"}
        records.append(record)
        (out / "summary.json").write_text(json.dumps(records, indent=2) + "\n")
        print("RUN", label, flush=True)
        with (out / (label + ".log")).open("w") as log:
            proc = subprocess.Popen(record["command"], cwd=cwd or src, env=env, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                rc = proc.wait(timeout=timeout)
            except BaseException:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                record.update(status="interrupted_or_timed_out", seconds=round(time.monotonic()-start, 3))
                (out / "summary.json").write_text(json.dumps(records, indent=2) + "\n")
                raise
        record.update(status="passed" if rc == 0 else "failed", returncode=rc, seconds=round(time.monotonic()-start, 3))
        (out / "summary.json").write_text(json.dumps(records, indent=2) + "\n")
        print(record["status"].upper(), label, flush=True)
        if rc:
            raise RuntimeError(f"{label} failed; inspect {out / (label + '.log')}")

    try:
        run("compile", [a.go, "test", "-c", "-buildvcs=false", "-race", "-tags=kvm_integration,kvm_product_integration",
                        "-o", out / "product-runtime.test", "./internal/runtime"], 300)
        runtime_tests = "^TestProductGuest"
        if a.course_enricher:
            env["AGENTCAPSULE_KVM_COURSE_ENRICHER"] = str(a.course_enricher.resolve())
            runtime_tests += "|^TestProductCourseEnrichmentKVM$"
        run("integration", [a.go, "tool", "test2json", "-p", "github.com/ArnaudGuiovanna/agentcapsule/internal/runtime",
                            out / "product-runtime.test", "-test.v", "-test.run="+runtime_tests, "-test.timeout=600s"], 630)
        events = [json.loads(line) for line in (out / "integration.log").read_text().splitlines()]
        require(not any(e["Action"] in ["skip", "fail"] for e in events), "skipped or failed checks")
        passed = {e["Test"] for e in events if e["Action"] == "pass" and "Test" in e}
        required = {"TestProductGuestEncryptedPersistenceAndIsolation", "TestProductGuestRejectsUnlockedVMMBeforeKeyDelivery",
                    "TestProductGuestSharesOneCorpusImageAcrossThreeVMs", "TestProductGuestMountsCorporaReadOnlyAndNoExec",
                    "TestProductGuestRefusesACorpusOfAnotherUUID", "TestProductGuestOrdersCorporaWithAndWithoutARegistryHarness",
                    "TestProductGuestRunsABaseOneHarnessUnchanged"}
        if a.course_enricher:
            required.add("TestProductCourseEnrichmentKVM")
        require(required <= passed, "missing required checks: " + ", ".join(sorted(required - passed)))
        worker_passed = set()
        conformance_passed = set()
        capacity_summary = None
        if a.pg_bin:
            account = pwd.getpwnam(a.pg_user)
            pgroot = Path(tempfile.mkdtemp(prefix="acpg-db-", dir="/var/tmp"))
            os.chown(pgroot, account.pw_uid, account.pw_gid)
            prefix = ["/usr/sbin/runuser", "-u", a.pg_user, "--", "/usr/bin/env"]
            if a.pg_library_path:
                prefix.append("LD_LIBRARY_PATH=" + str(a.pg_library_path))
            pgdata = pgroot / "data"
            pgcommand = prefix + [a.pg_bin / "pg_ctl", "-D", pgdata]
            pgoptions = shlex.join(["-c", "listen_addresses=", "-k", str(pgroot),
                "-c", "unix_socket_permissions=0700", "-c", "fsync=on", "-c", "full_page_writes=on",
                "-c", "synchronous_commit=on", "-c", "shared_buffers=32MB", "-c", "max_connections=40"])
            run("pg-init", prefix + [a.pg_bin / "initdb", "-D", pgdata, "--username=agentcapsule_test",
                "--no-locale", "--encoding=UTF8", "--auth-local=trust", "--auth-host=reject"], 60)
            run("pg-start", pgcommand + ["-l", pgroot / "server.log", "-o", pgoptions, "-w", "start"], 60)
            env["AGENTCAPSULE_TEST_POSTGRES"] = f"host={pgroot} user=agentcapsule_test dbname=postgres application_name=agentcapsule-product-test"
            env["AGENTCAPSULE_REQUIRE_POSTGRES"] = "1"
            run("worker-compile", [a.go, "test", "-c", "-buildvcs=false", "-race", "-tags=kvm_integration,kvm_product_integration",
                "-o", out / "product-worker.test", "./internal/worker"], 300)
            if slim_build:
                # The private services with fresh lab certificates; the SLIM
                # node on a fixed loopback port: the bridge keeps one address,
                # as on a host.
                certs = out / "slim-certs"
                run("slim-certificates", ["sh", src / "deploy/interop/make-certs.sh", certs], 60)
                with socket.socket() as free:
                    free.bind(("127.0.0.1", 0))
                    port = free.getsockname()[1]
                slim_env = {**os.environ, "INTEROP_CERTS": str(certs), "INTEROP_SLIM_PORT": str(port), "INTEROP_DIRECTORY_PORT": "0"}
                # The lab's node also logs its message processing, so that the
                # SLIM test reads in the node's own log that the exchange
                # crossed it (A2A-005). A host keeps deploy/interop/slim.yaml:
                # INFO, which logs the node's start only.
                lab = out / "slim-lab"
                lab.mkdir()
                node = (src / "deploy/interop/slim.yaml").read_text()
                require("  log_level: info\n" in node, "the SLIM node's log level moved in deploy/interop/slim.yaml")
                (lab / "slim.yaml").write_text(node.replace("  log_level: info\n", '  log_level: "info,slim_datapath::message_processing=debug"\n', 1))
                (lab / "slim.yaml").chmod(0o644)
                (lab / "compose.yml").write_text("services:\n  slim:\n    volumes:\n      - " + json.dumps(str(lab / "slim.yaml") + ":/etc/slim/config.yaml:ro") + "\n")
                slim_compose = ["docker", "compose", "-p", f"acp-kvm-slim-{os.getpid()}", "-f", str(src / "deploy/interop/compose.yml"),
                                "-f", str(lab / "compose.yml")]
                with (out / "slim-node-up.log").open("w") as log:
                    subprocess.run([*slim_compose, "up", "-d", "--wait", "--quiet-pull"], env=slim_env, stdout=log, stderr=subprocess.STDOUT, timeout=900, check=True)
                edge = subprocess.check_output([*slim_compose, "port", "directory-edge", "8443"], env=slim_env, text=True, timeout=60).strip()
                if not edge.startswith("127.0.0.1:"):
                    raise RuntimeError("the Directory edge is published beyond loopback: " + edge)
                # The flagship journey stops and starts the Directory and the
                # SLIM node, and the SLIM test reads the node's log, and
                # nothing else, through this script.
                control = out / "interop-control"
                kept = {k: v for k, v in slim_env.items() if k in ("PATH", "HOME", "XDG_RUNTIME_DIR") or k.startswith(("DOCKER_", "INTEROP_"))}
                control.write_text("#!/bin/sh\nset -e\n"
                                   'case "$1" in stop|start|logs) ;; *) echo "usage: $0 stop|start|logs directory|slim" >&2; exit 2;; esac\n'
                                   'case "$2" in directory|slim) ;; *) echo "usage: $0 stop|start|logs directory|slim" >&2; exit 2;; esac\n'
                                   + shlex.join(["exec", "env", "-i", *(f"{k}={v}" for k, v in kept.items()), *slim_compose]) + ' "$1" "$2"\n')
                control.chmod(0o700)
                env.update(AGENTCAPSULE_KVM_SLIM_BRIDGE=str(a.slim_bridge_build / slim_build["binary"]),
                           AGENTCAPSULE_KVM_SLIM_ENDPOINT=f"https://127.0.0.1:{port}", AGENTCAPSULE_KVM_SLIM_CERTS=str(certs),
                           AGENTCAPSULE_KVM_INTEROP_CERTS=str(certs), AGENTCAPSULE_KVM_DIRECTORY_ADDR=edge,
                           AGENTCAPSULE_KVM_INTEROP_CONTROL=str(control))
            unlisted = sorted(declared_worker_tests(src / "internal/worker") - REQUIRED_WORKER - PI_WORKER - SLIM_WORKER - RCLONE_WORKER - FILES_WORKER)
            require(not unlisted, "product worker scenarios this script does not require: " + ", ".join(unlisted))
            required_worker = (REQUIRED_WORKER | (PI_WORKER if a.pi_harness else set()) | (SLIM_WORKER if slim_build else set())
                               | (RCLONE_WORKER if a.rclone else set()) | (FILES_WORKER if a.files_harness else set()))
            if a.corpus_builder:
                run("compile-corpus-cli", [a.go, "build", "-buildvcs=false", "-o", out / "agentcapsule", "./cmd/agentcapsule"], 300)
                env["AGENTCAPSULE_KVM_CLI"] = str(out / "agentcapsule")
                env["AGENTCAPSULE_KVM_CORPUS_BUILDER"] = str(a.corpus_builder.resolve())
                env["AGENTCAPSULE_KVM_GITHUB_CORPUS"] = str(a.github_corpus_fixture.resolve())
                if a.github_corpus_token_file:
                    env["AGENTCAPSULE_KVM_GITHUB_CORPUS_TOKEN_FILE"] = str(a.github_corpus_token_file)
                required_worker |= {"TestCorpusBuilderAndConsumerOnKVM"}
            if a.corpus_metering_fixture:
                env["AGENTCAPSULE_KVM_CORPUS_METERING"] = str(a.corpus_metering_fixture.resolve())
                env["AGENTCAPSULE_KVM_CORPUS_MEDIA_URL"] = a.corpus_media_url
                required_worker.add("TestCorpusBuilderPaidInferenceOnKVM")
            selection = "^(" + "|".join(sorted(required_worker)) + ")$"
            run("worker-integration", [a.go, "tool", "test2json", "-p", "github.com/ArnaudGuiovanna/agentcapsule/internal/worker",
                out / "product-worker.test", "-test.v", "-test.run=" + selection, "-test.timeout=3600s"], 3660)
            events = [json.loads(line) for line in (out / "worker-integration.log").read_text().splitlines()]
            require(not any(e["Action"] in ["skip", "fail"] for e in events), "skipped or failed checks")
            worker_passed = {e["Test"] for e in events if e["Action"] == "pass" and "Test" in e}
            missing = sorted(required_worker - worker_passed)
            require(not missing, "missing required product worker scenarios: " + ", ".join(missing))
            run("conformance-compile", [a.go, "test", "-c", "-buildvcs=false", "-race", "-tags=kvm_integration,kvm_product_integration",
                "-o", out / "product-conformance.test", "./internal/controlplane"], 300)
            run("conformance-integration", [a.go, "tool", "test2json", "-p", "github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane",
                out / "product-conformance.test", "-test.v", "-test.run=^TestPreimplementationP1HostSealITF$", "-test.timeout=120s"], 150,
                cwd=src / "internal/controlplane")
            events = [json.loads(line) for line in (out / "conformance-integration.log").read_text().splitlines()]
            require(not any(e["Action"] in ["skip", "fail"] for e in events), "skipped or failed checks")
            conformance_passed = {e["Test"] for e in events if e["Action"] == "pass" and "Test" in e}
            required_conformance = {"TestPreimplementationP1HostSealITF",
                "TestPreimplementationP1HostSealITF/sealed-store-satisfies-future-barrier"}
            require(required_conformance <= conformance_passed, "missing P1 host seal projection")
            if capacity:
                # The capacity benchmark, last: its VMs never overlap a scenario.
                env.update(AGENTCAPSULE_KVM_CAPACITY_AGENTS=",".join(map(str, capacity)),
                           AGENTCAPSULE_KVM_CAPACITY_MEMORY_MIB=str(a.capacity_memory_mib),
                           AGENTCAPSULE_KVM_CAPACITY_REPORT=str(out / "capacity.json"))
                run("capacity-benchmark", [a.go, "tool", "test2json", "-p", "github.com/ArnaudGuiovanna/agentcapsule/internal/worker",
                    out / "product-worker.test", "-test.v", "-test.run=^TestCapacityBenchmark$", "-test.timeout=5400s"], 5520)
                events = [json.loads(line) for line in (out / "capacity-benchmark.log").read_text().splitlines()]
                require(not any(e["Action"] in ["skip", "fail"] for e in events), "skipped or failed checks")
                require(any(e["Action"] == "pass" and e.get("Test") == "TestCapacityBenchmark" for e in events), "capacity benchmark did not pass")
                capacity_summary = check_capacity_report(json.loads((out / "capacity.json").read_text()), capacity)
        (out / "verification.json").write_text(json.dumps({"status": "passed", "executed_tests": sorted(passed),
            "worker_tests": sorted(worker_passed),
            "conformance_tests": sorted(conformance_passed),
            "two_owner_api_path": "passed" if "TestProductWorkerTwoOwnersPrivateExchange" in worker_passed else "not_run",
            "contract_admission_and_maintenance": "passed" if "TestProductWorkerContractOutagePreservesCensusAndMaintenance" in worker_passed else "not_run",
            "tenant_async_file_and_model": "passed" if "TestProductWorkerTenantAsyncInvocationWithFileAndModel" in worker_passed else "not_run",
            "imported_harness": "passed" if "TestProductWorkerTenantRunsAnImportedHarness" in worker_passed else "not_run",
            "harness_upgrade_rollback": "passed" if "TestProductWorkerTenantUpgradesAndRollsBackAnImportedHarness" in worker_passed else "not_run",
            "python_harness": "passed" if "TestProductWorkerTenantRunsAPythonHarness" in worker_passed else "not_run",
            "adapted_agent": "passed" if "TestProductWorkerTenantRunsAnAdaptedAgent" in worker_passed else "not_run",
            "a2a_between_agents": "passed" if "TestProductWorkerTenantAgentsTalkOverA2A" in worker_passed else "not_run",
            "pi_on_real_model": "passed" if "TestProductWorkerTenantRunsPiOnARealModel" in worker_passed else "not_run",
            "request_visibility": "passed" if "TestProductPiAgentsShowARequestsBriefStepsAndJournal" in worker_passed else "not_run",
            "produced_files": "passed" if "TestProductWorkerTenantAgentReturnsFiles" in worker_passed else "not_run",
            "a2a_over_slim": "passed" if "TestProductWorkerTenantAgentsTalkOverSLIM" in worker_passed else "not_run",
            "flagship_journey": "passed" if "TestProductWorkerTenantFlagshipJourney" in worker_passed else "not_run",
            "two_organizations_isolated": "passed" if "TestProductWorkerTwoOrganizationsStayIsolated" in worker_passed else "not_run",
            "nightly_volume_archives": "passed" if "TestProductWorkerNightlyVolumeArchives" in worker_passed else "not_run",
            "deployment_campaign": "passed" if "TestProductDeploymentCampaignKVM" in worker_passed else "not_run",
            "volume_growth": "passed" if "TestProductVolumeGrowthKVM" in worker_passed else "not_run",
            "restore_from_archive": "passed" if "TestProductWorkerRestoresAgentFromArchive" in worker_passed else "not_run",
            "jail_and_cleanup": "passed" if "TestProductWorkerJailsEachVMAndLeavesNothingBehind" in worker_passed else "not_run",
            "wake_queue_and_idle": "passed" if "TestProductWorkerWakesQueuesAndKeepsAWorkingAgentAwake" in worker_passed else "not_run",
            "sender_wakes_for_reply": "passed" if "TestProductWorkerSenderWakesForTheReply" in worker_passed else "not_run",
            "harness_refetched_after_restore": "passed" if "TestProductWorkerRefetchesTheHarnessOfARestoredAgent" in worker_passed else "not_run",
            "deletion_with_directory": "passed" if "TestProductWorkerDeletionRemovesTheVolumeTheKeyAndTheDirectoryRecord" in worker_passed else "not_run",
            "restore_on_another_host": "passed" if "TestProductWorkerRestoresAgentFromShippedArchiveOnAnotherHost" in worker_passed else "not_run",
            "capacity_benchmark": {"report": "capacity.json", "steps": capacity_summary} if capacity_summary is not None else "not_run",
            "scope":"Real jailed encrypted guests and separate unprivileged harness processes. When worker_tests is nonempty, all mandatory worker scenarios passed: contract outage/recovery while preserving the physical census, credential replacement and forced retirement after a blocked quiesce; provisioning and encrypted wake; two owners/agents created via HTTP, manual consent while recipient sleeps, private reply and owner inbox, distinct persistent guest stores across clean sleep/wake, stale control rejection, queued-request cancellation and physical deletion; a tenant agent (delegated identity) acknowledging an invocation as working, then reading its encrypted attachment and calling its model over the platform channel and posting the answer; two tenant agents running a harness imported from an OCI registry, sharing one read-only cached image attached as a second drive and run chrooted by capsule-init; a tenant agent upgraded to another imported release and rolled back across sleep/wake with its encrypted volume, each change applied at the next boot, then the unused deprecated package evicted from the cache while the running release stays; a harness written in Python (built off-host from a pinned base image) imported and run in the guest, answering from its own SQLite state kept across sleep/wake and posting a deferred model answer over the platform channel; an ordinary agent image (Python, the official OpenAI SDK, a tool loop) adapted without change by capsule-adapter, answering invocations by running the agent, whose SDK reached the organization's model through the endpoint on the guest loopback and the platform channel (tools forwarded, every call metered), reading an attached file with its own tool call and answering again after sleep/wake; two agents of one organization, each an A2A server written with the official A2A Go SDK and run unchanged by capsule-adapter, one asking the other over A2A through the adapter's endpoint on its guest loopback (Agent Card, a peer request under the invocation's mandate, the answer as the task's artifact), refused while the recipient is not discoverable, delivered at once under the auto inbound policy, waking the recipient when it sleeps, and holding a request that would wake it beyond the organization's wake budget until the organization allows one more wake; when a2a_over_slim passed, the same two agents on a host that carries deliveries between agents through a real SLIM bridge process (its own unprivileged user, the layout of deploy/systemd) and a private SLIM node: the request and the reply crossing the node, a request waiting without spending an attempt while the bridge is away and delivered once it is back, and a request waking the sleeping recipient through SLIM; when flagship_journey passed, the flagship journey of gate G2 with the private services of deploy/interop: an agent finding another by its skill in the Directory from its own VM while the other sleeps, and getting its answer over A2A and SLIM, the other waking for it; with the Directory down, the search failing and saying so while a request to the known agent still succeeds, and the search succeeding again once the Directory is back; with the SLIM node down, the bridge ending with slim_node_lost, the request waiting, and the bridge started again delivering it once the node is back; when pi_on_real_model passed, Pi (the coding agent, unmodified, packed from an installed release) running in a microVM on a real model (the host's model server or a hosted provider), reading an attached file with its own read tool and answering from its session in the next invocation and again after sleep/wake; two organizations, each trusting its own identity provider, running agents at the same time in separate jailed VMs (distinct users, volumes and keys), with every resource of the other organization answering 404, its model alias unusable and its files impossible to attach, and lists and audit trails limited to one organization; the maintenance loop archiving a sleeping agent's encrypted volume while it keeps delivering to a running agent, which is not interrupted, the archive verified with the restore authority and recorded in PostgreSQL, then, a day later on the scheduler's clock, an overdue running agent stopped for its archive, retention keeping one archive per agent, and the agent waking on its next invocation; when restore_from_archive passed, an agent restored on its own host from an archive taken on demand: the restore stopped twice like a crash and resumed, the volume holding exactly the archive's bytes before the restricted boot at the new incarnation, the two invocations answered after the archive declared lost and mapped to their invocations and only those, the agent answering again from a VM of the new incarnation, and the old incarnation's fence receipt, identity and control observation refused; when produced_files passed, a command agent run by capsule-adapter returning the files it left in its outputs directory, sent in segments over capsule-init's bridge and the platform channel, stored sealed with the digest the guest declared, the files it may not return named in its answer; when request_visibility passed, two Pi agents on a scripted model: a request between them held for its recipient's owner with the requester's brief shown only once the requester shared it, the recipient's tool steps (with the file's path for its owner, without for the requester) and the journal of its workspace carried from Pi through capsule-adapter, capsule-init's bridge and the worker, and the reply read by the requester. Direct setup covers installation only. Nonempty conformance_tests separately establish the P1 permanent-seal projection on local mTLS/SQLite, PostgreSQL and a real host registry: same inode, future seal revalidation, missing-file/busy-lock/restart refusals. Its initial placements and VMM retirement are fixtures, not a physical replay of the trace. When restore_on_another_host passed, an agent archived, shipped and fetched back was restored by a second worker host, which runs on the same machine. No concurrent in-flight writer crash, restore between two machines or complete MVP validation is claimed."}, indent=2) + "\n")
    finally:
        cleanup_errors = []
        if slim_compose is not None:
            try:
                with (out / "slim-node.log").open("w") as log:
                    subprocess.run([*slim_compose, "logs", "--no-color", "--timestamps"], env=slim_env, stdout=log, stderr=subprocess.STDOUT, timeout=120, check=False)
                subprocess.run([*slim_compose, "down", "-v", "--remove-orphans"], env=slim_env, capture_output=True, timeout=300, check=True)
            except BaseException as error:
                cleanup_errors.append(error)
        if pgroot is not None:
            try:
                if (pgroot / "data/postmaster.pid").exists():
                    run("pg-stop", pgcommand + ["-m", "fast", "-w", "stop"], 60)
            except BaseException as error:
                cleanup_errors.append(error)
            finally:
                if (pgroot / "server.log").exists():
                    shutil.copy2(pgroot / "server.log", out / "postgres-server.log")
                # Preserve any cluster whose physical stop is not established.
                if not (pgroot / "data/postmaster.pid").exists():
                    shutil.rmtree(pgroot)
        # Only this invocation's fresh runtime roots determine cleanup scope.
        for instance in parent.iterdir():
            if not instance.is_dir():
                continue
            group = Path("/sys/fs/cgroup") / ("acp-runtime-" + hashlib.sha256(str(instance).encode()).hexdigest()[:16])
            if group.exists():
                for child in group.iterdir():
                    if child.is_dir():
                        (child / "cgroup.kill").write_text("1")
                        deadline = time.monotonic() + 10
                        while "populated 1" in (child / "cgroup.events").read_text():
                            if time.monotonic() > deadline:
                                raise RuntimeError("owned VMM cgroup could not be drained: " + str(child))
                            time.sleep(.05)
                        child.rmdir()
                group.rmdir()
            logs = instance / "logs"
            if logs.exists():
                shutil.copytree(logs, out / "cleanup-logs" / instance.name, dirs_exist_ok=True)
        shutil.rmtree(parent)
        (out / "cleanup.json").write_text(json.dumps({"owned_root": str(parent), "removed": True}) + "\n")
        if cleanup_errors:
            raise RuntimeError("owned cleanup failed (PostgreSQL cluster preserved, or SLIM node left running)") from cleanup_errors[0]
        # Let the invoking user inspect this new evidence directory after sudo.
        # No credentials/disks from the private runtime roots are copied here.
        if os.environ.get("SUDO_UID", "").isdigit() and os.environ.get("SUDO_GID", "").isdigit():
            uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
            if uid != 0:
                for path in out.rglob("*"):
                    os.chown(path, uid, gid, follow_symlinks=False)
                os.chown(out, uid, gid, follow_symlinks=False)
    print("Evidence:", out, flush=True)


if __name__ == "__main__":
    main()
