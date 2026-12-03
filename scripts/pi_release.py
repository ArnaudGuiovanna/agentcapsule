#!/usr/bin/env python3
"""Prepare signed package references offline; publish the exact packages from that build."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

NAMES = ("pi-agent", "agentcapsule-corpus-builder")
REPOSITORY = "arnaudguiovanna/agentcapsule/runtime"
REGISTRY = "ghcr.io"
ROOT = Path(__file__).resolve().parents[1]
# Build recipes, guest programs and their repository-local Go dependencies.
# go.mod/go.sum cover their external modules. The pack CLI is a host tool:
# only its pack entry point and the harnesspkg implementation produce disk bytes.
PACK_CLI = "cmd/agentcapsule-harness/main.go"
SOURCE_ROOTS = (
    "go.mod", "go.sum", "dagger.json", ".dagger", "examples/pi-agent", "examples/corpus-builder",
    "sdk/python/agentcapsule_harness.py", "sdk/go/corpus", "cmd/capsule-adapter", "cmd/corpus-guest-tool",
    "internal/agentadapter", "internal/capability", "internal/capsuleprotocol", "internal/harnessstore",
    "internal/corpusmeta", "internal/guestinit", "internal/corpuspkg", "internal/corpusbuilder",
    "internal/sandbox", "internal/ext4image", "internal/harnesspkg", PACK_CLI,
)
# Markdown is documentation, except Pi's instructions, which the disk ships.
SHIPPED_MARKDOWN = ("examples/pi-agent/instructions.md",)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def check_identity(report, name, tag):
    if (report.get("name"), report.get("version"), report.get("base")) != (name, tag[1:], "agentcapsule-guest/2"):
        raise ValueError(f"expected {name} {tag[1:]} for agentcapsule-guest/2")


def package_reference(report, name, tag):
    check_identity(report, name, tag)
    digest = report["digest"]
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError("invalid package digest")
    return f"{REGISTRY}/{REPOSITORY}@{digest}"


def source_entry(path, executable, data):
    if path.endswith(("_test.go", "/Dockerfile.local")) or (path.endswith(".md") and path not in SHIPPED_MARKDOWN):
        return None
    if path == PACK_CLI:
        match = re.search(rb"(?ms)^func pack\(.*?^\}\n", data)
        if not match:
            raise ValueError("missing harness pack entry point")
        data = match[0]
    return [path, bool(executable), hashlib.sha256(data).hexdigest()]


def source_digest(entries):
    return hashlib.sha256(json.dumps(sorted(entries), separators=(",", ":")).encode()).hexdigest()


def qualified_source_archive(archive):
    entries = {}
    with tarfile.open(archive) as source:
        for member in source:
            name = member.name.removeprefix("./")
            if not any(name == prefix or name.startswith(prefix + "/") for prefix in SOURCE_ROOTS):
                continue
            if member.isdir():
                continue
            if not member.isfile() or name in entries or ".." in Path(name).parts:
                raise ValueError("unexpected qualified source archive entry: " + name)
            entry = source_entry(name, member.mode & 0o111, source.extractfile(member).read())
            if entry is not None:
                entries[name] = entry
    if not entries:
        raise ValueError("empty qualified source archive")
    with archive.open("rb") as stream:
        archive_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"build_source_archive_sha256": archive_sha, "sources_sha256": source_digest(entries.values())}


def check_qualified_sources(lock, root):
    paths = subprocess.check_output(["git", "ls-files", "-coz", "--exclude-standard", "--", *SOURCE_ROOTS], cwd=root)
    entries = []
    compatible = lock.get("host_compatibility", {})
    for raw in sorted(set(paths.rstrip(b"\0").split(b"\0"))):
        name = os.fsdecode(raw)
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("unexpected harness source: " + name)
        entry = source_entry(name, path.stat().st_mode & 0o111, path.read_bytes())
        if entry is None:
            continue
        if name == compatible.get("path") and entry[2] == compatible["tested_sha256"]:
            entry[2] = compatible["qualified_sha256"]
        entries.append(entry)
    if source_digest(entries) != lock["sources_sha256"]:
        raise ValueError("harness sources differ from the qualified disks; build with Dagger and qualify a new base")


def promote_package(tool, name, tag, lock, key, directory):
    pin = lock["packages"][name]
    reference = pin["reference"]
    if not re.fullmatch(re.escape(REGISTRY + "/" + REPOSITORY) + r"@sha256:[0-9a-f]{64}", reference):
        raise ValueError("expected a qualified package pinned in the release repository")
    public_env = dict(os.environ)
    public_env.pop("AGENTCAPSULE_REGISTRY_PASSWORD", None)
    raw = subprocess.check_output([tool, "verify", "--ref", reference, "--key", key, "--max-mib", "2048",
                                  "--blob-host", "pkg-containers.githubusercontent.com", "--unconfined",
                                  "--range-downloads", "--output", directory], env=public_env)
    report = json.loads(raw)
    check_identity(report, name, lock["release"])
    if (report["reference"] != reference or not report["signer"] or
            report["rootfs_digest"] != pin["rootfs_digest"]):
        raise ValueError("verified guest disk differs from the qualified base: " + name)
    manifest = directory / "harness.yaml"
    previous = manifest.read_bytes()
    versions = re.findall(rb"(?m)^version: (.+)$", previous)
    if versions != [lock["release"][1:].encode()]:
        raise ValueError("expected the qualified version in harness.yaml")
    upgraded = re.sub(rb"(?m)^version: .+$", b"version: " + tag[1:].encode(), previous)
    sums = directory / "checksums.json"
    old_hash = "sha256:" + hashlib.sha256(previous).hexdigest()
    old_sums = sums.read_bytes()
    if json.loads(old_sums)["files"] != {"harness.ext4": pin["rootfs_digest"], "harness.yaml": old_hash}:
        raise ValueError("qualified package checksums differ from downloaded files")
    # The registry client exports verified blobs read-only. Replace the two
    # small metadata files; the qualified ext4 is never opened for writing.
    updated_sums = old_sums.replace(old_hash.encode(), b"sha256:" + hashlib.sha256(upgraded).hexdigest().encode())
    for dest, contents in ((manifest, upgraded), (sums, updated_sums)):
        replacement = dest.with_suffix(".new")
        with replacement.open("xb") as out:
            out.write(contents)
        replacement.replace(dest)


def prepare(args):
    args.packages.mkdir(parents=True, exist_ok=True)
    refs = {}
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory(dir=args.packages) as staged:
        key = Path(tmp)/"publisher"
        lock = None
        if args.qualified_base:
            lock = json.loads(args.qualified_base.read_bytes())
            if lock["schema"] != "agentcapsule.qualified-harnesses/v1" or set(lock["packages"]) != set(NAMES):
                raise ValueError("invalid qualified harness base")
            check_qualified_sources(lock, ROOT)
            previous_key = Path(tmp)/"qualified.pub"
            previous_key.write_text(lock["publisher_key"])
        destination = Path(staged) if lock is not None else args.packages
        subprocess.run([args.tool, "keygen", "--out", key], check=True)
        for name, target in zip(NAMES, ("pi-agent", "corpus-builder")):
            directory = destination/name
            if lock is not None:
                promote_package(args.tool, name, args.tag, lock, previous_key, directory)
            else:
                subprocess.run([args.dagger, "call", target, "--release-version", args.tag[1:],
                                "export", "--path", directory], check=True)
            report = json.loads(output(args.tool, "sign-offline", "--json", "--dir", directory, "--key",
                                       key.with_suffix(".key"), "--out", destination/(name+".sigstore.json")))
            refs[name] = package_reference(report, name, args.tag)
        catalog = dict(schema="agentcapsule.pi/v1", release=args.tag, packages=refs,
                       publisher_key=key.with_suffix(".pub").read_text())
        if lock is not None:
            if any((args.packages/p.name).exists() for p in destination.iterdir()):
                raise ValueError("qualified package output already exists")
            for path in destination.iterdir():
                path.rename(args.packages/path.name)
        args.catalog.write_text(json.dumps(catalog, indent=2, sort_keys=True)+"\n")


def publish(args):
    catalog = json.loads(args.catalog.read_bytes())
    if catalog["schema"] != "agentcapsule.pi/v1" or catalog["release"] != args.tag or set(catalog["packages"]) != set(NAMES):
        raise ValueError("the signed catalog does not match this release")
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp)/"publisher.pub"
        key.write_text(catalog["publisher_key"])
        # Check both identities, all bytes and both offline signatures before
        # updating the first tag. A rerun can safely reuse uploaded layers.
        for name in NAMES:
            report = json.loads(output(args.tool, "digest", "--json", "--dir", args.packages/name,
                                       "--key", key, "--bundle", args.packages/(name+".sigstore.json")))
            if catalog["packages"][name] != package_reference(report, name, args.tag):
                raise ValueError("staged package differs from the signed catalog")
        for name in NAMES:
            tag = f"{name}-{args.tag}"
            expected = catalog["packages"][name]
            ref = output(args.tool, "push", "--registry", REGISTRY, "--repository", REPOSITORY,
                         "--tag", tag, "--dir", args.packages/name, "--username", args.username)
            if ref != expected.replace("@", ":"+tag+"@"):
                raise ValueError("published package differs from signed catalog")
            subprocess.run([args.tool, "attach", "--ref", expected, "--bundle", args.packages/(name+".sigstore.json"),
                            "--key", key, "--username", args.username], check=True)
            # A public package must work on a new worker with no GitHub credentials.
            public_env = dict(os.environ)
            public_env.pop("AGENTCAPSULE_REGISTRY_PASSWORD", None)
            raw = subprocess.check_output([args.tool, "verify", "--ref", expected, "--key", key, "--max-mib", "2048",
                                           "--blob-host", "pkg-containers.githubusercontent.com", "--unconfined",
                                           "--range-downloads"], env=public_env)
            check_identity(json.loads(raw), name, args.tag)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    preparation = commands.add_parser("prepare")
    publication = commands.add_parser("publish")
    fingerprint = commands.add_parser("fingerprint", help="identify the actual Dagger source archive used for qualification")
    fingerprint.add_argument("--sources", type=Path, required=True)
    for command in (preparation, publication):
        command.add_argument("--tag", required=True)
        command.add_argument("--tool", type=Path, required=True)
        command.add_argument("--catalog", type=Path, required=True)
        command.add_argument("--packages", type=Path, required=True)
    inputs = preparation.add_mutually_exclusive_group()
    inputs.add_argument("--dagger", default="dagger", help="rebuild both guest disks from the current sources")
    inputs.add_argument("--qualified-base", type=Path, help="verify and promote these previously qualified guest disks")
    publication.add_argument("--username", required=True)
    args = parser.parse_args()
    if args.action == "fingerprint":
        print(json.dumps(qualified_source_archive(args.sources), indent=2))
        return
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.]+)?", args.tag):
        parser.error("invalid release tag")
    (prepare if args.action == "prepare" else publish)(args)


if __name__ == "__main__":
    main()
