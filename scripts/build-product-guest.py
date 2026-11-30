#!/usr/bin/env python3
"""Build capsule-init and the independent echo harness into a pinned initramfs.

No mount, block-device operation, kernel change, credential or volume key is
performed/embedded. Native binaries come from trusted operator-supplied/system
paths or from a previous release's verified initramfs and build record. The
current supervisor, reference harness and configuration are rebuilt in both modes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
NATIVE_TOOLS = {
    "sbin/cryptsetup", "sbin/mkfs.ext4", "sbin/e2fsck", "sbin/resize2fs", "sbin/blkid",
}


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def archive(entries):
    out = bytearray()
    dirs = {"dev", "proc", "sys", "run", "tmp", "mnt", "var", "var/lib"}
    for name in entries:
        p = Path(name).parent
        while str(p) != ".":
            dirs.add(str(p))
            p = p.parent
    rows = [(x, stat.S_IFDIR | 0o755, b"", 0, 0) for x in sorted(dirs, key=lambda x: (x.count("/"), x))]
    rows += [("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1)]
    rows += [(name, stat.S_IFREG | mode, data, 0, 0) for name, (mode, data) in sorted(entries.items())]
    rows.append(("TRAILER!!!", 0, b"", 0, 0))
    for ino, (name, mode, data, major, minor) in enumerate(rows, 1):
        fields = [ino, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name.encode()) + 1, 0]
        out.extend(b"070701" + "".join(f"{x:08x}" for x in fields).encode())
        out.extend(name.encode() + b"\0")
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))
    return out


def recorded_natives(image, manifest, managed):
    """Read the exact native closure and modes from a verified release's guest."""
    from guest_cpio import entries

    checksum = hashlib.sha256(image).hexdigest()
    if manifest["sha256"] != checksum:
        raise ValueError("base initrd checksum mismatch")
    natives = manifest["native_files"]
    if not NATIVE_TOOLS.issubset(natives) or set(managed).intersection(natives):
        raise ValueError("invalid native inventory in base build record")
    members = {}
    for name, mode, content in entries(image):
        if not stat.S_ISREG(mode):
            if name in natives or name in managed or not (
                stat.S_ISDIR(mode) or (name == "dev/console" and stat.S_ISCHR(mode))
            ):
                raise ValueError(f"unexpected base initrd member type: {name}")
            continue
        if name in managed:
            continue
        if name not in natives or hashlib.sha256(content).hexdigest() != natives[name]["sha256"]:
            raise ValueError(f"unexpected native file or checksum mismatch: {name}")
        members[name] = (stat.S_IMODE(mode), content)
    if members.keys() != natives.keys():
        raise ValueError("native file missing from base initrd")
    return members


def host_natives(cryptsetup):
    """Yield destination, mode, bytes and resolved path for each local native input."""
    for destination in sorted(NATIVE_TOOLS):
        source = cryptsetup.resolve() if destination == "sbin/cryptsetup" else Path("/usr") / destination
        yield destination, 0o500, source.read_bytes(), str(source.resolve())
        result = subprocess.run(["ldd", str(source)], capture_output=True, text=True, check=True, timeout=30)
        if "not found" in result.stdout:
            raise RuntimeError("unresolved native dependency")
        for line in result.stdout.splitlines():
            match = re.search(r"(?:=>\s+|^\s*)(/\S+)\s+\(", line)
            if match:
                path = Path(match.group(1))
                yield str(path).lstrip("/"), 0o555, path.read_bytes(), str(path.resolve())
    for name in ["mke2fs.conf", "e2fsck.conf"]:
        path = Path("/etc") / name
        if path.is_file():
            yield "etc/" + name, 0o444, path.read_bytes(), str(path.resolve())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--go", type=Path, required=True)
    native_input = p.add_mutually_exclusive_group(required=True)
    native_input.add_argument("--cryptsetup", type=Path, help="use native tools from this machine")
    native_input.add_argument("--native-initrd", type=Path, help="reuse native files from a verified release initrd")
    p.add_argument("--native-record", type=Path, help="verified build.json for --native-initrd")
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if bool(a.native_initrd) != bool(a.native_record):
        p.error("--native-initrd and --native-record must be supplied together")
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    src = out / "sources"
    src.mkdir()
    for name in ["go.mod", "go.sum"]:
        shutil.copy2(ROOT / name, src / name)
    for name in ["internal/capability", "internal/capsuleprotocol", "internal/harnessstore", "internal/guestinit", "internal/referenceharness", "cmd/capsule-init", "cmd/capsule-echo"]:
        shutil.copytree(ROOT / name, src / name)
    (src / "scripts").mkdir()
    for name in [Path(__file__).name, "guest_cpio.py"]:
        shutil.copy2(ROOT / "scripts" / name, src / "scripts" / name)
    sources = {str(f.relative_to(src)): sha(f) for f in src.rglob("*") if f.is_file()}
    records = []

    def run(label, cmd, timeout=180):
        start = time.monotonic()
        record = {"phase": label, "command": [str(x) for x in cmd], "status": "running"}
        records.append(record)
        (out / "summary.json").write_text(json.dumps(records, indent=2) + "\n")
        print("RUN", label, flush=True)
        with (out / (label + ".log")).open("w") as log:
            proc = subprocess.Popen(record["command"], cwd=src, env=dict(os.environ, CGO_ENABLED="1"),
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                rc = proc.wait(timeout=timeout)
            except BaseException:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                record.update(status="interrupted_or_timed_out", seconds=round(time.monotonic()-start, 3))
                (out / "summary.json").write_text(json.dumps(records, indent=2) + "\n")
                raise
        record.update(status="passed" if rc == 0 else "failed", returncode=rc, seconds=round(time.monotonic()-start, 3))
        (out / "summary.json").write_text(json.dumps(records, indent=2) + "\n")
        print(record["status"].upper(), label, flush=True)
        if rc:
            raise RuntimeError(f"{label} failed; inspect log")

    for name in ["capsule-init", "capsule-echo"]:
        run(name, [a.go.resolve(), "build", "-buildvcs=false", "-trimpath", "-tags=netgo,osusergo,sqlite_omit_load_extension",
                   "-ldflags=-linkmode external -extldflags '-static'", "-o", out / name, "./cmd/" + name])
    entries = {"init": (0o500, (out / "capsule-init").read_bytes()),
               "harness/capsule-echo": (0o555, (out / "capsule-echo").read_bytes()),
               "etc/capsule/runtime.json": (0o400, b'{"entrypoint":["/harness/capsule-echo"]}\n')}
    if a.native_initrd:
        base = json.loads(a.native_record.read_bytes())["guest"]
        members = recorded_natives(a.native_initrd.read_bytes(), base, managed=entries)
        native = base["native_files"]
    else:
        members, native = {}, {}
        for name, mode, data, source in host_natives(a.cryptsetup):
            if name in members and members[name] != (mode, data):
                raise RuntimeError("conflicting native dependency: " + name)
            members[name] = (mode, data)
            native[name] = {"source": source, "sha256": hashlib.sha256(data).hexdigest()}
    for name, (mode, data) in members.items():
        frozen = out / "native" / name
        frozen.parent.mkdir(parents=True, exist_ok=True)
        frozen.write_bytes(data)
    entries.update(members)
    image = archive(entries)
    if archive(entries) != image:
        raise RuntimeError("non-deterministic archive encoding")
    (out / "product.initrd").write_bytes(image)
    metadata = {"source_sha256": sources, "go": subprocess.check_output([str(a.go.resolve()), "version"], text=True).strip(),
                "native_files": native, "archive_files": {k: {"mode": oct(mode), "sha256": hashlib.sha256(data).hexdigest()} for k, (mode, data) in entries.items()},
                "artifacts": {name: sha(out / name) for name in ["capsule-init", "capsule-echo", "product.initrd"]},
                "scope": "Reusable guest supervisor and independently executed reference echo harness compiled and packaged with LUKS/ext4 tools. No VM boot, filesystem mount or product path validated by this build."}
    if a.native_initrd:
        metadata["native_base_sha256"] = base["sha256"]
    (out / "artifacts.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print("Built", out / "product.initrd", len(image), "bytes", flush=True)


if __name__ == "__main__":
    main()
