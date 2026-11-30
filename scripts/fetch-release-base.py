#!/usr/bin/env python3
"""Fetch the authenticated Ubuntu build inputs from the public v0.1.5 release.

Pass the same --cache directory to subsequent runs. A cache hit still checks
the signed index and the bytes of every asset. verify_cache(directory) does the
same checks for the consumers of these files, without fetching release assets.
"""
import argparse
import fcntl
import http.client
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(ROOT))
from internal.hostops import host
from scripts import release_tools

VERSION = "v0.1.5"
INDEX = "SHA256SUMS"
SIGNATURE = "SHA256SUMS.sigstore.json"
INDEX_SHA256 = "fe3800a544aa22eac3962af3269d96475569d36c31ceded9ee3982fbe46e77e1"
URL = f"https://github.com/{host.REPO}/releases/download/{VERSION}/"
TRUSTED_ROOT = ROOT / "internal/hostops/trusted_root.json"
SMALL = 8 << 20
SOURCE_ARCHIVE = "agentcapsule-sources-01.tar"
SOURCE_SIZE = 1021306880
RANGE_SIZE = 32 << 20
ASSETS = {
    "agentcapsule-bundle.json": SMALL,
    "build.json": SMALL,
    "product.initrd.spdx.json": SMALL,
    "agentcapsule-server-linux-amd64.tar.gz": 256 << 20,
    "agentcapsule-userspace-linux-amd64.tar.gz": 128 << 20,
    "agentcapsule-packages-linux-amd64.tar": 512 << 20,
    SOURCE_ARCHIVE: SOURCE_SIZE,
}


def regular(path, limit):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"expected a regular release asset: {path.name}")
    return 0 < info.st_size <= limit


def download(name, dest, digest, limit):
    for attempt in range(3):
        try:
            # The installer's downloader bounds and hashes the streamed bytes
            # before replacing the destination, and rejects non-HTTPS redirects.
            host.download(URL + name, dest, digest, limit)
            return
        except (urllib.error.URLError, TimeoutError, http.client.IncompleteRead):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def fetch_sources(dest, digest):
    # This public asset is nearly 1 GiB. Keep received bytes in the same
    # filesystem and bound each HTTPS request so an interruption is resumable.
    part = dest.with_suffix(".tar.partial")
    if part.exists() or part.is_symlink():
        regular(part, SOURCE_SIZE)
        if part.stat().st_size > SOURCE_SIZE:
            part.unlink()
    with part.open("ab") as output:
        while output.tell() < SOURCE_SIZE:
            for attempt in range(3):
                start = output.tell()
                end = min(start + RANGE_SIZE, SOURCE_SIZE) - 1
                url = URL + SOURCE_ARCHIVE + f"?range={start}"
                request = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}"})
                try:
                    with urllib.request.urlopen(request, timeout=60) as response:
                        header = f"bytes {start}-{end}/{SOURCE_SIZE}"
                        if (not response.geturl().startswith("https://") or response.status != 206 or
                                response.headers.get("Content-Range") != header):
                            raise ValueError("unexpected source archive range")
                        while output.tell() <= end:
                            block = response.read(min(1 << 20, end - output.tell() + 1))
                            if not block:
                                raise http.client.IncompleteRead(b"")
                            output.write(block)
                    break
                except (urllib.error.URLError, TimeoutError, http.client.IncompleteRead):
                    if attempt == 2:
                        raise
                    time.sleep(2 ** attempt)
        output.flush()
        os.fsync(output.fileno())
    if host.sha(part) != digest:
        part.unlink()
        raise ValueError("source archive digest differs from the signed release")
    part.replace(dest)


def signed_index(directory, signature):
    index = directory / INDEX
    if not regular(index, SMALL) or not regular(signature, SMALL):
        raise ValueError("missing or oversized release index or signature")
    sums = host.checksums(index, INDEX_SHA256)
    cosign = release_tools.tool("cosign")
    args = host.cosign_verification(cosign, signature, VERSION)
    subprocess.run([*args, "--trusted-root", TRUSTED_ROOT, index], check=True)
    host.check_signing_environment(signature, index, VERSION)
    if not ASSETS.keys() <= sums.keys():
        raise ValueError("expected Ubuntu base files missing from the signed release")
    return sums


def check_assets(directory, sums, *, fetch):
    for name, limit in ASSETS.items():
        path = directory / name
        if regular(path, limit) and host.sha(path) == sums[name]:
            continue
        if not fetch:
            raise ValueError(f"missing or invalid release asset: {name}")
        print(f"Downloading {name}", flush=True)
        if name == SOURCE_ARCHIVE:
            fetch_sources(path, sums[name])
        else:
            download(name, path, sums[name], limit)


def verify_cache(directory):
    """Return the authenticated index after checking every required cached file."""
    directory = Path(directory)
    sums = signed_index(directory, directory / SIGNATURE)
    check_assets(directory, sums, fetch=False)
    return sums


def fetch_base(directory):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".fetch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        index = directory / INDEX
        if not regular(index, SMALL) or host.sha(index) != INDEX_SHA256:
            download(INDEX, index, INDEX_SHA256, SMALL)
        signature = directory / SIGNATURE
        sums = None
        if regular(signature, SMALL):
            try:
                sums = signed_index(directory, signature)
            except (ValueError, subprocess.CalledProcessError):
                # An interrupted or invalid cached bundle can be repaired.
                # Replace it only with a bundle accepted by the verifier.
                pass
        if sums is None:
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                incoming = Path(tmp) / SIGNATURE
                download(SIGNATURE, incoming, None, SMALL)
                sums = signed_index(directory, incoming)
                incoming.replace(signature)
        check_assets(directory, sums, fetch=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    args = parser.parse_args()
    fetch_base(args.cache)
    print(f"Verified {VERSION} Ubuntu base in {args.cache}", flush=True)
