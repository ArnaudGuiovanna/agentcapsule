#!/usr/bin/env python3
"""Fetch the pinned pgBackRest and rclone of the backup qualifications.

scripts/verify-backups.py qualifies pgBackRest 2.50, the very package the
server bundle installs: Ubuntu 24.04's, from the snapshot of
scripts/build-server-bundle.py, with the libssh2 the bundle installs beside it.
scripts/verify-archive-shipping.py qualifies rclone 1.60.1, Ubuntu 26.04's
build (the bundle installs Ubuntu 24.04's build of the same release). This
script downloads those exact .deb files from the live Ubuntu archive first,
trying independent Ubuntu mirrors and the fixed snapshot if a download is unavailable. It
checks each file against the SHA-256 written below, which is the
one of Ubuntu's signed package index. It extracts them with dpkg-deb -x,
without root and without apt, then runs each tool once. The binaries need
glibc 2.38 at most, so they run on Ubuntu 24.04 (glibc 2.39).

pgBackRest also needs libpq.so.5: install libpq5 (it comes with PostgreSQL's
client), or pass the directory that holds it with --library-path.

The new --output directory holds:
  pgbackrest/usr/bin/pgbackrest   its libraries in pgbackrest/usr/lib/x86_64-linux-gnu
  rclone/usr/bin/rclone
  debs/                           the checked .deb files
  packages.json                   each package, its URL and its SHA-256
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

from ubuntu_mirrors import ARCHIVE, MIRRORS

# The Ubuntu archive as it was at this instant. The snapshot keeps every file
# of that day, also once a newer version replaces it in the archive's pool.
SNAPSHOT = "https://snapshot.ubuntu.com/ubuntu/20261113T000000Z"
LIBRARIES = "usr/lib/x86_64-linux-gnu"

# (tool, package, version, path in the pool, SHA-256)
PACKAGES = (
    # The pgBackRest of the server bundle (Ubuntu 24.04), and its libssh2,
    # which a runner may lack; the bundle's package index has these SHA-256s.
    ("pgbackrest", "pgbackrest", "2.50-1build2", "pool/universe/p/pgbackrest/pgbackrest_2.50-1build2_amd64.deb",
     "4f9dbba62a14cc3b62bcf5ff5dfb154cd21d993ccc214d74619999222bfe2de7"),
    ("pgbackrest", "libssh2-1t64", "1.11.0-4.1ubuntu0.24.04.4", "pool/main/libs/libssh2/libssh2-1t64_1.11.0-4.1ubuntu0.24.04.4_amd64.deb",
     "c3008467513498b6db729b142ea01d766379797e67f9b9348c131d132678253c"),
    ("rclone", "rclone", "1.60.1+dfsg-4ubuntu3.2", "pool/universe/r/rclone/rclone_1.60.1+dfsg-4ubuntu3.2_amd64.deb",
     "37124f897112c536e4057cc3e4c68b7bcb8dadb88e415c959d900c7ff0378bee"),
)

# tool: (executable in its directory, arguments, start of the first line it prints)
TOOLS = {
    "pgbackrest": ("usr/bin/pgbackrest", ["version"], "pgBackRest 2.50"),
    "rclone": ("usr/bin/rclone", ["version"], "rclone v1.60.1"),
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class DownloadUnavailable(RuntimeError):
    """The server could not supply the requested file."""


def download(url, target, digest, attempts=3, timeout=60):
    """Download verified bytes and return their delivery URL."""
    partial = target.with_name(target.name + ".part")
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response, open(partial, "wb") as f:
                shutil.copyfileobj(response, f)
                resolved_url = response.geturl()
            break
        except OSError as error:
            partial.unlink(missing_ok=True)
            removed = isinstance(error, urllib.error.HTTPError) and error.code in (404, 410)
            if removed or attempt == attempts:
                raise DownloadUnavailable(f"cannot download {url}: {error}") from error
            time.sleep(2 * attempt)
    got = sha256(partial)
    if got != digest:
        partial.unlink()
        raise RuntimeError(f"{url}: SHA-256 {got}, expected {digest}")
    os.replace(partial, target)
    return resolved_url


def obtain(entry, debs, cache):
    """The checked .deb of entry in debs: from the cache when it holds the same file, else downloaded."""
    _, _, _, pool, digest = entry
    name = Path(pool).name
    target = debs / name
    cached = cache / name if cache else None
    if cached and cached.is_file():
        shutil.copyfile(cached, target)
        if sha256(target) == digest:
            return target, "cache", cached.resolve().as_uri()
        target.unlink()
    for base in dict.fromkeys([ARCHIVE, *MIRRORS]):
        try:
            url = download(f"{base}/{pool}", target, digest, attempts=1, timeout=12)
            break
        except DownloadUnavailable as error:
            print(error, file=sys.stderr)
    else:
        url = download(f"{SNAPSHOT}/{pool}", target, digest)
    if cache:
        cache.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(target, cached)
    return target, "downloaded", url


def run_tool(root, tool, library_path):
    executable, arguments, expected = TOOLS[tool]
    path = root / executable
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PGBACKREST_", "RCLONE_"))}
    env["LD_LIBRARY_PATH"] = ":".join(str(p) for p in [root / LIBRARIES, *library_path])
    r = subprocess.run([str(path), *arguments], env=env, capture_output=True, text=True, timeout=60, check=False)
    first = r.stdout.splitlines()[0] if r.stdout.strip() else ""
    if r.returncode or not first.startswith(expected):
        hint = " (pgBackRest needs libpq.so.5: install libpq5, or pass --library-path)" if "libpq" in r.stderr else ""
        raise RuntimeError(f"{path} {' '.join(arguments)}: exit {r.returncode}, printed {first!r}, "
                           f"expected {expected!r}{hint}\n{r.stderr.strip()}")
    return path, first


def fetch(output, packages=PACKAGES, cache=None, library_path=()):
    """Download, check and extract every package into the new directory output; run each tool."""
    if not shutil.which("dpkg-deb"):
        raise RuntimeError("dpkg-deb is required")
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    try:
        debs = output / "debs"
        debs.mkdir()
        report = {"snapshot": SNAPSHOT, "packages": [], "tools": {}}
        for entry in packages:
            tool, package, version, _, digest = entry
            deb, source, url = obtain(entry, debs, cache)
            subprocess.run(["dpkg-deb", "-x", str(deb), str(output / tool)], check=True)
            report["packages"].append({"tool": tool, "package": package, "version": version, "url": url,
                                       "sha256": digest, "source": source})
            print(f"{package} {version}: SHA-256 matches ({source})", file=sys.stderr)
        for tool in sorted({entry[0] for entry in packages}):
            path, printed = run_tool(output / tool, tool, [Path(p).resolve() for p in library_path])
            report["tools"][tool] = {"path": str(path), "version": printed}
            if (output / tool / LIBRARIES).is_dir():
                report["tools"][tool]["library_path"] = str(output / tool / LIBRARIES)
        (output / "packages.json").write_text(json.dumps(report, indent=2) + "\n")
    except BaseException:
        # Never leave a directory that looks usable but holds unchecked or partial tools.
        shutil.rmtree(output, ignore_errors=True)
        raise
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--output", type=Path, required=True, help="new directory for the tools")
    p.add_argument("--cache", type=Path, help="directory of .deb files kept between runs; each is checked again")
    p.add_argument("--library-path", type=Path, action="append", default=[],
                   help="extra library directory for running the tools once, such as one that holds libpq.so.5")
    a = p.parse_args()
    try:
        report = fetch(a.output, cache=a.cache.resolve() if a.cache else None, library_path=a.library_path)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
        print(f"fetch-backup-tools: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report["tools"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
