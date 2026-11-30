#!/usr/bin/env python3
"""Install build dependencies on a Noble amd64 runner from signed Ubuntu repositories."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

from ubuntu_mirrors import MIRRORS


SUITES = ("noble", "noble-updates", "noble-security")
KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
INSTALL = ("--yes", "--no-install-recommends", "--no-remove")
TRANSPORT = re.compile(r"(timed out|timeout|connection (?:failed|refused|reset)|could not (?:resolve|connect|handshake)"
                       r"|temporary failure resolving|network is unreachable|cannot initiate the connection"
                       r"|could not wait for server fd|TLS connection was non-properly terminated"
                       r"|\b(?:404|408|410|429|50[0-9]) [A-Za-z])", re.I)
UNTRUSTED = re.compile(r"(hash sum mismatch|unexpected size|size mismatch|not signed|not authenticated|unauthenticated"
                       r"|signature|NO_PUBKEY|EXPKEYSIG|BADSIG|no longer signed|release file.*(?:expired|not valid)"
                       r"|changed its|does not have a Release file|no installation candidate|unmet dependencies)", re.I)


def configure(directory, mirror):
    directory.mkdir(mode=0o755)
    lists = directory / "lists"
    archives = directory / "archives"
    for path in (lists, archives):
        path.mkdir()
    sources = directory / "ubuntu.sources"
    sources.write_text(f"Types: deb deb-src\nURIs: {mirror}\nSuites: {' '.join(SUITES)}\n"
                       f"Components: main universe\nArchitectures: amd64\nTargets: Packages Sources\nSigned-By: {KEYRING}\n")
    paths = {"Dir::Etc::main": "-", "Dir::Etc::parts": "-",
             "Dir::Etc::sourcelist": str(sources), "Dir::Etc::sourceparts": "-",
             "Dir::Etc::preferences": "-", "Dir::Etc::preferencesparts": "-",
             "Dir::State::lists": str(lists), "Dir::Cache::archives": str(archives),
             "Dir::Cache::pkgcache": "", "Dir::Cache::srcpkgcache": ""}
    config = directory / "apt.conf"
    config.write_text("".join(f"{key} {json.dumps(value)};\n" for key, value in paths.items()) +
                      'APT::Update::Error-Mode "any";\nAcquire::Languages "none";\n'
                      'Acquire::Retries "0";\nAcquire::https::Timeout "15";\n'
                      'Acquire::AllowInsecureRepositories "false";\nAPT::Get::AllowUnauthenticated "false";\n')
    return config


def check_suites(directory):
    """APT has verified these InRelease signatures with the Ubuntu archive keyring."""
    found = []
    for path in (directory / "lists").glob("*_InRelease"):
        fields = dict(re.findall(r"^(Origin|Label|Suite|Codename): (.+)$", path.read_text(), re.M))
        if fields.get("Origin") != "Ubuntu" or fields.get("Label") != "Ubuntu" or fields.get("Codename") != "noble":
            raise ValueError("expected signed Ubuntu Noble release metadata")
        found.append(fields.get("Suite", ""))
    if sorted(found) != sorted(SUITES):
        raise ValueError(f"unexpected signed Ubuntu suites: {found}")


def apt(config, *args):
    cmd = ["sudo", "env", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", f"APT_CONFIG={config}", "apt-get", *args]
    result = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1200)
    print(result.stdout, flush=True)
    return result


def checked(result, allow_mirror_retry=False):
    if not result.returncode:
        return True
    errors = [line for line in result.stdout.splitlines() if line.startswith("E:") and not line.startswith(
        ("E: Some index files failed to download", "E: Unable to fetch some archives"))]
    if allow_mirror_retry and errors and not UNTRUSTED.search(result.stdout) and all(
        line.startswith("E: Failed to fetch ") and TRANSPORT.search(line) for line in errors
    ):
        return False
    raise RuntimeError(f"apt-get exited {result.returncode}; see the APT diagnostics above")


def install(root, packages):
    plan = None
    for number, mirror in enumerate(MIRRORS):
        print(f"Ubuntu build dependencies from {mirror}", flush=True)
        config = configure(root / str(number), mirror)
        if not checked(apt(config, "update"), allow_mirror_retry=True):
            continue
        check_suites(config.parent)
        selection = apt(config, "--simulate", *INSTALL, "install", *packages)
        checked(selection)
        selected = dict(re.findall(r"^Inst (\S+)(?: \[[^\]]+\])? \(([^ )]+)", selection.stdout, re.M))
        if plan is not None and selected != plan:
            raise ValueError("package versions or dependencies changed between Ubuntu mirrors")
        plan = selected
        if not checked(apt(config, "--download-only", *INSTALL, "install", *packages), allow_mirror_retry=True):
            continue
        checked(apt(config, "--no-download", *INSTALL, "install", *packages))
        return config
    raise RuntimeError("none of the Ubuntu mirrors could supply the build dependencies")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", nargs="+")
    args = parser.parse_args()
    if not all(re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(=[0-9][a-zA-Z0-9:.+~-]*)?", pkg) for pkg in args.packages):
        parser.error("invalid Ubuntu package request")
    distro = platform.freedesktop_os_release()
    if (distro.get("ID"), distro.get("VERSION_CODENAME"), platform.machine()) != ("ubuntu", "noble", "x86_64"):
        parser.error("this helper installs packages on an Ubuntu Noble amd64 build runner")
    root = Path(tempfile.mkdtemp(prefix="agentcapsule-apt-", dir=os.environ["RUNNER_TEMP"])).resolve()
    root.chmod(0o755)
    config = install(root, args.packages)
    with open(os.environ["GITHUB_ENV"], "a") as env:
        env.write(f"APT_CONFIG={config}\n")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"install-ubuntu-build-deps: {error}")
