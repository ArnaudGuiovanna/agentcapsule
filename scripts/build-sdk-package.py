#!/usr/bin/env python3
"""Build the TypeScript SDK package of one commit, reproducibly, and test it.

The commit's sdk/typescript, openapi/openapi.yaml and LICENSE are exported
with `git archive` into a new directory: nothing of the working tree is used,
and the committed sdk/typescript/package.json is never changed. There
`npm ci` installs the dev tools pinned by package-lock.json (scripts
disabled), `npm run build` compiles and `npm run check-generated` checks the
contract types. A staged copy holds what the package ships: dist/, README.md,
LICENSE and a publishable package.json, written from the committed one
(private, scripts and devDependencies dropped; version, repository, homepage,
bugs and publishConfig set). A runtime dependency, a lifecycle script or a
field this script does not know is refused. File modes are normalized and
`npm pack` writes agentcapsule-sdk-<version>.tgz, whose entries npm dates
1985-10-26.

--version vMAJOR.MINOR.PATCH[-PRE], the release tag: the package version is
the tag without its "v", and a contract whose info.version is not
MAJOR.MINOR.PATCH is refused (SDK-06, release_versions.py). Without it the
package keeps the committed placeholder version, 0.0.0-development, and the
contract version is only read.

--twice builds again in a second export at another path, with another home,
npm cache, umask, time zone and locale, and requires the same SHA-256.
--smoke installs the tarball offline into an empty project and imports both
entry points, @agentcapsule/sdk and @agentcapsule/sdk/server, with Node.js.

node and npm are the ones on PATH; sdk-build.json records their versions.
The tarball is reproducible with the same Node.js and npm. The new --output
directory receives the tarball, sdk-build.json and build.log.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

import release_versions

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "@agentcapsule/sdk"
REPOSITORY = "ArnaudGuiovanna/agentcapsule"
EXPORTED = ("sdk/typescript", "openapi/openapi.yaml", "LICENSE")
# The committed fields the package ships unchanged, in this order.
SHIPPED_FIELDS = ("name", "description", "license", "type", "sideEffects", "engines", "exports", "files")
# The committed fields the package drops or replaces.
DEVELOPMENT_FIELDS = ("version", "private", "scripts", "devDependencies")
# npm runs these when the package is installed or packed: none may ship.
LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "prepack", "postpack", "prepublish",
                     "prepublishOnly", "preprepare", "postprepare", "dependencies")
REQUIRED_FILES = ("package.json", "README.md", "LICENSE", "dist/index.js", "dist/index.d.ts", "dist/server.js",
                  "dist/server.d.ts")
SMOKE = """
import * as person from "@agentcapsule/sdk";
import * as server from "@agentcapsule/sdk/server";
const options = { baseUrl: "https://paas.example.test", token: () => "not-used" };
const clients = [new person.AgentCapsule(options), new server.AgentCapsuleBackend({ ...options, applicationId: "app_smoke" })];
console.log(JSON.stringify({
  person: typeof person.AgentCapsule,
  server: typeof server.AgentCapsuleBackend,
  shared_errors: person.ApiError === server.ApiError,
  server_client_only_in_server: !("AgentCapsuleBackend" in person),
  clients: clients.map((client) => client.constructor.name),
}));
"""
SMOKE_EXPECTED = {"person": "function", "server": "function", "shared_errors": True,
                  "server_client_only_in_server": True, "clients": ["AgentCapsule", "AgentCapsuleBackend"]}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def staged_manifest(committed, version, ref):
    """The package.json the package ships, from the committed one (left unchanged)."""
    unknown = sorted(set(committed) - set(SHIPPED_FIELDS) - set(DEVELOPMENT_FIELDS))
    if unknown:
        raise ValueError(f"sdk/typescript/package.json: {', '.join(unknown)}: the package ships no runtime "
                         "dependency, and a new field is reviewed in scripts/build-sdk-package.py first")
    missing = [field for field in SHIPPED_FIELDS if field not in committed]
    if missing:
        raise ValueError(f"sdk/typescript/package.json lacks {', '.join(missing)}")
    if committed["name"] != PACKAGE:
        raise ValueError(f"sdk/typescript/package.json: name {committed['name']!r} is not {PACKAGE}")
    if committed["license"] != "MIT":
        raise ValueError(f"sdk/typescript/package.json: license {committed['license']!r} is not the repository's MIT")
    lifecycle = sorted(set(committed.get("scripts", {})) & set(LIFECYCLE_SCRIPTS))
    if lifecycle:
        raise ValueError(f"sdk/typescript/package.json: the package ships no scripts, so {', '.join(lifecycle)} "
                         "would not run for its users: review it in scripts/build-sdk-package.py first")
    manifest = {field: committed[field] for field in ("name", "description", "license")}
    manifest["version"] = version
    manifest["repository"] = {"type": "git", "url": f"git+https://github.com/{REPOSITORY}.git",
                              "directory": "sdk/typescript"}
    manifest["homepage"] = f"https://github.com/{REPOSITORY}/tree/{ref}/sdk/typescript#readme"
    manifest["bugs"] = {"url": f"https://github.com/{REPOSITORY}/issues"}
    for field in SHIPPED_FIELDS[3:]:
        manifest[field] = committed[field]
    manifest["publishConfig"] = {"access": "public"}
    return json.loads(json.dumps(manifest))


def normalize_modes(tree):
    """0755 for directories and 0644 for files, whatever the umask; no links."""
    for path in sorted(Path(tree).rglob("*")):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"the staged package holds {path.relative_to(tree)}, which is not a plain file")
        os.chmod(path, 0o755 if path.is_dir() else 0o644)
    os.chmod(tree, 0o755)


def check_contents(files):
    """The tarball holds package.json, README.md, LICENSE and the compiled dist/ only."""
    for name in files:
        if name not in ("package.json", "README.md", "LICENSE") and not (
                name.startswith("dist/") and (name.endswith(".js") or name.endswith(".d.ts"))):
            raise ValueError(f"the package would ship {name}")
    for name in REQUIRED_FILES:
        if name not in files:
            raise ValueError(f"the package lacks {name}")


def run(cmd, log, env, cwd, timeout=900, umask=None):
    with open(log, "a") as out:
        out.write("+ " + " ".join(str(c) for c in cmd) + "\n")
        out.flush()
        preexec = (lambda: os.umask(umask)) if umask is not None else None
        result = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, stdout=subprocess.PIPE,
                                stderr=out, stdin=subprocess.DEVNULL, timeout=timeout, preexec_fn=preexec,
                                text=True, check=False)
        out.write(result.stdout)
    if result.returncode:
        raise RuntimeError(f"{' '.join(str(c) for c in cmd[:3])} failed; see {log}")
    return result.stdout


def round_environment(base, round_dir, variant, node_bin):
    """A minimal environment for one round; variant b changes what must not matter."""
    home, tmp = round_dir / "home", round_dir / "tmp"
    for d in (home, tmp):
        d.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": f"{node_bin}:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "npm_config_cache": str(round_dir / "npm-cache"),
        "npm_config_userconfig": str(home / ".npmrc"),
        "npm_config_audit": "false",
        "npm_config_fund": "false",
        "npm_config_update_notifier": "false",
        "TZ": "UTC" if variant == "a" else "Pacific/Kiritimati",
        "LC_ALL": "C.UTF-8" if variant == "a" else "C",
    }
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
                 "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"):
        if base.get(name):
            env[name] = base[name]
    return env


def build_round(variant, round_dir, commit, version, ref, node_bin, log):
    """Export the commit, build, stage and pack in round_dir; return the tarball and npm's report."""
    # Variant b nests the export deeper, so that no path of the first round can match.
    src = round_dir / ("src" if variant == "a" else "elsewhere/at/another/depth/src")
    src.mkdir(parents=True)
    umask = 0o022 if variant == "a" else 0o077
    env = round_environment(os.environ, round_dir, variant, node_bin)
    archive = round_dir / "tmp/source.tar"
    run(["git", "archive", "--format=tar", "-o", archive, commit, "--", *EXPORTED], log, env, ROOT)
    run(["tar", "-xf", archive, "-C", src], log, env, round_dir, umask=umask)
    archive.unlink()
    package = src / "sdk/typescript"
    run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], log, env, package, umask=umask)
    run(["npm", "run", "build"], log, env, package, umask=umask)
    run(["npm", "run", "check-generated"], log, env, package, umask=umask)
    stage = round_dir / "stage"
    stage.mkdir()
    shutil.copytree(package / "dist", stage / "dist")
    shutil.copy(package / "README.md", stage / "README.md")
    shutil.copy(src / "LICENSE", stage / "LICENSE")
    committed = json.loads((package / "package.json").read_text())
    manifest = staged_manifest(committed, version, ref)
    (stage / "package.json").write_text(json.dumps(manifest, indent=2) + "\n")
    normalize_modes(stage)
    out = round_dir / "out"
    out.mkdir()
    report = json.loads(run(["npm", "pack", "--ignore-scripts", "--json", "--pack-destination", out], log, env,
                            stage, umask=umask))
    if len(report) != 1 or report[0]["name"] != PACKAGE or report[0]["version"] != version:
        raise RuntimeError("npm pack did not pack the staged package")
    files = sorted(entry["path"] for entry in report[0]["files"])
    check_contents(files)
    tarball = out / report[0]["filename"]
    if tarball.name != f"agentcapsule-sdk-{version}.tgz":
        raise RuntimeError(f"npm pack wrote {tarball.name}")
    return tarball, {"files": files, "integrity": report[0]["integrity"], "manifest": manifest}


def smoke(tarball, work, version, node_bin, log):
    """Install the tarball offline into an empty project and import both entry points."""
    env = round_environment(os.environ, work, "a", node_bin)
    env["npm_config_offline"] = "true"
    project = work / "project"
    project.mkdir()
    (project / "package.json").write_text(json.dumps(
        {"name": "sdk-smoke", "version": "1.0.0", "private": True, "type": "module"}) + "\n")
    run(["npm", "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", tarball.resolve()], log, env,
        project)
    installed = json.loads((project / "node_modules/@agentcapsule/sdk/package.json").read_text())
    if installed["version"] != version or "private" in installed or installed.get("dependencies"):
        raise RuntimeError("the installed package is not the release package")
    modules = project / "node_modules"
    installed_packages = sorted(path.relative_to(modules).as_posix() for path in modules.glob("*/*")
                                if path.parent.name.startswith("@")) + sorted(
        path.name for path in modules.iterdir() if not path.name.startswith((".", "@")))
    if installed_packages != [PACKAGE]:
        raise RuntimeError(f"installing the package installed {installed_packages}")
    result = json.loads(run(["node", "--input-type=module", "-e", SMOKE], log, env, project, timeout=120))
    if result != SMOKE_EXPECTED:
        raise RuntimeError(f"importing the entry points gave {result}")
    return {"installed_version": installed["version"], "imports": result}


def tool_version(node_bin, name):
    return subprocess.run([str(Path(node_bin) / name), "--version"], capture_output=True, text=True, check=True,
                          env=dict(os.environ, PATH=f"{node_bin}:/usr/bin:/bin")).stdout.strip()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--output", required=True, type=Path, help="new output directory")
    p.add_argument("--version", help="release tag (vMAJOR.MINOR.PATCH[-PRE]). Default: the committed placeholder")
    p.add_argument("--twice", action="store_true", help="build in a second clean environment and compare the SHA-256")
    p.add_argument("--smoke", action="store_true", help="install the tarball into an empty project and import it")
    p.add_argument("--keep-rounds", action="store_true", help="keep the exports and caches of each round")
    a = p.parse_args(argv)

    commit = git("rev-parse", "HEAD")
    contract_text = git("show", f"{commit}:openapi/openapi.yaml")
    try:
        if a.version:
            contract = release_versions.check_contract(a.version, contract_text)
            version = release_versions.package_version(a.version)
        else:
            contract = release_versions.contract_version(contract_text)
            version = json.loads(git("show", f"{commit}:sdk/typescript/package.json"))["version"]
    except ValueError as error:
        p.error(str(error))
    if a.version:
        tagged = subprocess.run(["git", "rev-parse", "--verify", "--quiet", a.version + "^{commit}"], cwd=ROOT,
                                capture_output=True, text=True, check=False).stdout.strip()
        # A rehearsal's tag exists only in the build job; a real tag must name HEAD.
        if tagged and tagged != commit:
            p.error(f"tag {a.version} does not point at HEAD ({commit})")
    node = shutil.which("node")
    if not node or not shutil.which("npm"):
        p.error("node and npm must be on PATH")
    node_bin = Path(node).resolve().parent
    if not (node_bin / "npm").exists():
        p.error(f"npm is not next to node in {node_bin}")
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    log = out / "build.log"
    record = {"commit": commit, "tag": a.version, "version": version, "contract_version": contract,
              "node": tool_version(node_bin, "node"), "npm": tool_version(node_bin, "npm"),
              "package": f"agentcapsule-sdk-{version}.tgz", "rounds": {}, "reproducible": None, "status": "running"}

    def save():
        (out / "sdk-build.json").write_text(json.dumps(record, indent=2) + "\n")

    save()
    try:
        tarballs = {}
        for variant in ["a", "b"] if a.twice else ["a"]:
            started = time.monotonic()
            round_dir = out / "rounds" / variant
            round_dir.mkdir(parents=True)
            print(f"round {variant}: packing {PACKAGE}@{version} from {commit[:12]}", flush=True)
            tarballs[variant], details = build_round(variant, round_dir, commit, version, a.version or "main",
                                                     node_bin, log)
            record["rounds"][variant] = {"seconds": round(time.monotonic() - started, 1),
                                         "sha256": sha256(tarballs[variant])}
            if variant == "a":
                record.update(details)
            save()
        if a.twice:
            record["reproducible"] = record["rounds"]["a"]["sha256"] == record["rounds"]["b"]["sha256"]
        if record["reproducible"] is False:
            raise RuntimeError("NOT REPRODUCIBLE: the two tarballs differ")
        tarball = out / record["package"]
        shutil.copy2(tarballs["a"], tarball)
        os.chmod(tarball, 0o644)
        record["sha256"] = sha256(tarball)
        if a.smoke:
            work = out / "rounds" / "smoke"
            work.mkdir(parents=True)
            record["smoke"] = smoke(tarball, work, version, node_bin, log)
        record["status"] = "passed"
        save()
    except BaseException as error:
        record["status"] = "failed"
        record["error"] = str(error)
        save()
        raise
    finally:
        if not a.keep_rounds and (out / "rounds").exists():
            subprocess.run(["chmod", "-R", "u+rwX", str(out / "rounds")], check=False)
            shutil.rmtree(out / "rounds", ignore_errors=True)
    print(("reproducible: " if a.twice else "built: ") + f"{record['sha256']}  {record['package']}")
    print(tarball)
    return 0


if __name__ == "__main__":
    sys.exit(main())
