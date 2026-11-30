#!/usr/bin/env python3
"""Tests of the release version rule and the TypeScript SDK package (SDK-06).

They run without Node.js: the CI job "TypeScript SDK" runs
scripts/build-sdk-package.py end to end (two builds, install and import).
"""

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SCRIPTS))

import release_versions as RV  # noqa: E402


def load(filename):
    spec = importlib.util.spec_from_file_location(filename.removesuffix(".py").replace("-", "_"), SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SDK = load("build-sdk-package.py")

CONTRACT = """openapi: 3.1.0
info:
  title: Agent Capsule API
{version}
  description: >-
    The contract. version: 9.9.9 in a folded description is text.
    Another line.
servers:
  - url: https://paas.example.test
components:
  schemas:
    Version:
      properties:
        version: {{type: string}}
"""


def contract(line):
    return CONTRACT.format(version=line)


def committed_manifest():
    return json.loads((ROOT / "sdk/typescript/package.json").read_text())


class ContractVersionTest(unittest.TestCase):
    def test_reads_info_version_plain_or_quoted(self):
        for line in ("  version: 0.1.19", '  version: "0.1.19"', "  version: '0.1.19'",
                     "  version: 0.1.19  # the release", '  version: "0.1.19" # quoted'):
            with self.subTest(line=line):
                self.assertEqual(RV.contract_version(contract(line)), "0.1.19")

    def test_ignores_version_keys_outside_info(self):
        # The folded description and components.schemas.Version.properties.version
        # are not info.version.
        self.assertEqual(RV.contract_version(contract("  version: 0.8.0")), "0.8.0")
        nested = contract("  version: 0.1.19\n  x-extra:\n    version: 7.7.7")
        self.assertEqual(RV.contract_version(nested), "0.1.19")

    def test_refuses_a_missing_duplicate_or_malformed_version(self):
        cases = {
            "missing": contract("  summary: no version"),
            "duplicate": contract("  version: 0.1.19\n  version: 0.1.20"),
            "empty": contract("  version:"),
            "pre-release": contract("  version: 0.1.19-rc.1"),
            "two parts": contract("  version: 0.1"),
            "unterminated quote": contract('  version: "0.1.19'),
            "flow mapping": "openapi: 3.1.0\ninfo: {title: x, version: 0.1.19}\n",
        }
        for name, text in cases.items():
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "info.version"):
                RV.contract_version(text)

    def test_reads_the_repository_contract(self):
        text = (ROOT / "openapi/openapi.yaml").read_text()
        version = RV.contract_version(text)
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        try:
            import yaml
        except ImportError:
            yaml = None
        if yaml is not None:
            self.assertEqual(version, str(yaml.safe_load(text)["info"]["version"]))


class ReleaseTagTest(unittest.TestCase):
    def test_a_release_needs_its_version_in_the_contract(self):
        text = contract("  version: 0.1.19")
        self.assertEqual(RV.check_contract("v0.1.19", text), "0.1.19")
        # A pre-release ships the contract of the release it prepares.
        self.assertEqual(RV.check_contract("v0.1.19-rc.1", text), "0.1.19")
        self.assertEqual(RV.check_contract("v0.1.19-rehearsal.2", text), "0.1.19")
        for tag in ("v0.1.20", "v0.1.18", "v1.1.19", "v0.1.190"):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "info.version is 0.1.19"):
                RV.check_contract(tag, text)

    def test_refuses_what_is_not_a_release_tag(self):
        for tag in ("0.1.19", "v0.1", "v0.1.19-", "v0.1.19+build", "release-0.1.19", "v0.1.19\n"):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "not a release tag"):
                RV.check_contract(tag, contract("  version: 0.1.19"))

    def test_the_package_version_is_the_tag_without_its_v(self):
        self.assertEqual(RV.package_version("v0.1.19"), "0.1.19")
        self.assertEqual(RV.package_version("v0.2.0-rc.1"), "0.2.0-rc.1")
        with self.assertRaisesRegex(ValueError, "not a release tag"):
            RV.package_version("0.1.19")

    def test_build_release_accepts_the_same_tags(self):
        build = load("build-release.py")
        for tag in ("v0.1.19", "v0.1.19-rc.1", "v0.1.19-rehearsal.1", "v1.2", "0.1.19", "v0.1.19+x"):
            with self.subTest(tag=tag):
                self.assertEqual(bool(build.VERSION_PATTERN.fullmatch(tag)), bool(RV.TAG_PATTERN.fullmatch(tag)))


class StagedManifestTest(unittest.TestCase):
    def test_the_committed_manifest_stays_private_and_unversioned(self):
        committed = committed_manifest()
        self.assertIs(committed["private"], True)
        self.assertEqual(committed["version"], "0.0.0-development")

    def test_the_release_manifest_is_publishable(self):
        committed = committed_manifest()
        before = json.dumps(committed, sort_keys=True)
        staged = SDK.staged_manifest(committed, "0.1.19", "v0.1.19")
        self.assertEqual(json.dumps(committed, sort_keys=True), before, "the committed manifest is not changed")
        self.assertEqual(staged["name"], "@agentcapsule/sdk")
        self.assertEqual(staged["version"], "0.1.19")
        self.assertEqual(staged["license"], "MIT")
        for field in ("private", "scripts", "devDependencies", "dependencies"):
            self.assertNotIn(field, staged)
        # npm's provenance check compares repository.url with the workflow's repository.
        self.assertEqual(staged["repository"], {"type": "git", "directory": "sdk/typescript",
                                                "url": "git+https://github.com/ArnaudGuiovanna/agentcapsule.git"})
        self.assertEqual(staged["homepage"],
                         "https://github.com/ArnaudGuiovanna/agentcapsule/tree/v0.1.19/sdk/typescript#readme")
        self.assertEqual(staged["publishConfig"], {"access": "public"})
        for field in ("description", "type", "sideEffects", "engines", "exports", "files"):
            self.assertEqual(staged[field], committed[field], field)

    def test_refuses_a_runtime_dependency_or_an_unreviewed_field(self):
        for field, value in (("dependencies", {"left-pad": "1.3.0"}), ("peerDependencies", {"react": "19.0.0"}),
                             ("bin", {"agentcapsule-sdk": "dist/cli.js"}), ("main", "dist/index.js")):
            committed = dict(committed_manifest(), **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                SDK.staged_manifest(committed, "0.1.19", "v0.1.19")

    def test_refuses_another_name_or_license_or_lifecycle_script(self):
        for change, message in (({"name": "@other/sdk"}, "name"), ({"license": "GPL-3.0"}, "license"),
                                ({"scripts": {"postinstall": "node x.js"}}, "postinstall")):
            committed = dict(committed_manifest(), **change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, message):
                SDK.staged_manifest(committed, "0.1.19", "v0.1.19")


class StageTreeTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="sdk-stage-test-"))
        self.addCleanup(shutil.rmtree, self.dir)

    def test_modes_are_normalized_whatever_the_umask(self):
        (self.dir / "dist/core").mkdir(parents=True)
        for name, mode in (("dist/index.js", 0o600), ("dist/core/a.js", 0o700), ("README.md", 0o666)):
            (self.dir / name).write_text("x")
            os.chmod(self.dir / name, mode)
        os.chmod(self.dir / "dist/core", 0o700)
        SDK.normalize_modes(self.dir)
        for path in self.dir.rglob("*"):
            want = 0o755 if path.is_dir() else 0o644
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), want, path)

    def test_refuses_a_symbolic_link(self):
        (self.dir / "dist").mkdir()
        (self.dir / "dist/link.js").symlink_to("/etc/hostname")
        with self.assertRaisesRegex(ValueError, "link.js"):
            SDK.normalize_modes(self.dir)

    def test_the_tarball_holds_the_build_and_nothing_else(self):
        good = ["LICENSE", "README.md", "package.json", "dist/index.js", "dist/index.d.ts", "dist/server.js",
                "dist/server.d.ts", "dist/core/client.js", "dist/generated/openapi.d.ts"]
        SDK.check_contents(good)
        for extra in ("src/index.ts", ".npmrc", "dist/index.js.map", "test/clients.test.js", "node_modules/x/y.js"):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, re.escape(extra)):
                SDK.check_contents(good + [extra])
        for missing in ("dist/server.js", "dist/index.d.ts", "LICENSE"):
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, re.escape(missing)):
                SDK.check_contents([name for name in good if name != missing])


if __name__ == "__main__":
    unittest.main()
