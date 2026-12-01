#!/usr/bin/env python3
"""Tests of scripts/build-release.py that need no Go build: the release
stamps and the version rule (SDK-06)."""

import contextlib
import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SCRIPTS))


def load(filename):
    spec = importlib.util.spec_from_file_location(filename.removesuffix(".py").replace("-", "_"), SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILD = load("build-release.py")
MODULE = "github.com/ArnaudGuiovanna/agentcapsule"


class ReleaseStampTest(unittest.TestCase):
    def test_the_api_answers_the_release_it_was_built_for(self):
        # GET /v1/version answers internal/api.Release (SDK-06).
        flags = BUILD.binary_ldflags("agentcapsule-api", cgo=True, static=False, version="v0.1.19")
        self.assertEqual(flags, f"-s -w -buildid= -X {MODULE}/internal/api.Release=v0.1.19")

    def test_the_cli_keeps_its_stamp(self):
        flags = BUILD.cli_ldflags("v0.1.19")
        self.assertTrue(flags.endswith(f" -X {MODULE}/internal/hostops.Version=v0.1.19"), flags)
        self.assertIn("-s -w -buildid=", flags)

    def test_the_other_programs_are_not_stamped(self):
        for name, _, _, cgo, static in BUILD.BINARIES:
            if name == "agentcapsule-api":
                continue
            with self.subTest(name=name):
                self.assertNotIn("-X ", BUILD.binary_ldflags(name, cgo=cgo, static=static, version="v0.1.19"))
        capsule = BUILD.binary_ldflags("capsule-adapter", cgo=True, static=True, version="v0.1.19")
        self.assertTrue(capsule.endswith(" -linkmode external -extldflags '-static'"), capsule)

    def test_the_build_record_names_the_stamps(self):
        self.assertEqual(BUILD.RELEASE_STAMPS, {"agentcapsule-api": f"{MODULE}/internal/api.Release"})
        self.assertEqual(BUILD.CLI_RELEASE, f"{MODULE}/internal/hostops.Version")


class ContractCheckTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="build-release-test-"))
        self.addCleanup(shutil.rmtree, self.dir)

    def repository(self, version):
        repo = self.dir / "repo"
        (repo / "openapi").mkdir(parents=True)
        (repo / "openapi/openapi.yaml").write_text(f"openapi: 3.1.0\ninfo:\n  title: t\n  version: {version}\npaths: {{}}\n")
        env = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "PATH": "/usr/bin:/bin",
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.test"}
        for command in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "contract"]):
            subprocess.run(["git", *command], cwd=repo, env=env, check=True)
        return repo, subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
                                    text=True).stdout.strip()

    def test_reads_the_contract_of_the_commit_not_of_the_working_tree(self):
        repo, commit = self.repository("0.1.19")
        (repo / "openapi/openapi.yaml").write_text("openapi: 3.1.0\ninfo:\n  version: 0.1.20\n")
        self.assertEqual(BUILD.check_release_contract("v0.1.19", commit, root=repo), "0.1.19")
        self.assertEqual(BUILD.check_release_contract("v0.1.19-rc.1", commit, root=repo), "0.1.19")
        with self.assertRaisesRegex(ValueError, "info.version is 0.1.19; release v0.1.20 needs 0.1.20"):
            BUILD.check_release_contract("v0.1.20", commit, root=repo)

    def test_main_refuses_the_tag_before_building_anything(self):
        go = self.dir / "go"
        go.write_text("#!/bin/sh\necho go1.27.4\n")
        go.chmod(0o755)
        output = self.dir / "out"
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as exited:
            BUILD.main(["--go", str(go), "--version", "v999.0.0", "--output", str(output)])
        self.assertEqual(exited.exception.code, 2)
        self.assertIn("release v999.0.0 needs 999.0.0", stderr.getvalue())
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
