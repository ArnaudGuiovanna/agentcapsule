"""Offline tests for dependency installation and Ubuntu mirror failover on CI."""

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ubuntu_mirrors import is_pool_url


SPEC = importlib.util.spec_from_file_location("install_deps", Path(__file__).with_name("install-ubuntu-build-deps.py"))
DEPS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DEPS)


class UbuntuDependenciesTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.calls = []
        self.responses = {}
        self.origin = "Ubuntu"

    def run_fake_apt(self, config, *args):
        phase = args[0]
        mirror = config.parent.name
        self.calls.append((mirror, phase))
        if phase == "update":
            for suite in DEPS.SUITES:
                (config.parent / "lists" / (suite + "_InRelease")).write_text(
                    f"Origin: {self.origin}\nLabel: Ubuntu\nSuite: {suite}\nCodename: noble\n")
        default = "Inst keypkg [1.0] (1.1 Ubuntu:24.04/noble-updates [amd64])\n" if phase == "--simulate" else ""
        status, stdout = self.responses.get((mirror, phase), (0, default))
        return subprocess.CompletedProcess(args, status, stdout)

    def install(self):
        with patch.object(DEPS, "MIRRORS", ("https://first.example/ubuntu", "https://second.example/ubuntu")), \
             patch.object(DEPS, "apt", self.run_fake_apt):
            return DEPS.install(self.root, ["keypkg"])

    def test_transport_failure_retries_without_running_package_scripts_twice(self):
        self.responses["0", "--download-only"] = (100, "E: Failed to fetch https://first.example/keypkg Connection failed")
        config = self.install()
        self.assertEqual(config.parent.name, "1")
        self.assertEqual(self.calls, [("0", "update"), ("0", "--simulate"), ("0", "--download-only"),
                                      ("1", "update"), ("1", "--simulate"), ("1", "--download-only"), ("1", "--no-download")])
        self.assertIn("Dir::Etc::sourceparts", config.read_text())
        sources = (config.parent / "ubuntu.sources").read_text()
        for value in ("Types: deb deb-src", "Signed-By: " + DEPS.KEYRING, "URIs: https://second.example/ubuntu"):
            self.assertIn(value, sources)

    def test_transport_failure_during_update_also_retries(self):
        self.responses["0", "update"] = (100, "E: Failed to fetch https://first.example/InRelease 502 Bad Gateway")
        self.assertEqual(self.install().parent.name, "1")
        self.assertNotIn(("0", "--simulate"), self.calls)

    def test_mirror_cannot_change_versions_already_selected(self):
        self.responses["0", "--download-only"] = (100, "E: Failed to fetch https://first.example/keypkg Connection failed")
        self.responses["1", "--simulate"] = (0, "Inst keypkg (1.2 Ubuntu:24.04/noble-updates [amd64])\n")
        with self.assertRaisesRegex(ValueError, "versions or dependencies"):
            self.install()
        self.assertNotIn(("1", "--download-only"), self.calls)

    def test_untrusted_missing_or_unexpected_packages_never_trigger_a_retry(self):
        for message in ("E: Failed to fetch ... Hash Sum mismatch",
                        "W: NO_PUBKEY\nE: Failed to fetch ... 502 Bad Gateway",
                        "E: Version 'wrong' for 'keypkg' was not found",
                        "Fetched 429 kB\nE: unknown resolver error",
                        "E: Failed to fetch ... Connection failed\nE: unrelated failure"):
            with self.subTest(output=message), self.assertRaises(RuntimeError):
                DEPS.checked(subprocess.CompletedProcess([], 100, message), allow_mirror_retry=True)

    def test_unexpected_release_metadata_fails(self):
        self.origin = "Unexpected"
        with self.assertRaisesRegex(ValueError, "signed Ubuntu Noble"):
            self.install()
        self.assertEqual(self.calls, [("0", "update")])

    def test_install_failure_is_not_retried(self):
        self.responses["0", "--no-download"] = (100, "E: Failed to fetch ... Connection failed")
        with self.assertRaises(RuntimeError):
            self.install()
        self.assertNotIn(("1", "update"), self.calls)

    def test_pool_urls_require_the_mirror_https_host_and_path(self):
        valid = "https://mirror.math.princeton.edu/pub/ubuntu/pool/main/g/glibc/glibc_2.39.dsc"
        self.assertTrue(is_pool_url(valid))
        self.assertTrue(is_pool_url("https://security.ubuntu.com/ubuntu/pool/main/p/pkg/pkg_1.dsc"))
        for url in (valid.replace("https:", "http:"), valid.replace(".edu/", ".edu.evil/"),
                    valid.replace("/pool/", "/pool/../"), valid.replace("/pool/", "/pool/%2e%2e/"),
                    valid.replace("/pub/ubuntu/", "/pub/debian/"), valid + "?redirect=other"):
            self.assertFalse(is_pool_url(url), url)


if __name__ == "__main__":
    unittest.main()
