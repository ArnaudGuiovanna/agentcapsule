#!/usr/bin/env python3
"""Unit tests of the release audit's scripts, without network, Go or Docker.

release_tools.py (pinned downloads, the allowlist), scan-artifacts.py (grype's
findings, the deploy images' pins), release-sbom.py (the guest archive, ELF,
the attribution of native files, deterministic SPDX) and
audit-dependencies.py (govulncheck's findings, the license policy). The CI
release-audit job runs the real tools.
"""

import datetime
import fnmatch
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
sys.dont_write_bytecode = True


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = load("release_tools", "release_tools.py")
SCAN = load("scan_artifacts", "scan-artifacts.py")
SBOM = load("release_sbom", "release-sbom.py")
AUDIT = load("audit_dependencies", "audit-dependencies.py")
OCI = load("release_oci", "release_oci.py")
GUEST = load("build_product_guest", "build-product-guest.py")
TODAY = datetime.date(2026, 11, 16)


class Temporary(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="release-audit-test-"))
        self.addCleanup(shutil.rmtree, self.dir)

    def write_json(self, name, data):
        path = self.dir / name
        path.write_text(json.dumps(data))
        return path


class PinnedToolTest(Temporary):
    def test_source_cache_reuses_only_digest_verified_bytes(self):
        source = self.dir / "upstream"
        source.write_bytes(b"upstream source")
        url = source.as_uri()
        checksum = TOOLS.sha256(source)
        cache = self.dir / "cache"
        dest = self.dir / "download"
        OCI.checked_download(url, dest, checksum, cache)
        entry, = cache.iterdir()
        self.assertEqual(entry.read_bytes(), source.read_bytes())
        source.unlink()
        dest.unlink()
        OCI.checked_download(url, dest, checksum, cache)
        self.assertEqual(TOOLS.sha256(dest), checksum)
        entry.write_bytes(b"corrupted")
        source.write_bytes(b"different source")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            OCI.checked_download(url, dest, checksum, cache)
        source.write_bytes(b"upstream source")
        OCI.checked_download(url, dest, checksum, cache)
        self.assertEqual(TOOLS.sha256(entry), checksum)

    def test_a_mirror_serves_the_pinned_bytes_when_the_first_url_fails(self):
        source = self.dir / "mirror"
        source.write_bytes(b"busybox source")
        checksum = TOOLS.sha256(source)
        other = self.dir / "other"
        other.write_bytes(b"other bytes")
        dest = self.dir / "download"
        missing = (self.dir / "missing").as_uri()
        with patch("time.sleep"):
            OCI.download_any((missing, other.as_uri(), source.as_uri()), dest, checksum)
            self.assertEqual(dest.read_bytes(), b"busybox source")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                OCI.download_any((missing, other.as_uri()), dest, checksum)

    def test_busybox_mirrors_name_the_pinned_release_file(self):
        for url in OCI.BUSYBOX_MIRRORS:
            self.assertTrue(url.startswith("https://") and url.endswith("/busybox-1.37.0.tar.bz2"), url)

    def test_firecracker_bundle_retains_lock_and_refuses_corrupt_crate(self):
        import os
        from unittest.mock import patch

        crate = b"fixture source"
        checksum = hashlib.sha256(crate).hexdigest()
        work = self.dir / "work"
        work.mkdir()
        vmm = self.dir / "vmm"
        vmm.mkdir()
        lock = vmm / "Cargo.lock"
        lock.write_text('[[package]]\nname = "fixture"\nversion = "1.0.0"\n'
                        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                        f'checksum = "{checksum}"\n')
        (vmm / "artifacts.json").write_text(json.dumps({"sha256": {"Cargo.lock": TOOLS.sha256(lock)}}))
        cached = self.dir / "cargo/registry/cache/index.crates.io/fixture-1.0.0.crate"
        cached.parent.mkdir(parents=True)
        cached.write_bytes(crate)
        with patch.dict(os.environ, CARGO_HOME=str(self.dir / "cargo")):
            files = OCI.BUNDLE["firecracker_sources"](vmm, work)
            self.assertEqual(set(files), {"firecracker-Cargo.lock", "cargo/fixture-1.0.0.crate"})
            self.assertEqual(files["cargo/fixture-1.0.0.crate"].read_bytes(), crate)
            cached.write_bytes(b"corrupt source")
            with self.assertRaisesRegex(ValueError, "Cargo cache checksum mismatch"):
                OCI.BUNDLE["firecracker_sources"](vmm, work)
            lock.write_bytes(lock.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "build lock checksum mismatch"):
                OCI.BUNDLE["firecracker_sources"](vmm, work)

    def pin(self, payload, digest=None):
        archive = self.dir / "tool.tar.gz"
        member = self.dir / "member"
        member.write_bytes(payload)
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(member, arcname="tool")
        pins = {"tool": {"version": "1.0.0", "url": archive.as_uri(), "sha256": digest or TOOLS.sha256(archive),
                         "member": "tool", "version_command": ["--version"], "version_output": "1.0.0"}}
        return self.write_json("pins.json", pins)

    def fetch(self, pins):
        original = TOOLS.PINS
        TOOLS.PINS = pins
        try:
            return TOOLS.fetch("tool", self.dir / "cache")
        finally:
            TOOLS.PINS = original

    def test_unpacks_the_archive_of_the_pinned_digest(self):
        executable = self.fetch(self.pin(b"#!/bin/sh\necho 1.0.0\n"))
        self.assertEqual(executable.read_bytes(), b"#!/bin/sh\necho 1.0.0\n")
        self.assertTrue(executable.stat().st_mode & stat.S_IXUSR)

    def test_refuses_a_file_of_another_digest_and_keeps_nothing(self):
        pins = self.pin(b"payload", digest="0" * 64)
        with self.assertRaisesRegex(RuntimeError, "pinned"):
            self.fetch(pins)
        self.assertEqual(list((self.dir / "cache" / "files").iterdir()), [])

    def test_a_changed_cached_archive_is_downloaded_again(self):
        pins = self.pin(b"good")
        self.fetch(pins)
        cached = next((self.dir / "cache" / "files").iterdir())
        cached.write_bytes(b"tampered")
        self.assertEqual(self.fetch(pins).read_bytes(), b"good")

    def test_every_pin_names_a_digest_and_a_version_check(self):
        for name, pin in TOOLS.pins().items():
            self.assertRegex(pin["sha256"], r"^[0-9a-f]{64}$", name)
            self.assertTrue(pin["url"].startswith("https://"), name)
            self.assertIn(pin["version"], pin["url"], name)
            self.assertTrue(pin["version_output"], name)


class AllowlistTest(Temporary):
    def entries(self, *entries):
        return TOOLS.load_allowlist(self.write_json("allowlist.json", {"entries": list(entries)}), TODAY)

    def entry(self, **changes):
        base = {"ids": ["CVE-1"], "package": "zlib", "reason": "reviewed", "expires": "2026-12-01"}
        base.update(changes)
        return base

    def finding(self, **changes):
        base = {"id": "CVE-1", "aliases": [], "package": "zlib", "target": "image:example/haproxy", "severity": "High"}
        base.update(changes)
        return base

    def test_an_expired_entry_is_a_problem_and_covers_nothing(self):
        entries, problems = self.entries(self.entry(expires="2026-11-15"))
        self.assertEqual(entries, [])
        self.assertIn("expired", problems[0])

    def test_an_entry_beyond_ninety_days_is_refused(self):
        _, problems = self.entries(self.entry(expires="2027-03-01"))
        self.assertIn("90 days", problems[0])

    def test_an_entry_without_a_reason_is_refused(self):
        _, problems = self.entries(self.entry(reason=" "))
        self.assertIn("missing reason", problems[0])

    def test_a_single_id_is_accepted(self):
        entry = self.entry()
        del entry["ids"]
        entries, problems = self.entries(dict(entry, id="CVE-1"))
        self.assertEqual(problems, [])
        self.assertIsNotNone(TOOLS.allowlist_entry(self.finding(), entries))

    def test_an_alias_matches(self):
        entries, _ = self.entries(self.entry(ids=["GHSA-x"]))
        self.assertIsNotNone(TOOLS.allowlist_entry(self.finding(aliases=["GHSA-x"]), entries))

    def test_another_package_or_target_is_not_covered(self):
        entries, _ = self.entries(self.entry(targets=["image:example/haproxy"]))
        self.assertIsNone(TOOLS.allowlist_entry(self.finding(package="sqlite-libs"), entries))
        self.assertIsNone(TOOLS.allowlist_entry(self.finding(target="sbom:product.initrd"), entries))

    def test_blocking_findings_are_split_and_entries_marked_used(self):
        entries, _ = self.entries(self.entry(), self.entry(ids=["CVE-9"]))
        findings = [self.finding(), self.finding(id="CVE-2"), self.finding(id="CVE-3", severity="Low")]
        blocked, allowed, other = TOOLS.apply_allowlist(findings, entries, lambda f: f["severity"] == "High")
        self.assertEqual([f["id"] for f in blocked], ["CVE-2"])
        self.assertEqual([f["id"] for f in allowed], ["CVE-1"])
        self.assertEqual([f["id"] for f in other], ["CVE-3"])
        self.assertEqual(TOOLS.unused_entries(entries), [{"ids": ["CVE-9"], "package": "zlib", "targets": ["*"]}])

    def test_the_repository_allowlist_is_well_formed(self):
        data = json.loads(TOOLS.ALLOWLIST.read_text())
        for entry in data["entries"]:
            self.assertTrue(entry.get("ids") or entry.get("id"))
            for field in ("package", "reason", "expires"):
                self.assertTrue(str(entry.get(field, "")).strip(), field)
            datetime.date.fromisoformat(entry["expires"])

    def test_an_entry_close_to_its_expiry_warns_without_failing(self):
        soon = TODAY + datetime.timedelta(days=TOOLS.ALLOWLIST_WARNING_DAYS)
        later = soon + datetime.timedelta(days=1)
        entries, problems = self.entries(self.entry(expires=soon.isoformat()),
                                         self.entry(ids=["CVE-2"], expires=later.isoformat()))
        self.assertEqual(problems, [])
        self.assertEqual(len(entries), 2)
        warnings = TOOLS.allowlist_warnings(entries, TODAY)
        self.assertEqual(len(warnings), 1)
        self.assertIn("CVE-1", warnings[0])
        self.assertIn(soon.isoformat(), warnings[0])

    def test_the_allowlist_check_warns_ahead_and_fails_once_expired(self):
        expires = TODAY + datetime.timedelta(days=5)
        path = self.write_json("allowlist.json", {"entries": [self.entry(expires=expires.isoformat())]})
        out = io.StringIO()
        self.assertEqual(TOOLS.check_allowlist(path, TODAY, out), 0)
        self.assertIn("::warning title=Vulnerability allowlist::", out.getvalue())
        self.assertNotIn("::error", out.getvalue())
        out = io.StringIO()
        self.assertEqual(TOOLS.check_allowlist(path, expires + datetime.timedelta(days=1), out), 1)
        self.assertIn("::error title=Vulnerability allowlist::", out.getvalue())
        self.assertIn("expired", out.getvalue())
        out = io.StringIO()
        far = self.write_json("far.json", {"entries": [self.entry(expires=(TODAY + datetime.timedelta(days=60)).isoformat())]})
        self.assertEqual(TOOLS.check_allowlist(far, TODAY, out), 0)
        self.assertEqual(out.getvalue(), "")

    def test_no_entry_covers_an_openssl_advisory_that_alpine_3_24_fixes(self):
        # The Alpine 3.24 targets carry the rebuilt OpenSSL 3.5.9-r20261121
        # (deploy/images/openssl), which keeps Alpine's patches for OpenSSL's
        # advisory of 2026-11-10; Alpine 3.24's security data records their
        # fix (3.5.9-r1), so grype reports none of them there. v0.1.0's
        # release scan listed those four entries as unused. Only the OASF
        # image, on Alpine 3.23 (no record, a match by NVD CPE), needs them.
        qualification = json.loads((SCAN.ROOT / "deploy/images/openssl/qualification.json").read_text())
        targets = [SCAN.target_name("image", ref) for ref, profile in qualification["registry_images"].items()
                   if profile == "alpine-3.24"]
        targets += [SCAN.target_name("sbom", Path(name)) for name, profile in qualification["harness_sboms"].items()
                    if profile == "alpine-3.24"]
        self.assertEqual(len(targets), 4)
        advisory = {"CVE-2026-88823", "CVE-2026-95691", "CVE-2026-95692", "CVE-2026-107496"}
        for entry in json.loads(TOOLS.ALLOWLIST.read_text())["entries"]:
            if entry["package"] not in qualification["profiles"]["alpine-3.24"] or not advisory & set(entry["ids"]):
                continue
            for target in targets:
                covered = any(fnmatch.fnmatchcase(target, pattern) for pattern in entry.get("targets") or ["*"])
                self.assertFalse(covered, (entry["package"], target))

    def test_openssl_entries_name_the_version_that_ships(self):
        # A reason must describe the bytes that ship: the rebuilt packages, not
        # the upstream 3.5.9-r0 they replaced.
        qualification = json.loads((SCAN.ROOT / "deploy/images/openssl/qualification.json").read_text())
        packages = {name for profile in qualification["profiles"].values() for name in profile}
        rebuilt = [SCAN.target_name("image", ref) for ref in qualification["registry_images"]]
        for entry in json.loads(TOOLS.ALLOWLIST.read_text())["entries"]:
            if entry["package"] in packages and any(fnmatch.fnmatchcase(t, p) for t in rebuilt for p in entry["targets"]):
                self.assertIn(qualification["version"], entry["reason"], entry["package"])
                self.assertNotIn("3.5.9-r0", entry["reason"], entry["package"])


class ScanTest(Temporary):
    def test_backport_requires_owned_file_hash_and_exact_package(self):
        packages = {"libssl3": {"path": "usr/lib/libssl.so.3", "sha256": "a" * 64, "purl": "pkg:apk/test"}}
        artifact = {"name": "libssl3", "SPDXID": "pkg", "externalRefs": [
            {"referenceType": "purl", "referenceLocator": "pkg:apk/test"}]}
        file = {"fileName": "usr/lib/libssl.so.3", "SPDXID": "file",
                "checksums": [{"algorithm": "SHA256", "checksumValue": "a" * 64}]}
        owner = {"spdxElementId": "pkg", "relatedSpdxElement": "file", "relationshipType": "CONTAINS"}
        doc = {"packages": [artifact], "files": [file], "relationships": [owner]}
        SCAN.verify_backport_inventory(doc, packages)
        for invalid in [dict(doc, relationships=[]), dict(doc, packages=[dict(artifact, externalRefs=[])]),
                        dict(doc, files=[dict(file, checksums=[])]), dict(doc, files=[file, file])]:
            with self.assertRaises(ValueError):
                SCAN.verify_backport_inventory(invalid, packages)
        qualification = {"advisories": {"CVE-A": "commit"}, "profiles": {"test": packages}, "version": "fixed"}
        finding = {"package": "libssl3", "type": "apk", "purl": "pkg:apk/test", "version": "fixed", "id": "CVE-A"}
        others = [dict(finding, id="CVE-B"), dict(finding, purl="other"), dict(finding, version="old")]
        args = ("sbom:" + str(self.write_json("harness.spdx.json", doc)), "test", qualification, self.dir, {}, None)
        fixed, remaining = SCAN.verified_backports([finding, *others], *args)
        self.assertEqual([f["patch_commit"] for f in fixed], ["commit"])
        self.assertEqual(remaining, others)
        self.assertEqual(SCAN.verified_backports([finding], args[0], None, *args[2:]), ([], [finding]))

    def test_a_qualification_without_backports_verifies_no_finding(self):
        # The OpenSSL 3.5.10 build carries no backport: once its images are
        # pinned, the qualification lists no advisory and every finding stays.
        qualification = json.loads((SCAN.ROOT / "deploy/images/openssl/qualification.json").read_text())
        qualification["advisories"] = {}
        profile = qualification["registry_images"][next(iter(qualification["registry_images"]))]
        name, package = next(iter(qualification["profiles"][profile].items()))
        finding = {"package": name, "type": "apk", "purl": package["purl"], "version": qualification["version"],
                   "id": "CVE-2026-84786"}
        self.assertEqual(SCAN.verified_backports([finding], "registry:x", profile, qualification, self.dir, {}, None),
                         ([], [finding]))

    def oidc_unit(self):
        path = self.dir / TOOLS.OIDC_UNIT
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def test_deploy_images_must_be_pinned_by_digest(self):
        deploy = self.dir / "deploy" / "interop"
        deploy.mkdir(parents=True)
        digest = "a" * 64
        (deploy / "compose.yml").write_text(
            f"services:\n  a:\n    image: ghcr.io/x/a:1@sha256:{digest}\n  b:\n    image: docker.io/library/b:2\n")
        (deploy / "notes.txt").write_text("image: not/yaml:1\n")
        shutil.copyfile(SCAN.ROOT / TOOLS.OIDC_UNIT, self.oidc_unit())
        pinned, unpinned = SCAN.deploy_images(self.dir)
        self.assertEqual(set(pinned), {f"ghcr.io/x/a:1@sha256:{digest}", TOOLS.oidc_image()})
        self.assertEqual(unpinned, ["deploy/interop/compose.yml: docker.io/library/b:2"])

    def test_the_repository_deploy_images_are_all_pinned(self):
        pinned, unpinned = SCAN.deploy_images()
        self.assertEqual(unpinned, [])
        profile = json.loads((SCAN.ROOT / "runtime/interop/profile.json").read_text())
        for image in profile["services"].values():
            self.assertEqual(pinned[image], "deploy/interop/compose.yml")
        self.assertEqual(pinned[TOOLS.oidc_image()], str(TOOLS.OIDC_UNIT))

    def test_deploy_scan_refuses_an_absent_or_unpinned_oidc_image(self):
        discover = SCAN.deploy_images
        unit = self.oidc_unit()
        ref = "quay.io/keycloak/keycloak@sha256:" + "a" * 64
        run = "ExecStart=/usr/bin/podman run "
        with patch.object(SCAN, "deploy_images", lambda: discover(self.dir)):
            args = ["--deploy-images", "--output", str(self.dir / "out")]
            with self.assertRaises(FileNotFoundError):
                SCAN.main(args)
            for directive in (
                "# " + run + ref,
                run + "quay.io/keycloak/keycloak:latest start",
                run + ref + "a start",
                run + "--name " + ref + " another/image start",
                run + "another/image start " + ref,
                run + ref + "\n" + run + ref,
            ):
                with self.subTest(directive=directive):
                    unit.write_text("[Unit]\nDescription=" + ref + "\n[Service]\n" + directive + "\n")
                    with self.assertRaisesRegex(ValueError, "Podman"):
                        SCAN.main(args)

    def test_deploy_scan_invokes_grype_for_pinned_keycloak_and_compose(self):
        registry = []
        oidc = TOOLS.oidc_image()

        def grype(args, **kwargs):
            if args[1:3] == ["db", "status"]:
                return subprocess.CompletedProcess(args, 0, stdout="{}")
            self.assertEqual(args[-2:], ["--platform", "linux/amd64"])
            source = args[1]
            registry.append(source)
            matches = []
            if source == "registry:" + oidc:
                matches.append({"vulnerability": {"id": "TEST-1", "severity": "High"},
                                "artifact": {"name": "fixture"}})
            report = Path(args[args.index("-o") + 1].removeprefix("json="))
            report.write_text(json.dumps({"matches": matches}))
            return subprocess.CompletedProcess(args, 0)

        out = self.dir / "out"
        allowlist = self.write_json("allowlist.json", {"entries": []})
        with (patch.object(SCAN.TOOLS, "tool", return_value="grype"),
              patch.object(SCAN.subprocess, "run", grype), patch("sys.stdout", new_callable=io.StringIO)):
            self.assertEqual(SCAN.main(["--deploy-images", "--no-db-update", "--allowlist", str(allowlist),
                                        "--output", str(out), "--cache", str(self.dir / "cache")]), 1)
        profile = json.loads((SCAN.ROOT / "runtime/interop/profile.json").read_text())
        self.assertCountEqual(registry, ["registry:" + ref for ref in [*profile["services"].values(), oidc]])
        summary = json.loads((out / "summary.json").read_text())
        keycloak = next(t for t in summary["targets"] if t["name"] == SCAN.target_name("image", oidc))
        self.assertTrue(keycloak["blocking"])
        self.assertEqual([f["id"] for f in keycloak["blocked"]], ["TEST-1"])

    def test_runtime_image_verification_fails_the_release_scan_closed(self):
        def status(args, **kwargs):
            self.assertEqual(args[1:3], ["db", "status"])
            return subprocess.CompletedProcess(args, 0, stdout="{}")

        allowlist = self.write_json("allowlist.json", {"entries": []})
        refused = ([{"name": "python-3.13", "ref": "r", "layers": "verified", "provenance": "refused"}],
                   ["python-3.13: no build provenance"])

        def broken():
            raise ValueError("the qualification does not pin every runtime image")
        for case, verify, code in (("refused", lambda: refused, 1), ("broken", broken, 1),
                                   ("verified", lambda: (refused[0][:0], []), 0)):
            with self.subTest(case=case):
                out = self.dir / ("out-" + case)
                with (patch.object(SCAN.RUNTIME, "verify", verify), patch.object(SCAN.TOOLS, "tool", return_value="grype"),
                      patch.object(SCAN.subprocess, "run", status), patch("sys.stdout", new_callable=io.StringIO),
                      patch("sys.stderr", new_callable=io.StringIO)):
                    self.assertEqual(SCAN.main(["--verify-runtime-images", "--no-db-update", "--allowlist", str(allowlist),
                                                "--output", str(out), "--cache", str(self.dir / "cache")]), code)
                summary = json.loads((out / "summary.json").read_text())
                self.assertEqual(summary["status"], "failed" if code else "passed")
                self.assertEqual(bool(summary["runtime_images"]["problems"]), bool(code))
    def test_scan_warns_about_an_entry_close_to_its_expiry_and_passes(self):
        def grype(args, **kwargs):
            if args[1:3] == ["db", "status"]:
                return subprocess.CompletedProcess(args, 0, stdout="{}")
            Path(args[args.index("-o") + 1].removeprefix("json=")).write_text(json.dumps({"matches": []}))
            return subprocess.CompletedProcess(args, 0)

        soon = (datetime.date.today() + datetime.timedelta(days=3)).isoformat()
        allowlist = self.write_json("allowlist.json", {"entries": [
            {"ids": ["CVE-1"], "package": "zlib", "reason": "reviewed", "expires": soon}]})
        sbom = self.write_json("x.spdx.json", {"packages": []})
        out = self.dir / "out"
        with (patch.object(SCAN.TOOLS, "tool", return_value="grype"), patch.object(SCAN.subprocess, "run", grype),
              patch("sys.stdout", new_callable=io.StringIO) as stdout):
            self.assertEqual(SCAN.main(["--sbom", str(sbom), "--no-db-update", "--allowlist", str(allowlist),
                                        "--output", str(out), "--cache", str(self.dir / "cache")]), 0)
        summary = json.loads((out / "summary.json").read_text())
        self.assertEqual(summary["status"], "passed")
        self.assertEqual(len(summary["allowlist_warnings"]), 1)
        self.assertIn("::warning title=Vulnerability allowlist::", stdout.getvalue())

    def test_grype_matches_with_null_fields_are_normalized(self):
        report = {"matches": [{
            "vulnerability": {"id": "CVE-1", "severity": "Critical", "fix": None},
            "relatedVulnerabilities": None,
            "artifact": {"name": "zlib", "version": "1.3", "type": "apk", "locations": None}}, {
            "vulnerability": {"id": "GHSA-1", "severity": "High", "fix": {"state": "fixed", "versions": ["4.1.6"]}},
            "relatedVulnerabilities": [{"id": "CVE-2"}, {"id": "GHSA-1"}],
            "artifact": {"name": "go-jose", "version": "4.1.5", "type": "go-module",
                         "locations": [{"path": "/usr/bin/x"}]}}]}
        first, second = SCAN.findings(report, "image:x")
        self.assertEqual((first["fixed_in"], first["aliases"], first["locations"]), ([], [], []))
        self.assertEqual((second["aliases"], second["fixed_in"]), (["CVE-2"], ["4.1.6"]))

    def test_offline_inventory_uses_only_the_pinned_image_policy(self):
        profile = json.loads((SCAN.ROOT / "runtime/interop/profile.json").read_text())["services"]
        profile["oidc"] = TOOLS.oidc_image()
        docs, records = [], []
        for service, ref in profile.items():
            sbom = self.dir / ("oci-" + service + ".spdx.json")
            sbom.write_bytes(b"{}")
            docs.append(sbom)
            records.append({"service":service,"ref":ref,"sbom":sbom.name,"sbom_sha256":hashlib.sha256(b"{}").hexdigest()})
        index = self.dir / "component-sources.json"
        index.write_text(json.dumps({"images":records}))
        policies = SCAN.offline_image_policies(index, docs)
        self.assertEqual(policies["sbom:oci-directory"], SCAN.target_name("image", profile["directory"]))
        self.assertEqual(policies["sbom:oci-oidc"], SCAN.target_name("image", profile["oidc"]))
        index.write_text(json.dumps({"images": [r for r in records if r["service"] != "oidc"]}))
        with self.assertRaisesRegex(ValueError, "missing offline"):
            SCAN.offline_image_policies(index, docs)
        index.write_text(json.dumps({"images": records}))
        docs[0].write_bytes(b"changed after inspection")
        with self.assertRaisesRegex(ValueError, "digest"):
            SCAN.offline_image_policies(index, docs)
        docs[0].write_bytes(b"{}")
        records[0]["ref"] = "unrelated@sha256:" + "a" * 64
        index.write_text(json.dumps({"images":records}))
        with self.assertRaisesRegex(ValueError, "pinned"):
            SCAN.offline_image_policies(index, docs)

    def test_target_names(self):
        self.assertEqual(SCAN.target_name("sbom", "/x/agentcapsule-api.spdx.json"), "sbom:agentcapsule-api")
        self.assertEqual(SCAN.target_name("image", "ghcr.io/a/b:1@sha256:" + "0" * 64), "image:ghcr.io/a/b:1")


class GuestSbomTest(Temporary):
    def test_offline_host_inventory_checks_source_digest_and_distro(self):
        deb = self.dir / "runc_1.0_amd64.deb"
        deb.write_bytes(b"package fixture")
        archive = self.dir / "packages.tar"
        with tarfile.open(archive, "w") as tar:
            tar.add(deb, arcname=deb.name)
        record = {"file": deb.name, "package": "runc", "version": "1.0", "source": "runc-app",
                  "sha256": TOOLS.sha256(deb)}
        ref = {"referenceType": "purl", "referenceLocator": "pkg:deb/runc@1.0?arch=amd64&upstream=runc-app"}
        deb_entry = {"SPDXID": "deb", "name": "runc", "versionInfo": "1.0", "externalRefs": [ref]}
        doc = {"packages": [{"SPDXID": "root"}, deb_entry],
               "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                                  "relatedSpdxElement": "root"}]}
        SBOM.attribute_host_packages(doc, archive, [record], "ubuntu-24.04-amd64")
        self.assertEqual(ref["referenceLocator"], "pkg:deb/ubuntu/runc@1.0?arch=amd64&distro=ubuntu-24.04&upstream=runc-app")
        self.assertEqual(deb_entry["checksums"][0]["checksumValue"], TOOLS.sha256(deb))
        with self.assertRaisesRegex(ValueError, "source package differs"):
            SBOM.attribute_host_packages(doc, archive, [dict(record, source="runc")], "ubuntu-24.04-amd64")
        with self.assertRaisesRegex(ValueError, "digest differs"):
            SBOM.attribute_host_packages(doc, archive, [dict(record, sha256="0" * 64)], "ubuntu-24.04-amd64")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            SBOM.attribute_host_packages(doc, archive, [record, dict(record, file="extra.deb", package="extra")],
                                         "ubuntu-24.04-amd64")

    def test_the_guest_archive_unpacks_byte_for_byte(self):
        entries = {"init": (0o500, b"init-binary"), "sbin/cryptsetup": (0o500, b"\x7fELF..."),
                   "etc/capsule/runtime.json": (0o400, b"{}\n")}
        files = SBOM.unpack_cpio(bytes(GUEST.archive(entries)), self.dir)
        self.assertEqual(files, {name: hashlib.sha256(data).hexdigest() for name, (_, data) in entries.items()})
        self.assertEqual((self.dir / "sbin/cryptsetup").read_bytes(), b"\x7fELF...")
        self.assertFalse((self.dir / "dev/console").exists())

    def test_an_entry_outside_the_root_is_refused(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            SBOM.unpack_cpio(bytes(GUEST.archive({"../escape": (0o400, b"x")})), self.dir / "root")

    def elf(self, interpreter):
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[32:40] = (64).to_bytes(8, "little")
        header[54:56] = (56).to_bytes(2, "little")
        header[56:58] = (2).to_bytes(2, "little")
        table = bytearray(112)
        table[0:4] = (1).to_bytes(4, "little")
        table[56:60] = (3 if interpreter else 1).to_bytes(4, "little")
        path = self.dir / ("dynamic" if interpreter else "static")
        path.write_bytes(bytes(header + table))
        return path

    def test_a_static_executable_has_no_interpreter(self):
        self.assertTrue(SBOM.elf_is_static(self.elf(False)))
        self.assertFalse(SBOM.elf_is_static(self.elf(True)))

    def test_a_native_file_that_differs_from_its_build_record_is_unresolved(self):
        natives = {"sbin/cryptsetup": {"source": str(self.dir / "cryptsetup"), "sha256": "1" * 64}}
        packages, unresolved = SBOM.attribute_native(natives, {"sbin/cryptsetup": "2" * 64}, {})
        self.assertEqual(packages, [])
        self.assertIn("differs from the build record", unresolved[0]["reason"])

    def test_reused_guest_packages_are_bound_to_the_signed_image_and_each_new_file(self):
        guest = {"sha256": "1" * 64, "native_files": {"sbin/cryptsetup": {"source": "/usr/sbin/cryptsetup",
                                                                           "sha256": "2" * 64}}}
        original = {"version": "v0.1.5", "guest": guest}
        record = {"native_base_sha256": guest["sha256"], "native_files": guest["native_files"]}
        root = {"name": "product.initrd", "versionInfo": "v0.1.5", "SPDXID": "root",
                "checksums": [{"algorithm": "SHA256", "checksumValue": guest["sha256"]}]}
        package = SBOM.spdx_package("pkg", "cryptsetup-bin", "2.7",
                                    "pkg:deb/ubuntu/cryptsetup-bin@2.7?upstream=cryptsetup",
                                    comment="Files in the guest image: sbin/cryptsetup")
        sbom = {"packages": [root, package], "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "root"}]}
        files = {"sbin/cryptsetup": "2" * 64}
        packages, native = SBOM.base_native_packages(record, files, original, sbom)
        self.assertEqual(packages, [package])
        self.assertEqual(native[0]["source"], "cryptsetup")
        with self.assertRaisesRegex(ValueError, "guest file differs"):
            SBOM.base_native_packages(record, {"sbin/cryptsetup": "3" * 64}, original, sbom)
        with self.assertRaisesRegex(ValueError, "signed base"):
            SBOM.base_native_packages(dict(record, native_base_sha256="4" * 64), files, original, sbom)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            SBOM.base_native_packages(record, files, original, dict(sbom, packages=[root]))

    def test_a_native_file_is_attributed_to_the_deb_that_holds_it(self):
        source = str((self.dir / "usr/sbin/cryptsetup").resolve())
        entry = {"name": "cryptsetup-bin", "version": "2:2.8.4-1", "arch": "amd64", "source": "cryptsetup",
                 "deb": "cryptsetup-bin.deb", "deb_sha256": "0" * 64}
        natives = {"sbin/cryptsetup": {"source": source, "sha256": "3" * 64}}
        packages, unresolved = SBOM.attribute_native(natives, {"sbin/cryptsetup": "3" * 64}, {source: (entry, "3" * 64)})
        self.assertEqual(unresolved, [])
        self.assertEqual((packages[0]["name"], packages[0]["files"]), ("cryptsetup-bin", ["sbin/cryptsetup"]))
        _, unresolved = SBOM.attribute_native(natives, {"sbin/cryptsetup": "3" * 64}, {source: (entry, "4" * 64)})
        self.assertIn("differs from cryptsetup-bin.deb", unresolved[0]["reason"])

    def test_debian_purls_encode_the_version_and_name_the_release(self):
        purl = SBOM.deb_purl({"name": "libc6", "version": "2:2.39+x", "arch": "amd64", "source": "glibc"},
                             {"id": "ubuntu", "version_id": "24.04"})
        self.assertEqual(purl, "pkg:deb/ubuntu/libc6@2%3A2.39%2Bx?arch=amd64&upstream=glibc&distro=ubuntu-24.04")


class SpdxTest(unittest.TestCase):
    def document(self):
        return {"spdxVersion": "SPDX-2.3", "documentNamespace": "https://example/random-uuid",
                "creationInfo": {"created": "2026-11-16T10:00:00Z", "creators": ["Tool: syft"]},
                "packages": [
                    {"SPDXID": "SPDXRef-root", "name": "x", "versionInfo": ""},
                    {"SPDXID": "SPDXRef-deb-openssl", "name": "openssl", "versionInfo": "3.5.5-1",
                     "externalRefs": [{"referenceType": "purl",
                                       "referenceLocator": "pkg:deb/ubuntu/openssl@3.5.5-1?distro=ubuntu"}]}],
                "relationships": [
                    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                     "relatedSpdxElement": "SPDXRef-root"},
                    {"spdxElementId": "SPDXRef-root", "relationshipType": "CONTAINS",
                     "relatedSpdxElement": "SPDXRef-deb-openssl"}]}

    def test_finalize_is_deterministic_and_binds_the_digest(self):
        first = SBOM.finalize(self.document(), "x", "v1.0.0", "ab" * 32, 0)
        second = SBOM.finalize(self.document(), "x", "v1.0.0", "ab" * 32, 0)
        self.assertEqual(first, second)
        self.assertEqual(first["creationInfo"]["created"], "1970-01-01T00:00:00Z")
        self.assertTrue(first["documentNamespace"].endswith("x-v1.0.0-" + "ab" * 32))
        root = next(p for p in first["packages"] if p["SPDXID"] == "SPDXRef-root")
        self.assertEqual(root["checksums"], [{"algorithm": "SHA256", "checksumValue": "ab" * 32}])
        self.assertEqual(root["versionInfo"], "v1.0.0")

    def test_an_unversioned_deb_from_an_elf_note_gives_way_to_dpkg(self):
        document = self.document()
        natives = [{"name": "libssl3t64", "source": "openssl", "version": "3.5.5-1"}]
        self.assertEqual(SBOM.drop_unversioned_debs(document, natives), 1)
        self.assertEqual([p["name"] for p in document["packages"]], ["x"])
        self.assertEqual(len(document["relationships"]), 1)

    def test_an_elf_note_package_of_another_version_is_kept(self):
        document = self.document()
        self.assertEqual(SBOM.drop_unversioned_debs(document, [{"name": "openssl", "source": "openssl",
                                                                  "version": "3.0.0"}]), 0)


class GovulncheckTest(unittest.TestCase):
    STREAM = "\n".join(json.dumps(m, indent=1) for m in [
        {"config": {"scanner_version": "v1.9.0"}},
        {"osv": {"id": "GO-1", "aliases": ["CVE-1"], "summary": "called"}},
        {"osv": {"id": "GO-2", "aliases": [], "summary": "imported"}},
        {"finding": {"osv": "GO-1", "fixed_version": "v1.27.4",
                     "trace": [{"module": "stdlib", "version": "v1.27.3", "package": "net/http"}]}},
        {"finding": {"osv": "GO-1", "fixed_version": "v1.27.4",
                     "trace": [{"module": "stdlib", "version": "v1.27.3", "package": "net/http",
                                "function": "Read", "receiver": "*maxBytesReader"},
                               {"module": "example.com/m", "package": "example.com/m/server", "function": "Serve",
                                "position": {"filename": "/src/server.go", "line": 12}}]}},
        {"finding": {"osv": "GO-2", "trace": [{"module": "golang.org/x/net", "version": "v0.60.0",
                                               "package": "golang.org/x/net/html"}]}},
    ])

    def test_findings_keep_their_deepest_level(self):
        found = AUDIT.govulncheck_findings(self.STREAM, ".")
        self.assertEqual([(f["id"], f["reachable"]) for f in found], [("GO-1", "symbol"), ("GO-2", "package")])
        self.assertEqual(found[0]["aliases"], ["CVE-1"])
        self.assertEqual(found[0]["fixed_in"], ["v1.27.4"])
        self.assertEqual(found[0]["example_call"], "example.com/m/server.Serve (server.go:12)")

    def test_only_a_called_vulnerability_blocks(self):
        found = AUDIT.govulncheck_findings(self.STREAM, ".")
        blocked, _, other = AUDIT.vulnerability_gate(found, [], True, False)
        self.assertEqual([f["id"] for f in blocked], ["GO-1"])
        self.assertEqual([f["id"] for f in other], ["GO-2"])
        self.assertEqual(AUDIT.vulnerability_gate(found, [], False, False)[0], [])

    def test_a_release_waits_for_the_fix_of_an_allowlisted_called_vulnerability(self):
        entry = {"ids": ["CVE-1"], "package": "stdlib", "targets": ["*"], "reason": "r", "expires": "2026-12-01"}
        found = AUDIT.govulncheck_findings(self.STREAM, ".")
        blocked, allowed, _ = AUDIT.vulnerability_gate(found, [dict(entry)], True, False)
        self.assertEqual(([f["id"] for f in blocked], [f["id"] for f in allowed]), ([], ["GO-1"]))
        blocked, allowed, _ = AUDIT.vulnerability_gate(found, [dict(entry)], True, True)
        self.assertEqual(([f["id"] for f in blocked], allowed), (["GO-1"], []))


class LicensePolicyTest(unittest.TestCase):
    POLICY = {"allowed": ["MIT", "Apache-2.0", "BSD-3-Clause"],
              "declared": [{"package": "example.com/bare", "license": "Apache-2.0", "evidence": "https://example/L"}],
              "accepted": [{"package": "example.com/docs", "license": "CC-BY-SA-4.0", "reason": "documentation only"}]}

    def decide(self, name, values):
        return AUDIT.license_decision(name, values, self.POLICY)

    def test_allowed_licenses_and_choices(self):
        self.assertEqual(self.decide("a", ["MIT"])[0], "allowed")
        self.assertEqual(self.decide("a", ["GPL-2.0-only OR MIT"])[0], "allowed")
        self.assertEqual(self.decide("a", ["(MIT AND BSD-3-Clause)"])[0], "allowed")

    def test_a_copyleft_license_is_refused(self):
        self.assertEqual(self.decide("a", ["GPL-3.0-only"])[0], "refused")
        self.assertEqual(self.decide("a", ["MIT AND LGPL-2.1-or-later"])[0], "refused")
        self.assertEqual(self.decide("a", ["MIT", "AGPL-3.0-only"])[0], "refused")

    def test_a_module_without_license_needs_a_declaration(self):
        self.assertEqual(self.decide("example.com/none", [])[0], "unknown")
        self.assertEqual(self.decide("example.com/none", ["sha256:" + "0" * 64])[0], "unknown")
        status, licenses, note = self.decide("example.com/bare", [])
        self.assertEqual((status, licenses), ("allowed", ["Apache-2.0"]))
        self.assertIn("https://example/L", note)

    def test_an_accepted_license_applies_to_its_package_only(self):
        self.assertEqual(self.decide("example.com/docs", ["Apache-2.0", "CC-BY-SA-4.0"])[0], "allowed")
        self.assertEqual(self.decide("example.com/other", ["Apache-2.0", "CC-BY-SA-4.0"])[0], "refused")

    def test_the_repository_policy_allows_no_copyleft_beyond_mpl(self):
        policy = json.loads(AUDIT.POLICY.read_text())
        for refused in ("GPL-2.0-only", "GPL-3.0-or-later", "LGPL-2.1-or-later", "AGPL-3.0-only", "SSPL-1.0"):
            self.assertNotIn(refused, policy["allowed"])
        for entry in policy["declared"]:
            self.assertTrue(entry["evidence"].startswith("https://"))


if __name__ == "__main__":
    unittest.main()
