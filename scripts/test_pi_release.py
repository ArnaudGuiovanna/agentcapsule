import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import pi_release


class PiDistributionTests(unittest.TestCase):
    def test_only_the_qualified_source_or_the_tested_host_change_passes(self):
        data = b"qualified helper"
        tested = b"tested host change"
        name = "internal/sandbox/helper_linux.go"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "--quiet", root], check=True)
            source = root/name
            source.parent.mkdir(parents=True)
            source.write_bytes(data)
            archive = root/"inputs.tar"
            with tarfile.open(archive, "w") as tar:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
            lock = pi_release.qualified_source_archive(archive)
            lock["host_compatibility"] = {"path": name, "qualified_sha256": hashlib.sha256(data).hexdigest(),
                                          "tested_sha256": hashlib.sha256(tested).hexdigest()}
            pi_release.check_qualified_sources(lock, root)
            source.write_bytes(tested)
            pi_release.check_qualified_sources(lock, root)
            source.write_bytes(b"another change")
            with self.assertRaisesRegex(ValueError, "differ from the qualified disks"):
                pi_release.check_qualified_sources(lock, root)
            source.write_bytes(tested)
            source.with_name("new.go").write_bytes(b"unqualified")
            with self.assertRaisesRegex(ValueError, "differ from the qualified disks"):
                pi_release.check_qualified_sources(lock, root)

    def test_pi_instructions_are_a_qualified_source_and_its_readme_is_not(self):
        # instructions.md is copied into the Pi disk; other Markdown files are documentation.
        files = {"examples/pi-agent/instructions.md": b"tools", "examples/pi-agent/README.md": b"guide"}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "--quiet", root], check=True)
            archive = root/"inputs.tar"
            with tarfile.open(archive, "w") as tar:
                for name, data in files.items():
                    (root/name).parent.mkdir(parents=True, exist_ok=True)
                    (root/name).write_bytes(data)
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))
            lock = pi_release.qualified_source_archive(archive)
            pi_release.check_qualified_sources(lock, root)
            (root/"examples/pi-agent/README.md").write_bytes(b"edited guide")
            pi_release.check_qualified_sources(lock, root)
            (root/"examples/pi-agent/instructions.md").write_bytes(b"other tools")
            with self.assertRaisesRegex(ValueError, "differ from the qualified disks"):
                pi_release.check_qualified_sources(lock, root)

    def test_promote_keeps_verified_disk_and_changes_only_version_and_checksum(self):
        name = "pi-agent"
        reference = f"{pi_release.REGISTRY}/{pi_release.REPOSITORY}@sha256:" + "a" * 64
        data = b"verified disk"
        disk = "sha256:" + hashlib.sha256(data).hexdigest()
        lock = {"release": "v1.0.0", "packages": {name: {"reference": reference, "rootfs_digest": disk}}}
        original = b"schema: agentcapsule.harness/v1\nname: pi-agent\nversion: 1.0.0\nbase: agentcapsule-guest/2\n"
        with TemporaryDirectory() as tmp:
            package = Path(tmp)/name
            key = Path(tmp)/"trusted.pub"
            verified_disk = []

            def verify(command, *, env):
                self.assertEqual(command, ["harness", "verify", "--ref", reference, "--key", key, "--max-mib", "2048",
                                           "--blob-host", "pkg-containers.githubusercontent.com", "--unconfined",
                                           "--range-downloads", "--output", package])
                self.assertNotIn("AGENTCAPSULE_REGISTRY_PASSWORD", env)
                package.mkdir()
                image = package/"harness.ext4"
                image.write_bytes(data)
                manifest = package/"harness.yaml"
                manifest.write_bytes(original)
                checksums = package/"checksums.json"
                checksums.write_text(json.dumps({"files": {"harness.yaml": "sha256:" + hashlib.sha256(original).hexdigest(),
                                                           "harness.ext4": disk}}))
                for path in (image, manifest, checksums):
                    path.chmod(0o400)
                verified_disk.append(image.stat().st_ino)
                return json.dumps(dict(reference=reference, name=name, version="1.0.0", base="agentcapsule-guest/2",
                                       rootfs_digest=disk, signer="sha256:abc"))

            with patch.object(pi_release.subprocess, "check_output", side_effect=verify), \
                    patch.dict(os.environ, AGENTCAPSULE_REGISTRY_PASSWORD="test-credential"):
                pi_release.promote_package("harness", name, "v2.0.0", lock, key, package)
            changed = original.replace(b"version: 1.0.0", b"version: 2.0.0")
            self.assertEqual((package/"harness.yaml").read_bytes(), changed)
            self.assertEqual(json.loads((package/"checksums.json").read_bytes())["files"],
                             {"harness.ext4": disk, "harness.yaml": "sha256:" + hashlib.sha256(changed).hexdigest()})
            self.assertEqual((package/"harness.ext4").read_bytes(), data)
            self.assertEqual((package/"harness.ext4").stat().st_ino, verified_disk[0])

    def test_rejects_a_verified_disk_with_an_unexpected_hash(self):
        reference = f"{pi_release.REGISTRY}/{pi_release.REPOSITORY}@sha256:" + "a" * 64
        lock = {"release": "v1.0.0", "packages": {"pi-agent": {"reference": reference, "rootfs_digest": "sha256:"+"b"*64}}}
        report = dict(reference=reference, name="pi-agent", version="1.0.0", base="agentcapsule-guest/2",
                      rootfs_digest="sha256:"+"c"*64, signer="sha256:123")
        with patch.object(pi_release.subprocess, "check_output", return_value=json.dumps(report)):
            with self.assertRaisesRegex(ValueError, "differs from the qualified base"):
                pi_release.promote_package("harness", "pi-agent", "v2.0.0", lock, Path("pub"), Path("unused"))

    def test_rejects_wrong_converter_before_publishing_pi(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = SimpleNamespace(tag="v0.1.6", tool="harness", packages=root, catalog=root/"catalog.json")
            digests = {name: "sha256:" + str(i)*64 for i, name in enumerate(pi_release.NAMES, 1)}
            args.catalog.write_text(json.dumps({
                "schema": "agentcapsule.pi/v1", "release": args.tag, "publisher_key": "test",
                "packages": {n: f"{pi_release.REGISTRY}/{pi_release.REPOSITORY}@{d}" for n, d in digests.items()},
            }))
            for field, changed, error in [("name", "different", "expected"),
                                          ("base", "agentcapsule-guest/1", "expected"),
                                          ("version", "0.1.5", "expected"),
                                          ("digest", "sha256:"+"3"*64, "differs")]:
                def inspect(tool, command, *flags):
                    self.assertEqual(command, "digest", "release attempted a write before checking both packages")
                    name = flags[flags.index("--dir")+1].name
                    report = dict(name=name, version="0.1.6", base="agentcapsule-guest/2", digest=digests[name])
                    if name == pi_release.NAMES[1]:
                        report[field] = changed
                    return json.dumps(report)

                with self.subTest(field=field), patch.object(pi_release, "output", side_effect=inspect):
                    with self.assertRaisesRegex(ValueError, error):
                        pi_release.publish(args)


if __name__ == "__main__":
    unittest.main()
