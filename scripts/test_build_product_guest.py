"""Release guest builds keep verified native files and rebuild the managed files."""

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from guest_cpio import entries


SPEC = importlib.util.spec_from_file_location("build_product_guest", Path(__file__).with_name("build-product-guest.py"))
GUEST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GUEST)


def digest(content):
    return hashlib.sha256(content).hexdigest()


class NativeInputTest(unittest.TestCase):
    def setUp(self):
        self.managed = {"init", "harness/capsule-echo", "etc/capsule/runtime.json"}
        self.natives = {name: (0o500, name.encode()) for name in GUEST.NATIVE_TOOLS}
        self.natives["etc/mke2fs.conf"] = (0o444, b"config")
        self.natives["lib64/ld-linux-x86-64.so.2"] = (0o555, b"loader")
        self.files = self.natives | {name: (0o500, b"prior release") for name in self.managed}
        self.image = GUEST.archive(self.files)
        self.manifest = {
            "sha256": digest(self.image),
            "native_files": {name: {"source": "/" + name, "sha256": digest(content)}
                             for name, (_, content) in self.natives.items()},
        }

    def test_only_the_verified_native_closure_and_its_modes_are_reused(self):
        found = GUEST.recorded_natives(self.image, self.manifest, self.managed)
        self.assertEqual(found, self.natives)
        self.assertTrue(found.keys().isdisjoint(self.managed))

    def test_builder_places_new_go_outputs_in_the_final_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = root / "base.initrd"
            base.write_bytes(self.image)
            record = root / "build.json"
            record.write_text(json.dumps({"guest": self.manifest}))
            go = root / "go"
            go.write_text("#!/usr/bin/env python3\n"
                          "import pathlib, sys\n"
                          "if sys.argv[1] == 'version':\n"
                          "    print('go test fixture')\n"
                          "else:\n"
                          "    target = pathlib.Path(sys.argv[sys.argv.index('-o') + 1])\n"
                          "    target.write_bytes(target.name.encode())\n")
            go.chmod(0o700)
            out = root / "out"
            subprocess.run([sys.executable, GUEST.__file__, "--go", go, "--native-initrd", base,
                            "--native-record", record, "--output", out], check=True, capture_output=True)
            payloads = {name: data for name, _, data in entries((out / "product.initrd").read_bytes())}
            self.assertEqual(payloads["init"], b"capsule-init")
            self.assertEqual(payloads["harness/capsule-echo"], b"capsule-echo")
            self.assertEqual(json.loads(payloads["etc/capsule/runtime.json"]), {"entrypoint": ["/harness/capsule-echo"]})
            built = json.loads((out / "artifacts.json").read_bytes())
            self.assertEqual(built["native_files"], self.manifest["native_files"])
            self.assertEqual(built["native_base_sha256"], self.manifest["sha256"])

    def test_native_content_and_archive_must_match_the_record(self):
        self.manifest["native_files"]["sbin/cryptsetup"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "checksum mismatch: sbin/cryptsetup"):
            GUEST.recorded_natives(self.image, self.manifest, self.managed)
        self.manifest["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "base initrd checksum mismatch"):
            GUEST.recorded_natives(self.image, self.manifest, self.managed)

    def test_missing_extra_and_managed_files_are_refused(self):
        natives = self.manifest["native_files"]
        natives["init"] = {"sha256": digest(b"prior release")}
        with self.assertRaisesRegex(ValueError, "invalid native inventory"):
            GUEST.recorded_natives(self.image, self.manifest, self.managed)
        del natives["init"]
        natives["etc/absent"] = {"sha256": digest(b"absent")}
        with self.assertRaisesRegex(ValueError, "missing from base initrd"):
            GUEST.recorded_natives(self.image, self.manifest, self.managed)
        del natives["etc/mke2fs.conf"]
        with self.assertRaisesRegex(ValueError, "unexpected native file"):
            GUEST.recorded_natives(self.image, self.manifest, self.managed)
        del natives["sbin/mkfs.ext4"]
        with self.assertRaisesRegex(ValueError, "invalid native inventory"):
            GUEST.recorded_natives(self.image, self.manifest, self.managed)

    def test_ambiguous_or_truncated_archives_are_rejected(self):
        repeated = GUEST.archive({"abc": (0o500, b"one"), "def": (0o500, b"two")}).replace(b"def\0", b"abc\0")
        for archive, message in [
            (self.image[:-12], "truncated"),
            (self.image + b"extra", "unexpected data"),
            (repeated, "duplicate"),
            (GUEST.archive({"../escape": (0o500, b"outside")}), "outside"),
        ]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(entries(archive))


if __name__ == "__main__":
    unittest.main()
