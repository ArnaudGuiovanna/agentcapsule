"""The cache must authenticate the previous release before reusing any asset."""
import hashlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("fetch-release-base.py")
spec = importlib.util.spec_from_file_location("fetch_release_base", SCRIPT)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
from scripts.test_host_release_trust import bundle


class FetchReleaseBaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.cache = root / "cache"
        self.requests = []
        self.ranges = []
        self.assets = {name: name.encode() for name in base.ASSETS}
        self.hashes = {n: hashlib.sha256(v).hexdigest() for n, v in self.assets.items()}
        sums = "".join(f"{v}  {n}\n" for n, v in self.hashes.items()).encode()
        self.assets[base.INDEX] = sums
        self.assets[base.SIGNATURE] = bundle(root, "release")
        self.wrong_environment = bundle(root, "test")
        verifier = root / "cosign"
        verifier.write_text("#!/bin/sh\nexit 0\n")
        verifier.chmod(0o755)
        self.verifier = verifier
        for p in (patch.object(base, "SOURCE_SIZE", len(self.assets[base.SOURCE_ARCHIVE])),
                  patch.object(base, "RANGE_SIZE", 8),
                  patch.object(base, "INDEX_SHA256", hashlib.sha256(sums).hexdigest()),
                  patch.object(base.release_tools, "tool", return_value=verifier),
                  patch.object(base.host.urllib.request, "urlopen", side_effect=self.response)):
            p.start()
            self.addCleanup(p.stop)

    def response(self, req, **kwargs):
        url = req if isinstance(req, str) else req.full_url
        self.assertTrue(url.startswith(base.URL))
        name = url.removeprefix(base.URL).split("?")[0]
        self.requests.append(name)
        data = self.assets[name]
        if not isinstance(req, str):
            start, end = map(int, req.get_header("Range").removeprefix("bytes=").split("-"))
            self.ranges.append((start, end))
            reply = io.BytesIO(data[start:end + 1])
            reply.status = 206
            reply.headers = {"Content-Range": f"bytes {start}-{end}/{base.SOURCE_SIZE}"}
        else:
            reply = io.BytesIO(data)
        reply.geturl = lambda: url
        return reply

    def test_rechecks_signature_and_each_cached_asset_before_reuse(self):
        base.fetch_base(self.cache)
        self.assertEqual(set(self.requests), set(self.assets))
        self.requests.clear()
        self.assertEqual(base.verify_cache(self.cache), self.hashes)
        base.fetch_base(self.cache)
        self.assertEqual(self.requests, [])
        asset = "agentcapsule-sources-01.tar"
        (self.cache / asset).write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, asset):
            base.verify_cache(self.cache)
        base.fetch_base(self.cache)
        self.assertEqual(set(self.requests), {asset})
        self.assertEqual((self.cache / asset).read_bytes(), self.assets[asset])
        self.verifier.write_text("#!/bin/sh\nexit 1\n")
        with self.assertRaises(subprocess.CalledProcessError):
            base.verify_cache(self.cache)

    def test_wrong_environment_and_wrong_index_cannot_fetch_archives(self):
        self.assets[base.SIGNATURE] = self.wrong_environment
        with self.assertRaisesRegex(ValueError, "protected release environment"):
            base.fetch_base(self.cache)
        self.assertEqual(self.requests, [base.INDEX, base.SIGNATURE])
        self.assertFalse((self.cache / base.SIGNATURE).exists())
        (self.cache / base.INDEX).unlink()
        self.assets[base.INDEX] += b" "
        self.requests.clear()
        with self.assertRaisesRegex(ValueError, "digest"):
            base.fetch_base(self.cache)
        self.assertEqual(self.requests, [base.INDEX])

    def test_downloaded_archive_with_wrong_digest_is_never_published(self):
        asset = "agentcapsule-sources-01.tar"
        self.assets[asset] = b"X" * len(self.assets[asset])
        with self.assertRaisesRegex(ValueError, "digest"):
            base.fetch_base(self.cache)
        self.assertFalse((self.cache / asset).exists())

    def test_interrupted_source_download_only_requests_the_missing_bytes(self):
        self.cache.mkdir()
        name = base.SOURCE_ARCHIVE
        partial = self.cache / (name + ".partial")
        partial.write_bytes(self.assets[name][:5])
        base.fetch_base(self.cache)
        self.assertEqual(self.ranges[0][0], 5)
        self.assertEqual(self.ranges[-1][1], len(self.assets[name]) - 1)
        self.assertEqual((self.cache / name).read_bytes(), self.assets[name])
        self.assertFalse(partial.exists())
