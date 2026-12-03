"""The optional host profile preserves existing policy and applies config atomically."""
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class PiHostTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]/"internal/hostops"
        env = {"__name__":"pi_host_tests"}
        for name in ("setup.py", "pi.py", "host.py"):
            exec(compile((root/name).read_bytes(), name, "exec"), env)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name)
        env.update(STATE=path/"state", ACTIVE=path/"active", ETC=path/"etc")
        for directory in (env["STATE"], env["ACTIVE"]/"config", env["ETC"]):
            directory.mkdir(parents=True)
        self.calls = []
        # systemd and the journal: the worker restarted reports its start,
        # unless it exits during its start, after looking active (Type=exec).
        self.exits, self.shown = False, 0
        def run(*args):
            self.calls.append(tuple(args))
            if args[:2] == ("systemctl", "restart"):
                self.shown = 0
        def output(*argv, **_):
            if argv[:2] == ("systemctl", "show"):
                self.shown += 1
                return "ActiveState=" + ("activating" if self.exits and self.shown > 1 else "active") + "\nInvocationID=" + "a"*32
            return "" if self.exits else '{"time":"2026-12-02T10:00:00Z","event":"maintenance_started"}'
        env.update(run=run, output=output)
        self.env = env
        self.catalog = {"schema":"agentcapsule.pi/v1","release":"v0.1.6",
                        "publisher_key":"-----BEGIN PUBLIC KEY-----\n"+base64.b64encode(b"test").decode()+"\n-----END PUBLIC KEY-----\n",
                        "packages":{n:env["PI_REPOSITORY"]+"@sha256:"+h*64 for n,h in zip(env["PI_PACKAGES"],"ab")}}
        self.file = env["ACTIVE"]/"config/pi-catalog.json"
        self.file.write_text(json.dumps(self.catalog))
        self.manifest = env["ACTIVE"]/"bundle.json"
        # The release's guest: the kernel the installation began with, a new initrd.
        self.guest = {"vmlinux":"e"*64, "product.initrd":"1"*64, "firecracker":"2"*64, "jailer":"3"*64}
        self.manifest.write_text(json.dumps({"version":"v0.1.6","sha256":{"config/pi-catalog.json":env["sha"](self.file), **self.guest}}))
        self.config = env["ETC"]/"worker.json"
        self.settings = {"registry":{"rules":[{"host":"ghcr.io","repositories":["acme/"],"allow_unsigned":True}],"max_harness_mib":512},
                         "kernel":{"sha256":"e"*64}, "initrd":{"sha256":"f"*64},"worker":{"another":"value"}}
        self.config.write_text(json.dumps(self.settings))
        self.config.chmod(0o640)

    def test_enable_scopes_trust_and_preserves_other_sources_and_builder(self):
        self.settings["corpus"] = {"builder":{"harness":{"name":"custom","version":"5"}},"sources":{"rules":[
            {"kind":"github","host":"github.com","repositories":["training/old"]}]}}
        self.config.write_text(json.dumps(self.settings))
        result = self.env["enable_pi"]("training/French", "v0.1.6")
        cfg = json.loads(self.config.read_bytes())
        self.assertEqual(cfg["registry"]["rules"], self.settings["registry"]["rules"])
        self.assertEqual(cfg["registry"]["max_harness_mib"], 512)
        self.assertEqual(set(cfg["registry"]["release_packages"]),set(self.catalog["packages"].values()))
        self.assertEqual(cfg["corpus"]["builder"], self.settings["corpus"]["builder"])
        self.assertEqual(cfg["corpus"]["sources"]["rules"][0]["repositories"],["training/old","training/French"])
        self.assertEqual(result["signer"],"sha256:"+hashlib.sha256(b"test").hexdigest())
        self.assertEqual(result["system_image"]["features"],["corpus.mount"])
        self.assertEqual(result["system_image"]["kernel_digest"],"sha256:"+"e"*64)
        # pi-linux@<release> names the release's guest, which the worker offers
        # beside the pair its agents were created with; the VMM stays.
        self.assertEqual(result["system_image"]["initrd_digest"],"sha256:"+"1"*64)
        active = self.env["ACTIVE"].resolve()
        self.assertEqual(cfg["system_images"],[{"kernel":{"path":str(active/"vmlinux"),"sha256":"e"*64},
                                                "initrd":{"path":str(active/"product.initrd"),"sha256":"1"*64}}])
        self.assertEqual((cfg["kernel"],cfg["initrd"]),(self.settings["kernel"],self.settings["initrd"]))
        self.assertNotIn("firecracker",cfg)
        self.assertEqual(self.config.stat().st_mode&0o777,0o640)
        self.calls.clear()
        self.env["enable_pi"]("Training/french", "v0.1.6")
        self.assertFalse(any("restart" in c for c in self.calls))

    def test_a_release_with_the_installed_guest_adds_no_pair(self):
        self.guest["product.initrd"] = "f"*64
        manifest = json.loads(self.manifest.read_text())
        manifest["sha256"].update(self.guest)
        self.manifest.write_text(json.dumps(manifest))
        result = self.env["enable_pi"]("acme/course", "v0.1.6")
        cfg = json.loads(self.config.read_bytes())
        self.assertEqual(result["system_image"]["initrd_digest"],"sha256:"+"f"*64)
        self.assertNotIn("system_images",cfg)
        self.assertEqual(cfg["initrd"],{"path":str(self.env["ACTIVE"].resolve()/"product.initrd"),"sha256":"f"*64})

    def test_rejects_modified_catalog_bad_repo_and_rolls_back_failed_restart(self):
        original = self.config.read_bytes()
        for repo in ("a/", "a/b.git", "a/../b", "https://github.com/a/b"):
            with self.assertRaisesRegex(ValueError,"OWNER/REPOSITORY"):
                self.env["enable_pi"](repo, "v0.1.6")
        def fail_once(*args):
            if not self.calls:
                self.calls.append(args)
                raise RuntimeError("service did not start")
        with patch.dict(self.env,run=fail_once):
            with self.assertRaisesRegex(RuntimeError,"did not start"):
                self.env["enable_pi"]("acme/course", "v0.1.6")
        self.assertEqual(self.config.read_bytes(), original)
        self.assertFalse((self.env["STATE"]/"pi-worker-settings.json").exists())
        self.env["enable_pi"]("acme/course", "v0.1.6")
        self.assertEqual(json.loads(self.config.read_bytes())["corpus"]["builder"]["harness"]["version"],"0.1.6")
        self.file.write_text("{}")
        with self.assertRaisesRegex(ValueError,"signed Pi catalog"):
            self.env["enable_pi"]("acme/other", "v0.1.6")

    def test_a_worker_that_exits_during_its_start_gets_its_settings_back(self):
        original = self.config.read_bytes()
        self.exits = True
        with self.assertRaisesRegex(ValueError,"stopped during its start"):
            self.env["enable_pi"]("acme/course", "v0.1.6")
        self.assertEqual(self.config.read_bytes(), original)
        self.assertFalse((self.env["STATE"]/"pi-worker-settings.json").exists())
        self.assertEqual(self.calls.count(("systemctl","restart","agentcapsule-worker.service")), 2)
        self.exits = False
        self.env["enable_pi"]("acme/course", "v0.1.6")
        self.assertTrue((self.env["STATE"]/"pi-worker-settings.json").exists())

    def test_only_the_cli_of_the_installed_release_enables_pi(self):
        # An older CLI's helper named the first installation's pair in
        # pi-linux@<release>, which pi import then approves for good.
        original = self.config.read_bytes()
        for cli in ("v0.1.5", "v0.1.7", "v0.1.6-rc.1"):
            with self.subTest(cli=cli), self.assertRaisesRegex(ValueError,
                    "this CLI is "+cli+" and the host runs v0.1.6: run agentcapsule self update --to v0.1.6"):
                self.env["enable_pi"]("acme/course", cli)
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual(self.calls, [])
        # The receipt names the release of the CLI that made it, for pi import.
        self.assertEqual(self.env["enable_pi"]("acme/course", "v0.1.6")["cli_release"], "v0.1.6")
        # A development build is not a release: it is the developer's choice.
        self.assertEqual(self.env["enable_pi"]("acme/course", "development")["cli_release"], "development")

    def test_the_helper_passes_its_cli_release(self):
        # The order of the helper the CLI sends (internal/hostops/hostops.go).
        root = Path(__file__).resolve().parents[1]/"internal/hostops"
        helper = {"__name__":"pi_host_main_tests"}
        for name in ("setup.py", "diagnose.py", "capabilities.py", "portable.py", "pi.py", "capacity.py", "oidcadmin.py", "host.py"):
            exec(compile((root/name).read_bytes(), name, "exec"), helper)
        seen = []
        helper.update(preflight=lambda: None, enable_pi=lambda *args: seen.append(args))
        helper["main"](["host","pi","enable","--corpus-repo","acme/course"], "v0.1.6")
        self.assertEqual(seen, [("acme/course", "v0.1.6")])
