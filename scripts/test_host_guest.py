"""An update or a rollback gives the worker the active release's guest (ADR 025)."""
import hashlib
import json
import runpy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "internal/hostops"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class GuestPhaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.api = {"__name__": "host_guest_test"}
        # The order of the helper the CLI sends (internal/hostops/hostops.go).
        for file in ("setup.py", "diagnose.py", "capabilities.py", "portable.py", "pi.py", "capacity.py", "oidcadmin.py", "host.py"):
            exec(compile((HELPERS / file).read_bytes(), file, "exec"), self.api)
        self.etc = self.root / "etc"
        self.etc.mkdir()
        self.state = self.root / "state"
        self.releases = self.root / "releases"
        self.helper_bin = self.root / "vmm" / "bin"
        self.helper_bin.mkdir(parents=True)
        self.runtime = self.root / "host"
        (self.runtime / "bin").mkdir(parents=True)
        self.api.update(ETC=self.etc, STATE=self.state, RELEASES=self.releases, OPERATIONS=self.state / "operations",
                        ACTIVE=self.root / "active", HELPER_BIN=self.helper_bin)
        # The first install's guest, then a release with a new initrd and VMM,
        # and one with the first guest again.
        self.first = self.release("v0.1.18", initrd=b"guest one", vmm=b"one")
        self.same = self.release("v0.1.21", initrd=b"guest one", vmm=b"one")
        self.new = self.release("v0.1.22", initrd=b"guest two", vmm=b"two")
        self.worker = self.etc / "worker.json"
        settings = {"root": str(self.runtime), "max_active": 2, "registry": {"rules": []}}
        for name, file in (("kernel", "vmlinux"), ("initrd", "product.initrd"), ("firecracker", "firecracker"), ("jailer", "jailer")):
            settings[name] = {"path": str(self.first / file), "sha256": digest((self.first / file).read_bytes())}
        self.worker.write_text(json.dumps(settings))
        self.worker.chmod(0o640)
        self.settings = settings
        # The copies the helper and a root worker pinned at their start.
        for directory in (self.helper_bin, self.runtime / "bin"):
            for name in ("firecracker", "jailer"):
                (directory / name).write_bytes((self.first / name).read_bytes())
        (self.runtime / "bin" / "kernel").write_bytes(b"kernel")
        (self.runtime / "bin" / "initrd").write_bytes(b"guest one")
        self.operation = self.state / "operations" / ("host_" + "a" * 32)
        self.operation.mkdir(parents=True)
        # The drain suspended the services before the phase.
        (self.state / "maintenance").write_text("services suspended\n")
        self.stopped = []
        self.api["suspend_services"] = lambda: self.stopped.append(True)

    def release(self, version, initrd, vmm):
        directory = self.releases / version
        directory.mkdir(parents=True)
        files = {"vmlinux": b"kernel", "product.initrd": initrd, "firecracker": b"firecracker " + vmm,
                 "jailer": b"jailer " + vmm, "agentcapsule-worker": version.encode()}
        for name, data in files.items():
            (directory / name).write_bytes(data)
        (directory / "bundle.json").write_text(json.dumps({"version": version, "sha256": {n: digest(d) for n, d in files.items()}}))
        return directory

    def image(self, release, name):
        file = {"kernel": "vmlinux", "initrd": "product.initrd", "firecracker": "firecracker", "jailer": "jailer"}[name]
        return {"path": str(release / file), "sha256": digest((release / file).read_bytes())}

    def follow(self, release, operation=None):
        return self.api["follow_release_guest"](operation or self.operation, release)

    def config(self):
        return json.loads(self.worker.read_text())

    def test_an_update_offers_the_new_guest_beside_the_pair_agents_are_bound_to(self):
        result = self.follow(self.new)
        cfg = self.config()
        # The default pair stays: agents without a system image, and the
        # built-in harness release, are bound to it.
        self.assertEqual((cfg["kernel"], cfg["initrd"]), (self.settings["kernel"], self.settings["initrd"]))
        self.assertEqual(cfg["system_images"], [{"kernel": self.image(self.new, "kernel"), "initrd": self.image(self.new, "initrd")}])
        # Firecracker and the jailer serve every VM: they are the release's.
        self.assertEqual((cfg["firecracker"], cfg["jailer"]), (self.image(self.new, "firecracker"), self.image(self.new, "jailer")))
        # Nothing else changes, and the file keeps its mode.
        self.assertEqual({k: v for k, v in cfg.items() if k not in ("system_images", "firecracker", "jailer")},
                         {k: v for k, v in self.settings.items() if k not in ("firecracker", "jailer")})
        self.assertEqual(self.worker.stat().st_mode & 0o777, 0o640)
        # The pinned copies of the old VMM go; the helper copies the new one at its start.
        for directory in (self.helper_bin, self.runtime / "bin"):
            for name in ("firecracker", "jailer"):
                self.assertFalse((directory / name).exists(), directory / name)
        self.assertTrue((self.runtime / "bin" / "initrd").exists())
        self.assertTrue((self.runtime / "bin" / "kernel").exists())
        # The operation records what the worker had and has now.
        guest = result["guest"]
        self.assertEqual(guest["before"]["firecracker"], self.settings["firecracker"])
        self.assertEqual(guest["before"]["system_images"], [])
        self.assertEqual(guest["after"]["system_images"], cfg["system_images"])
        self.assertEqual(guest["after"]["firecracker"], cfg["firecracker"])
        self.assertEqual(guest["after"]["initrd"], self.settings["initrd"])
        self.assertEqual(sorted(guest["repinned"]), sorted(str(d / n) for d in (self.helper_bin, self.runtime / "bin")
                                                             for n in ("firecracker", "jailer")))

    def test_the_phase_stops_services_a_resumed_operation_started(self):
        # A newer helper resumed an operation whose services phase failed
        # after it started the helper: its pinned VMM is not removed under it.
        (self.state / "maintenance").unlink()
        self.follow(self.new)
        self.assertEqual(self.stopped, [True])
        self.stopped.clear()
        (self.state / "maintenance").write_text("services suspended\n")
        self.follow(self.new)
        self.assertEqual(self.stopped, [])

    def test_a_resumed_phase_keeps_its_first_record_and_adds_no_pair_twice(self):
        first = self.follow(self.new)
        # The helper pinned the new VMM before the operation stopped.
        for name in ("firecracker", "jailer"):
            (self.helper_bin / name).write_bytes((self.new / name).read_bytes())
        again = self.follow(self.new)
        self.assertEqual(again["guest"]["before"], first["guest"]["before"])
        self.assertEqual(again["guest"]["after"], first["guest"]["after"])
        self.assertNotIn("repinned", again["guest"])
        self.assertEqual(len(self.config()["system_images"]), 1)
        self.assertTrue((self.helper_bin / "firecracker").exists())

    def test_a_release_with_the_same_guest_names_its_own_files(self):
        result = self.follow(self.same)
        cfg = self.config()
        for name in ("kernel", "initrd", "firecracker", "jailer"):
            self.assertEqual(cfg[name], self.image(self.same, name))
            self.assertEqual(cfg[name]["sha256"], self.settings[name]["sha256"])
        self.assertNotIn("system_images", cfg)
        # The same digests: the pinned copies stay.
        self.assertTrue((self.helper_bin / "firecracker").exists())
        self.assertNotIn("repinned", result["guest"])

    def test_pairs_offered_before_stay_offered(self):
        other = {"kernel": {"path": "/srv/guest/vmlinux", "sha256": "c" * 64}, "initrd": {"path": "/srv/guest/initrd", "sha256": "d" * 64}}
        moved = {"kernel": {"path": "/old/vmlinux", "sha256": digest(b"kernel")}, "initrd": {"path": "/old/initrd", "sha256": digest(b"guest two")}}
        cfg = self.config()
        cfg["system_images"] = [other, moved]
        self.worker.write_text(json.dumps(cfg))
        self.follow(self.new)
        images = self.config()["system_images"]
        # The release's pair takes its own files, in its place; no duplicate.
        self.assertEqual(images, [other, {"kernel": self.image(self.new, "kernel"), "initrd": self.image(self.new, "initrd")}])

    def test_a_rollback_takes_the_files_of_the_release_it_returns_to(self):
        self.follow(self.same)
        back = self.state / "operations" / ("host_" + "b" * 32)
        back.mkdir()
        result = self.follow(self.first, back)
        cfg = self.config()
        for name in ("kernel", "initrd", "firecracker", "jailer"):
            self.assertEqual(cfg[name], self.settings[name])
        self.assertEqual(result["guest"]["before"]["firecracker"], self.image(self.same, "firecracker"))
        self.assertEqual(result["guest"]["after"]["firecracker"], self.settings["firecracker"])

    def test_the_qualification_reads_the_record(self):
        # scripts/verify-cli-host.py checks an update's and a rollback's record.
        check = runpy.run_path(str(ROOT / "scripts/verify-cli-host.py"))["check_guest"]
        releases = str(self.releases)
        self.assertTrue(check(self.follow(self.new), "v0.1.22", releases))
        same = self.state / "operations" / ("host_" + "e" * 32)
        same.mkdir()
        self.assertFalse(check(self.follow(self.same, same), "v0.1.21", releases))
        back = self.state / "operations" / ("host_" + "f" * 32)
        back.mkdir()
        self.assertFalse(check(self.follow(self.first, back), "v0.1.18", releases))
        record = self.follow(self.first, back)
        with self.assertRaisesRegex(ValueError, "not the release's"):
            check(record, "v0.1.22", releases)
        changed = json.loads(json.dumps(record))
        changed["guest"]["after"]["initrd"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "default kernel and initrd changed"):
            check(changed, "v0.1.18", releases)
        lost = json.loads(json.dumps(record))
        lost["guest"]["before"]["system_images"] = [{"kernel": {"sha256": "1" * 64}, "initrd": {"sha256": "2" * 64}}]
        with self.assertRaisesRegex(ValueError, "offered before the operation are gone"):
            check(lost, "v0.1.18", releases)
        with self.assertRaisesRegex(ValueError, "did not record"):
            check({}, "v0.1.18", releases)

    def test_pi_takes_the_pair_the_update_offers(self):
        # host pi enable offers the release's pair too, without the VMM, for
        # an installation updated by an older helper.
        cfg = self.api["offer_release_guest"](self.config(), self.api["release_guest"](self.new), vmm=False)
        self.assertEqual(cfg["firecracker"], self.settings["firecracker"])
        self.assertEqual(cfg["system_images"][0]["initrd"], self.image(self.new, "initrd"))


class GuestPhaseOrderTests(unittest.TestCase):
    """The guest phase runs with the worker and its helper stopped, before the services start."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.api = {"__name__": "host_guest_order_test"}
        for file in ("setup.py", "diagnose.py", "capabilities.py", "portable.py", "pi.py", "capacity.py", "oidcadmin.py", "host.py"):
            exec(compile((HELPERS / file).read_bytes(), file, "exec"), self.api)
        self.state = self.root / "state"
        self.state.mkdir()
        self.api.update(STATE=self.state, OPERATIONS=self.state / "operations", RELEASES=self.root / "releases",
                        ACTIVE=self.root / "active")

    def run_operation(self, action, version, installed):
        op = self.state / "operations" / ("host_" + ("c" if action == "update" else "d") * 32)
        op.mkdir(parents=True)
        self.api["save"](op / "request.json", dict(action=action, profile={"database_url_file": None}, version=version,
                                                   **{"from": installed}))
        self.api["state"](op, state="queued")
        events = []

        def record(name, result=None):
            def call(*args, **kwargs):
                events.append(name)
                return result
            return call
        guest = {"guest": {"before": {"firecracker": {"path": "/a"}}, "after": {"firecracker": {"path": "/b"}}}}
        fixtures = dict(preflight=record("preflight"), current=lambda: installed, stage=record("verify"),
                        prepare_release=record("prepare"), backup=record("backup"), drain=record("drain"),
                        install_dependencies=record("dependencies"), activate_verified=record("activate"),
                        configure=record("configure"), start_services=record("services"), smoke=record("invocation"),
                        follow_release_guest=lambda directory, release: (events.append(("guest", directory.name, release.name)), guest)[1],
                        validate_release_floor=lambda request: None)
        with patch.dict(self.api, **fixtures):
            self.api["execute"](op)
        return op, events

    def test_an_update_follows_the_release_after_configure(self):
        op, events = self.run_operation("update", "v0.1.22", "v0.1.21")
        names = [e if isinstance(e, str) else e[0] for e in events]
        self.assertEqual(names[names.index("activate"):], ["activate", "configure", "guest", "services", "invocation"])
        self.assertIn(("guest", op.name, "v0.1.22"), events)
        status = self.api["read"](op / "status.json")
        self.assertEqual(status["completed"], self.api["phases"]("update"))
        self.assertIn("guest", self.api["phases"]("update"))
        # host operation show prints the record.
        shown = self.api["main"](["host", "operation", "show", op.name], "v0.1.22")
        self.assertEqual(shown["guest"]["after"]["firecracker"]["path"], "/b")

    def test_a_rollback_follows_the_release_it_returns_to(self):
        op, events = self.run_operation("rollback", "v0.1.21", "v0.1.22")
        names = [e if isinstance(e, str) else e[0] for e in events]
        self.assertEqual(names[names.index("activate"):], ["activate", "guest", "services", "invocation"])
        self.assertIn(("guest", op.name, "v0.1.21"), events)
        self.assertEqual(self.api["read"](op / "status.json")["completed"], self.api["phases"]("rollback"))

    def test_an_install_writes_the_release_guest_once(self):
        self.assertNotIn("guest", self.api["phases"]("install"))


def helper_api(name):
    api = {"__name__": name}
    for file in ("setup.py", "diagnose.py", "capabilities.py", "portable.py", "pi.py", "capacity.py", "oidcadmin.py", "host.py"):
        exec(compile((HELPERS / file).read_bytes(), file, "exec"), api)
    return api


class MixedHelperResumeTests(unittest.TestCase):
    """host operation resume --refresh-helper: a helper without the guest
    phase failed somewhere in an update or a rollback, and this helper, with
    the real guest phase, resumes it. Whichever phase had failed, the
    operation ends with the services running and the probe answered by them."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def resume(self, action, installed, version, failed):
        root = self.root / action / failed
        api = helper_api("host_mixed_resume_test")
        state, etc, runtime = root / "state", root / "etc", root / "host"
        for directory in (state, etc, runtime / "bin", root / "vmm"):
            directory.mkdir(parents=True)
        api.update(STATE=state, OPERATIONS=state / "operations", RELEASES=root / "releases", ACTIVE=root / "active",
                   ETC=etc, HELPER_BIN=root / "vmm")
        release = root / "releases" / version
        release.mkdir(parents=True)
        files = {"vmlinux": b"kernel", "product.initrd": b"guest " + version.encode(), "firecracker": b"firecracker",
                 "jailer": b"jailer"}
        for name, data in files.items():
            (release / name).write_bytes(data)
        (release / "bundle.json").write_text(json.dumps({"version": version, "sha256": {n: digest(d) for n, d in files.items()}}))
        first = {name: {"path": "/first/" + file, "sha256": digest(b"first " + file.encode())}
                 for name, file in (("kernel", "vmlinux"), ("initrd", "product.initrd"), ("firecracker", "firecracker"), ("jailer", "jailer"))}
        (etc / "worker.json").write_text(json.dumps({"root": str(runtime), **first}))
        op = state / "operations" / ("host_" + "e" * 32)
        op.mkdir(parents=True)
        api["save"](op / "request.json", dict(action=action, profile={"database_url_file": None}, version=version,
                                              **{"from": installed}))
        # The older helper's phases, without guest, completed up to the one that failed.
        older = [name for name in api["phases"](action) if name != "guest"]
        done = older[:older.index(failed)]
        api["state"](op, state="failed", phase=failed, completed=done)
        marker = state / "maintenance"
        # Where the older helper left the services: running before its drain
        # ended, suspended after; a failed services phase may have cleared
        # the marker and started some of them, a failed probe all of them.
        started = failed in ("services", "invocation")
        running = {"services": "drain" not in done or started}
        if "drain" in done and not started:
            marker.write_text("services suspended\n")
        activated = {"version": version if "activate" in done else installed}
        events = []

        def suspend():
            marker.write_text("services suspended\n")
            running["services"] = False
            events.append("suspend")

        def start(_profile):
            if marker.exists():
                marker.unlink()
            running["services"] = True
            events.append("services")

        def probe(_profile, _directory):
            events.append(("invocation", running["services"]))
            if not running["services"]:
                raise ValueError("probe invocation timed out")

        def activate(*_):
            activated["version"] = version

        def record(name):
            return lambda *_, **__: events.append(name)
        fixtures = dict(preflight=lambda: None, current=lambda: activated["version"], stage=record("verify"),
                        verify_release_files=lambda *_: None, prepare_release=record("prepare"), backup=record("backup"),
                        drain=lambda _profile: suspend(), install_dependencies=record("dependencies"),
                        activate_verified=activate, configure=record("configure"), install_maintenance_gates=lambda: None,
                        pause_admissions=lambda: None, suspend_services=suspend, start_services=start, smoke=probe,
                        validate_release_floor=lambda request: None)
        with patch.dict(api, **fixtures):
            try:
                api["execute"](op)
            except ValueError:
                pass
        return api["read"](op / "status.json"), events, marker, running

    def test_every_failed_phase_of_an_older_helper_resumes_to_running_services(self):
        phases = helper_api("host_phases")["phases"]
        for action, installed, version in (("update", "v0.1.21", "v0.1.22"), ("rollback", "v0.1.22", "v0.1.21")):
            for failed in [name for name in phases(action) if name != "guest"]:
                with self.subTest(action=action, failed=failed):
                    status, events, marker, running = self.resume(action, installed, version, failed)
                    self.assertEqual(status["state"], "succeeded", status.get("reason"))
                    self.assertEqual(status["completed"], phases(action))
                    self.assertIn("guest", status)
                    # The probe ran once, against running services.
                    self.assertEqual([e for e in events if isinstance(e, tuple)], [("invocation", True)])
                    self.assertTrue(running["services"])
                    self.assertFalse(marker.exists())

    def test_a_probe_failed_after_an_older_services_phase(self):
        # The review's case: the v0.1.21 helper started the services and its
        # probe timed out. The guest phase stops them; they start again.
        status, events, marker, running = self.resume("update", "v0.1.21", "v0.1.22", "invocation")
        self.assertEqual(events, ["suspend", "services", ("invocation", True)])
        self.assertEqual(status["state"], "succeeded")
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
