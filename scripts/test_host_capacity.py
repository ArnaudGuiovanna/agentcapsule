"""host capacity show|set changes max_active and storage_mib on an installation."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "internal/hostops"


class Args:
    def __init__(self, sub="set", max_active=None, storage_mib=None, vm_vcpus=None, vm_memory_mib=None):
        self.sub, self.max_active, self.storage_mib = sub, max_active, storage_mib
        self.vm_vcpus, self.vm_memory_mib = vm_vcpus, vm_memory_mib


class Statvfs:
    def __init__(self, mib):
        self.f_blocks, self.f_frsize = mib, 1 << 20


class WorkerUnit:
    """systemd and its journal for agentcapsule-worker.service. Each start is
    a new invocation, active as soon as its binary runs (Type=exec). A worker
    that starts writes maintenance_started. One that exits during its start
    looks active right after the restart, then systemd restarts it."""

    def __init__(self):
        self.invocation, self.exits, self.reports, self.shown = 0, False, True, 0

    def restart(self):
        self.invocation += 1
        self.shown = 0

    def output(self, *argv, **_):
        argv = [str(a) for a in argv]
        ident = f"{self.invocation:032x}"
        if argv[:2] == ["systemctl", "show"]:
            self.shown += 1
            state = "activating" if self.exits and self.shown > 1 else "active"
            return f"ActiveState={state}\nInvocationID={ident}"
        if argv[0] == "journalctl" and "_SYSTEMD_INVOCATION_ID=" + ident in argv:
            lines = ['{"time":"2026-12-02T10:00:00Z","event":"authority_service_waiting"}', "not json"]
            if self.reports and not self.exits:
                lines.append('{"time":"2026-12-02T10:00:01Z","event":"maintenance_started"}')
            return "\n".join(lines)
        if argv[0] == "journalctl":
            return ""
        raise AssertionError(argv)


class HostCapacityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.api = {"__name__": "host_capacity_test"}
        # The order of the helper the CLI sends (internal/hostops/hostops.go).
        for file in ("setup.py", "diagnose.py", "capabilities.py", "portable.py", "pi.py", "capacity.py", "oidcadmin.py", "host.py"):
            exec(compile((HELPERS / file).read_bytes(), file, "exec"), self.api)
        self.state = self.root / "state"
        self.etc = self.root / "etc"
        active = self.root / "active"
        for directory in (self.state, self.etc, active):
            directory.mkdir()
        (active / "bundle.json").write_text(json.dumps({"version": "v0.1.22"}))
        self.api.update(STATE=self.state, ETC=self.etc, ACTIVE=active, OPERATIONS=self.state / "operations",
                        HELPER_SOURCE=b"helper", preflight=lambda: None)
        self.worker = self.etc / "worker.json"
        self.worker.write_text(json.dumps({"max_active": 2, "root": str(self.root / "runtime"), "provisioning": {"first_uid": 62100}}))
        self.worker.chmod(0o640)
        # An installation made with the defaults before v0.1.22.
        self.profile = self.api["normalize_profile"]({"api_name": "agents.example", "max_active": 2, "storage_mib": 8192})
        self.api["save"](self.state / "profile.json", self.profile)
        self.calls = []
        self.failing = None
        self.unit = WorkerUnit()

        def run(*argv, **_):
            self.calls.append(tuple(str(a) for a in argv))
            if self.failing and self.failing(argv):
                raise subprocess.CalledProcessError(1, [str(a) for a in argv])
            if tuple(str(a) for a in argv[:2]) == ("systemctl", "restart"):
                self.unit.restart()
        self.api["output"] = self.unit.output
        sleeper = patch.object(self.api["time"], "sleep")
        sleeper.start()
        self.addCleanup(sleeper.stop)
        def launch(directory):
            # The operation runs at once, as its systemd unit would; a failure
            # stays in its status.
            try:
                self.api["execute"](directory)
            except (ValueError, OSError, subprocess.CalledProcessError):
                pass
        self.api.update(run=run, launch=launch, meminfo=lambda: {"MemTotal": 16000, "MemAvailable": 12000})
        # wait_for_operation prints a failed operation's report.
        printer = patch("builtins.print")
        printer.start()
        self.addCleanup(printer.stop)
        for target, value in (("os.sched_getaffinity", set(range(12))), ("os.statvfs", Statvfs(100 * 1024))):
            patcher = patch(target, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def capacity(self, **kwargs):
        return self.api["host_capacity"](Args(**kwargs))

    def installed(self):
        return json.loads(self.worker.read_text())["max_active"], self.api["read"](self.state / "profile.json")

    def test_a_new_installation_holds_two_tooled_pi_agents(self):
        # Two 10 GiB Pi disks, the corpus builder's 512 MiB and the probe's 128 MiB.
        self.assertGreaterEqual(self.api["normalize_profile"]({})["storage_mib"], 2 * 10240 + 512 + 128)
        self.assertGreaterEqual(self.api["normalize_profile"]({})["max_active"], 2)

    def test_show_reports_the_budget_the_worker_would_measure(self):
        shown = self.capacity(sub="show")
        self.assertEqual((shown["max_active"], shown["storage_mib"]), (2, 8192))
        # 12,000 MiB available less 10 % of 16,000 kept free; VMs of 2 GiB and their 256 MiB.
        self.assertEqual(shown["budget"]["memory_mib"], 10400)
        self.assertEqual(shown["budget"]["vcpus"], 12)
        self.assertEqual(shown["vms_that_fit"], 4)
        self.assertEqual(self.capacity(sub="show", vm_vcpus=1, vm_memory_mib=512)["vms_that_fit"], 12)

    def test_set_max_active_keeps_the_guest_the_worker_boots(self):
        # The guest an update gave the worker (ADR 025): the default pair,
        # the pairs it offers beside it, and the VMM.
        guest = {"kernel": {"path": "/opt/agentcapsule-releases/v0.1.18/vmlinux", "sha256": "a" * 64},
                 "initrd": {"path": "/opt/agentcapsule-releases/v0.1.18/product.initrd", "sha256": "b" * 64},
                 "firecracker": {"path": "/opt/agentcapsule-releases/v0.1.22/firecracker", "sha256": "c" * 64},
                 "jailer": {"path": "/opt/agentcapsule-releases/v0.1.22/jailer", "sha256": "d" * 64},
                 "system_images": [{"kernel": {"path": "/opt/agentcapsule-releases/v0.1.22/vmlinux", "sha256": "a" * 64},
                                    "initrd": {"path": "/opt/agentcapsule-releases/v0.1.22/product.initrd", "sha256": "e" * 64}}]}
        cfg = json.loads(self.worker.read_text())
        cfg.update(guest)
        self.worker.write_text(json.dumps(cfg))
        self.assertEqual(self.capacity(max_active=3)["state"], "succeeded")
        after = json.loads(self.worker.read_text())
        self.assertEqual(after["max_active"], 3)
        self.assertEqual({k: after[k] for k in guest}, guest)

    def test_set_max_active_restarts_the_worker_and_leaves_a_host_operation(self):
        report = self.capacity(max_active=4)
        self.assertEqual(report["state"], "succeeded")
        self.assertEqual(report["completed"], ["capacity"])
        self.assertEqual((report["from"]["max_active"], report["to"]["max_active"]), (2, 4))
        self.assertEqual(report["previous"], {"max_active": 2, "storage_mib": 8192})
        max_active, profile = self.installed()
        self.assertEqual((max_active, profile["max_active"], profile["storage_mib"]), (4, 4, 8192))
        self.assertEqual(self.worker.stat().st_mode & 0o777, 0o640)
        self.assertIn(("systemctl", "restart", "agentcapsule-worker.service"), self.calls)
        self.assertFalse(any("configure-host" in c for call in self.calls for c in call))
        # Recorded like the other host operations, and shown by host operation show.
        shown = self.api["main"](["host", "operation", "show", report["operation_id"]], "v0.1.22")
        self.assertEqual(shown["state"], "succeeded")
        request = self.api["read"](self.state / "operations" / report["operation_id"] / "request.json")
        self.assertEqual((request["action"], request["to"]["max_active"]), ("capacity", 4))
        # Setting the old value back is a new operation, not a replay.
        again = self.capacity(max_active=2)
        self.assertNotEqual(again["operation_id"], report["operation_id"])
        self.assertEqual(self.installed()[0], 2)

    def test_the_helper_parses_the_host_command(self):
        main = lambda *argv: self.api["main"](list(argv), "v0.1.22")
        self.assertEqual(main("host", "capacity", "show", "--vm-memory-mib", "1024")["vms_that_fit"], 6)
        report = main("host", "capacity", "set", "--max-active", "3", "--storage-mib", "16384")
        self.assertEqual((report["state"], report["max_active"], report["storage_mib"]), ("succeeded", 3, 16384))

    def test_refuses_more_vms_than_the_host_holds(self):
        with self.assertRaisesRegex(ValueError, "at most 4 fit"):
            self.capacity(max_active=5)
        self.assertEqual(self.capacity(max_active=5, vm_vcpus=1, vm_memory_mib=512)["state"], "succeeded")
        # Configured budgets are taken as they are, without the 10 % reserve.
        cfg = json.loads(self.worker.read_text())
        cfg["provisioning"].update(deployment_vcpus=4, deployment_memory_mib=4608)
        self.worker.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "at most 2 fit"):
            self.capacity(max_active=3)
        for bad in (0, 1001):
            with self.assertRaisesRegex(ValueError, "--max-active takes"):
                self.capacity(max_active=bad)
        with self.assertRaisesRegex(ValueError, "--vm-vcpus takes"):
            self.capacity(max_active=3, vm_vcpus=9)
        self.assertEqual(self.installed()[0], 5)

    def test_storage_goes_through_the_platform_and_the_profile(self):
        report = self.capacity(storage_mib=32768)
        self.assertEqual(report["state"], "succeeded")
        configure = [c for c in self.calls if c[0].endswith("agentcapsule-admin")]
        self.assertEqual(configure, [(str(self.root / "active/agentcapsule-admin"), "configure-host", "-host-id", "local", "-storage-mib", "32768")])
        self.assertNotIn(("systemctl", "restart", "agentcapsule-worker.service"), self.calls)
        self.assertEqual(self.installed()[1]["storage_mib"], 32768)
        with self.assertRaisesRegex(ValueError, "more than the 102400 MiB file system"):
            self.capacity(storage_mib=200 * 1024)
        # The platform refuses a limit below what the volumes reserve.
        self.failing = lambda argv: "configure-host" in [str(a) for a in argv]
        with self.assertRaisesRegex(ValueError, "host operation failed"):
            self.capacity(storage_mib=1024)
        failed = sorted((self.state / "operations").iterdir(), key=lambda d: d.stat().st_mtime)[-1]
        self.assertIn("may already reserve more", self.api["read"](failed / "status.json")["reason"])
        self.assertEqual(self.installed()[1]["storage_mib"], 32768)

    def test_a_worker_that_does_not_restart_gets_its_configuration_back(self):
        original = self.worker.read_bytes()
        # It exits during its start: systemctl restart returned, and the
        # unit looked active at first.
        self.unit.exits = True
        with self.assertRaisesRegex(ValueError, "host operation failed"):
            self.capacity(max_active=3)
        self.assertEqual(self.worker.read_bytes(), original)
        self.assertEqual(self.installed()[1]["max_active"], 2)
        self.assertEqual(self.calls.count(("systemctl", "restart", "agentcapsule-worker.service")), 2)
        failed = next((self.state / "operations").iterdir())
        self.assertIn("stopped during its start", self.api["read"](failed / "status.json")["reason"])
        # The failed operation can be resumed once the worker starts again.
        self.unit.exits = False
        self.api["submit"](failed)
        self.assertEqual(self.api["read"](failed / "status.json")["state"], "succeeded")
        self.assertEqual(self.installed()[0], 3)

    def test_a_worker_that_does_not_report_its_start_in_time_gets_its_configuration_back(self):
        original = self.worker.read_bytes()
        self.unit.reports = False
        self.api["WORKER_START_SECONDS"] = 0
        with self.assertRaisesRegex(ValueError, "host operation failed"):
            self.capacity(max_active=3)
        self.assertEqual(self.worker.read_bytes(), original)
        failed = next((self.state / "operations").iterdir())
        self.assertIn("did not report its start", self.api["read"](failed / "status.json")["reason"])
        # A start reported in time: the journal of that start is read.
        self.unit.reports = True
        self.api["submit"](failed)
        self.assertEqual(self.api["read"](failed / "status.json")["state"], "succeeded")
        self.assertEqual(self.installed()[0], 3)

    def test_a_resumed_operation_records_a_value_the_worker_already_has(self):
        # Stopped after the worker restarted, before the profile was written.
        save = self.api["save"]
        def lost(path, obj):
            if path.name == "profile.json":
                raise OSError("power lost")
            save(path, obj)
        with patch.dict(self.api, save=lost):
            with self.assertRaisesRegex(ValueError, "host operation failed"):
                self.capacity(max_active=3)
        self.assertEqual(self.installed()[0], 3)
        self.assertEqual(self.installed()[1]["max_active"], 2)
        failed = next((self.state / "operations").iterdir())
        self.api["submit"](failed)
        self.assertEqual(self.api["read"](failed / "status.json")["state"], "succeeded")
        self.assertEqual(self.installed()[1]["max_active"], 3)

    def test_an_unchanged_value_needs_no_operation(self):
        self.assertEqual(self.capacity(max_active=2, storage_mib=8192), {"schema": "agentcapsule.host/v1", "changed": False,
                                                                       "max_active": 2, "storage_mib": 8192})
        self.assertFalse((self.state / "operations").exists() and any((self.state / "operations").iterdir()))
        with self.assertRaisesRegex(ValueError, "--max-active, --storage-mib or both"):
            self.capacity()

    def test_waits_for_a_maintenance_or_an_unfinished_transition(self):
        (self.state / "maintenance").write_text("services suspended\n")
        with self.assertRaisesRegex(ValueError, "maintenance"):
            self.capacity(max_active=3)
        (self.state / "maintenance").unlink()
        update = self.state / "operations" / ("host_" + "a" * 32)
        update.mkdir(parents=True)
        self.api["save"](update / "status.json", {"state": "failed"})
        self.api["save"](self.state / "transition.json", {"operation_id": update.name})
        with self.assertRaisesRegex(ValueError, "resume or finish host operation " + update.name):
            self.capacity(max_active=3)
        self.assertEqual(self.installed()[0], 2)

    def test_a_release_plan_made_before_a_capacity_change_is_not_applied(self):
        def main(*argv):
            return self.api["main"](list(argv), "v0.1.22")
        with patch.dict(self.api, current=lambda: "v0.1.21", stage=lambda *_, **__: {}, launch=lambda directory: None):
            plan = main("update", "plan", "--to", "v0.1.22")
        self.assertEqual(plan["state"], "planned")
        self.capacity(max_active=3)
        with patch.dict(self.api, current=lambda: "v0.1.21", launch=lambda directory: None):
            with self.assertRaisesRegex(ValueError, "capacity changed after this plan: run update plan again"):
                main("update", "apply", "--plan", plan["operation_id"])
            # A new plan carries the new profile, and applies.
            with patch.dict(self.api, stage=lambda *_, **__: {}):
                fresh = main("update", "plan", "--to", "v0.1.22")
            self.assertEqual(self.api["read"](self.state / "operations" / fresh["operation_id"] / "request.json")["profile"]["max_active"], 3)
            self.assertEqual(main("update", "apply", "--plan", fresh["operation_id"])["state"], "queued")
        # The operation itself checks again, for a plan submitted before the change.
        request = self.api["read"](self.state / "operations" / plan["operation_id"] / "request.json")
        self.assertIn("run update plan again", self.api["capacity_drift"](request))

    def test_an_update_takes_the_profile_file_the_installation_was_made_with(self):
        # The file of an installation made before v0.1.22 leaves storage_mib
        # out: its profile.json holds that release's default, 8192, not 32768.
        original = self.root / "platform.json"
        original.write_text(json.dumps({"api_name": "agents.example"}))
        def plan(action, installed, version):
            with patch.dict(self.api, current=lambda: installed, stage=lambda *_, **__: {}, launch=lambda directory: None):
                return self.api["main"]([action, "plan", "--to", version, "--profile", str(original)], "v0.1.22")
        for action, installed, version in (("update", "v0.1.21", "v0.1.22"), ("rollback", "v0.1.22", "v0.1.21")):
            with self.subTest(action=action):
                planned = plan(action, installed, version)
                self.assertEqual(planned["state"], "planned")
                request = self.api["read"](self.state / "operations" / planned["operation_id"] / "request.json")
                self.assertEqual(request["profile"], self.profile)
        # A file that changes a value is refused, and the error names it.
        original.write_text(json.dumps({"api_name": "agents.example", "storage_mib": 16384}))
        with self.assertRaisesRegex(ValueError, "use the installed host profile.*storage_mib"):
            plan("update", "v0.1.21", "v0.1.22")
        self.assertEqual(self.api["read"](self.state / "profile.json"), self.profile)


if __name__ == "__main__":
    unittest.main()
