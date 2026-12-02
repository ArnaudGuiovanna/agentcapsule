"""Verify stop/restart ownership against Podman's full immutable IDs."""
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SOURCE=Path(__file__).resolve().parents[1]/"internal/oidclifecycle/container.py"
spec=importlib.util.spec_from_file_location("oidc_lifecycle",SOURCE)
oidc=importlib.util.module_from_spec(spec)
spec.loader.exec_module(oidc)
UNIT=SOURCE.parents[2]/"deploy/oidc/agentcapsule-oidc.service"
# The query that reads the full ID from Podman's database, without the layer.
LIST=[oidc.PODMAN,"ps","--all","--no-trunc","--filter","name=^agentcapsule-oidc$","--format","{{.ID}}"]


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.record=Path(self.temp.name)/"container-id"
        self.ident="e"*64
        patched=patch.object(oidc,"CID",self.record)
        patched.start()
        self.addCleanup(patched.stop)
        patched=patch("sys.stderr",new_callable=io.StringIO)
        self.stderr=patched.start()
        self.addCleanup(patched.stop)
        self.commands=[]
        self.events=""
        self.exists=True
        # An abrupt host stop can keep Podman's record of the container and
        # lose its storage layer: exists answers 0 and inspect fails.
        self.broken=False
        self.listed=None
        def command(args,check=False,**kwargs):
            args=list(args)
            self.commands.append(args)
            if args[0]=="journalctl":
                result=subprocess.CompletedProcess(args,0,self.events,"")
            elif args[1:3]==["container","inspect"] and self.broken:
                result=subprocess.CompletedProcess(args,125,"","Error: reading information about layer: layer not known\n")
            elif args[1:3]==["container","inspect"]:
                result=subprocess.CompletedProcess(args,0,self.ident+"\n","")
            elif args==LIST:
                listed=self.listed if self.listed is not None else self.ident+"\n" if self.exists else ""
                result=subprocess.CompletedProcess(args,0,listed,"")
            elif args[1:3]==["container","exists"]:
                result=subprocess.CompletedProcess(args,0 if self.exists else 1)
            else:
                if args[1]=="rm":
                    self.exists=False
                result=subprocess.CompletedProcess(args,0,"","")
            if check: result.check_returncode()
            return result
        patched=patch.object(oidc.subprocess,"run",side_effect=command)
        patched.start()
        self.addCleanup(patched.stop)

    def test_stop_and_cleanup_recorded_id(self):
        self.record.write_text(self.ident+"\n")
        oidc.lifecycle("stop")
        oidc.lifecycle("cleanup")
        self.assertIn([oidc.PODMAN,"stop","--ignore","--time","30",self.ident],self.commands)
        self.assertIn([oidc.PODMAN,"rm","--ignore","--force","--time","30",self.ident],self.commands)
        self.assertFalse(self.record.exists())

    def test_stale_private_id_on_restart(self):
        self.exists=False
        self.record.write_text(self.ident)
        oidc.lifecycle("prepare")
        self.assertFalse(self.record.exists())
        self.assertFalse(any(c[1] in ("stop","rm") for c in self.commands))

    def test_legacy_container_needs_podmans_creation_event_from_this_unit(self):
        import json
        self.events=json.dumps({"_EXE":oidc.PODMAN,"_SYSTEMD_UNIT":oidc.UNIT,"PODMAN_TYPE":"container","PODMAN_EVENT":"create","PODMAN_ID":self.ident})
        oidc.lifecycle("prepare")
        self.assertFalse(self.exists)
        self.assertTrue(any("_EXE=/usr/bin/podman" in c and "_SYSTEMD_UNIT="+oidc.UNIT in c for c in self.commands))

    def test_unrelated_container_occupant_survives_every_operation(self):
        import json
        self.record.write_text("f"*64)
        self.events=json.dumps({"_EXE":oidc.PODMAN,"_SYSTEMD_UNIT":"other.service","PODMAN_TYPE":"container","PODMAN_EVENT":"create","PODMAN_ID":self.ident})
        for action in ("prepare","stop","cleanup"):
            with self.assertRaisesRegex(ValueError,"unrecognized container"):
                oidc.lifecycle(action)
        self.assertTrue(self.exists)
        self.assertFalse(any(c[1] in ("stop","rm") for c in self.commands))

    def removed_by_full_id(self):
        self.assertIn([oidc.PODMAN,"rm","--ignore","--force","--time","30",self.ident],self.commands)
        self.assertFalse(any(c[1]=="rm" and oidc.NAME in c for c in self.commands),"never removed by name")
        self.assertFalse(any("--size" in c for c in self.commands),"the size reads the layer")
        self.assertFalse(self.exists)

    def test_prepare_removes_a_broken_record_named_in_the_private_id_file(self):
        self.broken=True
        self.record.write_text(self.ident+"\n")
        oidc.lifecycle("prepare")
        self.assertIn(LIST,self.commands)
        self.removed_by_full_id()
        self.assertFalse(self.record.exists())
        self.assertEqual(self.stderr.getvalue(),"OIDC container storage unreadable, reading its ID from the container list\n")

    def test_prepare_removes_a_broken_record_this_unit_created(self):
        self.broken=True
        self.events=json.dumps({"_EXE":oidc.PODMAN,"_SYSTEMD_UNIT":oidc.UNIT,"PODMAN_TYPE":"container","PODMAN_EVENT":"create","PODMAN_ID":self.ident})
        oidc.lifecycle("prepare")
        self.removed_by_full_id()

    def test_cleanup_after_an_abrupt_stop_frees_the_name(self):
        # The failed start runs ExecStopPost: cleanup meets the broken record.
        self.broken=True
        self.record.write_text(self.ident)
        oidc.lifecycle("cleanup")
        self.removed_by_full_id()
        self.assertFalse(self.record.exists())
        self.commands.clear()
        oidc.lifecycle("prepare")
        self.assertFalse(any(c[1] in ("stop","rm","ps") for c in self.commands))

    def test_unrecognized_broken_record_survives_every_operation(self):
        self.broken=True
        self.events=json.dumps({"_EXE":oidc.PODMAN,"_SYSTEMD_UNIT":"other.service","PODMAN_TYPE":"container","PODMAN_EVENT":"create","PODMAN_ID":self.ident})
        for recorded in (None,"f"*64):
            if recorded:
                self.record.write_text(recorded)
            for action in ("prepare","stop","cleanup"):
                with self.subTest(recorded=recorded,action=action), self.assertRaisesRegex(ValueError,"unrecognized container"):
                    oidc.lifecycle(action)
        self.assertTrue(self.exists)
        self.assertFalse(any(c[1] in ("stop","rm") for c in self.commands))

    def test_broken_record_gone_before_the_listing(self):
        self.broken=True
        self.listed=""
        self.record.write_text(self.ident)
        oidc.lifecycle("prepare")
        self.assertFalse(any(c[1] in ("stop","rm") for c in self.commands))
        self.assertFalse(self.record.exists())

    def test_listing_must_give_one_full_id(self):
        self.broken=True
        self.record.write_text(self.ident)
        for listed in (self.ident[:12]+"\n",self.ident+"\n"+"f"*64+"\n"):
            self.listed=listed
            with self.subTest(listed=listed), self.assertRaisesRegex(ValueError,"invalid container ID"):
                oidc.lifecycle("prepare")
        self.assertFalse(any(c[1] in ("stop","rm") for c in self.commands))

    def test_unit_retries_fast_failures_without_a_start_limit(self):
        # systemd's default start limit (5 starts in 10 s) stopped retrying
        # after five quick ExecStartPre failures; 5 s between restarts keeps a
        # failing start cheap and lets the unit recover once the cause is gone.
        unit,_,rest=UNIT.read_text().partition("[Service]\n")
        service=rest.partition("[Install]")[0].splitlines()
        self.assertIn("StartLimitIntervalSec=0",unit.splitlines())
        self.assertIn("Restart=on-failure",service)
        self.assertIn("RestartSec=5s",service)
