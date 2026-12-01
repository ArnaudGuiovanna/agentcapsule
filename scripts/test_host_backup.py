"""The host may report a remote backup only after validating each independent copy."""
import configparser
import datetime
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]


class BackupEvidenceTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.api = {"__name__": "backup_test"}
        for name in ("setup.py", "host.py"):
            source = ROOT / "internal/hostops" / name
            exec(compile(source.read_bytes(), str(source), "exec"), self.api)

    def test_remotes_must_be_encrypted_and_use_the_expected_backends(self):
        example = (ROOT / "deploy/backup/rclone.conf.example").read_text()
        conf = self.root / "rclone.conf"
        conf.write_text(example)
        self.assertEqual(self.api["volume_destinations"](conf), {
            "s3": "https://s3.example.net", "sftp": "standby.example.net"})
        for changed in (example.replace("type = sftp", "type = local"), example.replace("type = crypt", "type = alias"),
                        example.replace("filename_encryption = standard", "filename_encryption = off")):
            conf.write_text(changed)
            with self.assertRaisesRegex(ValueError, "encrypted rclone remotes"):
                self.api["volume_destinations"](conf)

    def test_no_off_host_claim_for_local_or_overlapping_addresses(self):
        with patch.dict(self.api, backup_peer_addresses=Mock(side_effect=[set(), {"198.51.100.1"}])):
            self.assertFalse(self.api["off_host_destinations"]({"s3": "a", "sftp": "b"}))
        for second, expected in (({"198.51.100.1"}, False), ({"203.0.113.1"}, True)):
            with patch.dict(self.api, backup_peer_addresses=Mock(side_effect=[{"198.51.100.1"}, second])):
                self.assertEqual(self.api["off_host_destinations"]({"s3": "a", "sftp": "b"}), expected)

    def test_stanza_override_and_plaintext_pg_repository_are_refused(self):
        conf = self.root / "pg.conf"
        example = (ROOT / "deploy/backup/pgbackrest.conf").read_text()
        conf.write_text(example)
        self.assertEqual(set(self.api["backup_destinations"](conf)), {"s3", "sftp"})
        conf.write_text(example.replace("repo1-type=s3", "repo1-type=s3\nrepo1-storage-host=127.0.0.1"))
        self.assertEqual(self.api["backup_destinations"](conf)["s3"], "127.0.0.1")
        conf.write_text(example + "\n[unrelated:backup]\nrepo1-type=posix\n")
        self.assertEqual(self.api["backup_destinations"](conf)["s3"], "s3.example.net")
        for changed in (example + "\n[agentcapsule:backup]\nrepo1-type=posix\n",
                        example.replace("repo2-cipher-type=aes-256-cbc", "repo2-cipher-type=none")):
            conf.write_text(changed)
            with self.assertRaises(ValueError):
                self.api["backup_destinations"](conf)

    def test_the_backup_templates_name_the_installers_cluster(self):
        # The cluster the installer creates, read from its own call.
        created = []
        with patch.dict(self.api, run=lambda *argv, **kw: created.append([str(a) for a in argv]),
                        write_file=Mock(), database_roles=Mock(), run_user=Mock(return_value="1")):
            self.api["database"]()
        cluster = next(argv for argv in created if argv[0] == "pg_createcluster")
        version, name, port = cluster[1], cluster[2], cluster[cluster.index("--port") + 1]
        self.assertIn(f"host=/run/postgresql port={port} ", self.api["LOCAL_DSN"])
        primary = configparser.ConfigParser(interpolation=None)
        primary.read(ROOT / "deploy/backup/pgbackrest.conf")
        self.assertEqual(dict(primary["agentcapsule"]), {
            "pg1-path": f"/var/lib/postgresql/{version}/{name}", "pg1-port": port, "pg1-socket-path": "/run/postgresql"})
        # The standby replays the primary's WAL: the same major version, in
        # the default cluster of that version's package.
        standby = configparser.ConfigParser(interpolation=None)
        standby.read(ROOT / "deploy/standby/pgbackrest.conf")
        self.assertEqual(dict(standby["agentcapsule"]), {"pg1-path": f"/var/lib/postgresql/{version}/main"})
        bundle = runpy.run_path(str(ROOT / "scripts/build-server-bundle.py"))
        self.assertIn(f"postgresql-{version}", bundle["PACKAGES"])

    def test_receipt_requires_both_named_copies_and_authority_checks(self):
        archive, agent = "arc_" + "0" * 32, "agt_" + "1" * 32
        evidence = {"archive_id": archive, "agent_id": agent, "size": 123, "archive_store": "local",
                    "checked": ["manifest", "digest", "volume", "copy", "key"]}
        run, output = Mock(), Mock(return_value=json.dumps(evidence))
        with patch.dict(self.api, run=run, output=output, db_env=lambda _: {}, RESTORE_TESTS=self.root,
                        worker_ids=lambda: (os.getuid(), os.getgid()), worker_env=lambda _: {}):
            result = self.api["verify_volume_copies"]({}, agent, archive, self.root, "/etc/rclone.conf")
            self.assertEqual(set(result), {"s3", "standby"})
            self.assertEqual([call.args[call.args.index("--store") + 1] for call in run.call_args_list], ["s3", "standby"])
            # The shipper writes the copy as the worker, whose account runs
            # the restore test (ADR 024).
            self.assertTrue(all(call.args[-2:] == ("--owner", "agentcapsule-worker") for call in run.call_args_list))
            self.assertTrue(all(call.args[:5] == ("runuser", "--preserve-environment", "-u", "agentcapsule-worker", "--")
                                for call in output.call_args_list))
            roots = [call.args[call.args.index("-archive-root") + 1] for call in output.call_args_list]
            self.assertNotEqual(roots[0], roots[1])
            output.side_effect = [json.dumps(evidence), json.dumps(dict(evidence, checked=["digest"]))]
            with self.assertRaisesRegex(ValueError, "fetched probe archive"):
                self.api["verify_volume_copies"]({}, agent, archive, self.root, "/etc/rclone.conf")


# What pg_dumpall writes last (PostgreSQL 16 to 18).
CLUSTER_DUMP = (b"--\n-- PostgreSQL database cluster dump\n--\n\nCREATE ROLE agentcapsule;\n"
                b"\\connect agentcapsule\nCOPY public.t (id) FROM stdin;\n1\n\\.\n\n"
                b"--\n-- PostgreSQL database cluster dump complete\n--\n\n")


class LocalBackupTest(unittest.TestCase):
    """--local-backup: a single-machine test installation's update backup stays on the host."""

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.api = {"__name__": "backup_test"}
        for name in ("setup.py", "host.py"):
            source = ROOT / "internal/hostops" / name
            exec(compile(source.read_bytes(), str(source), "exec"), self.api)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.api.update(STATE=self.state, ACTIVE=self.root / "active", OPERATIONS=self.state / "operations")
        self.operation = self.state / "operations" / ("host_" + "a" * 32)
        self.profile = {"pgbackrest_config": None, "database_url_file": None, "rclone_config": None}
        self.commands = []

    def dump(self, data=CLUSTER_DUMP, fail=False):
        def run(*argv, **kwargs):
            self.commands.append(([str(a) for a in argv], kwargs))
            if argv[0] != "runuser":
                return
            kwargs["stdout"].write(data)
            kwargs["stdout"].flush()
            if fail:
                raise subprocess.CalledProcessError(1, argv[0])
        return run

    def backup(self, run, local=True, profile=None, directory=None):
        with patch.dict(self.api, run=run):
            return self.api["backup"](profile or self.profile, mandatory=True, directory=directory or self.operation,
                                      local=local)

    def test_without_the_option_the_update_still_requires_off_host_repositories(self):
        for local in (False, None):
            with self.assertRaises(ValueError) as refused:
                with patch.dict(self.api, run=Mock()):
                    if local is None:
                        self.api["backup"](self.profile, mandatory=True, directory=self.operation)
                    else:
                        self.api["backup"](self.profile, mandatory=True, directory=self.operation, local=local)
            self.assertEqual(str(refused.exception), "configure off-host pgBackRest repositories before updating, "
                             "or pass --local-backup on a single-machine test installation")
        self.assertFalse((self.state / "backups").exists())
        # An installation's own backup, never mandatory, is unchanged.
        self.assertEqual(self.api["backup"](self.profile, mandatory=False, directory=self.operation)["backup_status"],
                         "awaiting_off_host_configuration")

    def test_local_backup_dumps_the_managed_cluster_into_root_only_state(self):
        result = self.backup(self.dump())
        (start, _), (argv, kwargs) = self.commands
        # The cluster runs (a resumed operation can follow a reboot), then the
        # dump, as the postgres account, through the cluster's socket: root
        # writes the file.
        self.assertEqual(start, ["systemctl", "start", "postgresql@16-agentcapsule.service"])
        self.assertEqual(argv[:4], ["runuser", "-u", "postgres", "--"])
        self.assertEqual(argv[4], "/usr/lib/postgresql/16/bin/pg_dumpall")
        self.assertIn("--host=/run/postgresql", argv)
        self.assertIn("--port=55432", argv)
        self.assertIn("--no-password", argv)
        store = self.state / "backups"
        dump = store / self.operation.name / "cluster.sql"
        self.assertEqual(dump.read_bytes(), CLUSTER_DUMP)
        self.assertEqual(stat.S_IMODE(dump.stat().st_mode), 0o600)
        for folder in (store, dump.parent):
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        self.assertEqual([p.name for p in dump.parent.iterdir()], ["cluster.sql"])
        evidence = result["local_database_dump"]
        self.assertEqual(evidence["path"], str(dump))
        self.assertEqual(evidence["bytes"], len(CLUSTER_DUMP))
        self.assertEqual(evidence["sha256"], hashlib.sha256(CLUSTER_DUMP).hexdigest())
        datetime.datetime.fromisoformat(evidence["created_at"])
        self.assertEqual(result["backup_scope"], "on_host")
        self.assertIn("does not protect against losing it", result["backup_warning"])
        self.assertIn("agent volumes are not copied", result["backup_warning"])
        self.assertEqual(result["backup_status"], "local_dump_verified")
        self.assertFalse(result["off_host_backup_verified"])
        self.assertFalse(result["volume_shipping_verified"])

    def test_the_dump_command_names_the_installers_cluster(self):
        created = []
        with patch.dict(self.api, run=lambda *argv, **kw: created.append([str(a) for a in argv]),
                        write_file=Mock(), database_roles=Mock(), run_user=Mock(return_value="1")):
            self.api["database"]()
        cluster = next(argv for argv in created if argv[0] == "pg_createcluster")
        version, name, port = cluster[1], cluster[2], cluster[cluster.index("--port") + 1]
        self.backup(self.dump())
        (start, _), (argv, _) = self.commands
        self.assertEqual(start[-1], f"postgresql@{version}-{name}.service")
        self.assertEqual(argv[4], f"/usr/lib/postgresql/{version}/bin/pg_dumpall")
        self.assertIn(f"--port={port}", argv)
        # pg_dumpall comes with postgresql-client-16, a dependency of the
        # server package that the host and the private userspace install.
        bundle = runpy.run_path(str(ROOT / "scripts/build-server-bundle.py"))
        self.assertIn(f"postgresql-{version}", bundle["PACKAGES"])

    def test_only_the_three_most_recent_dumps_are_kept(self):
        store = self.state / "backups"
        store.mkdir(mode=0o700)
        earlier = []
        for i in range(4):
            folder = store / ("host_" + str(i) * 32)
            folder.mkdir(mode=0o700)
            (folder / "cluster.sql").write_bytes(CLUSTER_DUMP)
            os.utime(folder / "cluster.sql", (1_000_000 + i, 1_000_000 + i))
            earlier.append(folder.name)
        # An interrupted dump's temporary file, and a file that is not a dump.
        interrupted = store / ("host_" + "f" * 32)
        interrupted.mkdir(mode=0o700)
        (interrupted / ".cluster-partial").write_bytes(b"--\n")
        (store / "notes.txt").write_text("operator's")
        self.backup(self.dump())
        self.assertEqual(sorted(p.name for p in store.iterdir()),
                         sorted([earlier[2], earlier[3], self.operation.name, "notes.txt"]))

    def test_a_failed_empty_or_truncated_dump_is_refused(self):
        store = self.state / "backups"
        kept = store / ("host_" + "1" * 32)
        kept.mkdir(parents=True, mode=0o700)
        (kept / "cluster.sql").write_bytes(CLUSTER_DUMP)
        for name, run in (("failed", self.dump(fail=True)), ("empty", self.dump(b"")),
                          ("truncated", self.dump(CLUSTER_DUMP[:-60])),
                          ("trailer not last", self.dump(CLUSTER_DUMP + b"CREATE TABLE late (id int);\n"))):
            with self.subTest(name), self.assertRaisesRegex(ValueError, "pg_dumpall"):
                self.backup(run)
            self.assertEqual(list((store / self.operation.name).iterdir()), [])
            self.assertEqual((kept / "cluster.sql").read_bytes(), CLUSTER_DUMP)

    def test_an_external_database_is_refused(self):
        for config in (None, str(self.root / "pgbackrest.conf")):
            with self.subTest(config=config), self.assertRaisesRegex(ValueError, "external database"):
                self.backup(Mock(), profile=dict(self.profile, database_url_file="/root/db.url", pgbackrest_config=config))
        self.assertFalse((self.state / "backups").exists())

    def test_with_pgbackrest_local_repositories_are_accepted(self):
        config = self.root / "pgbackrest.conf"
        config.write_text("[global]\nrepo1-type=posix\nrepo2-type=posix\n")
        repos = [{"key": n, "status": {"code": 0}, "cipher": "aes-256-cbc"} for n in (1, 2)]
        sets = [{"database": {"repo-key": n}, "type": "full", "label": f"L{n}", "timestamp": {"stop": n}} for n in (1, 2)]
        info = json.dumps([{"repo": repos, "backup": sets}])
        run_user = Mock(side_effect=lambda user, *cmd, **kw: info if "info" in cmd else None)
        profile = dict(self.profile, pgbackrest_config=str(config))
        # A remote S3 and SFTP pair without volume shipping, then local repositories.
        for stores, off_host in (({"s3": "s3.example.net", "sftp": "standby.example.net"}, True), ({}, False)):
            with self.subTest(stores=stores), patch.dict(
                    self.api, current=lambda: "v0.1.21", backup_destinations=Mock(return_value=stores),
                    off_host_destinations=Mock(side_effect=lambda found: off_host and bool(found)),
                    install_file=Mock(), install_backup_config=Mock(), unit_drop=Mock(), run_user=run_user):
                with self.assertRaisesRegex(ValueError, "update requires verified off-host repositories"):
                    self.backup(Mock(), local=False, profile=profile)
                result = self.backup(Mock(), profile=profile)
                self.assertTrue(result["database_backups_verified"])
                self.assertEqual(result["database_backup_sets"], {"1": "L1", "2": "L2"})
                self.assertEqual((result["backup_scope"], result["off_host_backup_verified"]), ("on_host", False))
                self.assertIn("does not protect against losing it", result["backup_warning"])
        self.assertFalse((self.state / "backups").exists())
