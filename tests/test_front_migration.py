# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("compat_vps", ROOT / "scripts/compat-vps.py")
migration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migration)


class FrontMigrationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = pathlib.Path(tmp.name)
        (self.directory / "nginx.conf").write_bytes(b"old config")
        self.old = self.container("old", False)
        self.containers = {migration.FRONT: self.old}
        self.fail_new = False
        self.commands = []
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        for name, value in (("DEPLOY", pathlib.Path(state.name)), ("DIRECTORY", self.directory),
                            ("inspect", self.containers.get), ("ready", self.ready), ("docker", self.docker)):
            p = patch.object(migration, name, value)
            p.start()
            self.addCleanup(p.stop)

    def container(self, cid, directory):
        labels = {"homenet.front": "1"}
        if directory:
            labels.update({"homenet.front.mount": "dir", migration.PREVIOUS: "old"})
        suffix = "" if directory else "/nginx.conf"
        return {"Id": cid, "Image": "image-id", "State": {"Running": True}, "Mounts": [{
            "Type": "bind", "RW": False, "Source": str(self.directory) + suffix, "Destination": "/etc/nginx" + suffix}],
            "Config": {"Labels": labels, "Image": "nginx@sha256:" + "a" * 64,
                       "Cmd": ["nginx", "-g", "daemon off;"], "Entrypoint": ["/docker-entrypoint.sh"]},
            "HostConfig": {"NetworkMode": "host", "RestartPolicy": {"Name": "unless-stopped"}}}

    def docker(self, cmd, *args):
        self.commands.append(cmd)
        if cmd == "exec":
            return b"old config"
        if cmd == "create":
            self.containers[migration.FRONT] = self.container("new", True)
            self.containers[migration.FRONT]["State"]["Running"] = False
            return
        cid = args[0] if cmd == "rename" else args[-1]
        key = next(k for k, c in self.containers.items() if c["Id"] == cid)
        if cmd == "rename":
            self.containers[args[1]] = self.containers.pop(key)
        elif cmd == "rm":
            del self.containers[key]
        elif cmd in ("start", "stop"):
            self.containers[key]["State"]["Running"] = cmd == "start"
        else:
            self.fail(cmd)

    def ready(self, cid):
        if cid == "new" and self.fail_new:
            raise RuntimeError("worker unavailable")

    def test_migrate_and_repeat(self):
        migration.migrate()
        self.assertEqual(set(self.containers), {migration.FRONT})
        self.assertEqual(migration.layout(self.containers[migration.FRONT]), "directory")
        self.commands.clear()
        migration.migrate()
        self.assertEqual(self.commands, [])

    def test_custom_runtime_settings_are_preserved(self):
        self.old["HostConfig"]["Memory"] = 134217728
        with self.assertRaisesRegex(RuntimeError, "runtime settings differ"):
            migration.migrate()
        self.assertIs(self.containers[migration.FRONT], self.old)
        self.assertNotIn("start", self.commands)

    def test_failed_candidate_restores_original(self):
        self.fail_new = True
        with self.assertRaisesRegex(RuntimeError, "worker unavailable"):
            migration.migrate()
        self.assertIs(self.containers[migration.FRONT], self.old)
        self.assertNotIn("stop", self.commands)
        self.assertFalse((migration.DEPLOY / "front-migration.id").exists())

    def test_interrupted_restoration_starts_original(self):
        self.old["State"]["Running"] = False
        (migration.DEPLOY / "front-migration.id").write_text("old\n")
        with self.assertRaisesRegex(RuntimeError, "restored original"):
            migration.migrate()
        self.assertTrue(self.old["State"]["Running"])
        self.assertFalse((migration.DEPLOY / "front-migration.id").exists())

    def test_interrupted_rename_requires_matching_journal(self):
        self.containers[migration.BACKUP] = self.containers.pop(migration.FRONT)
        with self.assertRaisesRegex(RuntimeError, "reserved"):
            migration.migrate()
        self.assertEqual(self.commands, [])
        (migration.DEPLOY / "front-migration.id").write_text("old\n")
        migration.migrate()
        self.assertEqual(migration.layout(self.containers[migration.FRONT]), "directory")