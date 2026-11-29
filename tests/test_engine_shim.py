#!/usr/bin/env python3
"""tests/helpers/engine_shim.py contract (PR-G4 C5, Governor ruling A).

Until C5 this file diff-tested the shim against the Python engine. The engine
is deleted, so the shim side is now pinned to the frozen Python results
(MANIFEST_MEMBER_NAME, the 35-path _is_excluded_runtime_path table)
and the create-snapshot / check-space subprocess paths are checked for the
same return codes and archive contract the surviving T-A call sites rely on.

Linux-only subprocess cases; in CI the Go binary is required, never skipped.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import engine_shim, homenet_bin  # noqa: E402

# Frozen from the former openclash/secrets-engine.py (_is_excluded_runtime_path).
EXCLUDED_FROZEN = [
    ("cache.db", True), ("etc/openclash/cache.db", True), ("etc/openclash/Cache.db", False),
    ("etc/openclash/cache.db.bak", False), (".staging", True), ("etc/openclash/.staging/gen-1/x.yaml", True),
    ("etc/openclash/staging/x.yaml", False), ("etc/openclash/.Staging/x", False), (".restore-staging.abc", True),
    ("etc/.restore-staging.", True), ("etc/x.restore-staging.abc", False), ("a.yaml.tmp.123", True),
    ("a.yaml.tmp.", False), ("a.yaml.TMP.1", False), ("a.yaml.restore.ab_c-1.z", True),
    ("a.yaml.prerestore.9", True), ("a.yaml.txnext.1", True), ("a.yaml.txbak.1", True),
    ("a.yaml.txbak.1/", True), ("a.yaml.tmp.1/x", False), ("a.yaml.tmp.1 2", False), ("a.yaml.tmp.$", False),
    ("../etc/cache.db", True), ("/etc/openclash/cache.db", True), ("/abs/a.tmp.1", True),
    ("etc/../cache.db", True), ("etc/./openclash//cache.db", True), ("etc/openclash/clash", False),
    ("etc/openclash/config/clash.yaml", False), ("", False), (".", False), ("..", False), ("/", False),
    ("etc/config/openclash", False), ("etc/openclash/config/OpenClash-v3.1.2-Final.yaml", False),
]


def _call(fn, *args, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(*args, **kwargs)
    return rc, out.getvalue(), err.getvalue()


def _build_tree(root: str, with_symlink: bool = True) -> dict:
    oc = os.path.join(root, "etc", "openclash")
    paths = {
        "uci": os.path.join(root, "etc", "config", "openclash"),
        "cfg": os.path.join(oc, "config", "OpenClash-v3.1.2-Final.yaml"),
        "land": os.path.join(oc, "sec_providers", "landing_nodes.yaml"),
        "hr": os.path.join(oc, "sec_providers", "high_risk_custom.yaml"),
        "link": os.path.join(oc, "rule_provider", "high_risk_custom.yaml"),
        "sec": os.path.join(oc, "sec_providers", "secrets.yaml"),
    }
    for key, body in (("uci", "config openclash 'config'\n"), ("cfg", "mixed-port: 7890\n"),
                      ("land", "proxies: []\n"), ("hr", "payload: []\n"), ("sec", 'controller_secret: "x"\n')):
        os.makedirs(os.path.dirname(paths[key]), exist_ok=True)
        with open(paths[key], "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)
        os.chmod(paths[key], 0o600)
    os.makedirs(os.path.dirname(paths["link"]), exist_ok=True)
    if with_symlink:
        os.symlink("../sec_providers/high_risk_custom.yaml", paths["link"])
    with open(os.path.join(oc, "cache.db"), "w", encoding="utf-8") as fh:
        fh.write("cache\n")
    paths["oc"] = oc
    return paths


class TestEngineShimPureHelpers(unittest.TestCase):
    def test_manifest_member_name_frozen(self):
        self.assertEqual(engine_shim.MANIFEST_MEMBER_NAME, ".homenet-manifest.json")

    def test_is_excluded_runtime_path_frozen_table(self):
        for rel, want in EXCLUDED_FROZEN:
            self.assertEqual(engine_shim._is_excluded_runtime_path(rel), want, rel)


@unittest.skipIf(sys.platform == "win32", "statvfs/POSIX modes/symlinks: Linux only")
class TestEngineShimSubprocess(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not homenet_bin.available():
            raise unittest.SkipTest("Go homenet binary not configured (CI fails instead via homenet_bin.go_binary)")

    def test_create_snapshot_managed_archive_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, bdir = os.path.join(tmp, "root"), os.path.join(tmp, "backups")
            os.makedirs(bdir)
            p = _build_tree(root)
            rc, out, err = _call(engine_shim.cmd_create_snapshot, bdir, root, p["oc"], 1, p["cfg"], p["land"], p["hr"], p["link"], p["sec"], restore_root=root)
            self.assertEqual(rc, 0, err)
            archs = [x for x in os.listdir(bdir) if x.endswith(".tar.gz")]
            self.assertEqual(len(archs), 1)
            self.assertEqual(out.strip(), os.path.join(os.path.realpath(bdir), archs[0]))
            self.assertTrue(os.path.isfile(os.path.join(bdir, archs[0] + ".sha256")))
            with tarfile.open(os.path.join(bdir, archs[0]), "r:gz") as tf:
                names = tf.getnames()
                mf = json.loads(tf.extractfile(engine_shim.MANIFEST_MEMBER_NAME).read().decode("utf-8"))
            self.assertIn(engine_shim.MANIFEST_MEMBER_NAME, names)
            self.assertFalse(any(engine_shim._is_excluded_runtime_path(n) for n in names))
            self.assertEqual(mf["format"], "homenet-managed-snapshot-v1")
            self.assertEqual(len(mf["managed_targets"]), 6)
            self.assertEqual({e["path"] for e in mf["entries"]}, set(names) - {engine_shim.MANIFEST_MEMBER_NAME})

    def test_create_snapshot_negative_cases(self):
        cases = {
            "target-outside-root": lambda root, p: (root, p["oc"], 1, os.path.join(os.path.dirname(root), "outside.yaml"), p["land"], p["hr"], p["link"], p["sec"]),
            "target-is-dir": lambda root, p: (root, p["oc"], 1, os.path.dirname(p["cfg"]), p["land"], p["hr"], p["link"], p["sec"]),
            "openclash-dir-outside": lambda root, p: (root, os.path.dirname(root), 1, p["cfg"], p["land"], p["hr"], p["link"], p["sec"]),
            "cache-db-target": lambda root, p: (root, p["oc"], 1, os.path.join(p["oc"], "cache.db"), p["land"], p["hr"], p["link"], p["sec"]),
            "no-space": lambda root, p: (root, p["oc"], 999999999, p["cfg"], p["land"], p["hr"], p["link"], p["sec"]),
        }
        for label, args_for in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                root, bdir = os.path.join(tmp, "root"), os.path.join(tmp, "backups")
                os.makedirs(bdir)
                p = _build_tree(root)
                rc, out, err = _call(engine_shim.cmd_create_snapshot, bdir, *args_for(root, p))
                self.assertEqual(rc, 1, label)
                self.assertEqual(out, "", label)
                self.assertIn("[ERR]", err, label)
                self.assertEqual([x for x in os.listdir(bdir) if x.endswith(".tar.gz")], [], label)

    def test_check_space_ok_and_insufficient(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "src")
            os.makedirs(src)
            with open(os.path.join(src, "f"), "wb") as fh:
                fh.write(b"x" * 5000)
            target = os.path.join(tmp, "target")
            rc, _, err = _call(engine_shim.cmd_check_space, target, 0, [src, os.path.join(tmp, "missing")])
            self.assertEqual(rc, 0, err)
            self.assertIn("SPACE_OK required=", err)
            rc, _, err = _call(engine_shim.cmd_check_space, target, 999999999, [src])
            self.assertEqual(rc, 1)
            self.assertIn("快照空间不足", err)


if __name__ == "__main__":
    unittest.main()
