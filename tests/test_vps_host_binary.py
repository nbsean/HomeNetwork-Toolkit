# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline fresh-install checks for the two pinned native engine layouts."""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / "vps" / "node-manager.sh"


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux host installer")
class HostBinaries(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.ns = {}
        # Only define functions; no CLI dispatch, package manager or external service.
        script = SCRIPT.read_text().split("<<'PY'\n", 1)[1].rsplit("\nmain()\nPY", 1)[0]
        with patch.object(sys, "argv", ["test", self.root.name]):
            exec(compile(script, str(SCRIPT), "exec"), self.ns)
        self.ns["FAKE"] = False
        self.ns["run"] = self.version
        self.executed = []
        self.rc = 0
        self.machine = "arm64"
        self.fake = type("Machine", (), {"machine": self.machine})()

    def version(self, args):
        exe, verb = args
        self.assertEqual(verb, "version")
        self.assertTrue(os.access(exe, os.X_OK))
        self.assertFalse(self.path.exists(), "published before version check")
        self.executed.append(Path(exe).name)
        return self.rc, ""

    def install(self, engine, *, wrong_digest=False, binary=None):
        ver = self.ns["VERSIONS"][engine]
        self.path = Path(self.ns["host_bin"](engine, ver))
        arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(self.fake.machine, self.fake.machine)
        url, digest, member = self.ns["BIN_SRC"][engine][arch]
        self.assertEqual(len(digest), 64)
        arm = arch == "aarch64"
        self.assertEqual("arm64" in url, arm)
        if binary is None:
            machine = 183 if arm else 62
            binary = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little")
        src = io.BytesIO()
        if url.endswith(".zip"):
            with zipfile.ZipFile(src, "w") as archive:
                archive.writestr(member, binary)
        else:
            with tarfile.open(fileobj=src, mode="w:gz") as archive:
                info = tarfile.TarInfo(member)
                info.size = len(binary)
                archive.addfile(info, io.BytesIO(binary))
        checksum = "0" * 64 if wrong_digest else hashlib.sha256(src.getvalue()).hexdigest()
        src.seek(0)
        with patch.object(os, "uname", return_value=self.fake), \
                patch.dict(self.ns["BIN_SRC"][engine], {arch: (url, checksum, member)}), \
                patch("urllib.request.urlopen", return_value=src) as fetch:
            path = self.ns["install_bin"](engine, ver)
            fetch.assert_called_once_with(url, timeout=120)
            self.assertEqual(Path(path).read_bytes(), binary)
            self.assertEqual(self.ns["install_bin"](engine, ver), path)
            self.assertEqual(fetch.call_count, 1, "verified cache downloaded again")

    def test_arch_aliases_both_engines(self):
        for arch in ("arm64", "aarch64", "amd64", "x86_64"):
            for engine in ("xray", "sing-box"):
                with self.subTest(machine=arch, engine=engine):
                    self.fake.machine = arch
                    self.install(engine)
                    self.assertEqual(self.executed.pop(), engine)
                    self.path.unlink()

    def test_wrong_architecture_and_bad_digest_are_never_launched(self):
        for kw in ({"binary": b"\x7fELF\x02\x01" + bytes(12) + b">\0"}, {"wrong_digest": True}):
            with self.subTest(kw=kw), self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.install("xray", **kw)
            self.assertEqual(self.executed, [])
            self.assertEqual(list(self.path.parent.iterdir()), [])

    def test_failed_binary_does_not_remove_sibling_files(self):
        self.rc = 1
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.install("sing-box")
        sibling = self.path.parent / "untouched"
        sibling.write_text("keep")
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.install("sing-box")
        self.assertEqual(list(self.path.parent.iterdir()), [sibling])

    def test_cache_for_other_architecture_rejected_without_replacement(self):
        self.install("xray")
        previous = self.path.read_bytes()
        self.fake.machine = "amd64"
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.install("xray")
        self.assertEqual(self.path.read_bytes(), previous)
        self.assertEqual(len(self.executed), 1)
