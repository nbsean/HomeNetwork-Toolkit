# SPDX-License-Identifier: GPL-3.0-or-later
"""The deployed VPS helper must stay reproducible without any runtime modules."""
from __future__ import annotations
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest


VPS = Path(__file__).resolve().parents[1] / "vps"


class TestNodeManagerBundle(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.src = self.root / "node-manager"
        shutil.copytree(VPS / "node-manager", self.src)
        self.script = self.root / "node-manager.sh"

    def build(self, *flags, success=True):
        r = subprocess.run([sys.executable, "-B", str(self.src / "build.py"), *flags],
                           cwd=self.root, capture_output=True, timeout=10)
        self.assertEqual(r.returncode == 0, success, r.stderr.decode())
        return r.stdout

    def test_single_file_only_written_on_change(self):
        expected = (VPS / "node-manager.sh").read_bytes()
        self.assertEqual(self.build("--stdout"), expected)
        self.assertFalse(self.script.exists())
        self.build("--write")
        self.assertEqual(self.script.read_bytes(), expected)
        os.utime(self.script, (946684800, 946684800))
        self.build()
        self.build("--write")
        self.assertEqual(self.script.stat().st_mtime, 946684800)
        with (self.src / "host.py").open("ab") as f:
            f.write(b"\n# test-only edit\n")
        self.build(success=False)
        self.assertEqual(self.script.read_bytes(), expected)
        self.build("--write")
        self.assertIn(b"# test-only edit\n", self.script.read_bytes())
        self.assertEqual(self.script.read_bytes(), self.build("--stdout"))

    def test_invalid_input_does_not_replace_last_script(self):
        self.build("--write")
        expected = self.script.read_bytes()
        target = self.src / "actions.py"
        valid = target.read_bytes()
        target.write_bytes(valid.replace(b"from __future__ import annotations\n", b"", 1))
        self.build("--write", success=False)
        self.assertEqual(self.script.read_bytes(), expected)
        for invalid in (b"PY\n", b"if True:\n", b"#\x7f\n", b"#" + b"x" * (128 << 10) + b"\n"):
            target.write_bytes(valid + invalid)
            self.build("--write", success=False)
            self.assertEqual(self.script.read_bytes(), expected)
        target.write_bytes(valid)
        (self.src / "unlisted.py").write_bytes(b"# unlisted code must not be silently skipped\n")
        self.build("--write", success=False)
        self.assertEqual(self.script.read_bytes(), expected)
