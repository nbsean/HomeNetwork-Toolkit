# SPDX-License-Identifier: GPL-3.0-or-later
"""The Docker apt key is trusted only with Docker's published fingerprint (vps/node-manager.sh)."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "vps", "node-manager.sh")
FX = os.path.join(HERE, "fixtures", "docker-key")


class DockerKeyTest(unittest.TestCase):
    def check(self, path: str) -> subprocess.CompletedProcess:
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=root, HOMENET_NODES_FAKE="1", HOMENET_NODES_CHECK_KEY=path)
        return subprocess.run(["sh", SCRIPT, "list", "--vps-id", "1"], env=env, capture_output=True, text=True, timeout=60)

    def test_docker_key_accepted(self) -> None:
        p = self.check(os.path.join(FX, "docker.asc"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("docker-key ok", p.stdout)

    def test_other_key_refused(self) -> None:
        p = self.check(os.path.join(FX, "other.asc"))
        self.assertEqual(p.returncode, 10)
        self.assertIn("docker-key mismatch", p.stdout)

    def test_extra_primary_key_refused(self) -> None:
        """the Docker key with another key appended (apt would trust both)"""
        p = self.check(os.path.join(FX, "docker-plus-other.asc"))
        self.assertEqual(p.returncode, 10)

    def test_garbage_refused(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".asc", delete=False) as f:
            f.write("<html>captive portal</html>\n")
        p = self.check(f.name)
        self.assertEqual(p.returncode, 10)

    def _tmp(self, data: bytes) -> str:
        with tempfile.NamedTemporaryFile("wb", suffix=".asc", delete=False) as f:
            f.write(data)
        self.addCleanup(os.unlink, f.name)
        return f.name

    def _read(self, name: str) -> bytes:
        return Path(FX, name).read_bytes()

    def test_second_armor_block_refused(self) -> None:
        """cat docker.asc other.asc: gpg / apt load both blocks"""
        p = self.check(self._tmp(self._read("docker.asc") + b"\n" + self._read("other.asc")))
        self.assertEqual(p.returncode, 10)

    def test_text_outside_the_block_refused(self) -> None:
        for data in (b"junk\n" + self._read("docker.asc"), self._read("docker.asc") + b"junk\n"):
            self.assertEqual(self.check(self._tmp(data)).returncode, 10)

    def test_missing_end_or_bad_checksum_refused(self) -> None:
        d = self._read("docker.asc")
        no_end = b"\n".join(x for x in d.split(b"\n") if not x.startswith(b"-----END"))
        self.assertEqual(self.check(self._tmp(no_end)).returncode, 10)
        lines = d.split(b"\n")
        ci = max(i for i, x in enumerate(lines) if x.startswith(b"="))
        lines[ci] = b"=AAAA"
        self.assertEqual(self.check(self._tmp(b"\n".join(lines))).returncode, 10)

    def test_binary_refused_cleanly(self) -> None:
        p = self.check(self._tmp(b"\xff\xfe\x00\x99binary\xc3\x28"))
        self.assertEqual(p.returncode, 10)
        self.assertIn("docker-key mismatch", p.stdout)
        self.assertNotIn("Traceback", p.stderr)

    def test_blank_lines_around_and_crlf_accepted(self) -> None:
        d = self._read("docker.asc")
        self.assertEqual(self.check(self._tmp(b"\n\n" + d.replace(b"\n", b"\r\n") + b"\n\n")).returncode, 0)

    def test_install_path_checks_before_trusting(self) -> None:
        src = Path(SCRIPT).read_text(encoding="utf-8")
        i = src.index("def ensure_docker():")
        body = src[i:src.index("\ndef ", i + 10)]
        self.assertLess(body.index("key_file_fpr("), body.index("os.replace(key + \".new\", key)"))
        self.assertLess(body.index("os.replace(key + \".new\", key)"), body.index("sources.list.d/docker.list"))


if __name__ == "__main__":
    unittest.main()
