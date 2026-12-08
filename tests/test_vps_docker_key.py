# SPDX-License-Identifier: GPL-3.0-or-later
"""The Docker apt key is trusted only with Docker's published fingerprint (vps/node-manager.sh)."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "vps", "node-manager.sh")
FX = os.path.join(HERE, "fixtures", "docker-key")


class DockerKeyTest(unittest.TestCase):
    def check(self, path: str) -> subprocess.CompletedProcess:
        root = tempfile.mkdtemp()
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

    def test_install_path_checks_before_trusting(self) -> None:
        src = open(SCRIPT).read()
        i = src.index("def ensure_docker():")
        body = src[i:src.index("\ndef ", i + 10)]
        self.assertLess(body.index("openpgp_fpr("), body.index("os.replace(key + \".new\", key)"))
        self.assertLess(body.index("os.replace(key + \".new\", key)"), body.index("sources.list.d/docker.list"))


if __name__ == "__main__":
    unittest.main()
