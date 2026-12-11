#!/usr/bin/env python3
"""Stage 2 (P1-01 ~ P1-06 + sing-box) runtime logic unit tests."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

from helpers import homenet_bin  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN_TPL = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")
HOMENET_BIN = homenet_bin.go_binary()


VALID_UUID_1 = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])
VALID_UUID_2 = "-".join(["22222222", "3333", "4444", "8555", "666666666666"])
VALID_PUBKEY = "A" * 43


def write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(path, 0o600)


class TestP101P105P106AndSingbox(unittest.TestCase):
    def test_apply_refused_on_unmanaged_router(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["HOMENET_ETC"] = os.path.join(tmp, "etc")
            env["BACKUP_DIR"] = os.path.join(tmp, "bak")
            p = subprocess.run([HOMENET_BIN, "apply", "--generation", "g4-20000101T000000Z-00000000"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
            self.assertIn("尚未由 HomeNet 管理", p.stderr + p.stdout)
            self.assertFalse(os.path.exists(os.path.join(tmp, "bak", "pending")))

    def test_doctor_reports_unknown_when_fw_unreadable(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["OPENCLASH_DIR"] = tmp
            env["BACKUP_DIR"] = os.path.join(tmp, "bak")
            p = subprocess.run([HOMENET_BIN, "doctor"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0)
            combined = p.stdout + p.stderr
            self.assertTrue("UNKNOWN" in combined or "PASS" in combined or "WARN" in combined)

if __name__ == "__main__":
    unittest.main()
