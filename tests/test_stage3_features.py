#!/usr/bin/env python3
"""Stage 3 (9 core features) unit tests with synthetic credentials only."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

from helpers import homenet_bin  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOMENET = homenet_bin.go_binary()
TLS_MGR = os.path.join(REPO_ROOT, "security", "tls-cert-manager.sh")

SYNTH_UUID_A = "-".join(["aaaaaaaa", "1111", "4222", "8333", "bbbbbbbbbbbb"])
SYNTH_UUID_B = "-".join(["cccccccc", "2222", "4333", "8444", "dddddddddddd"])
SYNTH_PUBKEY = "E" * 43


class TestStage3Features(unittest.TestCase):
    def test_tls_cert_manager_dry_run_and_status(self):
        p_dry = subprocess.run(["bash", TLS_MGR, "issue", "example.invalid", "--dry-run"], capture_output=True, text=True)
        self.assertEqual(p_dry.returncode, 0, p_dry.stderr)
        self.assertIn("dry-run", p_dry.stdout)

        # Generate a temporary self-signed cert to verify status expiry parsing
        with tempfile.TemporaryDirectory() as tmp:
            cdir = os.path.join(tmp, "example.invalid")
            os.makedirs(cdir, mode=0o700)
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "60",
                    "-subj", "/CN=example.invalid",
                    "-keyout", os.path.join(cdir, "privkey.pem"),
                    "-out", os.path.join(cdir, "fullchain.pem"),
                ],
                check=True, capture_output=True,
            )
            os.chmod(os.path.join(cdir, "privkey.pem"), 0o600)
            env = os.environ.copy()
            env["CERT_BASE_DIR"] = tmp
            p_st = subprocess.run(["bash", TLS_MGR, "status", "example.invalid"], env=env, capture_output=True, text=True)
            self.assertEqual(p_st.returncode, 0, p_st.stderr)
            self.assertIn("剩余天数", p_st.stdout)

    def test_backup_prune_and_doctor_native(self):
        with tempfile.TemporaryDirectory() as tmp:
            bdir = os.path.join(tmp, "baks")
            os.makedirs(bdir, mode=0o700)
            for i in range(4):
                p = os.path.join(bdir, f"openclash-backup-2026010{i}-000000.tar.gz")
                with open(p, "wb") as f:
                    f.write(b"dummy")
                with open(p + ".sha256", "w", encoding="utf-8") as f:
                    f.write("0" * 64 + "\n")
                os.utime(p, (1700000000 + i * 10, 1700000000 + i * 10))
            env = os.environ.copy()
            env["BACKUP_DIR"] = bdir
            env["HOMENET_ETC"] = os.path.join(tmp, "etc")
            pr = subprocess.run([HOMENET, "backup", "prune", "--keep", "2"], env=env, capture_output=True, text=True)
            self.assertEqual(pr.returncode, 0, pr.stderr)
            remaining = sorted(x for x in os.listdir(bdir) if x.endswith(".tar.gz"))
            self.assertEqual(remaining, ["openclash-backup-20260102-000000.tar.gz", "openclash-backup-20260103-000000.tar.gz"])
            self.assertFalse(os.path.exists(os.path.join(bdir, "openclash-backup-20260100-000000.tar.gz.sha256")))
            pd = subprocess.run([HOMENET, "doctor", "--offline"], env=env, capture_output=True, text=True)
            self.assertEqual(pd.returncode, 0, pd.stderr)
            self.assertIn("[安全]", pd.stdout + pd.stderr)
            for gone in ("diag", "audit"):
                self.assertEqual(subprocess.run([HOMENET, gone], env=env, capture_output=True, text=True).returncode, 1)


if __name__ == "__main__":
    unittest.main()
