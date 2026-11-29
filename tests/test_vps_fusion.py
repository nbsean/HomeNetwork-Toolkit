#!/usr/bin/env python3
"""Stage 2 VPS fusion unit tests: lossless Docker daemon.json merge and atomic symlink Certbot reconciliation."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TLS_MGR = os.path.join(REPO_ROOT, "security", "tls-cert-manager.sh")


def _gen_self_signed(cert_path: str, key_path: str, cn: str, serial: str):
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "60",
            "-set_serial", serial,
            "-subj", f"/CN={cn}",
            "-addext", f"subjectAltName=DNS:{cn}",
            "-keyout", key_path,
            "-out", cert_path,
        ],
        check=True, capture_output=True,
    )
    os.chmod(key_path, 0o600)
    os.chmod(cert_path, 0o644)


class TestCertbotAtomicReconcile(unittest.TestCase):
    def test_atomic_symlink_switch_mismatch_block_and_pending_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            domain = "vpn.example.invalid"
            cfg_dir = os.path.join(tmp, "letsencrypt")
            live_dir = os.path.join(cfg_dir, "live", domain)
            base_dir = os.path.join(tmp, "ssl_homenet")
            svc_dir = os.path.join(base_dir, domain)
            os.makedirs(live_dir, mode=0o700)
            os.makedirs(svc_dir, mode=0o700)

            # Initial cert (serial 101) in service dir
            _gen_self_signed(os.path.join(svc_dir, "fullchain.pem"), os.path.join(svc_dir, "privkey.pem"), domain, "101")
            # Renewed cert (serial 202) in live dir (simulating external systemd timer)
            _gen_self_signed(os.path.join(live_dir, "fullchain.pem"), os.path.join(live_dir, "privkey.pem"), domain, "202")

            env = os.environ.copy()
            env["CERT_BASE_DIR"] = base_dir
            env["CERTBOT_CONFIG_DIR"] = cfg_dir

            # 1) Mismatched cert/key must be blocked
            bad_live = os.path.join(cfg_dir, "live", "bad.example.invalid")
            bad_svc = os.path.join(base_dir, "bad.example.invalid")
            os.makedirs(bad_live, mode=0o700)
            os.makedirs(bad_svc, mode=0o700)
            _gen_self_signed(os.path.join(bad_svc, "fullchain.pem"), os.path.join(bad_svc, "privkey.pem"), "bad.example.invalid", "11")
            _gen_self_signed(os.path.join(bad_live, "fullchain.pem"), os.path.join(tmp, "other.key"), "bad.example.invalid", "22")
            _gen_self_signed(os.path.join(tmp, "other.crt"), os.path.join(bad_live, "privkey.pem"), "bad.example.invalid", "33")
            p_bad = subprocess.run(
                ["bash", TLS_MGR, "reconcile", "bad.example.invalid", "--reload-cmd", "true"],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(p_bad.returncode, 0)
            self.assertIn("不匹配", p_bad.stderr)

            # 2) Reload failure leaves .renew-pending and exits non-zero, while atomic .current symlink is in place
            p_fail = subprocess.run(
                ["bash", TLS_MGR, "reconcile", domain, "--reload-cmd", "false"],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(p_fail.returncode, 0)
            self.assertIn("RELOAD_FAILED", p_fail.stderr)
            self.assertTrue(os.path.islink(os.path.join(svc_dir, ".current")))
            self.assertTrue(os.path.islink(os.path.join(svc_dir, "fullchain.pem")))
            self.assertTrue(os.path.islink(os.path.join(svc_dir, "privkey.pem")))
            self.assertTrue(os.path.isfile(os.path.join(svc_dir, ".renew-pending")))

            # 3) Retry with succeeding reload command clears .renew-pending and completes reconciliation
            p_ok = subprocess.run(
                ["bash", TLS_MGR, "reconcile", domain, "--reload-cmd", "true"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertIn("RENEWED_DEPLOYED_RELOADED", p_ok.stdout)
            self.assertFalse(os.path.exists(os.path.join(svc_dir, ".renew-pending")))

            # 4) Subsequent run with no change reports NOT_RENEWED
            p_noop = subprocess.run(
                ["bash", TLS_MGR, "reconcile", domain, "--reload-cmd", "true"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(p_noop.returncode, 0, p_noop.stderr)
            self.assertIn("NOT_RENEWED", p_noop.stdout)


if __name__ == "__main__":
    unittest.main()
