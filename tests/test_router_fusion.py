#!/usr/bin/env python3
"""Stage 1 router fusion unit tests: portable export, dual-path probe, flock/state-machine/exit-codes, and statvfs quota."""

from __future__ import annotations

import fcntl
import hashlib
import http.server
import io
import json
import os
import subprocess
import tarfile
import tempfile
import threading
import unittest
import urllib.parse

from helpers import homenet_bin  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOMENET = homenet_bin.go_binary()
MAIN_TPL = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")
BACKUP_MGR = os.path.join(REPO_ROOT, "backup", "backup-manager.sh")

from helpers import engine_shim as engine  # noqa: E402  (PR-G4 C5: python engine removed)

SYNTH_UUID = "-".join(["12345678", "1234", "4123", "8123", "1234567890ab"])
SYNTH_PUBKEY = "F" * 43


class _MockMihomoHandler(http.server.BaseHTTPRequestHandler):
    expected_secret = "MockCtrlSecret12345678"
    fail_auth = False
    fail_relay = False
    empty_airport_providers = False

    def log_message(self, format, *args):
        return

    def do_GET(self):
        # Proxy egress request (absolute URI)
        if self.path.startswith("http://") or self.path.startswith("https://"):
            self.send_response(204)
            self.end_headers()
            return

        auth = self.headers.get("Authorization", "")
        if self.fail_auth or auth != f"Bearer {self.expected_secret}":
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"message":"Unauthorized"}')
            return

        if self.path == "/version":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"version":"v1.19.2"}')
            return

        if self.path == "/providers/proxies":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            ap_proxies = [] if self.empty_airport_providers else [{"name": "HK-01"}]
            payload = {
                "providers": {
                    "airport_primary": {"vehicleType": "HTTP", "proxies": ap_proxies},
                    "landing_nodes": {"vehicleType": "File", "proxies": [{"name": "US-Self-Direct-LAX"}]},
                }
            }
            self.wfile.write(json.dumps(payload).encode("utf-8"))
            return

        decoded = urllib.parse.unquote(self.path)
        if "/delay?" in decoded or "/healthcheck?" in decoded:
            if "Relay" in decoded and self.fail_relay:
                self.send_response(504)
                self.end_headers()
                self.wfile.write(b'{"message":"Timeout"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"delay":42}')
            return

        self.send_response(404)
        self.end_headers()


class TestRealDualPathProbe(unittest.TestCase):
    def setUp(self):
        _MockMihomoHandler.fail_auth = False
        _MockMihomoHandler.fail_relay = False
        _MockMihomoHandler.empty_airport_providers = False
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockMihomoHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _prepare_probe_env(self, tmp):
        sec_dir = os.path.join(tmp, "sec_providers")
        cfg_dir = os.path.join(tmp, "config")
        os.makedirs(sec_dir, mode=0o700)
        os.makedirs(cfg_dir)
        sec = os.path.join(sec_dir, "secrets.yaml")
        landing = os.path.join(sec_dir, "landing_nodes.yaml")
        cfg = os.path.join(cfg_dir, "OpenClash-v3.1.2-Final.yaml")
        with open(sec, "w", encoding="utf-8") as f:
            f.write('controller_secret: "MockCtrlSecret12345678"\n')
        os.chmod(sec, 0o600)
        with open(landing, "w", encoding="utf-8") as f:
            f.write(
                'proxies:\n'
                '  - name: "US-Self-Direct-LAX"\n'
                '    type: vless\n'
                '  - name: "US-Self-Relay-LAX"\n'
                '    type: vless\n'
                '    dialer-proxy: "🚀 机场跳板"\n'
            )
        with open(cfg, "w", encoding="utf-8") as f:
            f.write(
                f'mixed-port: {self.port}\n'
                f'bind-address: "127.0.0.1"\n'
                f'external-controller: "127.0.0.1:{self.port}"\n'
                f'secret: "MockCtrlSecret12345678"\n'
            )
        env = os.environ.copy()
        env.update({
            "OPENCLASH_DIR": tmp,
            "BACKUP_DIR": os.path.join(tmp, "backups"),
            "PROBE_URL": f"http://127.0.0.1:{self.port}/generate_204",
            "PROBE_ATTEMPTS": "1",
            "PROBE_SERVICE_CMD": "true",
        })
        return env, cfg

    def test_probe_pass_401_relay_fail_and_missing_curl(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, cfg = self._prepare_probe_env(tmp)

            # 1) Full PASS
            p_ok = subprocess.run([HOMENET, "probe", cfg], env=env, capture_output=True, text=True)
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            self.assertIn("PASS direct", p_ok.stdout)
            self.assertIn("PASS relay", p_ok.stdout)

            # 2) HTTP 401 -> FAIL controller & NOT_RUN direct/relay
            _MockMihomoHandler.fail_auth = True
            p_401 = subprocess.run([HOMENET, "probe", cfg], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_401.returncode, 0)
            combined_401 = p_401.stdout + p_401.stderr
            self.assertIn("FAIL controller: HTTP=401", combined_401)
            self.assertIn("NOT_RUN direct", combined_401)
            _MockMihomoHandler.fail_auth = False

            # 3) Relay down -> FAIL relay
            _MockMihomoHandler.fail_relay = True
            p_rel = subprocess.run([HOMENET, "probe", cfg], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_rel.returncode, 0)
            self.assertIn("FAIL relay", p_rel.stdout + p_rel.stderr)
            _MockMihomoHandler.fail_relay = False

            # 3b) Empty airport provider (0 proxies -> COMPATIBLE false positive guard) -> FAIL airport-providers
            _MockMihomoHandler.empty_airport_providers = True
            p_ap = subprocess.run([HOMENET, "probe", cfg], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_ap.returncode, 0)
            self.assertIn("FAIL airport-providers", p_ap.stdout + p_ap.stderr)
            _MockMihomoHandler.empty_airport_providers = False

            # 4) Missing curl -> NOT_RUN and non-zero
            env_nocurl = env.copy()
            env_nocurl["PROBE_CURL_BIN"] = "/nonexistent/curl"
            p_nc = subprocess.run([HOMENET, "probe", cfg], env=env_nocurl, capture_output=True, text=True)
            self.assertNotEqual(p_nc.returncode, 0)
            self.assertIn("NOT_RUN controller: curl missing", p_nc.stdout + p_nc.stderr)


class TestTransactionLockQuotaAndExitCodes(unittest.TestCase):
    def test_flock_and_pending_block_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            bdir = os.path.join(tmp, "backups")
            os.makedirs(bdir, mode=0o700)
            env = os.environ.copy()
            env.update({"OPENCLASH_DIR": tmp, "BACKUP_DIR": bdir, "APPLY_ALLOW_NONROOT": "1"})

            # 1) Exclusive flock held -> exit 1
            lock_p = os.path.join(bdir, ".homenet.lock")
            with open(lock_p, "a", encoding="utf-8") as lf:
                fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
                p_lock = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
                self.assertEqual(p_lock.returncode, 1)
                self.assertIn("另一个 homenet 事务", p_lock.stderr)

            # 2) Pending marker present -> exit 1
            with open(os.path.join(bdir, "pending"), "w", encoding="utf-8") as pf:
                pf.write("openclash-backup-20260101-000000.tar.gz\n")
            p_pend = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_pend.returncode, 1)
            self.assertIn("pending", p_pend.stderr)

    def test_statvfs_quota_and_protected_snapshot_prune(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Quota block when requesting absurdly large reserve
            rc = engine.cmd_check_space(tmp, 999999999, [])
            self.assertEqual(rc, 1)

            # Protected snapshots (pending/last) survive prune --keep 2
            bdir = os.path.join(tmp, "baks")
            os.makedirs(bdir, mode=0o700)
            names = [f"openclash-backup-2026010{i}-000000.tar.gz" for i in range(1, 5)]
            for idx, name in enumerate(names):
                p = os.path.join(bdir, name)
                with open(p, "wb") as f:
                    f.write(b"x")
                with open(p + ".sha256", "w", encoding="utf-8") as f:
                    f.write("0" * 64 + "\n")
                os.utime(p, (1700000000 + idx * 10, 1700000000 + idx * 10))
            # Mark the two OLDEST snapshots as pending & last
            with open(os.path.join(bdir, "pending"), "w", encoding="utf-8") as f:
                f.write(names[0] + "\n")
            with open(os.path.join(bdir, "last"), "w", encoding="utf-8") as f:
                f.write(names[1] + "\n")

            env = os.environ.copy()
            env["BACKUP_DIR"] = bdir
            pr = subprocess.run(["bash", BACKUP_MGR, "prune", "--keep", "2"], env=env, capture_output=True, text=True)
            self.assertEqual(pr.returncode, 0, pr.stderr)
            remaining = set(x for x in os.listdir(bdir) if x.endswith(".tar.gz"))
            self.assertIn(names[0], remaining)
            self.assertIn(names[1], remaining)

    def test_rollback_exit_code_3_on_corrupt_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            bdir = os.path.join(tmp, "backups")
            os.makedirs(bdir, mode=0o700)
            snap = os.path.join(bdir, "openclash-backup-20260101-000000.tar.gz")
            with open(snap, "wb") as f:
                f.write(b"corrupt")
            with open(snap + ".sha256", "w", encoding="utf-8") as f:
                f.write("0" * 64 + "\n")
            with open(os.path.join(bdir, "pending"), "w", encoding="utf-8") as f:
                f.write(os.path.basename(snap) + "\n")
            env = os.environ.copy()
            env.update({"BACKUP_DIR": bdir, "RESTORE_ROOT": tmp})
            p = subprocess.run([HOMENET, "rollback"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 3)
            self.assertIn("RESTORE_FAILED", p.stderr)
            # pending must remain for retry
            self.assertTrue(os.path.isfile(os.path.join(bdir, "pending")))


if __name__ == "__main__":
    unittest.main()
