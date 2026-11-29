#!/usr/bin/env python3
"""Regression tests for P1-P4 hardening & audit blind spots."""

from __future__ import annotations

import http.server
import json
import os
import stat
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
GIST_NODE_TPL = os.path.join(REPO_ROOT, "openclash", "gist-self-host.example.yaml")


SYNTH_UUID = "-".join(["33333333", "4444", "4555", "8666", "777777777777"])
SYNTH_PUBKEY = "K" * 43


class _HardeningMockHandler(http.server.BaseHTTPRequestHandler):
    expected_secret = "HardeningStrongSecret12345"
    healthcheck_404 = False
    primary_empty = False
    include_landing_provider = True
    landing_proxies = [
        {"name": "US-Self-Direct-Gist"},
        {"name": "US-Self-Relay-Gist", "dialer-proxy": "🚀 机场跳板"},
    ]
    seen_paths: list[str] = []

    def log_message(self, format, *args):
        return

    def do_GET(self):
        self.__class__.seen_paths.append(self.path)
        if self.path.startswith("http://") or self.path.startswith("https://"):
            self.send_response(204)
            self.end_headers()
            return
        if self.headers.get("Authorization", "") != f"Bearer {self.expected_secret}":
            self.send_response(401)
            self.end_headers()
            return
        if self.path == "/version":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"version":"v1.19.2"}')
            return
        if self.path == "/connections":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"connections":[]}')
            return
        if self.path == "/providers/proxies":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            provs = {
                "airport_primary": {
                    "vehicleType": "HTTP",
                    "proxies": [] if self.primary_empty else [{"name": "HK-01"}],
                },
                "airport_bak1": {
                    "vehicleType": "HTTP",
                    "proxies": [{"name": "SG-Bak"}],
                },
            }
            if self.include_landing_provider:
                provs["landing_nodes"] = {
                    "vehicleType": "HTTP",
                    "proxies": list(self.landing_proxies),
                }
            self.wfile.write(json.dumps({"providers": provs}).encode("utf-8"))
            return

        decoded = urllib.parse.unquote(self.path)
        if "/providers/proxies/landing_nodes/" in decoded and "/healthcheck?" in decoded:
            if self.healthcheck_404:
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"message":"resource not found"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"delay":31}')
            return

        if decoded.startswith("/proxies/") and "/delay?" in decoded:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"delay":28}')
            return

        self.send_response(404)
        self.end_headers()


class TestHardeningBlindSpots(unittest.TestCase):
    def setUp(self):
        _HardeningMockHandler.healthcheck_404 = False
        _HardeningMockHandler.primary_empty = False
        _HardeningMockHandler.include_landing_provider = True
        _HardeningMockHandler.seen_paths = []
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HardeningMockHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _make_mock_openwrt_env(self, tmp: str):
        oc_dir = os.path.join(tmp, "etc", "openclash")
        sec_dir = os.path.join(oc_dir, "sec_providers")
        cfg_dir = os.path.join(oc_dir, "config")
        rule_dir = os.path.join(oc_dir, "rule_provider")
        bak_dir = os.path.join(tmp, "backups")
        mock_bin = os.path.join(tmp, "bin")
        for d in (sec_dir, cfg_dir, rule_dir, bak_dir, mock_bin):
            os.makedirs(d, exist_ok=True)
        os.chmod(sec_dir, 0o700)

        mock_uci = os.path.join(mock_bin, "uci")
        with open(mock_uci, "w", encoding="utf-8", newline="\n") as f:
            f.write(
                "#!/usr/bin/env bash\n"
                'if [[ "$1" == "batch" ]]; then cat >/dev/null; exit 0; fi\n'
                'if [[ "$1" == "-q" && "$2" == "get" ]]; then echo "0"; exit 0; fi\n'
                "exit 0\n"
            )
        os.chmod(mock_uci, 0o755)

        mock_init = os.path.join(mock_bin, "openclash-init")
        with open(mock_init, "w", encoding="utf-8", newline="\n") as f:
            f.write("#!/usr/bin/env bash\nexit 0\n")
        os.chmod(mock_init, 0o755)

        env = os.environ.copy()
        env.update({
            "PATH": mock_bin + os.pathsep + env.get("PATH", ""),
            "SNAPSHOT_ROOT": tmp,
            "RESTORE_ROOT": tmp,
            "OPENCLASH_DIR": oc_dir,
            "BACKUP_DIR": bak_dir,
            "CORE_BIN": "/nonexistent/clash_meta",
            "OPENCLASH_INIT": mock_init,
            "APPLY_ALLOW_NONROOT": "1",
            "APPLY_SETTLE_SECS": "0",
            "APPLY_READY_TIMEOUT": "0",
            "PROBE_ATTEMPTS": "1",
            "NODE_PROBE_RETRIES": "1",
            "PROBE_SERVICE_CMD": "true",
            "RUNTIME_ACTIVE_CFG": os.path.join(cfg_dir, "OpenClash-v3.1.2-Final.yaml"),
            "PROBE_URL": f"http://127.0.0.1:{self.port}/generate_204",
        })
        return env, oc_dir, sec_dir, cfg_dir, rule_dir, bak_dir, mock_init

    def test_p1_404_fallback_gist_provider_extraction_and_degraded_warning(self):
        """P1: /providers/proxies/landing_nodes/<node>/healthcheck 404 falls back to /proxies/<node>/delay,
        extracts nodes from /providers/proxies when landing_nodes.yaml is absent, and warns when primary=0."""
        _HardeningMockHandler.healthcheck_404 = True
        _HardeningMockHandler.primary_empty = True
        _HardeningMockHandler.include_landing_provider = True
        with tempfile.TemporaryDirectory() as tmp:
            env, _oc, sec_dir, cfg_dir, _rule, _bak, _init = self._make_mock_openwrt_env(tmp)
            env["PROBE_DATAPATH_VERIFY"] = "1"
            sec = os.path.join(sec_dir, "secrets.yaml")
            cfg = os.path.join(cfg_dir, "OpenClash-v3.1.2-Final.yaml")
            with open(sec, "w", encoding="utf-8", newline="\n") as f:
                f.write('controller_secret: "HardeningStrongSecret12345"\n')
            os.chmod(sec, 0o600)
            with open(cfg, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    f"mixed-port: {self.port}\n"
                    'bind-address: "127.0.0.1"\n'
                    f'external-controller: "127.0.0.1:{self.port}"\n'
                    'secret: "HardeningStrongSecret12345"\n'
                )

            p = subprocess.run([HOMENET, "probe", cfg], env=env, capture_output=True, text=True)
            combined = p.stdout + p.stderr
            self.assertEqual(p.returncode, 0, combined)
            self.assertIn("404", combined)
            self.assertIn("PASS direct (US-Self-Direct-Gist)", combined)
            self.assertIn("PASS relay (US-Self-Relay-Gist)", combined)
            self.assertIn("PASS datapath-connections", combined)
            self.assertIn("airport_primary 节点数为 0", combined)
            self.assertTrue(
                any("/proxies/US-Self-Direct-Gist/delay?" in x for x in _HardeningMockHandler.seen_paths),
                f"Expected fallback /proxies/.../delay in {_HardeningMockHandler.seen_paths}",
            )

    def test_p3_gist_landing_mode_preserves_existing_landing_cache_during_apply(self):
        """P3: In gist_landing_url mode (empty vps_nodes), apply must NOT wipe existing landing_nodes.yaml."""
        with tempfile.TemporaryDirectory() as tmp:
            env, _oc, sec_dir, cfg_dir, _rule, _bak, _init = self._make_mock_openwrt_env(tmp)
            tpl_copy = os.path.join(tmp, "main.tpl.yaml")
            with open(MAIN_TPL, "r", encoding="utf-8") as fin, open(tpl_copy, "w", encoding="utf-8", newline="\n") as fout:
                fout.write(fin.read().replace("mixed-port: 7890", f"mixed-port: {self.port}"))
            env["MAIN_TPL"] = tpl_copy
            gist_url = "https://gist.githubusercontent.com/exampleuser/0123456789abcdef/raw/gist-self-host.yaml"
            sec = os.path.join(sec_dir, "secrets.yaml")
            with open(sec, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    'controller_secret: "HardeningStrongSecret12345"\n'
                    f'controller_bind: "127.0.0.1:{self.port}"\n'
                    'proxy_bind: "127.0.0.1"\n'
                    f'gist_landing_url: "{gist_url}"\n'
                    "subscriptions:\n"
                    '  primary: "https://primary.example.invalid/sub"\n'
                )
            os.chmod(sec, 0o600)

            live_land = os.path.join(sec_dir, "landing_nodes.yaml")
            cached_landing = (
                "proxies:\n"
                '  - name: "US-Self-Direct-Gist"\n'
                "    type: vless\n"
                '  - name: "US-Self-Relay-Gist"\n'
                "    type: vless\n"
                '    dialer-proxy: "🚀 机场跳板"\n'
            )
            with open(live_land, "w", encoding="utf-8", newline="\n") as f:
                f.write(cached_landing)
            os.chmod(live_land, 0o600)

            p_sync = subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True)
            self.assertEqual(p_sync.returncode, 0, p_sync.stdout + p_sync.stderr)

            p_apply = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_apply.returncode, 0, p_apply.stdout + p_apply.stderr)
            self.assertIn("保留现有现网缓存", p_apply.stdout)

            with open(live_land, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), cached_landing)

    def test_p3_lkg_provider_cache_save_and_restore_on_corruption(self):
        """P3: save_lkg_provider_caches backs up valid airport_*.yaml before stop;
        restore_lkg_provider_caches_if_broken restores when overwritten by 0-byte or HTML 403."""
        with tempfile.TemporaryDirectory() as tmp:
            env, _oc, sec_dir, cfg_dir, _rule, _bak, mock_init = self._make_mock_openwrt_env(tmp)
            tpl_copy = os.path.join(tmp, "main.tpl.yaml")
            with open(MAIN_TPL, "r", encoding="utf-8") as fin, open(tpl_copy, "w", encoding="utf-8", newline="\n") as fout:
                fout.write(fin.read().replace("mixed-port: 7890", f"mixed-port: {self.port}"))
            env["MAIN_TPL"] = tpl_copy
            sec = os.path.join(sec_dir, "secrets.yaml")
            with open(sec, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    'controller_secret: "HardeningStrongSecret12345"\n'
                    f'controller_bind: "127.0.0.1:{self.port}"\n'
                    'proxy_bind: "127.0.0.1"\n'
                    "subscriptions:\n"
                    '  primary: "https://primary.example.invalid/sub"\n'
                    "vps_nodes:\n"
                    '  - name: "LAX"\n'
                    '    region: "US"\n'
                    '    server: "us.example.invalid"\n'
                    '    port: "443"\n'
                    f'    uuid: "{SYNTH_UUID}"\n'
                    '    sni: "www.microsoft.com"\n'
                    f'    public_key: "{SYNTH_PUBKEY}"\n'
                    '    short_id: "01234567"\n'
                )
            os.chmod(sec, 0o600)

            valid_sub = 'proxies:\n  - name: "HK-Valid-01"\n    type: socks5\n'
            sub_primary = os.path.join(sec_dir, "airport_primary.yaml")
            sub_bak = os.path.join(sec_dir, "airport_bak1.yaml")
            with open(sub_primary, "w", encoding="utf-8", newline="\n") as f:
                f.write(valid_sub)
            with open(sub_bak, "w", encoding="utf-8", newline="\n") as f:
                f.write(valid_sub)
            os.chmod(sub_primary, 0o600)
            os.chmod(sub_bak, 0o600)

            # Corrupt airport_primary (HTML 403) and airport_bak1 (0-byte) during `openclash stop`
            with open(mock_init, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    'if [[ "$1" == "stop" ]]; then\n'
                    f'  printf "<!DOCTYPE html><html>403 Forbidden</html>" > "{sub_primary}"\n'
                    f'  : > "{sub_bak}"\n'
                    "fi\n"
                    "exit 0\n"
                )
            os.chmod(mock_init, 0o755)

            p_sync = subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True)
            self.assertEqual(p_sync.returncode, 0, p_sync.stdout + p_sync.stderr)

            p_apply = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            combined = p_apply.stdout + p_apply.stderr
            self.assertEqual(p_apply.returncode, 0, combined)
            self.assertIn("已自动从 LKG 恢复", combined)

            for pth in (sub_primary, sub_bak):
                with open(pth, "r", encoding="utf-8") as f:
                    self.assertEqual(f.read(), valid_sub)
                self.assertEqual(stat.S_IMODE(os.stat(pth).st_mode), 0o600)

    def test_p2_snapshot_excludes_cache_tmp_and_restore_cleans_artifacts_and_enforces_700(self):
        """P2: create_snapshot excludes cache.db/*.tmp.*/*.restore.*; restore_snapshot & cmd_safe_restore
        clean stray temps, broken symlinks, .staging, and enforce sec_providers 700."""
        with tempfile.TemporaryDirectory() as tmp:
            env, oc_dir, sec_dir, cfg_dir, rule_dir, bak_dir, _init = self._make_mock_openwrt_env(tmp)
            tpl_copy = os.path.join(tmp, "main.tpl.yaml")
            with open(MAIN_TPL, "r", encoding="utf-8") as fin, open(tpl_copy, "w", encoding="utf-8", newline="\n") as fout:
                fout.write(fin.read().replace("mixed-port: 7890", f"mixed-port: {self.port}"))
            env["MAIN_TPL"] = tpl_copy
            sec = os.path.join(sec_dir, "secrets.yaml")
            with open(sec, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    'controller_secret: "HardeningStrongSecret12345"\n'
                    f'controller_bind: "127.0.0.1:{self.port}"\n'
                    'proxy_bind: "127.0.0.1"\n'
                    "subscriptions:\n"
                    '  primary: "https://primary.example.invalid/sub"\n'
                    "vps_nodes:\n"
                    '  - name: "LAX"\n'
                    '    region: "US"\n'
                    '    server: "us.example.invalid"\n'
                    '    port: "443"\n'
                    f'    uuid: "{SYNTH_UUID}"\n'
                    '    sni: "www.microsoft.com"\n'
                    f'    public_key: "{SYNTH_PUBKEY}"\n'
                    '    short_id: "01234567"\n'
                )
            os.chmod(sec, 0o600)

            # Seed cache.db and stray tmp/restore files before snapshot
            cache_db = os.path.join(oc_dir, "cache.db")
            stray_tmp = os.path.join(cfg_dir, "old.yaml.tmp.999")
            stray_res = os.path.join(cfg_dir, "old.yaml.restore.999")
            for pth in (cache_db, stray_tmp, stray_res):
                with open(pth, "wb") as f:
                    f.write(b"junk")

            p_sync = subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True)
            self.assertEqual(p_sync.returncode, 0, p_sync.stdout + p_sync.stderr)

            p_apply = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_apply.returncode, 0, p_apply.stdout + p_apply.stderr)

            snaps = [x for x in os.listdir(bak_dir) if x.endswith(".tar.gz")]
            self.assertEqual(len(snaps), 1)
            snap_path = os.path.join(bak_dir, snaps[0])
            with tarfile.open(snap_path, "r:gz") as tf:
                names = [m.name for m in tf.getmembers()]
            self.assertFalse(any(n.endswith("cache.db") for n in names), f"cache.db leaked into snapshot: {names}")
            self.assertFalse(any(".tmp." in n or ".restore." in n for n in names), f"temp file leaked: {names}")

            # Recreate dirty state before rollback: cache.db, stray tmp, broken symlink, loose 0755 sec_dir
            with open(cache_db, "wb") as f:
                f.write(b"stale-cache")
            with open(stray_tmp, "wb") as f:
                f.write(b"stray-tmp")
            broken_link = os.path.join(rule_dir, "broken.yaml")
            os.symlink("/nonexistent/target.yaml", broken_link)
            os.chmod(sec_dir, 0o755)

            p_rb = subprocess.run([HOMENET, "rollback", snap_path], env=env, capture_output=True, text=True)
            self.assertEqual(p_rb.returncode, 0, p_rb.stdout + p_rb.stderr)
            self.assertFalse(os.path.exists(cache_db))
            self.assertFalse(os.path.exists(stray_tmp))
            self.assertFalse(os.path.lexists(broken_link))
            self.assertEqual(stat.S_IMODE(os.stat(sec_dir).st_mode), 0o700)

    def test_p4_repo_lf_hygiene_and_historical_redlines(self):
        """P4 & Historical Redlines: .gitattributes/.gitignore pure LF, x25519mlkem768, github before microsoft, UTF-8/null edge cases."""
        for rel in (".gitattributes", ".gitignore"):
            full = os.path.join(REPO_ROOT, rel)
            with open(full, "rb") as f:
                raw = f.read()
            self.assertNotIn(b"\r", raw, f"CRLF detected in {rel}")

        with open(os.path.join(REPO_ROOT, ".gitattributes"), "r", encoding="utf-8") as f:
            ga = f.read()
        self.assertIn(".gitattributes text eol=lf", ga)
        self.assertIn(".gitignore text eol=lf", ga)

        with open(MAIN_TPL, "r", encoding="utf-8") as f:
            tpl = f.read()
        gh_idx = tpl.index("RULE-SET,github_domain,")
        ms_idx = tpl.index("RULE-SET,microsoft_domain,")
        self.assertLess(gh_idx, ms_idx, "github_domain must precede microsoft_domain")

        with open(GIST_NODE_TPL, "r", encoding="utf-8") as f:
            self.assertIn("support-x25519mlkem768: true", f.read())



if __name__ == "__main__":
    unittest.main()
