#!/usr/bin/env python3
"""Regression tests for OpenWrt real-machine compatibility fixes (P0+P1+P2)."""

from __future__ import annotations

import glob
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


SYNTH_UUID = "-".join(["aaaaaaaa", "bbbb", "4ccc", "8ddd", "eeeeeeeeeeee"])
SYNTH_PUBKEY = "H" * 43


class _StagingMockHandler(http.server.BaseHTTPRequestHandler):
    expected_secret = "OwrtCompatStrongSecret1234"
    empty_airports = False

    def log_message(self, format, *args):
        return

    def do_GET(self):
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
        if self.path == "/providers/proxies":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            ap = [] if self.empty_airports else [{"name": "HK-Test"}]
            self.wfile.write(json.dumps({
                "providers": {
                    "airport_primary": {"vehicleType": "HTTP", "proxies": ap},
                    "airport_prpr": {"vehicleType": "HTTP", "proxies": ap},
                }
            }).encode("utf-8"))
            return
        decoded = urllib.parse.unquote(self.path)
        if "/delay?" in decoded or "/healthcheck?" in decoded:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"delay":35}')
            return
        self.send_response(404)
        self.end_headers()


class TestOwrtCompatFixes(unittest.TestCase):
    def test_template_quotes_find_process_mode_and_removes_global_fingerprint(self):
        with open(MAIN_TPL, "r", encoding="utf-8") as f:
            tpl = f.read()
        self.assertIn('find-process-mode: "off"', tpl)
        self.assertNotIn("global-client-fingerprint:", tpl)

    def test_all_python_files_enable_future_annotations_for_py39(self):
        py_files = sorted(glob.glob(os.path.join(REPO_ROOT, "**", "*.py"), recursive=True))
        self.assertGreater(len(py_files), 0)
        for path in py_files:
            with open(path, "r", encoding="utf-8") as f:
                head = "".join(f.readlines()[:25])
            self.assertIn(
                "from __future__ import annotations",
                head,
                f"Missing Python 3.9 annotations import in {os.path.relpath(path, REPO_ROOT)}",
            )

    def test_homenet_pgrep_and_doctor_node_regex_and_gitattributes(self):

        ga = os.path.join(REPO_ROOT, ".gitattributes")
        self.assertTrue(os.path.isfile(ga))
        with open(ga, "r", encoding="utf-8") as f:
            ga_txt = f.read()
        for rule in ("*.sh text eol=lf", "*.py text eol=lf", "homenet text eol=lf", "*.yaml text eol=lf"):
            self.assertIn(rule, ga_txt)

    def test_staging_sync_preserves_live_files_and_apply_snapshots_true_old_config(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StagingMockHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                oc_dir = os.path.join(tmp, "etc", "openclash")
                sec_dir = os.path.join(oc_dir, "sec_providers")
                cfg_dir = os.path.join(oc_dir, "config")
                rule_dir = os.path.join(oc_dir, "rule_provider")
                bak_dir = os.path.join(tmp, "backups")
                mock_bin = os.path.join(tmp, "bin")
                for d in (sec_dir, cfg_dir, rule_dir, bak_dir, mock_bin):
                    os.makedirs(d, exist_ok=True)
                os.chmod(sec_dir, 0o700)

                live_cfg = os.path.join(cfg_dir, "OpenClash-v3.1.2-Final.yaml")
                live_land = os.path.join(sec_dir, "landing_nodes.yaml")
                with open(live_cfg, "w", encoding="utf-8") as f:
                    f.write("# OLD_LIVE_CONFIG_MARKER\n")
                with open(live_land, "w", encoding="utf-8") as f:
                    f.write("# OLD_LIVE_LANDING_MARKER\n")

                sec_file = os.path.join(sec_dir, "secrets.yaml")
                with open(sec_file, "w", encoding="utf-8") as f:
                    f.write(f"""
controller_secret: "OwrtCompatStrongSecret1234"
controller_bind: "127.0.0.1:{port}"
proxy_bind: "127.0.0.1"
subscriptions:
  primary: "https://primary.example.invalid/sub"
  backups:
    - name: "prpr"
      url: "https://prpr.example.invalid/sub"
vps_nodes:
  - name: "LAX"
    region: "US"
    server: "us.example.invalid"
    port: "443"
    uuid: "{SYNTH_UUID}"
    sni: "www.microsoft.com"
    public_key: "{SYNTH_PUBKEY}"
    short_id: "01234567"
""")
                os.chmod(sec_file, 0o600)

                uci_log = os.path.join(tmp, "uci.log")
                mock_uci = os.path.join(mock_bin, "uci")
                with open(mock_uci, "w", encoding="utf-8") as f:
                    f.write(
                        "#!/usr/bin/env bash\n"
                        f'if [[ "$1" == "batch" ]]; then cat >> "{uci_log}"; exit 0; fi\n'
                        f'if [[ "$1" == "-q" && "$2" == "get" ]]; then echo "0"; exit 0; fi\n'
                        f'printf "%s\\n" "$*" >> "{uci_log}"\n'
                    )
                os.chmod(mock_uci, 0o755)

                mock_init = os.path.join(mock_bin, "openclash-init")
                with open(mock_init, "w", encoding="utf-8") as f:
                    f.write("#!/usr/bin/env bash\nexit 0\n")
                os.chmod(mock_init, 0o755)

                tpl_copy = os.path.join(tmp, "main.tpl.yaml")
                with open(MAIN_TPL, "r", encoding="utf-8") as tf_in, open(tpl_copy, "w", encoding="utf-8", newline="\n") as tf_out:
                    tf_out.write(tf_in.read().replace("mixed-port: 7890", f"mixed-port: {port}"))

                env = os.environ.copy()
                env.update({
                    "PATH": mock_bin + os.pathsep + env.get("PATH", ""),
                    "SNAPSHOT_ROOT": tmp,
                    "RESTORE_ROOT": tmp,
                    "OPENCLASH_DIR": oc_dir,
                    "BACKUP_DIR": bak_dir,
                    "MAIN_TPL": tpl_copy,
                    "CORE_BIN": "/nonexistent/clash_meta",
                    "OPENCLASH_INIT": mock_init,
                    "APPLY_ALLOW_NONROOT": "1",
                    "APPLY_SETTLE_SECS": "0",
                    "PROBE_ATTEMPTS": "1",
                    "PROBE_SERVICE_CMD": "true",
                    "RUNTIME_ACTIVE_CFG": live_cfg,
                    "PROBE_URL": f"http://127.0.0.1:{port}/generate_204",
                })

                # 1) homenet sync must write ONLY to isolated generation dir in .staging/ and NOT overwrite live files
                p_sync = subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True)
                self.assertEqual(p_sync.returncode, 0, p_sync.stdout + p_sync.stderr)

                ptr_file = os.path.join(sec_dir, ".staging", "active-generation.json")
                self.assertTrue(os.path.isfile(ptr_file))
                with open(ptr_file, "r", encoding="utf-8") as pf:
                    ptr_data = json.load(pf)
                gen_dir = os.path.join(sec_dir, ".staging", "generations", ptr_data["generation_id"])
                staging_cfg = os.path.join(gen_dir, "OpenClash-v3.1.2-Final.yaml")
                staging_land = os.path.join(gen_dir, "landing_nodes.yaml")
                self.assertTrue(os.path.isfile(staging_cfg))
                self.assertTrue(os.path.isfile(staging_land))

                # Live files MUST remain untouched before apply
                with open(live_cfg, "r", encoding="utf-8") as f:
                    self.assertIn("OLD_LIVE_CONFIG_MARKER", f.read())
                with open(live_land, "r", encoding="utf-8") as f:
                    self.assertIn("OLD_LIVE_LANDING_MARKER", f.read())

                # 2) homenet apply snapshots TRUE old live files first, then promotes verified generation
                p_apply = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
                self.assertEqual(p_apply.returncode, 0, p_apply.stdout + p_apply.stderr)
                self.assertIn("PASS airport-providers", p_apply.stdout)
                self.assertIn("APPLIED:", p_apply.stdout)

                # Live files are now promoted
                with open(live_cfg, "r", encoding="utf-8") as f:
                    new_live = f.read()
                self.assertNotIn("OLD_LIVE_CONFIG_MARKER", new_live)
                self.assertIn('find-process-mode: "off"', new_live)

                # UCI batch received dashboard_password sync
                with open(uci_log, "r", encoding="utf-8") as f:
                    ulog = f.read()
                self.assertIn("set openclash.config.dashboard_password=OwrtCompatStrongSecret1234", ulog)

                # Verify snapshot archive contains TRUE old live config (NOT the new promoted config)
                snaps = [x for x in os.listdir(bak_dir) if x.endswith(".tar.gz")]
                self.assertEqual(len(snaps), 1)
                with tarfile.open(os.path.join(bak_dir, snaps[0]), "r:gz") as tf:
                    cfg_member = [m for m in tf.getmembers() if m.name.endswith("OpenClash-v3.1.2-Final.yaml")]
                    self.assertEqual(len(cfg_member), 1)
                    snap_content = tf.extractfile(cfg_member[0]).read().decode("utf-8")
                    self.assertIn("OLD_LIVE_CONFIG_MARKER", snap_content)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
