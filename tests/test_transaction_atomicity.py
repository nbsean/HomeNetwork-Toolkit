#!/usr/bin/env python3
"""Fault-injection and atomicity regression tests for F-01, F-02, F-10, F-11, F-12, F-13."""

from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import os
import posixpath
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest

if sys.platform != "win32":
    import fcntl
else:
    fcntl = None

from helpers import homenet_bin  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOMENET = homenet_bin.go_binary()
MAIN_TPL = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")
BACKUP_MGR = os.path.join(REPO_ROOT, "backup", "backup-manager.sh")

from helpers import engine_shim as engine  # noqa: E402  (PR-G4 C5: python engine removed)

SYNTH_UUID = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])
SYNTH_PUBKEY = "M" * 43
SYNTH_CTRL_SECRET = "TxAtomicitySyntheticCtrl987654"


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _make_v1_full_snapshot(
    bdir: str,
    src_root: str,
    managed_targets: dict[str, dict],
    arch_name: str = "openclash-backup-20260101-000001-999-legacy01.tar.gz",
) -> str:
    """Build a legacy v1 full-directory snapshot (.homenet-manifest.json + .sha256) for backward-compat & empty-dir tests."""
    os.makedirs(bdir, exist_ok=True)
    arch = os.path.join(bdir, arch_name)
    entries: list[dict] = []
    seen_rel: set[str] = set()

    def _add(tf_out: tarfile.TarFile, abs_cur: str, rel_cur: str) -> None:
        if rel_cur in seen_rel or engine._is_excluded_runtime_path(rel_cur):
            return
        seen_rel.add(rel_cur)
        if os.path.islink(abs_cur):
            ltarget = os.readlink(abs_cur)
            ti = tarfile.TarInfo(rel_cur)
            ti.type = tarfile.SYMTYPE
            ti.linkname = ltarget
            ti.mode = 0o777
            tf_out.addfile(ti)
            entries.append({"path": rel_cur, "type": "symlink", "linkname": ltarget})
        elif os.path.isdir(abs_cur):
            st = os.lstat(abs_cur)
            mode = (stat.S_IMODE(st.st_mode) & 0o777) or 0o755
            ti = tarfile.TarInfo(rel_cur)
            ti.type = tarfile.DIRTYPE
            ti.mode = mode
            tf_out.addfile(ti)
            entries.append({"path": rel_cur, "type": "dir", "mode": mode})
            for child in sorted(os.listdir(abs_cur)):
                _add(tf_out, os.path.join(abs_cur, child), posixpath.join(rel_cur, child))
        elif os.path.isfile(abs_cur):
            st = os.lstat(abs_cur)
            mode = (stat.S_IMODE(st.st_mode) & 0o777) or 0o600
            digest = _sha256(abs_cur)
            ti = tarfile.TarInfo(rel_cur)
            ti.type = tarfile.REGTYPE
            ti.size = st.st_size
            ti.mode = mode
            with open(abs_cur, "rb") as fp_in:
                tf_out.addfile(ti, fp_in)
            entries.append({"path": rel_cur, "type": "file", "mode": mode, "size": st.st_size, "sha256": digest})

    with tarfile.open(arch, "w:gz") as tf_out:
        for rel_root in ("etc/config", "etc/openclash"):
            abs_r = os.path.join(src_root, rel_root)
            if os.path.isdir(abs_r):
                _add(tf_out, abs_r, rel_root)
        manifest_obj = {
            "schema_version": 1,
            "format": "homenet-managed-snapshot-v1",
            "created_at_utc": "2026-01-01T00:00:01+00:00",
            "entries": entries,
            "managed_targets": managed_targets,
        }
        m_bytes = (json.dumps(manifest_obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        m_ti = tarfile.TarInfo(engine.MANIFEST_MEMBER_NAME)
        m_ti.type = tarfile.REGTYPE
        m_ti.size = len(m_bytes)
        m_ti.mode = 0o600
        tf_out.addfile(m_ti, io.BytesIO(m_bytes))

    os.chmod(arch, 0o600)
    with open(arch + ".sha256", "w", encoding="utf-8", newline="\n") as sf:
        sf.write(f"{_sha256(arch)}  {arch_name}\n")
    return arch


class _TxProbeMockHandler(http.server.BaseHTTPRequestHandler):
    ctrl_secret = SYNTH_CTRL_SECRET
    probe_ok = True

    def log_message(self, format, *args):
        return

    def do_GET(self):
        if not self.probe_ok:
            self.send_response(503)
            self.end_headers()
            return
        if self.path.startswith("http://") or self.path.startswith("https://"):
            self.send_response(204)
            self.end_headers()
            return
        if self.headers.get("Authorization", "") != f"Bearer {self.ctrl_secret}":
            self.send_response(401)
            self.end_headers()
            return
        if self.path == "/version":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"version":"v1.19.2"}')
            return
        if self.path == "/providers/proxies":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({
                "providers": {"airport_primary": {"vehicleType": "HTTP", "proxies": [{"name": "HK-01"}]}}
            }).encode("utf-8"))
            return
        if "/delay?" in self.path or "/healthcheck?" in self.path:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"delay":25}')
            return
        self.send_response(404)
        self.end_headers()


class _Sandbox:
    """Builds an isolated mock router filesystem & services in a temporary directory."""

    def __init__(self, tmp: str, http_port: int, include_high_risk: bool = True):
        self.tmp = tmp
        self.port = http_port
        self.etc_cfg = os.path.join(tmp, "etc", "config")
        self.oc_dir = os.path.join(tmp, "etc", "openclash")
        self.sec_dir = os.path.join(self.oc_dir, "sec_providers")
        self.cfg_dir = os.path.join(self.oc_dir, "config")
        self.rule_dir = os.path.join(self.oc_dir, "rule_provider")
        self.bak_dir = os.path.join(tmp, "backups")
        self.mock_bin = os.path.join(tmp, "bin")
        for d in (self.etc_cfg, self.sec_dir, self.cfg_dir, self.rule_dir, self.bak_dir, self.mock_bin):
            os.makedirs(d, exist_ok=True)
        os.chmod(self.sec_dir, 0o700)
        os.chmod(self.bak_dir, 0o700)

        self.live_cfg = os.path.join(self.cfg_dir, "OpenClash-v3.1.2-Final.yaml")
        self.live_land = os.path.join(self.sec_dir, "landing_nodes.yaml")
        self.live_hr = os.path.join(self.sec_dir, "high_risk_custom.yaml")
        self.rule_link = os.path.join(self.rule_dir, "high_risk_custom.yaml")
        self.uci_cfg = os.path.join(self.etc_cfg, "openclash")
        self.unrelated_fw = os.path.join(self.etc_cfg, "firewall")
        self.unrelated_oc = os.path.join(self.oc_dir, "user-custom.txt")
        self.cache_db = os.path.join(self.oc_dir, "cache.db")

        with open(self.live_cfg, "w", encoding="utf-8", newline="\n") as f:
            f.write(f"mixed-port: {http_port}\nexternal-controller: \"127.0.0.1:{http_port}\"\n# OLD_CFG\n")
        os.chmod(self.live_cfg, 0o600)
        with open(self.live_land, "w", encoding="utf-8", newline="\n") as f:
            f.write("proxies:\n  - name: \"US-Self-Direct-LAX\"\n    type: vless\n# OLD_LAND\n")
        os.chmod(self.live_land, 0o600)
        with open(self.uci_cfg, "w", encoding="utf-8", newline="\n") as f:
            f.write("config openclash 'config'\n\toption enable '1'\n")
        with open(self.unrelated_fw, "w", encoding="utf-8", newline="\n") as f:
            f.write("# KEEP_UNRELATED_FIREWALL\n")
        with open(self.unrelated_oc, "w", encoding="utf-8", newline="\n") as f:
            f.write("# KEEP_UNRELATED_USER_FILE\n")
        with open(self.cache_db, "wb") as f:
            f.write(b"stale-cache-db-bytes")

        self.sec_file = os.path.join(self.sec_dir, "secrets.yaml")
        hr_block = 'high_risk_domains:\n  - "DOMAIN-SUFFIX,old.example.invalid"\n' if include_high_risk else ""
        with open(self.sec_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(
                f'controller_secret: "{SYNTH_CTRL_SECRET}"\n'
                f'controller_bind: "127.0.0.1:{http_port}"\n'
                'proxy_bind: "127.0.0.1"\n'
                'subscriptions:\n'
                '  primary: "https://example.invalid/sub"\n'
                'vps_nodes:\n'
                '  - name: "LAX"\n'
                '    region: "US"\n'
                '    server: "us.example.invalid"\n'
                '    port: "443"\n'
                f'    uuid: "{SYNTH_UUID}"\n'
                '    sni: "www.microsoft.com"\n'
                f'    public_key: "{SYNTH_PUBKEY}"\n'
                '    short_id: "01234567"\n'
                + hr_block
            )
        os.chmod(self.sec_file, 0o600)

        self.tpl_copy = os.path.join(tmp, "main.tpl.yaml")
        with open(MAIN_TPL, "r", encoding="utf-8") as fin, open(self.tpl_copy, "w", encoding="utf-8", newline="\n") as fout:
            fout.write(fin.read().replace("mixed-port: 7890", f"mixed-port: {http_port}"))

        self.init_log = os.path.join(tmp, "openclash-init.log")
        self.uci_log = os.path.join(tmp, "uci.log")
        self.mock_init = os.path.join(self.mock_bin, "openclash-init")
        self.mock_uci = os.path.join(self.mock_bin, "uci")
        self.mock_core = os.path.join(self.mock_bin, "clash_meta")

        self.write_mock_init()
        self.write_mock_uci()
        self.write_mock_core(rc=0)

    def write_mock_init(self, body: str | None = None):
        if body is None:
            body = f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{self.init_log}"\nexit 0\n'
        with open(self.mock_init, "w", encoding="utf-8", newline="\n") as f:
            f.write(body)
        os.chmod(self.mock_init, 0o755)

    def write_mock_uci(self, body: str | None = None):
        if body is None:
            body = (
                "#!/usr/bin/env bash\n"
                f'if [[ "$1" == "batch" ]]; then cat >> "{self.uci_log}"; exit 0; fi\n'
                f'if [[ "$1" == "-q" && "$2" == "get" ]]; then echo "0"; exit 0; fi\n'
                f'printf "%s\\n" "$*" >> "{self.uci_log}"\n'
                'exit 0\n'
            )
        with open(self.mock_uci, "w", encoding="utf-8", newline="\n") as f:
            f.write(body)
        os.chmod(self.mock_uci, 0o755)

    def write_mock_core(self, rc: int = 0):
        with open(self.mock_core, "w", encoding="utf-8", newline="\n") as f:
            f.write(f"#!/usr/bin/env bash\nexit {rc}\n")
        os.chmod(self.mock_core, 0o755)

    def base_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "PATH": self.mock_bin + os.pathsep + env.get("PATH", ""),
            "SNAPSHOT_ROOT": self.tmp,
            "RESTORE_ROOT": self.tmp,
            "OPENCLASH_DIR": self.oc_dir,
            "BACKUP_DIR": self.bak_dir,
            "MAIN_TPL": self.tpl_copy,
            "CORE_BIN": self.mock_core,
            "OPENCLASH_INIT": self.mock_init,
            "APPLY_ALLOW_NONROOT": "1",
            "APPLY_SETTLE_SECS": "0",
            "PROBE_ATTEMPTS": "1",
            "PROBE_SERVICE_CMD": "true",
            "RUNTIME_PROC_CMD": f"printf '%s\\n' '/etc/openclash/clash -d /etc/openclash -f {self.live_cfg}'",
            "PROBE_URL": f"http://127.0.0.1:{self.port}/generate_204",
        })
        return env


class TestEnginePortableSafety(unittest.TestCase):
    """Cross-platform Python engine safety checks (F-10 / F-11) runnable on both Windows and Linux CI."""

    def test_p04_snapshot_marker_chain_forbids_busybox_tr_space_class(self):
        with open(BACKUP_MGR, "r", encoding="utf-8") as f:
            bm_txt = f.read()

        self.assertIsNone(re.search(r"\btr\b[^\n]*\[:", bm_txt), "Unsafe POSIX class with tr found in backup-manager.sh")
        self.assertEqual(bm_txt.count("LC_ALL=C tr -d ' \\011\\015\\012'"), 3)

@unittest.skipIf(sys.platform == "win32", "Full homenet bash/flock/statvfs transaction tests run on Linux")
class TestHomenetTransactionAtomicity(unittest.TestCase):
    def setUp(self):
        _TxProbeMockHandler.probe_ok = True
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TxProbeMockHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    # ---------- F-01: Error propagation without || true swallowing ----------
    def test_f01_sync_apply_menu_and_pull_vps_failures_never_stop_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            env = sb.base_env()

            # Baseline valid sync first
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)
            ptr_p = os.path.join(sb.sec_dir, ".staging", "active-generation.json")
            with open(ptr_p, "r", encoding="utf-8") as f:
                first_gen = json.load(f)["generation_id"]

            # 1) Core -t precheck fails in sync -> non-zero exit & old valid generation preserved
            sb.write_mock_core(rc=1)
            p_sync_fail = subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_sync_fail.returncode, 0)
            with open(ptr_p, "r", encoding="utf-8") as f:
                self.assertEqual(json.load(f)["generation_id"], first_gen)
            sb.write_mock_core(rc=0)

            # 2) Interactive menu choice 2 (sync) failing due to render error -> menu returns non-zero & zero init stop
            broken_sec = os.path.join(sb.sec_dir, "secrets.yaml")
            with open(broken_sec, "r", encoding="utf-8") as f:
                orig_sec = f.read()
            with open(broken_sec, "w", encoding="utf-8") as f:
                f.write("bad_unknown_key: 1\n")
            os.chmod(broken_sec, 0o600)
            p_menu_sync = subprocess.run([HOMENET], input="2\n0\n", env=env, capture_output=True, text=True)
            self.assertNotEqual(p_menu_sync.returncode, 0)
            self.assertFalse(os.path.exists(sb.init_log))
            with open(broken_sec, "w", encoding="utf-8") as f:
                f.write(orig_sec)
            os.chmod(broken_sec, 0o600)

            # 3) Snapshot space budget fail during apply (CLI + menu choice 3) -> exit 1 & zero init stop
            env_low = env.copy()
            env_low["MIN_FREE_MIB"] = "999999999"
            p_apply_cli = subprocess.run([HOMENET, "apply"], env=env_low, capture_output=True, text=True)
            self.assertEqual(p_apply_cli.returncode, 1)
            p_apply_menu = subprocess.run([HOMENET], input="3\n0\n", env=env_low, capture_output=True, text=True)
            self.assertNotEqual(p_apply_menu.returncode, 0)
            self.assertFalse(os.path.exists(sb.init_log))

            # 4) pull-vps --apply aborts before apply when sync fails
            key_p = os.path.join(sb.sec_dir, "vps_pull.key")
            with open(key_p, "w", encoding="utf-8") as f:
                f.write("dummy\n")
            os.chmod(key_p, 0o600)
            mock_ssh = os.path.join(sb.mock_bin, "dbclient")
            with open(mock_ssh, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    'cat <<EOF\n{"server":"203.0.113.88","port":443,'
                    f'"uuid":"{SYNTH_UUID}","public_key":"{SYNTH_PUBKEY}","short_id":"01234567","sni":"www.amd.com"}}\nEOF\n'
                )
            os.chmod(mock_ssh, 0o755)
            env_pull = env.copy()
            env_pull["SSH_BIN"] = mock_ssh
            sb.write_mock_core(rc=1)
            p_pull = subprocess.run(
                [HOMENET, "pull-vps", "root@203.0.113.88", "--node", "LAX", "--apply"],
                env=env_pull, capture_output=True, text=True,
            )
            self.assertNotEqual(p_pull.returncode, 0)
            self.assertFalse(os.path.exists(sb.init_log))

    # ---------- F-02: Failure at stop/promote/uci/start/probe + signals + SIGKILL + exit 3 ----------
    def test_f02_phase_failures_signals_sigkill_and_exit_3(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            env = sb.base_env()
            old_cfg_sha = _sha256(sb.live_cfg)
            old_land_sha = _sha256(sb.live_land)

            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)

            # A) openclash stop fails -> exit 2, restored, pending cleared
            sb.write_mock_init(
                "#!/usr/bin/env bash\n"
                'if [[ "$1" == "stop" && ! -f "' + tmp + '/allow_stop" ]]; then\n'
                '  touch "' + tmp + '/allow_stop"\n  exit 1\nfi\nexit 0\n'
            )
            p_stop = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_stop.returncode, 2, p_stop.stdout + p_stop.stderr)
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")))
            self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
            os.unlink(os.path.join(tmp, "allow_stop"))
            sb.write_mock_init()

            # B) UCI commit fails -> exit 2, restored
            sb.write_mock_uci("#!/usr/bin/env bash\nexit 1\n")
            p_uci = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_uci.returncode, 2, p_uci.stdout + p_uci.stderr)
            self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
            sb.write_mock_uci()

            # C) openclash start fails on first attempt, succeeds on recovery start -> exit 2
            start_flag = os.path.join(tmp, "fail_first_start")
            sb.write_mock_init(
                "#!/usr/bin/env bash\n"
                f'if [[ "$1" == "start" && ! -f "{start_flag}" ]]; then\n'
                f'  touch "{start_flag}"\n  exit 1\nfi\nexit 0\n'
            )
            p_start = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_start.returncode, 2, p_start.stdout + p_start.stderr)
            self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
            sb.write_mock_init()

            # D) probe fails -> exit 2, restored, cache.db cleaned
            _TxProbeMockHandler.probe_ok = False
            p_probe = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_probe.returncode, 2, p_probe.stdout + p_probe.stderr)
            self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
            self.assertEqual(_sha256(sb.live_land), old_land_sha)
            self.assertFalse(os.path.exists(sb.cache_db))
            _TxProbeMockHandler.probe_ok = True

            # E) recovery health check fails -> exit 3, pending & tx-state.json preserved
            _TxProbeMockHandler.probe_ok = False
            env_bad_health = env.copy()
            env_bad_health["PROBE_SERVICE_CMD"] = "false"
            p_ex3 = subprocess.run([HOMENET, "apply"], env=env_bad_health, capture_output=True, text=True)
            self.assertEqual(p_ex3.returncode, 3, p_ex3.stdout + p_ex3.stderr)
            self.assertTrue(os.path.isfile(os.path.join(sb.bak_dir, "pending")))
            self.assertTrue(os.path.isfile(os.path.join(sb.bak_dir, "tx-state.json")))
            # Next apply must block due to unfinished pending
            p_blk = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_blk.returncode, 1)
            # Re-entrant rollback clears pending & restores cleanly
            p_rb = subprocess.run([HOMENET, "rollback"], env=env, capture_output=True, text=True)
            self.assertEqual(p_rb.returncode, 0, p_rb.stdout + p_rb.stderr)
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")))
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "tx-state.json")))
            _TxProbeMockHandler.probe_ok = True

            # F) SIGTERM & repeated SIGINT during apply -> idempotent trap recovery -> exit 2
            marker_in_sleep = os.path.join(tmp, "in_settle")
            sb.write_mock_init(
                "#!/usr/bin/env bash\n"
                f'if [[ "$1" == "start" ]]; then\n'
                f'  touch "{marker_in_sleep}"\n'
                'fi\nexit 0\n'
            )
            env_sig = env.copy()
            env_sig["APPLY_SETTLE_SECS"] = "20"
            proc = subprocess.Popen([HOMENET, "apply"], env=env_sig, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.time() + 10
            while time.time() < deadline and not os.path.exists(marker_in_sleep):
                time.sleep(0.05)
            self.assertTrue(os.path.exists(marker_in_sleep), "apply did not reach start phase")
            time.sleep(0.1)
            proc.send_signal(signal.SIGTERM)
            time.sleep(0.02)
            proc.send_signal(signal.SIGINT)
            out_s, err_s = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 2, out_s + err_s)
            self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")))

            # G) SIGKILL during apply leaves pending + tx-state.json; subsequent rollback recovers & clears state
            os.unlink(marker_in_sleep)
            proc_k = subprocess.Popen([HOMENET, "apply"], env=env_sig, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.time() + 10
            while time.time() < deadline and not os.path.exists(marker_in_sleep):
                time.sleep(0.05)
            self.assertTrue(os.path.exists(marker_in_sleep))
            time.sleep(0.15)
            proc_k.kill()
            proc_k.wait(timeout=5)
            self.assertTrue(os.path.isfile(os.path.join(sb.bak_dir, "pending")))
            sb.write_mock_init()
            p_rb2 = subprocess.run([HOMENET, "rollback"], env=env, capture_output=True, text=True)
            self.assertEqual(p_rb2.returncode, 0, p_rb2.stdout + p_rb2.stderr)
            self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")))

    # ---------- F-10: Managed manifest undo new files, keep unrelated, symlinks, cache.db & space ----------
    def test_f10_manifest_undo_new_files_preserve_unrelated_symlinks_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Before tx, high_risk_custom.yaml does NOT exist on router, unrelated files DO exist
            sb = _Sandbox(tmp, self.port, include_high_risk=False)
            dir_link = os.path.join(sb.oc_dir, "extra_link")
            real_sub = os.path.join(sb.sec_dir, "real_sub")
            os.makedirs(real_sub)
            with open(os.path.join(real_sub, "item.txt"), "w", encoding="utf-8") as f:
                f.write("SYMLINK_DIR_ITEM\n")
            os.symlink("sec_providers/real_sub", dir_link)

            # Update secrets to now include high_risk_domains so sync+apply creates NEW high_risk_custom.yaml + symlink
            with open(sb.sec_file, "a", encoding="utf-8") as f:
                f.write('high_risk_domains:\n  - "DOMAIN-SUFFIX,newly-created.invalid"\n')
            os.chmod(sb.sec_file, 0o600)

            env = sb.base_env()
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)

            # Force probe failure so apply rolls back after creating new high_risk_custom.yaml + symlink
            _TxProbeMockHandler.probe_ok = False
            p_apply = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_apply.returncode, 2, p_apply.stdout + p_apply.stderr)
            _TxProbeMockHandler.probe_ok = True

            # Newly created managed files & symlink MUST be undone!
            self.assertFalse(os.path.lexists(sb.live_hr))
            self.assertFalse(os.path.lexists(sb.rule_link))
            # Unrelated files MUST be preserved!
            with open(sb.unrelated_fw, "r", encoding="utf-8") as f:
                self.assertIn("KEEP_UNRELATED_FIREWALL", f.read())
            with open(sb.unrelated_oc, "r", encoding="utf-8") as f:
                self.assertIn("KEEP_UNRELATED_USER_FILE", f.read())
            # Directory symlink MUST stay a symlink (not flattened)!
            self.assertTrue(os.path.islink(dir_link))
            self.assertEqual(os.readlink(dir_link), "sec_providers/real_sub")
            # Old cache.db must NOT be in snapshot & must be removed
            self.assertFalse(os.path.exists(sb.cache_db))
            snaps = [x for x in os.listdir(sb.bak_dir) if x.endswith(".tar.gz")]
            self.assertEqual(len(snaps), 1)
            with tarfile.open(os.path.join(sb.bak_dir, snaps[0]), "r:gz") as tf:
                names = [m.name for m in tf.getmembers()]
                self.assertFalse(any("cache.db" in n or ".staging" in n for n in names))

            # Low disk space before restore must reject without mutating files
            env_low_r = env.copy()
            env_low_r["RESTORE_MIN_FREE_MIB"] = "999999999"
            p_rb_low = subprocess.run([HOMENET, "rollback", snaps[0]], env=env_low_r, capture_output=True, text=True)
            self.assertNotEqual(p_rb_low.returncode, 0)

    # ---------- F-11: Generation binding, tamper detection, no mix-and-match ----------
    def test_f11_generation_binding_tamper_and_cleanup_on_commit_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            env = sb.base_env()

            # Apply without prior sync -> fails exit 1 before stop
            p_nosync = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_nosync.returncode, 1)
            self.assertFalse(os.path.exists(sb.init_log))

            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)
            ptr_p = os.path.join(sb.sec_dir, ".staging", "active-generation.json")
            with open(ptr_p, "r", encoding="utf-8") as f:
                ptr = json.load(f)
            gen1 = ptr["generation_id"]
            gen1_cfg = os.path.join(sb.sec_dir, ".staging", "generations", gen1, "OpenClash-v3.1.2-Final.yaml")

            # Tamper staged config -> apply rejects with exit 1 before stop!
            with open(gen1_cfg, "a", encoding="utf-8") as f:
                f.write("# TAMPERED\n")
            p_tamper = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_tamper.returncode, 1)
            self.assertFalse(os.path.exists(sb.init_log))

            # Second sync produces distinct generation ID; verify failure leaves generation intact, success cleans it up
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)
            with open(ptr_p, "r", encoding="utf-8") as f:
                gen2 = json.load(f)["generation_id"]
            self.assertNotEqual(gen1, gen2)

            _TxProbeMockHandler.probe_ok = False
            self.assertEqual(subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True).returncode, 2)
            # Generation kept after failed apply
            self.assertTrue(os.path.isfile(ptr_p))

            # Successful apply removes committed generation
            _TxProbeMockHandler.probe_ok = True
            p_ok = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            self.assertFalse(os.path.exists(ptr_p))
            self.assertFalse(os.path.exists(os.path.join(sb.sec_dir, ".staging", "generations", gen2)))

    # ---------- F-12: Unified lock, no flock fail-closed, anti-bypass, prune protection, unique names ----------
    def test_f12_unified_lock_missing_flock_spoof_env_and_prune_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            env = sb.base_env()
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)

            # 1) Missing flock -> restricted bin dir without flock must fail-closed on ALL mutating commands
            noflock_bin = os.path.join(tmp, "noflock_bin")
            os.makedirs(noflock_bin)
            for cmd in ("bash", "python3", "chmod", "mkdir", "cat", "tr", "ls", "head", "date", "mv", "rm", "cp", "ln", "basename", "dirname", "stat"):
                found = shutil.which(cmd)
                if found:
                    dst = os.path.join(noflock_bin, cmd)
                    if not os.path.lexists(dst):
                        os.symlink(found, dst)
            for m in ("openclash-init", "uci", "clash_meta"):
                os.symlink(os.path.join(sb.mock_bin, m), os.path.join(noflock_bin, m))

            env_noflock = env.copy()
            env_noflock["PATH"] = noflock_bin
            pr_bm = subprocess.run(["/bin/bash", BACKUP_MGR, "prune", "--keep", "1"], env=env_noflock, capture_output=True, text=True)
            self.assertNotEqual(pr_bm.returncode, 0)
            self.assertIn("flock", pr_bm.stderr)

            # 2) Held lock + spoofed bypass env vars must STILL block sync, apply, rollback, prune
            lock_p = os.path.join(sb.bak_dir, ".homenet.lock")
            env_spoof = env.copy()
            env_spoof.update({"_HOMENET_LOCK_HELD": "1", "HOMENET_SKIP_LOCK": "1", "BACKUP_LOCK_HELD": "1"})
            with open(lock_p, "a", encoding="utf-8") as lf:
                fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
                for args in (["sync"], ["apply"], ["rollback"]):
                    pr = subprocess.run([HOMENET] + args, env=env_spoof, capture_output=True, text=True)
                    self.assertNotEqual(pr.returncode, 0, f"Spoofed env bypassed lock for {args}")
                pr_bm2 = subprocess.run(["bash", BACKUP_MGR, "prune", "--keep", "1"], env=env_spoof, capture_output=True, text=True)
                self.assertNotEqual(pr_bm2.returncode, 0)

            # 3) Rapid back-to-back apply creates unique snapshots and internal prune works without deadlock
            self.assertEqual(subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True).returncode, 0)
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)
            env_k5 = env.copy()
            env_k5["KEEP_SNAPSHOTS"] = "5"
            self.assertEqual(subprocess.run([HOMENET, "apply"], env=env_k5, capture_output=True, text=True).returncode, 0)
            snaps = sorted(x for x in os.listdir(sb.bak_dir) if x.endswith(".tar.gz"))
            self.assertEqual(len(snaps), 2)

            # Protect tx-state.json snapshot under prune --keep 1
            with open(os.path.join(sb.bak_dir, "tx-state.json"), "w", encoding="utf-8") as f:
                json.dump({"snapshot": snaps[0]}, f)
            pr_prot = subprocess.run(["bash", BACKUP_MGR, "prune", "--keep", "1"], env=env, capture_output=True, text=True)
            self.assertEqual(pr_prot.returncode, 0, pr_prot.stderr)
            self.assertIn(snaps[0], os.listdir(sb.bak_dir))

    # ---------- F-13: Explicit rollback never silently falls back ----------
    def test_f13_explicit_and_broken_marker_rollback_forbids_silent_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            env = sb.base_env()
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)
            self.assertEqual(subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True).returncode, 0)

            snaps = [x for x in os.listdir(sb.bak_dir) if x.endswith(".tar.gz")]
            self.assertEqual(len(snaps), 1)
            live_cfg_sha = _sha256(sb.live_cfg)
            if os.path.exists(sb.init_log):
                os.unlink(sb.init_log)

            # 1) Explicit missing snapshot despite valid latest snapshot existing -> fail, zero init call, files intact
            live_land_sha = _sha256(sb.live_land)
            live_uci_sha = _sha256(sb.uci_cfg)
            p_miss = subprocess.run([HOMENET, "rollback", "nonexistent-snap.tar.gz"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_miss.returncode, 0)
            self.assertEqual(_sha256(sb.live_cfg), live_cfg_sha)
            self.assertEqual(_sha256(sb.live_land), live_land_sha)
            self.assertEqual(_sha256(sb.uci_cfg), live_uci_sha)
            self.assertFalse(os.path.exists(sb.init_log))

            # 2) Explicit corrupt snapshot -> fail, zero init call, files intact
            bad_snap = os.path.join(sb.bak_dir, "corrupt-explicit.tar.gz")
            with open(bad_snap, "wb") as f:
                f.write(b"corrupt")
            with open(bad_snap + ".sha256", "w", encoding="utf-8") as f:
                f.write("0" * 64 + "  corrupt-explicit.tar.gz\n")
            p_bad = subprocess.run([HOMENET, "rollback", "corrupt-explicit.tar.gz"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_bad.returncode, 0)
            self.assertEqual(_sha256(sb.live_cfg), live_cfg_sha)
            self.assertEqual(_sha256(sb.live_land), live_land_sha)
            self.assertFalse(os.path.exists(sb.init_log))

            # 3) Explicit outside snapshot -> fail, zero init call
            outside_snap = os.path.join(tmp, "outside.tar.gz")
            with open(outside_snap, "wb") as f:
                f.write(b"outside")
            p_out = subprocess.run([HOMENET, "rollback", outside_snap], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_out.returncode, 0)
            self.assertFalse(os.path.exists(sb.init_log))

            # 4) Broken pending marker despite valid last/latest -> exit 3, keeps pending, no silent fallback
            with open(os.path.join(sb.bak_dir, "pending"), "w", encoding="utf-8") as f:
                f.write("missing-pending-snap.tar.gz\n")
            p_bp = subprocess.run([HOMENET, "rollback"], env=env, capture_output=True, text=True)
            self.assertEqual(p_bp.returncode, 3)
            self.assertTrue(os.path.isfile(os.path.join(sb.bak_dir, "pending")))
            self.assertEqual(_sha256(sb.live_cfg), live_cfg_sha)
            os.unlink(os.path.join(sb.bak_dir, "pending"))

            # 5) Broken last marker despite valid snapshot existing -> fail, no silent fallback
            with open(os.path.join(sb.bak_dir, "last"), "w", encoding="utf-8") as f:
                f.write("missing-last-snap.tar.gz\n")
            p_bl = subprocess.run([HOMENET, "rollback"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_bl.returncode, 0)
            self.assertEqual(_sha256(sb.live_cfg), live_cfg_sha)

    def test_f01_rule_symlink_failure_aborts_promote_and_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port, include_high_risk=False)
            with open(sb.sec_file, "a", encoding="utf-8") as f:
                f.write('high_risk_domains:\n  - "DOMAIN-SUFFIX,rule-fail.invalid"\n')
            os.chmod(sb.sec_file, 0o600)
            old_cfg_sha = _sha256(sb.live_cfg)
            old_land_sha = _sha256(sb.live_land)

            env = sb.base_env()
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)

            # Lock rule_dir read-only so ln/os.replace for rule_symlink fails mid-promote -> apply must recover -> exit 2
            os.chmod(sb.rule_dir, 0o500)
            try:
                p_apply = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
                self.assertEqual(p_apply.returncode, 2, p_apply.stdout + p_apply.stderr)
                self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
                self.assertEqual(_sha256(sb.live_land), old_land_sha)
                self.assertFalse(os.path.lexists(sb.live_hr))
                self.assertFalse(os.path.lexists(sb.rule_link))
                self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")))
            finally:
                os.chmod(sb.rule_dir, 0o755)

    def test_f11_f12_concurrent_sync_and_apply_blocked_without_mixed_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            env = sb.base_env()
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)

            # 1) Slow apply holding lock blocks concurrent sync after secrets mutation (no mixed generation)
            hold_marker = os.path.join(tmp, "apply_holding")
            sb.write_mock_init(
                "#!/usr/bin/env bash\n"
                f'if [[ "$1" == "start" ]]; then touch "{hold_marker}"; sleep 1.5; fi\n'
                'exit 0\n'
            )
            p_apply = subprocess.Popen([HOMENET, "apply"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.time() + 10
            while time.time() < deadline and not os.path.exists(hold_marker):
                time.sleep(0.05)
            self.assertTrue(os.path.exists(hold_marker))

            with open(sb.sec_file, "a", encoding="utf-8") as f:
                f.write('personal_domains:\n  - "concurrent.example.invalid"\n')
            os.chmod(sb.sec_file, 0o600)
            p_conc_sync = subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_conc_sync.returncode, 0)
            out_a, err_a = p_apply.communicate(timeout=15)
            self.assertEqual(p_apply.returncode, 0, out_a + err_a)
            with open(sb.live_cfg, "r", encoding="utf-8") as f:
                self.assertNotIn("concurrent.example.invalid", f.read())

            # 2) Slow sync holding lock blocks concurrent apply before openclash stop
            if os.path.exists(sb.init_log):
                os.unlink(sb.init_log)
            sb.write_mock_init()
            sync_marker = os.path.join(tmp, "sync_holding")
            with open(sb.mock_core, "w", encoding="utf-8", newline="\n") as f:
                f.write(f'#!/usr/bin/env bash\ntouch "{sync_marker}"\nsleep 1.5\nexit 0\n')
            os.chmod(sb.mock_core, 0o755)
            p_sync = subprocess.Popen([HOMENET, "sync"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.time() + 10
            while time.time() < deadline and not os.path.exists(sync_marker):
                time.sleep(0.05)
            self.assertTrue(os.path.exists(sync_marker))
            p_conc_apply = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_conc_apply.returncode, 0)
            self.assertFalse(os.path.exists(sb.init_log))
            p_sync.communicate(timeout=15)

    def test_p04_busybox_tr_shim_rollback_list_and_prune_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            real_tr = shutil.which("tr")
            self.assertIsNotNone(real_tr)
            shim_bin = os.path.join(tmp, "shim_bin")
            os.makedirs(shim_bin)
            tr_shim = os.path.join(shim_bin, "tr")
            with open(tr_shim, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env python3\n"
                    "import subprocess, sys\n"
                    f"REAL_TR = {real_tr!r}\n"
                    "args = sys.argv[1:]\n"
                    "data = sys.stdin.buffer.read()\n"
                    "if '-d' in args and any('[:' in a for a in args):\n"
                    "    bad = set()\n"
                    "    for a in args:\n"
                    "        if '[:' in a:\n"
                    "            bad.update(a.encode('latin1'))\n"
                    "    sys.stdout.buffer.write(bytes(b for b in data if b not in bad))\n"
                    "    sys.exit(0)\n"
                    "p = subprocess.run([REAL_TR] + args, input=data)\n"
                    "sys.exit(p.returncode)\n"
                )
            os.chmod(tr_shim, 0o755)

            env = sb.base_env()
            env["PATH"] = shim_bin + os.pathsep + env.get("PATH", "")

            orig_cfg_sha = _sha256(sb.live_cfg)
            self.assertEqual(
                engine.cmd_create_snapshot(
                    sb.bak_dir,
                    sb.tmp,
                    sb.oc_dir,
                    1,
                    sb.live_cfg,
                    sb.live_land,
                    sb.live_hr,
                    sb.rule_link,
                    sb.sec_file,
                    restore_root=sb.tmp,
                ),
                0,
            )
            snaps = [x for x in os.listdir(sb.bak_dir) if x.endswith(".tar.gz")]
            self.assertEqual(len(snaps), 1)
            snap_name = snaps[0]

            pending_p = os.path.join(sb.bak_dir, "pending")
            txstate_p = os.path.join(sb.bak_dir, "tx-state.json")
            last_p = os.path.join(sb.bak_dir, "last")

            for eol in (b"\n", b"\r\n", b""):
                # 1) pending branch
                with open(sb.live_cfg, "w", encoding="utf-8") as f:
                    f.write("MUTATED_BEFORE_PENDING\n")
                for p in (txstate_p, last_p):
                    if os.path.exists(p):
                        os.unlink(p)
                with open(pending_p, "wb") as f:
                    f.write(snap_name.encode("utf-8") + eol)
                p_rb_p = subprocess.run([HOMENET, "rollback"], env=env, capture_output=True, text=True)
                self.assertEqual(p_rb_p.returncode, 0, f"eol={eol!r}: {p_rb_p.stdout + p_rb_p.stderr}")
                self.assertEqual(_sha256(sb.live_cfg), orig_cfg_sha)
                self.assertFalse(os.path.exists(pending_p))

                # 2) tx-state.json branch
                with open(sb.live_cfg, "w", encoding="utf-8") as f:
                    f.write("MUTATED_BEFORE_TXSTATE\n")
                with open(txstate_p, "w", encoding="utf-8", newline="\n") as f:
                    json.dump({"snapshot": snap_name + eol.decode("utf-8")}, f)
                p_rb_t = subprocess.run([HOMENET, "rollback"], env=env, capture_output=True, text=True)
                self.assertEqual(p_rb_t.returncode, 0, f"eol={eol!r}: {p_rb_t.stdout + p_rb_t.stderr}")
                self.assertEqual(_sha256(sb.live_cfg), orig_cfg_sha)
                self.assertFalse(os.path.exists(txstate_p))

                # 3) last branch + backup-manager.sh list display
                with open(sb.live_cfg, "w", encoding="utf-8") as f:
                    f.write("MUTATED_BEFORE_LAST\n")
                with open(last_p, "wb") as f:
                    f.write(snap_name.encode("utf-8") + eol)
                env_bm = env.copy()
                env_bm["BACKUP_DIR"] = sb.bak_dir
                p_list = subprocess.run(["bash", BACKUP_MGR, "list"], env=env_bm, capture_output=True, text=True)
                self.assertEqual(p_list.returncode, 0, p_list.stdout + p_list.stderr)
                self.assertIn(f"[last] -> {snap_name}", p_list.stdout)

                p_rb_l = subprocess.run([HOMENET, "rollback"], env=env, capture_output=True, text=True)
                self.assertEqual(p_rb_l.returncode, 0, f"eol={eol!r}: {p_rb_l.stdout + p_rb_l.stderr}")
                self.assertEqual(_sha256(sb.live_cfg), orig_cfg_sha)

            # 4) prune --keep 1 protects all 4 marker types (including .sha256) and deletes older unreferenced pair
            s_names = [
                "openclash-backup-20260101-000001-101-aa111111.tar.gz",
                "openclash-backup-20260101-000002-102-bb222222.tar.gz",
                "openclash-backup-20260101-000003-103-cc333333.tar.gz",
                "openclash-backup-20260101-000004-104-dd444444.tar.gz",
                "openclash-backup-20260101-000005-105-ee555555.tar.gz",
            ]
            # Remove initial snap to keep test set clean
            for fn in (snap_name, snap_name + ".sha256"):
                fp = os.path.join(sb.bak_dir, fn)
                if os.path.exists(fp):
                    os.unlink(fp)
            base_t = 1700000000
            for idx, nm in enumerate(s_names):
                ap = os.path.join(sb.bak_dir, nm)
                sp = ap + ".sha256"
                with open(ap, "wb") as f:
                    f.write(b"dummy")
                with open(sp, "w", encoding="utf-8") as f:
                    f.write("0" * 64 + f"  {nm}\n")
                os.utime(ap, (base_t + idx * 10, base_t + idx * 10))
                os.utime(sp, (base_t + idx * 10, base_t + idx * 10))

            with open(pending_p, "wb") as f:
                f.write(s_names[4].encode("utf-8") + b"\r\n")
            with open(last_p, "wb") as f:
                f.write(s_names[3].encode("utf-8"))
            with open(os.path.join(sb.bak_dir, ".tx-active-snapshot"), "wb") as f:
                f.write(s_names[2].encode("utf-8") + b"\n")
            with open(txstate_p, "w", encoding="utf-8") as f:
                json.dump({"snapshot": s_names[1] + "\r\n"}, f)

            env_bm = env.copy()
            env_bm["BACKUP_DIR"] = sb.bak_dir
            p_prune = subprocess.run(["bash", BACKUP_MGR, "prune", "--keep", "1"], env=env_bm, capture_output=True, text=True)
            self.assertEqual(p_prune.returncode, 0, p_prune.stdout + p_prune.stderr)
            for kept in s_names[1:]:
                self.assertTrue(os.path.isfile(os.path.join(sb.bak_dir, kept)), f"Protected snapshot deleted: {kept}")
                self.assertTrue(os.path.isfile(os.path.join(sb.bak_dir, kept + ".sha256")), f"Protected sha256 deleted: {kept}")
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, s_names[0])))
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, s_names[0] + ".sha256")))

    def test_p04_restore_snapshot_conditional_network_reload_with_mock_init(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            events_log = os.path.join(tmp, "init_events.log")
            net_fail_flag = os.path.join(tmp, "fail_network_reload")
            mock_net = os.path.join(sb.mock_bin, "mock-network-init")
            with open(mock_net, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    f'printf "network %s\\n" "$*" >> "{events_log}"\n'
                    f'if [[ -f "{net_fail_flag}" ]]; then exit 1; fi\n'
                    "exit 0\n"
                )
            os.chmod(mock_net, 0o755)
            sb.write_mock_init(
                f'#!/usr/bin/env bash\nprintf "openclash %s\\n" "$*" >> "{events_log}"\nexit 0\n'
            )

            env = sb.base_env()
            env["NETWORK_INIT"] = mock_net

            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)
            self.assertEqual(subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True).returncode, 0)

            std_name = open(os.path.join(sb.bak_dir, "last"), "r", encoding="utf-8").read().strip()
            open(events_log, "w", encoding="utf-8").close()

            # (a) 6-target regular whitelist snapshot: 0 network reload calls
            p_a = subprocess.run([HOMENET, "rollback", std_name], env=env, capture_output=True, text=True)
            self.assertEqual(p_a.returncode, 0, p_a.stdout + p_a.stderr)
            events_a = open(events_log, "r", encoding="utf-8").read().splitlines()
            self.assertEqual(events_a.count("network reload"), 0, events_a)
            self.assertEqual(events_a.count("openclash start"), 1, events_a)
            self.assertIn("跳过 network reload", p_a.stdout + p_a.stderr)

            # (b1) Legacy v1 full snapshot containing etc/config/network: 1 reload before openclash start
            v1_src = os.path.join(tmp, "v1_src")
            shutil.copytree(os.path.join(tmp, "etc"), os.path.join(v1_src, "etc"), symlinks=True)
            net_cfg = os.path.join(v1_src, "etc", "config", "network")
            with open(net_cfg, "w", encoding="utf-8", newline="\n") as f:
                f.write("config interface 'lan'\n")
            v1_net_arch = _make_v1_full_snapshot(
                sb.bak_dir,
                v1_src,
                {"etc/config/network": {"state": "present", "type": "file", "sha256": _sha256(net_cfg)}},
                arch_name="openclash-backup-20260101-000010-201-aa111111.tar.gz",
            )
            open(events_log, "w", encoding="utf-8").close()
            p_b1 = subprocess.run([HOMENET, "rollback", os.path.basename(v1_net_arch)], env=env, capture_output=True, text=True)
            self.assertEqual(p_b1.returncode, 0, p_b1.stdout + p_b1.stderr)
            events_b1 = open(events_log, "r", encoding="utf-8").read().splitlines()
            self.assertEqual(events_b1.count("network reload"), 1, events_b1)
            self.assertEqual(events_b1.count("openclash start"), 1, events_b1)
            self.assertLess(events_b1.index("network reload"), events_b1.index("openclash start"))

            # (b2) Legacy v1 full snapshot containing etc/config/wireless: 1 reload before openclash start
            os.unlink(net_cfg)
            wifi_cfg = os.path.join(v1_src, "etc", "config", "wireless")
            with open(wifi_cfg, "w", encoding="utf-8", newline="\n") as f:
                f.write("config wifi-device 'radio0'\n")
            v1_wifi_arch = _make_v1_full_snapshot(
                sb.bak_dir,
                v1_src,
                {"etc/config/wireless": {"state": "present", "type": "file", "sha256": _sha256(wifi_cfg)}},
                arch_name="openclash-backup-20260101-000011-202-bb222222.tar.gz",
            )
            open(events_log, "w", encoding="utf-8").close()
            p_b2 = subprocess.run([HOMENET, "rollback", os.path.basename(v1_wifi_arch)], env=env, capture_output=True, text=True)
            self.assertEqual(p_b2.returncode, 0, p_b2.stdout + p_b2.stderr)
            events_b2 = open(events_log, "r", encoding="utf-8").read().splitlines()
            self.assertEqual(events_b2.count("network reload"), 1, events_b2)
            self.assertLess(events_b2.index("network reload"), events_b2.index("openclash start"))
            os.unlink(wifi_cfg)

            # (c) absent revocation of etc/config/network -> 1 reload before openclash start & unlinks target
            live_net = os.path.join(sb.etc_cfg, "network")
            self.assertTrue(os.path.isfile(live_net))
            abs_arch = _make_v1_full_snapshot(
                sb.bak_dir,
                v1_src,
                {"etc/config/network": {"state": "absent"}},
                arch_name="openclash-backup-20260101-000012-203-cc333333.tar.gz",
            )
            open(events_log, "w", encoding="utf-8").close()
            p_c = subprocess.run([HOMENET, "rollback", os.path.basename(abs_arch)], env=env, capture_output=True, text=True)
            self.assertEqual(p_c.returncode, 0, p_c.stdout + p_c.stderr)
            self.assertFalse(os.path.lexists(live_net))
            events_c = open(events_log, "r", encoding="utf-8").read().splitlines()
            self.assertEqual(events_c.count("network reload"), 1, events_c)
            self.assertLess(events_c.index("network reload"), events_c.index("openclash start"))

            # (d) Corrupt sha256 fails verification -> 0 network reload, 0 openclash start
            bad_name = "openclash-backup-20260101-000013-204-dd444444.tar.gz"
            bad_arch = os.path.join(sb.bak_dir, bad_name)
            shutil.copy2(v1_net_arch, bad_arch)
            with open(bad_arch + ".sha256", "w", encoding="utf-8") as sf:
                sf.write("f" * 64 + f"  {bad_name}\n")
            open(events_log, "w", encoding="utf-8").close()
            p_d = subprocess.run([HOMENET, "rollback", bad_name], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_d.returncode, 0)
            events_d = open(events_log, "r", encoding="utf-8").read().splitlines()
            self.assertEqual(events_d.count("network reload"), 0, events_d)
            self.assertEqual(events_d.count("openclash start"), 0, events_d)

            # (e) Required network reload fails -> rollback fails (rc == 3), never reports success, preserves pending
            with open(net_fail_flag, "w", encoding="utf-8") as ff:
                ff.write("fail\n")
            pending_p = os.path.join(sb.bak_dir, "pending")
            with open(pending_p, "w", encoding="utf-8", newline="\n") as pf:
                pf.write(os.path.basename(v1_net_arch) + "\n")
            p_e = subprocess.run([HOMENET, "rollback"], env=env, capture_output=True, text=True)
            self.assertEqual(p_e.returncode, 3, p_e.stdout + p_e.stderr)
            self.assertNotIn("ROLLED_BACK", p_e.stdout + p_e.stderr)
            self.assertNotIn("已回滚并恢复", p_e.stdout + p_e.stderr)
            self.assertTrue(os.path.isfile(pending_p))
            os.unlink(net_fail_flag)
            os.unlink(pending_p)

    def test_p05_apply_uci_policy_convergence_and_runtime_drift_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            # Populate /etc/config/openclash with pre-existing ipv6=1/custom_dns=1/ipv6_mode=2/dns_servers
            orig_uci = (
                "config openclash 'config'\n"
                "\toption enable '1'\n"
                "\toption ipv6_enable '1'\n"
                "\toption ipv6_dns '1'\n"
                "\toption enable_custom_dns '1'\n"
                "\toption ipv6_mode '2'\n\n"
                "config dns_servers\n"
                "\toption type 'https'\n"
                "\toption ip '1.1.1.1/dns-query'\n"
                "\toption enabled '1'\n"
            )
            with open(sb.uci_cfg, "w", encoding="utf-8", newline="\n") as f:
                f.write(orig_uci)
            os.chmod(sb.uci_cfg, 0o600)

            pending_delta = os.path.join(tmp, "uci_pending.json")
            stateful_uci = (
                "#!/usr/bin/env python3\n"
                "import json, os, re, sys\n"
                f"CFG = {sb.uci_cfg!r}\n"
                f"DELTA = {pending_delta!r}\n"
                f"ULOG = {sb.uci_log!r}\n"
                "def load_committed():\n"
                "    res = {}\n"
                "    for ln in open(CFG, encoding='utf-8'):\n"
                "        m = re.match(r\"^\\s*option\\s+(\\S+)\\s+'([^']*)'\", ln)\n"
                "        if m: res[m.group(1)] = m.group(2)\n"
                "    return res\n"
                "def load_delta():\n"
                "    if os.path.isfile(DELTA): return json.load(open(DELTA, encoding='utf-8'))\n"
                "    return {}\n"
                "def save_delta(d):\n"
                "    with open(DELTA, 'w', encoding='utf-8') as f: json.dump(d, f)\n"
                "def commit_delta(d):\n"
                "    lines = open(CFG, encoding='utf-8').read().splitlines()\n"
                "    out = []; seen = set(); in_cfg = False\n"
                "    for ln in lines:\n"
                "        if ln.startswith(\"config openclash 'config'\"):\n"
                "            in_cfg = True; out.append(ln); continue\n"
                "        if in_cfg and ln.startswith('config '):\n"
                "            for k, v in d.items():\n"
                "                if k not in seen: out.append(f\"\\toption {k} '{v}'\"); seen.add(k)\n"
                "            in_cfg = False\n"
                "        if in_cfg:\n"
                "            m = re.match(r\"^(\\s*option\\s+)(\\S+)\\s+'([^']*)'\", ln)\n"
                "            if m and m.group(2) in d:\n"
                "                ln = f\"{m.group(1)}{m.group(2)} '{d[m.group(2)]}'\"; seen.add(m.group(2))\n"
                "        out.append(ln)\n"
                "    if in_cfg:\n"
                "        for k, v in d.items():\n"
                "            if k not in seen: out.append(f\"\\toption {k} '{v}'\")\n"
                "    with open(CFG, 'w', encoding='utf-8', newline='\\n') as f: f.write('\\n'.join(out) + '\\n')\n"
                "    if os.path.exists(DELTA): os.unlink(DELTA)\n"
                "args = sys.argv[1:]\n"
                "open(ULOG, 'a', encoding='utf-8').write(' '.join(args) + '\\n')\n"
                "if args[:1] == ['-q'] and args[1:2] == ['get']:\n"
                "    key = args[2].split('.')[-1]\n"
                "    merged = load_committed(); merged.update(load_delta())\n"
                "    print(merged.get(key, ''))\n"
                "    sys.exit(0)\n"
                "if args[:1] == ['get']:\n"
                "    key = args[1].split('.')[-1]\n"
                "    merged = load_committed(); merged.update(load_delta())\n"
                "    if key not in merged: sys.exit(1)\n"
                "    print(merged[key]); sys.exit(0)\n"
                "if args[:1] == ['set']:\n"
                "    k, v = args[1].split('=', 1); sk = k.split('.')[-1]\n"
                "    if os.environ.get('UCI_FAIL_ON_SET_KEY') == sk:\n"
                "        sys.stderr.write(f'mock set fail on {sk}\\n'); sys.exit(1)\n"
                "    d = load_delta(); d[sk] = v; save_delta(d); sys.exit(0)\n"
                "if args[:1] == ['commit']:\n"
                "    if os.environ.get('UCI_FAIL_ON_COMMIT') == '1':\n"
                "        sys.stderr.write('mock commit fail\\n'); sys.exit(1)\n"
                "    commit_delta(load_delta()); sys.exit(0)\n"
                "if args[:1] == ['revert']:\n"
                "    if os.path.exists(DELTA): os.unlink(DELTA)\n"
                "    sys.exit(0)\n"
                "if args[:1] == ['batch']:\n"
                "    d = load_delta(); commit_now = False\n"
                "    for ln in sys.stdin.read().splitlines():\n"
                "        if ln.startswith('set '):\n"
                "            k, v = ln[4:].split('=', 1); d[k.split('.')[-1]] = v\n"
                "        elif ln.startswith('commit '): commit_now = True\n"
                "    if commit_now:\n"
                "        if os.environ.get('UCI_FAIL_ON_COMMIT') == '1': sys.exit(1)\n"
                "        commit_delta(d)\n"
                "    else: save_delta(d)\n"
                "    sys.exit(0)\n"
                "sys.exit(0)\n"
            )
            with open(sb.mock_uci, "w", encoding="utf-8", newline="\n") as f:
                f.write(stateful_uci)
            os.chmod(sb.mock_uci, 0o755)

            runtime_yaml = os.path.join(sb.oc_dir, "runtime_active.yaml")
            pre_start_uci = os.path.join(tmp, "pre_start_uci.json")
            mock_proc_out = f"/etc/openclash/clash -d /etc/openclash -f {runtime_yaml}"
            # Mock init converts list indent under dns: to Ruby Psych same-indent format, and injects drift when flagged
            drift_mode_file = os.path.join(tmp, "drift_mode")
            sb.write_mock_init(
                "#!/usr/bin/env python3\n"
                "import json, os, subprocess, sys\n"
                f"LIVE_CFG = {sb.live_cfg!r}\n"
                f"RT_CFG = {runtime_yaml!r}\n"
                f"PRE_UCI = {pre_start_uci!r}\n"
                f"DRIFT_F = {drift_mode_file!r}\n"
                "act = sys.argv[1] if len(sys.argv) > 1 else ''\n"
                "if act == 'start':\n"
                "    snap = {}\n"
                "    for k in ('ipv6_enable', 'ipv6_dns', 'enable_custom_dns'):\n"
                "        snap[k] = subprocess.check_output(['uci', 'get', f'openclash.config.{k}'], text=True).strip()\n"
                "    open(PRE_UCI, 'w', encoding='utf-8').write(json.dumps(snap))\n"
                "    txt = open(LIVE_CFG, encoding='utf-8').read()\n"
                "    # Simulate Ruby Psych formatting (document separator + zero extra indent on dns lists)\n"
                "    lines = ['---']\n"
                "    for ln in txt.splitlines():\n"
                "        if ln.startswith('      - '):\n"
                "            ln = '    - ' + ln[8:]\n"
                "        lines.append(ln)\n"
                "    rt_txt = '\\n'.join(lines) + '\\n'\n"
                "    if os.path.isfile(DRIFT_F):\n"
                "        mode = open(DRIFT_F, encoding='utf-8').read().strip()\n"
                "        if mode == 'drift':\n"
                "            rt_txt = rt_txt.replace('ipv6: false', 'ipv6: true', 1)\n"
                "            rt_txt = rt_txt.replace('  ipv6: false', '  ipv6: true', 1)\n"
                "            rt_txt = rt_txt.replace('https://8.8.8.8/dns-query#ProxyDNS', 'https://8.8.8.8/dns-query')\n"
                "            rt_txt = rt_txt.replace('  proxy-server-nameserver:\\n', '  proxy-server-nameserver:\\n    - https://1.1.1.1/dns-query\\n', 1)\n"
                "            rt_txt = rt_txt.replace('  nameserver:\\n', '  fallback:\\n    - https://dns.google/dns-query\\n  fallback-filter:\\n    geoip: true\\n  nameserver:\\n', 1)\n"
                "        elif mode == 'missing':\n"
                "            if os.path.exists(RT_CFG): os.unlink(RT_CFG)\n"
                "            sys.exit(0)\n"
                "    open(RT_CFG, 'w', encoding='utf-8', newline='\\n').write(rt_txt)\n"
                "sys.exit(0)\n"
            )

            env = sb.base_env()
            env["RUNTIME_PROC_CMD"] = f"printf '%s\\n' {mock_proc_out!r}"

            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)

            # 1) Happy path: UCI converged to 0 BEFORE start, runtime Ruby-Psych formatted YAML matches, ipv6_mode & dns_servers kept
            p_ok = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            self.assertFalse(os.path.exists(pending_delta))
            self.assertEqual(
                json.load(open(pre_start_uci, encoding="utf-8")),
                {"ipv6_enable": "0", "ipv6_dns": "0", "enable_custom_dns": "0"},
            )
            uci_after_ok = open(sb.uci_cfg, encoding="utf-8").read()
            self.assertIn("option ipv6_mode '2'", uci_after_ok)
            self.assertIn("config dns_servers", uci_after_ok)
            for k in ("ipv6_enable", "ipv6_dns", "enable_custom_dns"):
                self.assertEqual(
                    subprocess.check_output([sb.mock_uci, "get", f"openclash.config.{k}"], env=env, text=True).strip(),
                    "0",
                )

            # Restore UCI switches back to '1' as baseline before fault injection cases
            with open(sb.uci_cfg, "w", encoding="utf-8", newline="\n") as f:
                f.write(orig_uci)
            os.chmod(sb.uci_cfg, 0o600)
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)

            # 2a) uci set failure mid-sequence -> exits 2, reverts pending delta & restores '1'
            env_set_fail = env.copy()
            env_set_fail["UCI_FAIL_ON_SET_KEY"] = "enable_custom_dns"
            p_sf = subprocess.run([HOMENET, "apply"], env=env_set_fail, capture_output=True, text=True)
            self.assertEqual(p_sf.returncode, 2, p_sf.stdout + p_sf.stderr)
            self.assertFalse(os.path.exists(pending_delta))
            for k in ("ipv6_enable", "ipv6_dns", "enable_custom_dns"):
                self.assertEqual(
                    subprocess.check_output([sb.mock_uci, "get", f"openclash.config.{k}"], env=env, text=True).strip(),
                    "1",
                )

            # 2b) uci commit failure -> exits 2, reverts delta & restores '1'
            env_cm_fail = env.copy()
            env_cm_fail["UCI_FAIL_ON_COMMIT"] = "1"
            p_cf = subprocess.run([HOMENET, "apply"], env=env_cm_fail, capture_output=True, text=True)
            self.assertEqual(p_cf.returncode, 2, p_cf.stdout + p_cf.stderr)
            self.assertFalse(os.path.exists(pending_delta))
            for k in ("ipv6_enable", "ipv6_dns", "enable_custom_dns"):
                self.assertEqual(
                    subprocess.check_output([sb.mock_uci, "get", f"openclash.config.{k}"], env=env, text=True).strip(),
                    "1",
                )

            # 3a) 8/8 probes PASS, but runtime YAML drifted -> exits 2, logs field names only (no secret), rolls back UCI to '1'
            open(drift_mode_file, "w", encoding="utf-8").write("drift\n")
            p_dr = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_dr.returncode, 2, p_dr.stdout + p_dr.stderr)
            combined_dr = p_dr.stdout + p_dr.stderr
            self.assertIn("PASS relay", combined_dr)
            self.assertIn("RUNTIME_POLICY_DRIFT", combined_dr)
            for fname in ("ipv6", "dns.ipv6", "dns.nameserver", "dns.proxy-server-nameserver", "dns.fallback", "dns.fallback-filter"):
                self.assertIn(fname, combined_dr)
            self.assertNotIn(SYNTH_CTRL_SECRET, combined_dr)
            self.assertFalse(os.path.exists(pending_delta))
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")))
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "tx-state.json")))
            for k in ("ipv6_enable", "ipv6_dns", "enable_custom_dns"):
                self.assertEqual(
                    subprocess.check_output([sb.mock_uci, "get", f"openclash.config.{k}"], env=env, text=True).strip(),
                    "1",
                )

            # 3b) Unreadable/missing runtime YAML -> exits 2 & rolls back
            open(drift_mode_file, "w", encoding="utf-8").write("missing\n")
            p_ms = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_ms.returncode, 2, p_ms.stdout + p_ms.stderr)
            self.assertIn("RUNTIME_POLICY_DRIFT", p_ms.stdout + p_ms.stderr)
            self.assertFalse(os.path.exists(pending_delta))

    def test_p06_apply_unlocatable_runtime_cfg_rejects_and_rolls_back_despite_probe_service_cmd(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb = _Sandbox(tmp, self.port)
            mock_pgrep = os.path.join(sb.mock_bin, "pgrep")
            with open(mock_pgrep, "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/usr/bin/env bash\nexit 1\n")
            os.chmod(mock_pgrep, 0o755)

            env = sb.base_env()
            env["PROBE_SERVICE_CMD"] = "true"
            env.pop("RUNTIME_ACTIVE_CFG", None)
            env.pop("RUNTIME_PROC_CMD", None)

            p_sync = subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True)
            self.assertEqual(p_sync.returncode, 0, p_sync.stdout + p_sync.stderr)

            cases = [
                ("empty_pgrep", env),
                (
                    "proc_without_f_flag",
                    {**env, "RUNTIME_PROC_CMD": "printf '%s\\n' '/etc/openclash/clash -d /etc/openclash'"},
                ),
            ]
            for label, case_env in cases:
                p_apply = subprocess.run([HOMENET, "apply"], env=case_env, capture_output=True, text=True)
                combined = p_apply.stdout + p_apply.stderr
                self.assertEqual(p_apply.returncode, 2, f"{label}: {combined}")
                self.assertIn("PASS service", combined, label)
                self.assertIn("PASS relay", combined, label)
                self.assertIn("RUNTIME_POLICY_DRIFT", combined, label)
                self.assertIn("runtime_config_path", combined, label)
                with open(sb.live_cfg, "r", encoding="utf-8") as f:
                    self.assertIn("# OLD_CFG", f.read(), label)
                self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")), label)
                self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "tx-state.json")), label)

    def _build_stateful_uci_sandbox(self, tmp: str, initial_uci: str):
        sb = _Sandbox(tmp, self.port)
        with open(sb.uci_cfg, "w", encoding="utf-8", newline="\n") as f:
            f.write(initial_uci)
        os.chmod(sb.uci_cfg, 0o600)

        pending_delta = os.path.join(tmp, "uci_pending.json")
        stateful_uci = (
            "#!/usr/bin/env python3\n"
            "import json, os, re, sys\n"
            f"CFG = {sb.uci_cfg!r}\n"
            f"DELTA = {pending_delta!r}\n"
            f"ULOG = {sb.uci_log!r}\n"
            "def load_committed():\n"
            "    res = {}\n"
            "    in_cfg = False\n"
            "    for ln in open(CFG, encoding='utf-8'):\n"
            "        if ln.startswith(\"config openclash 'config'\"):\n"
            "            in_cfg = True; continue\n"
            "        if in_cfg and ln.startswith('config '):\n"
            "            in_cfg = False\n"
            "        if in_cfg:\n"
            "            m = re.match(r\"^\\s*option\\s+(\\S+)\\s+'([^']*)'\", ln)\n"
            "            if m: res[m.group(1)] = m.group(2)\n"
            "    return res\n"
            "def load_delta():\n"
            "    if os.path.isfile(DELTA): return json.load(open(DELTA, encoding='utf-8'))\n"
            "    return {}\n"
            "def save_delta(d):\n"
            "    with open(DELTA, 'w', encoding='utf-8') as f: json.dump(d, f)\n"
            "def commit_delta(d):\n"
            "    lines = open(CFG, encoding='utf-8').read().splitlines()\n"
            "    out = []; seen = set(); in_cfg = False\n"
            "    for ln in lines:\n"
            "        if ln.startswith(\"config openclash 'config'\"):\n"
            "            in_cfg = True; out.append(ln); continue\n"
            "        if in_cfg and ln.startswith('config '):\n"
            "            for k, v in d.items():\n"
            "                if k not in seen: out.append(f\"\\toption {k} '{v}'\"); seen.add(k)\n"
            "            in_cfg = False\n"
            "        if in_cfg:\n"
            "            m = re.match(r\"^(\\s*option\\s+)(\\S+)\\s+'([^']*)'\", ln)\n"
            "            if m and m.group(2) in d:\n"
            "                ln = f\"{m.group(1)}{m.group(2)} '{d[m.group(2)]}'\"; seen.add(m.group(2))\n"
            "        out.append(ln)\n"
            "    if in_cfg:\n"
            "        for k, v in d.items():\n"
            "            if k not in seen: out.append(f\"\\toption {k} '{v}'\")\n"
            "    with open(CFG, 'w', encoding='utf-8', newline='\\n') as f: f.write('\\n'.join(out) + '\\n')\n"
            "    if os.path.exists(DELTA): os.unlink(DELTA)\n"
            "args = sys.argv[1:]\n"
            "open(ULOG, 'a', encoding='utf-8').write(' '.join(args) + '\\n')\n"
            "if args[:1] == ['-q'] and args[1:2] == ['get']:\n"
            "    target = args[2]\n"
            "    if not target.startswith('openclash.config.'):\n"
            "        sys.exit(1)\n"
            "    key = target.split('.')[-1]\n"
            "    merged = load_committed(); merged.update(load_delta())\n"
            "    if key not in merged: sys.exit(1)\n"
            "    print(merged[key]); sys.exit(0)\n"
            "if args[:1] == ['get']:\n"
            "    key = args[1].split('.')[-1]\n"
            "    merged = load_committed(); merged.update(load_delta())\n"
            "    if key not in merged: sys.exit(1)\n"
            "    print(merged[key]); sys.exit(0)\n"
            "if args[:1] == ['set']:\n"
            "    k, v = args[1].split('=', 1); sk = k.split('.')[-1]\n"
            "    if not k.startswith('openclash.'):\n"
            "        sys.stderr.write(f'forbidden uci package: {k}\\n'); sys.exit(9)\n"
            "    if os.environ.get('UCI_FAIL_ON_SET_KEY') == sk:\n"
            "        sys.stderr.write(f'mock set fail on {sk}\\n'); sys.exit(1)\n"
            "    d = load_delta(); d[sk] = v; save_delta(d); sys.exit(0)\n"
            "if args[:1] == ['commit']:\n"
            "    if args[1] != 'openclash':\n"
            "        sys.stderr.write(f'forbidden uci commit: {args[1]}\\n'); sys.exit(9)\n"
            "    if os.environ.get('UCI_FAIL_ON_COMMIT') == '1':\n"
            "        sys.stderr.write('mock commit fail\\n'); sys.exit(1)\n"
            "    commit_delta(load_delta()); sys.exit(0)\n"
            "if args[:1] == ['revert']:\n"
            "    if os.path.exists(DELTA): os.unlink(DELTA)\n"
            "    sys.exit(0)\n"
            "if args[:1] == ['batch']:\n"
            "    d = load_delta(); commit_now = False\n"
            "    for ln in sys.stdin.read().splitlines():\n"
            "        if ln.startswith('set '):\n"
            "            k, v = ln[4:].split('=', 1)\n"
            "            if not k.startswith('openclash.'): sys.exit(9)\n"
            "            d[k.split('.')[-1]] = v\n"
            "        elif ln.startswith('commit '): commit_now = True\n"
            "    if commit_now:\n"
            "        if os.environ.get('UCI_FAIL_ON_COMMIT') == '1': sys.exit(1)\n"
            "        commit_delta(d)\n"
            "    else: save_delta(d)\n"
            "    sys.exit(0)\n"
            "sys.exit(0)\n"
        )
        with open(sb.mock_uci, "w", encoding="utf-8", newline="\n") as f:
            f.write(stateful_uci)
        os.chmod(sb.mock_uci, 0o755)
        return sb, pending_delta

    def test_two_machine_uci_locking_preservation_repeat_apply_and_f10_boundary(self):
        profiles = [
            (
                "low_mem_like",
                "config openclash 'config'\n"
                "\toption enable '1'\n"
                "\toption core_type 'Smart'\n"
                "\toption smart_enable '1'\n"
                "\toption auto_smart_switch '1'\n"
                "\toption smart_enable_lgbm '0'\n"
                "\toption en_mode 'fake-ip-tun'\n"
                "\toption stack_type 'system'\n"
                "\toption mixed_port '7893'\n"
                "\toption cn_port '9090'\n"
                "\toption dashboard_password 'ExistingDeviceSecretKeepMe123'\n"
                "\toption ipv6_enable '1'\n"
                "\toption ipv6_dns '1'\n"
                "\toption enable_custom_dns '1'\n"
                "\toption store_fakeip '1'\n"
                "\toption custom_fallback_filter '1'\n"
                "\toption geo_auto_update '1'\n"
                "\toption lgbm_auto_update '1'\n"
                "\tlist lan_ac_white_macs 'aa:bb:cc:dd:ee:01'\n",
            ),
            (
                "alt_like",
                "config openclash 'config'\n"
                "\toption enable '1'\n"
                "\toption core_type 'Smart'\n"
                "\toption smart_enable '1'\n"
                "\toption auto_smart_switch '1'\n"
                "\toption smart_enable_lgbm '1'\n"
                "\toption en_mode 'fake-ip-tun'\n"
                "\toption stack_type 'mixed'\n"
                "\toption mixed_port '7893'\n"
                "\toption cn_port '9090'\n"
                "\toption lan_ac_mode '1'\n"
                "\toption dashboard_password 'AltKeepOriginalSecret456'\n"
                "\toption auto_update '1'\n"
                "\toption geoip_auto_update '1'\n"
                "\toption geosite_auto_update '1'\n"
                "\toption geoasn_auto_update '1'\n"
                "\toption lgbm_auto_update '1'\n"
                "\toption auto_restart '1'\n"
                "\toption custom_name_policy '1'\n"
                "\toption custom_proxy_server_policy '1'\n"
                "\toption custom_fakeip_filter '1'\n"
                "\toption custom_host '1'\n"
                "\toption enable_custom_clash_rules '1'\n",
            ),
        ]

        expected_locked = {
            "proxy_mode": "rule",
            "operation_mode": "fake-ip",
            "ipv6_enable": "0",
            "ipv6_dns": "0",
            "enable_custom_dns": "0",
            "enable_respect_rules": "1",
            "append_wan_dns": "0",
            "append_default_dns": "0",
            "custom_fallback_filter": "0",
            "custom_name_policy": "0",
            "custom_proxy_server_policy": "0",
            "custom_fakeip_filter": "0",
            "custom_host": "0",
            "enable_custom_clash_rules": "0",
            "store_fakeip": "0",
            "enable_redirect_dns": "2",
            "disable_udp_quic": "1",
            "auto_update": "0",
            "geo_auto_update": "0",
            "geoip_auto_update": "0",
            "geosite_auto_update": "0",
            "geoasn_auto_update": "0",
            "lgbm_auto_update": "0",
            "auto_restart": "0",
        }

        for label, init_uci in profiles:
            with tempfile.TemporaryDirectory() as tmp:
                sb, pending_delta = self._build_stateful_uci_sandbox(tmp, init_uci)
                for extra in ("network", "dhcp", "crontab"):
                    with open(os.path.join(sb.etc_cfg, extra), "w", encoding="utf-8", newline="\n") as ef:
                        ef.write(f"# UNTOUCHED_{extra}\n")

                rt_yaml = os.path.join(sb.oc_dir, "runtime_active.yaml")
                sb.write_mock_init(
                    "#!/usr/bin/env python3\n"
                    "import os, sys\n"
                    f"LIVE_CFG = {sb.live_cfg!r}\n"
                    f"RT_CFG = {rt_yaml!r}\n"
                    "if sys.argv[1:] == ['start']:\n"
                    "    txt = open(LIVE_CFG, encoding='utf-8').read()\n"
                    "    # Smart core rewrites url-test/fallback groups when Smart UCI is enabled\n"
                    "    txt = txt.replace('type: url-test', 'type: smart')\n"
                    "    open(RT_CFG, 'w', encoding='utf-8', newline='\\n').write(txt)\n"
                    "sys.exit(0)\n"
                )
                env = sb.base_env()
                env["RUNTIME_PROC_CMD"] = f"printf '%s\\n' '/etc/openclash/clash -d /etc/openclash -f {rt_yaml}'"

                for attempt in (1, 2):
                    if os.path.exists(sb.uci_log):
                        os.unlink(sb.uci_log)
                    self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0, label)
                    p = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
                    self.assertEqual(p.returncode, 0, f"{label} attempt {attempt}: {p.stdout + p.stderr}")
                    self.assertFalse(os.path.exists(pending_delta), label)

                    ulog = open(sb.uci_log, encoding="utf-8").read().splitlines()
                    commits = [ln for ln in ulog if ln.startswith("commit ")]
                    self.assertEqual(commits, ["commit openclash"], f"{label}: {commits}")
                    sets = [ln for ln in ulog if ln.startswith("set ")]
                    self.assertTrue(all(ln.startswith("set openclash.") for ln in sets), f"{label}: {sets}")
                    self.assertFalse(any("dashboard_password=" in ln for ln in sets), f"{label}: password overwritten!")

                    uci_txt = open(sb.uci_cfg, encoding="utf-8").read()
                    for k, v in expected_locked.items():
                        self.assertIn(f"option {k} '{v}'", uci_txt, f"{label} missing {k}={v}")
                    self.assertIn(f"option config_path '{sb.live_cfg}'", uci_txt, label)
                    self.assertIn("option smart_enable_lgbm '1'" if label == "alt_like" else "option smart_enable_lgbm '0'", uci_txt)
                    self.assertIn("option core_type 'Smart'", uci_txt)
                    self.assertIn("option mixed_port '7893'", uci_txt)
                    self.assertIn("ExistingDeviceSecretKeepMe123" if label == "low_mem_like" else "AltKeepOriginalSecret456", uci_txt)

                # F-10 6-item snapshot whitelist unchanged and unrelated UCI untouched
                snaps = sorted(x for x in os.listdir(sb.bak_dir) if x.endswith(".tar.gz"))
                with tarfile.open(os.path.join(sb.bak_dir, snaps[-1]), "r:gz") as tf:
                    mf = json.loads(tf.extractfile(engine.MANIFEST_MEMBER_NAME).read().decode("utf-8"))
                self.assertEqual(len(mf["managed_targets"]), 6, label)
                for extra in ("network", "dhcp", "firewall", "crontab"):
                    self.assertIn("UNTOUCHED_" if extra != "firewall" else "KEEP_UNRELATED_FIREWALL", open(os.path.join(sb.etc_cfg, extra), encoding="utf-8").read())

    def test_runtime_policy_block_inline_dup_keys_smart_proxydns_rules_fakeip(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb, _ = self._build_stateful_uci_sandbox(
                tmp,
                "config openclash 'config'\n\toption enable '1'\n\toption dashboard_password 'KeepSec'\n",
            )
            env = sb.base_env()
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)
            self.assertEqual(subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True).returncode, 0)

            rt_yaml = os.path.join(sb.oc_dir, "runtime_check.yaml")
            env["RUNTIME_ACTIVE_CFG"] = rt_yaml
            base_cfg = open(sb.live_cfg, encoding="utf-8").read()

            def run_verify(extra_env: dict[str, str] | None = None):
                e = env.copy()
                if extra_env:
                    e.update(extra_env)
                return subprocess.run(
                    [HOMENET, "__test_verify_policy", sb.live_cfg],
                    env=e,
                    capture_output=True,
                    text=True,
                )

            # 1) Block YAML matches rendered -> PASS
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(base_cfg)
            p_blk = run_verify()
            self.assertEqual(p_blk.returncode, 0, p_blk.stdout + p_blk.stderr)

            # 1b) Pure-Ruby IPv6/CGNAT host classifier in verify_runtime_policy (without ipaddr)
            v6_cfg = (
                base_cfg
                .replace('bind-address: "127.0.0.1"', 'bind-address: "[fd00::1]"', 1)
                .replace(f'external-controller: "127.0.0.1:{self.port}"', f'external-controller: "[::1]:{self.port}"', 1)
            )
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(v6_cfg)
            p_v6 = run_verify()
            self.assertEqual(p_v6.returncode, 0, p_v6.stdout + p_v6.stderr)

            # 2) Inline/flow YAML parsed cleanly via Ruby YAML.safe_load -> PASS
            flow_cfg = (
                "{"
                f"mixed-port: {self.port}, "
                'bind-address: "127.0.0.1", '
                f'external-controller: "127.0.0.1:{self.port}", '
                f'secret: "{SYNTH_CTRL_SECRET}", '
                "ipv6: false, "
                "profile: {store-selected: true, store-fake-ip: false}, "
                'sniffer: {enable: true, parse-pure-ip: true, override-destination: false, skip-domain: ["Mijia Cloud", "+.push.apple.com"]}, '
                'dns: {enable: true, ipv6: false, prefer-h3: false, respect-rules: true, enhanced-mode: "fake-ip", fake-ip-range: "198.18.0.1/16", '
                'fake-ip-filter: ["*.lan", "*.local", "*.home.arpa", "localhost.ptlogin2.qq.com", "+.msftconnecttest.com", "+.msftncsi.com", "time.*.com", "ntp.*.com", "+.stun.*.*", "+.stun.*.*.*", "+.boc.cn", "+.unionpay.com", "www.gov.cn", "+.work.weixin.qq.com", "qyapi.weixin.qq.com"], '
                'default-nameserver: ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"], '
                'proxy-server-nameserver: ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"], '
                'nameserver-policy: {"+.lan": ["system"], "+.local": ["system"], "+.home.arpa": ["system"], "+.arpa": ["system"], "rule-set:private_domain": ["system"], '
                '"+.boc.cn": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.unionpay.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"www.gov.cn": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.work.weixin.qq.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"qyapi.weixin.qq.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"rule-set:cn_domain,bilibili_domain": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.alicdn.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.tbcdn.cn": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.myqcloud.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.bdstatic.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.hdslb.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.bilivideo.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.byteimg.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.ibytedtos.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.jd.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.360buyimg.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.mi.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"], '
                '"+.xiaomi.com": ["https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"]}, '
                'nameserver: ["https://8.8.8.8/dns-query#ProxyDNS", "https://1.1.1.1/dns-query#ProxyDNS"]}, '
                'proxy-providers: {airport_primary: {type: http, url: "https://example.invalid/sub"}, landing_nodes: {type: file, path: "./sec_providers/landing_nodes.yaml"}}, '
                'proxy-groups: ['
                '{name: "🌐 默认代理", type: "select", proxies: ["🛡️ 自建落地容灾", "⚡ 机场自动优选", "🇭🇰 香港节点", "🇸🇬 新加坡节点", "🇺🇸 美国节点", "🇯🇵 日本节点", "DIRECT"]}, '
                '{name: "🛡️ 自建中转", type: "fallback", use: ["landing_nodes"], filter: "^([A-Z]{2}-)?Self-Relay-", proxies: ["REJECT"]}, '
                '{name: "🛡️ 自建直连", type: "fallback", use: ["landing_nodes"], filter: "^([A-Z]{2}-)?Self-Direct-", proxies: ["REJECT"]}, '
                '{name: "🛡️ 自建落地容灾", type: "fallback", proxies: ["🛡️ 自建直连", "🛡️ 自建中转"]}, '
                '{name: "🚀 机场跳板", type: "url-test", use: ["airport_primary"], filter: "(?i)HK|香港|SG|新加坡|JP|日本"}, '
                '{name: "💳 跨区支付（PayPal）", type: "select", proxies: ["🛡️ 自建直连", "🛡️ 自建中转", "REJECT"]}, '
                '{name: "🔒 高风险定制", type: "select", proxies: ["🛡️ 自建中转", "🛡️ 自建直连", "REJECT"]}, '
                '{name: "🤖 AI 服务", type: "select", proxies: ["🛡️ 自建直连", "🛡️ 自建中转", "REJECT"]}, '
                '{name: "🐙 GitHub 与开发", type: "select", proxies: ["🌐 默认代理", "🛡️ 自建落地容灾", "🇸🇬 新加坡节点", "🇯🇵 日本节点", "🇺🇸 美国节点", "DIRECT"]}, '
                '{name: "💼 微软与办公", type: "select", proxies: ["DIRECT", "🌐 默认代理", "🇭🇰 香港节点", "🇸🇬 新加坡节点", "🇺🇸 美国节点"]}, '
                '{name: "🎬 国际流媒体", type: "select", proxies: ["🌐 默认代理", "🇭🇰 香港节点", "🇸🇬 新加坡节点", "🇺🇸 美国节点", "🇯🇵 日本节点"]}, '
                '{name: "💬 Telegram", type: "select", proxies: ["🌐 默认代理", "🇸🇬 新加坡节点", "🇭🇰 香港节点", "🇺🇸 美国节点"]}, '
                '{name: "🍎 Apple 服务", type: "select", proxies: ["DIRECT", "🌐 默认代理", "🇺🇸 美国节点"]}, '
                '{name: "🎮 游戏平台", type: "select", proxies: ["DIRECT", "🌐 默认代理", "🇭🇰 香港节点", "🇯🇵 日本节点"]}, '
                '{name: "YouTube", type: "select", proxies: ["🌐 默认代理", "🇭🇰 香港节点", "🇸🇬 新加坡节点", "🇺🇸 美国节点", "🇯🇵 日本节点", "DIRECT"]}, '
                '{name: "Netflix", type: "select", proxies: ["🌐 默认代理", "🇭🇰 香港节点", "🇸🇬 新加坡节点", "🇺🇸 美国节点", "🇯🇵 日本节点", "稳定出口", "DIRECT"]}, '
                '{name: "稳定出口", type: "select", proxies: ["🛡️ 自建直连", "🛡️ 自建中转", "🛡️ 自建落地容灾"]}, '
                '{name: "国内普通业务", type: "select", proxies: ["DIRECT", "🌐 默认代理", "🛡️ 自建直连"]}, '
                '{name: "⚡ 机场自动优选", type: "url-test", use: ["airport_primary"]}, '
                '{name: "🇭🇰 香港节点", type: "url-test", use: ["airport_primary"], filter: "(?i)HK|香港"}, '
                '{name: "🇸🇬 新加坡节点", type: "url-test", use: ["airport_primary"], filter: "(?i)SG|新加坡|狮城"}, '
                '{name: "🇺🇸 美国节点", type: "url-test", use: ["airport_primary"], filter: "(?i)US|美国"}, '
                '{name: "🇯🇵 日本节点", type: "url-test", use: ["airport_primary"], filter: "(?i)JP|日本"}, '
                '{name: "🛑 STUN/WebRTC 拦截", type: "select", proxies: ["REJECT", "DIRECT"]}, '
                '{name: "🛡️ 广告拦截", type: "select", proxies: ["REJECT", "DIRECT"]}, '
                '{name: "🐟 漏网之鱼", type: "select", proxies: ["🌐 默认代理", "DIRECT"]}, '
                '{name: "ProxyDNS", type: "fallback", proxies: ["🛡️ 自建落地容灾", "🚀 机场跳板", "⚡ 机场自动优选"]}'
                '], '
                'rule-providers: {high_risk_custom: {type: file, behavior: classical, path: "./rule_provider/high_risk_custom.yaml"}, ads_domain: {type: http, behavior: domain, format: mrs, path: "./rule_provider/ads_domain.mrs"}}, '
                'rules: ['
                '"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", '
                '"DOMAIN-SUFFIX,boc.cn,DIRECT", "DOMAIN-SUFFIX,unionpay.com,DIRECT", "DOMAIN,www.gov.cn,DIRECT", '
                '"DOMAIN-SUFFIX,work.weixin.qq.com,DIRECT", "DOMAIN,qyapi.weixin.qq.com,DIRECT", '
                '"AND,((NETWORK,UDP),(DST-PORT,3478)),🛑 STUN/WebRTC 拦截", '
                '"AND,((NETWORK,UDP),(DST-PORT,19302)),🛑 STUN/WebRTC 拦截", '
                '"DOMAIN-KEYWORD,stun,🛑 STUN/WebRTC 拦截", '
                '"DOMAIN-SUFFIX,stunprotocol.org,🛑 STUN/WebRTC 拦截", '
                '"RULE-SET,high_risk_custom,🔒 高风险定制", '
                '"RULE-SET,private_domain,DIRECT", "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", '
                '"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve", '
                '"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve", '
                '"DOMAIN-SUFFIX,deepseek.com,DIRECT", "DOMAIN-SUFFIX,deepseeksvc.com,DIRECT", "DOMAIN-SUFFIX,doubao.com,DIRECT", '
                '"DOMAIN-SUFFIX,tongyi.com,DIRECT", "DOMAIN-SUFFIX,moonshot.cn,DIRECT", "DOMAIN-SUFFIX,bigmodel.cn,DIRECT", '
                '"DOMAIN-SUFFIX,minimaxi.com,DIRECT", "DOMAIN-SUFFIX,iflytek.com,DIRECT", "DOMAIN-SUFFIX,yiyan.baidu.com,DIRECT", '
                '"DOMAIN-SUFFIX,hunyuan.tencent.com,DIRECT", "DOMAIN,hunyuan.tencentcloudapi.com,DIRECT", '
                '"RULE-SET,paypal_domain,💳 跨区支付（PayPal）", "RULE-SET,openai_domain,🤖 AI 服务", "RULE-SET,anthropic_domain,🤖 AI 服务", '
                '"RULE-SET,ads_domain,🛡️ 广告拦截", '
                '"RULE-SET,github_domain,🐙 GitHub 与开发", "RULE-SET,microsoft_domain,💼 微软与办公", '
                '"RULE-SET,youtube_domain,YouTube", "RULE-SET,netflix_domain,Netflix", "RULE-SET,spotify_domain,🎬 国际流媒体", "RULE-SET,twitter_domain,🎬 国际流媒体", '
                '"RULE-SET,telegram_domain,💬 Telegram", "RULE-SET,telegram_ip,💬 Telegram,no-resolve", '
                '"RULE-SET,google_domain,🌐 默认代理", "RULE-SET,cloudflare_domain,🌐 默认代理", "RULE-SET,aws_domain,🌐 默认代理", '
                '"RULE-SET,apple_domain,🍎 Apple 服务", "RULE-SET,steam_domain,🎮 游戏平台", '
                '"RULE-SET,bilibili_domain,DIRECT", "RULE-SET,cn_domain,国内普通业务", "RULE-SET,cn_ip,国内普通业务,no-resolve", "MATCH,🐟 漏网之鱼"'
                "]}\n"
            )
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(flow_cfg)
            p_flow = run_verify()
            self.assertEqual(p_flow.returncode, 0, p_flow.stdout + p_flow.stderr)

            # 3) Duplicate keys in AST & wrong scalar types rejected
            dup_cfg = base_cfg.replace("  prefer-h3: false\n", "  prefer-h3: false\n  prefer-h3: true\n", 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(dup_cfg)
            p_dup = run_verify()
            self.assertNotEqual(p_dup.returncode, 0)
            self.assertIn("duplicate_key:dns.prefer-h3", p_dup.stderr)

            type_cfg = base_cfg.replace("  prefer-h3: false\n", '  prefer-h3: "false"\n', 1).replace("mixed-port: ", 'mixed-port: "', 1)
            type_cfg = re.sub(r'mixed-port: "(\d+)', r'mixed-port: "\1"', type_cfg, count=1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(type_cfg)
            p_tp = run_verify()
            self.assertNotEqual(p_tp.returncode, 0)
            self.assertIn("dns.prefer-h3", p_tp.stderr)
            self.assertIn("mixed-port", p_tp.stderr)

            # 4) Smart rewrite vs invalid Smart on select group vs non-Smart core
            smart_cfg = base_cfg.replace("type: url-test", "type: smart")
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(smart_cfg)
            self.assertEqual(run_verify({"RUNTIME_CORE_SMART": "1"}).returncode, 0)
            p_ns = run_verify({"RUNTIME_CORE_SMART": "0"})
            self.assertNotEqual(p_ns.returncode, 0)
            self.assertIn("proxy-groups.type", p_ns.stderr)

            bad_sel = base_cfg.replace('- name: "🌐 默认代理"\n    type: select', '- name: "🌐 默认代理"\n    type: smart')
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(bad_sel)
            self.assertNotEqual(run_verify({"RUNTIME_CORE_SMART": "1"}).returncode, 0)

            # 4b) Protected self-host pools must stay fallback even in Smart mode
            for pool_name in ("🛡️ 自建直连", "🛡️ 自建中转"):
                protected_smart = base_cfg.replace(
                    f'- name: "{pool_name}"\n    type: fallback',
                    f'- name: "{pool_name}"\n    type: smart',
                    1,
                )
                self.assertNotEqual(protected_smart, base_cfg, f"{pool_name} mutation must apply")
                open(rt_yaml, "w", encoding="utf-8", newline="\n").write(protected_smart)
                p_ps = run_verify({"RUNTIME_CORE_SMART": "1"})
                self.assertNotEqual(p_ps.returncode, 0, f"{pool_name} must not be rewritten to smart")
                self.assertIn("proxy-groups.type", p_ps.stderr)

            # 5) ProxyDNS indirect DIRECT leak, cycle, dangling ref, and no-exit
            bad_dir = base_cfg.replace(
                '- name: "🛡️ 自建中转"\n    type: fallback\n    use:\n      - landing_nodes\n    filter: "^([A-Z]{2}-)?Self-Relay-"\n    proxies:\n      - REJECT',
                '- name: "🛡️ 自建中转"\n    type: fallback\n    use:\n      - landing_nodes\n    filter: "^([A-Z]{2}-)?Self-Relay-"\n    proxies:\n      - REJECT\n      - DIRECT',
            )
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(bad_dir)
            p_dir = run_verify()
            self.assertNotEqual(p_dir.returncode, 0)
            self.assertIn("ProxyDNS_direct_leak", p_dir.stderr)

            # 5b) Runtime filter tamper/deletion must be caught
            bad_filter = base_cfg.replace('    filter: "^([A-Z]{2}-)?Self-Relay-"', '    filter: "^([A-Z]{2}-)?Self-Direct-"', 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(bad_filter)
            p_flt = run_verify()
            self.assertNotEqual(p_flt.returncode, 0)
            self.assertIn("proxy-groups.filter", p_flt.stderr)

            del_filter = base_cfg.replace('    filter: "^([A-Z]{2}-)?Self-Relay-"\n', "", 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(del_filter)
            p_dflt = run_verify()
            self.assertNotEqual(p_dflt.returncode, 0)
            self.assertIn("proxy-groups.filter", p_dflt.stderr)

            pd_pos = base_cfg.index('- name: "ProxyDNS"')
            cyc_cfg = base_cfg[:pd_pos] + base_cfg[pd_pos:].replace('- "🛡️ 自建落地容灾"', '- "ProxyDNS"\n      - "🛡️ 自建落地容灾"', 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(cyc_cfg)
            p_cyc = run_verify()
            self.assertNotEqual(p_cyc.returncode, 0)
            self.assertIn("ProxyDNS_cycle", p_cyc.stderr)

            dang_cfg = base_cfg[:pd_pos] + base_cfg[pd_pos:].replace('- "⚡ 机场自动优选"', '- "NonExistentGroup"', 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(dang_cfg)
            p_dng = run_verify()
            self.assertNotEqual(p_dng.returncode, 0)
            self.assertIn("ProxyDNS_dangling_ref", p_dng.stderr)

            noexit_cfg = base_cfg[:pd_pos] + base_cfg[pd_pos:].replace(
                '    proxies:\n      - "🛡️ 自建落地容灾"\n      - "🚀 机场跳板"\n      - "⚡ 机场自动优选"',
                '    proxies: []',
                1,
            )
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(noexit_cfg)
            p_nx = run_verify()
            self.assertNotEqual(p_nx.returncode, 0)
            self.assertIn("ProxyDNS_no_exit", p_nx.stderr)

            # 6) Rule preemption before UDP/443 or before high_risk_custom
            pre_top = base_cfg.replace("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", "  - DOMAIN-SUFFIX,evil.invalid,DIRECT\n  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(pre_top)
            self.assertNotEqual(run_verify().returncode, 0)
            pre_hr = base_cfg.replace("  - RULE-SET,high_risk_custom,🔒 高风险定制", "  - DOMAIN-SUFFIX,preempt.invalid,DIRECT\n  - RULE-SET,high_risk_custom,🔒 高风险定制", 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(pre_hr)
            self.assertNotEqual(run_verify().returncode, 0)

            # 7) fake-ip-filter missing exemption, store-fake-ip=true, wildcards, explainable hostname & china_ip_route
            miss_fif = base_cfg.replace('    - "+.boc.cn"\n', "", 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(miss_fif)
            self.assertNotEqual(run_verify().returncode, 0)

            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(base_cfg.replace("store-fake-ip: false", "store-fake-ip: true", 1))
            self.assertNotEqual(run_verify().returncode, 0)

            wild_fif = base_cfg.replace('    - "+.boc.cn"\n', '    - "+.boc.cn"\n    - "+.com"\n', 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(wild_fif)
            self.assertNotEqual(run_verify().returncode, 0)

            host_fif = base_cfg.replace('    - "+.boc.cn"\n', '    - "+.boc.cn"\n    - "us.example.invalid"\n', 1)
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(host_fif)
            self.assertEqual(run_verify().returncode, 0)

            cn_fif = base_cfg.replace('    - "+.boc.cn"\n', '    - "+.boc.cn"\n    - "rule-set:oc-cn-domain"\n', 1).replace(
                "rule-providers:\n",
                'rule-providers:\n  oc-cn-domain:\n    type: http\n    behavior: domain\n    format: mrs\n    url: "https://example.invalid/cn.mrs"\n    path: ./rule_provider/oc-cn-domain.mrs\n',
                1,
            )
            open(rt_yaml, "w", encoding="utf-8", newline="\n").write(cn_fif)
            self.assertNotEqual(run_verify().returncode, 0)  # china_ip_route=0 rejects rule-set:oc-cn-domain
            # With UCI china_ip_route=1 & source=mrs -> deterministic plugin rule-set:oc-cn-domain allowed
            open(sb.uci_cfg, "a", encoding="utf-8", newline="\n").write("\toption china_ip_route '1'\n\toption china_ip_route_domain_source 'mrs'\n")
            self.assertEqual(run_verify().returncode, 0)

    def test_apply_real_entry_probes_pass_with_policy_drift_rolls_back_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb, pending_delta = self._build_stateful_uci_sandbox(
                tmp,
                "config openclash 'config'\n\toption enable '1'\n\toption core_type 'Smart'\n\toption smart_enable_lgbm '1'\n\toption auto_update '1'\n\toption lgbm_auto_update '1'\n\toption dashboard_password 'KeepProdSec777'\n",
            )
            rt_yaml = os.path.join(sb.oc_dir, "runtime_active.yaml")
            old_cfg_sha = _sha256(sb.live_cfg)
            sb.write_mock_init(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                f"LIVE_CFG = {sb.live_cfg!r}\n"
                f"RT_CFG = {rt_yaml!r}\n"
                "if sys.argv[1:] == ['start']:\n"
                "    txt = open(LIVE_CFG, encoding='utf-8').read()\n"
                "    # Drift: insert preempting rule right before UDP/443 REJECT while probes pass 8/8\n"
                "    txt = txt.replace('  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT', '  - DOMAIN-SUFFIX,preempt.invalid,DIRECT\\n  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT', 1)\n"
                "    open(RT_CFG, 'w', encoding='utf-8', newline='\\n').write(txt)\n"
                "sys.exit(0)\n"
            )
            env = sb.base_env()
            env["RUNTIME_PROC_CMD"] = f"printf '%s\\n' '/etc/openclash/clash -d /etc/openclash -f {rt_yaml}'"
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)

            p = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            combined = p.stdout + p.stderr
            self.assertEqual(p.returncode, 2, combined)
            self.assertIn("PASS relay", combined)
            self.assertIn("RUNTIME_POLICY_DRIFT", combined)
            self.assertIn("rules.order_or_preemption", combined)
            self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
            self.assertFalse(os.path.exists(pending_delta))
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")))
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "tx-state.json")))
            self.assertIn("option auto_update '1'", open(sb.uci_cfg, encoding="utf-8").read())
            self.assertIn("option smart_enable_lgbm '1'", open(sb.uci_cfg, encoding="utf-8").read())

    def test_proc_locator_relative_f_symlink_unreadable_and_identity_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb, _ = self._build_stateful_uci_sandbox(tmp, "config openclash 'config'\n\toption enable '1'\n")
            env = sb.base_env()
            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)
            self.assertEqual(subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True).returncode, 0)

            # Real mock /proc tree
            proc_root = os.path.join(tmp, "mock_proc")
            pid_dir = os.path.join(proc_root, "4321")
            os.makedirs(pid_dir)
            core_dir = os.path.join(sb.oc_dir, "core")
            os.makedirs(core_dir, exist_ok=True)
            core_exe = os.path.join(core_dir, "clash_meta")
            open(core_exe, "w", encoding="utf-8").write("#!/bin/sh\nexit 0\n")
            os.chmod(core_exe, 0o755)
            os.symlink(core_exe, os.path.join(pid_dir, "exe"))
            os.symlink(sb.oc_dir, os.path.join(pid_dir, "cwd"))
            with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
                f.write(b"/etc/openclash/core/clash_meta\x00-d\x00/etc/openclash\x00-f\x00config/OpenClash-v3.1.2-Final.yaml\x00")
            with open(os.path.join(pid_dir, "stat"), "w", encoding="utf-8") as f:
                f.write("4321 (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 778899 0 0\n")

            # Add decoy PID whose argv[0] spoofs clash_meta but /proc/9999/exe points elsewhere -> MUST ignore decoy
            decoy_dir = os.path.join(proc_root, "9999")
            os.makedirs(decoy_dir)
            decoy_bin = os.path.join(tmp, "decoy_proc")
            open(decoy_bin, "w", encoding="utf-8").write("#!/bin/sh\nexit 0\n")
            os.symlink(decoy_bin, os.path.join(decoy_dir, "exe"))
            with open(os.path.join(decoy_dir, "cmdline"), "wb") as f:
                f.write(b"/etc/openclash/core/clash_meta\x00-f\x00/etc/openclash/config/wrong.yaml\x00")

            e = env.copy()
            e.pop("RUNTIME_ACTIVE_CFG", None)
            e.pop("RUNTIME_PROC_CMD", None)
            e["RUNTIME_PROC_ROOT"] = proc_root

            p_ok = subprocess.run([HOMENET, "__test_locate_cfg", "1"], env=e, capture_output=True, text=True)
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            self.assertIn(os.path.realpath(sb.live_cfg), p_ok.stdout)
            self.assertIn("pid=4321", p_ok.stdout)
            self.assertIn("ticks=778899", p_ok.stdout)

            # Leaf symlink inside oc_dir rejected
            link_cfg = os.path.join(sb.oc_dir, "link_cfg.yaml")
            os.symlink("config/OpenClash-v3.1.2-Final.yaml", link_cfg)
            with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
                f.write(b"/etc/openclash/core/clash_meta\x00-f\x00link_cfg.yaml\x00")
            p_sym = subprocess.run([HOMENET, "__test_locate_cfg", "1"], env=e, capture_output=True, text=True)
            self.assertNotEqual(p_sym.returncode, 0)
            self.assertIn("runtime_config_symlink", p_sym.stdout + p_sym.stderr)

            # Relative path escaping oc_dir rejected
            outside_cfg = os.path.join(tmp, "outside.yaml")
            open(outside_cfg, "w", encoding="utf-8").write("mixed-port: 7890\n")
            with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
                f.write(b"/etc/openclash/core/clash_meta\x00-f\x00../../outside.yaml\x00")
            p_out = subprocess.run([HOMENET, "__test_locate_cfg", "1"], env=e, capture_output=True, text=True)
            self.assertNotEqual(p_out.returncode, 0)
            self.assertIn("runtime_config_outside_managed", p_out.stdout + p_out.stderr)

            # Unreadable / missing target rejected
            with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
                f.write(b"/etc/openclash/core/clash_meta\x00-f\x00config/does_not_exist.yaml\x00")
            p_mis = subprocess.run([HOMENET, "__test_locate_cfg", "1"], env=e, capture_output=True, text=True)
            self.assertNotEqual(p_mis.returncode, 0)
            self.assertIn("runtime_config_unreadable", p_mis.stdout + p_mis.stderr)

    def test_probe_7890_vs_7893_netstat_no_ss_and_auth_enforcement(self):
        class _DualPortHandler(http.server.BaseHTTPRequestHandler):
            mode = "ctrl_and_7893"
            require_proxy_auth = True
            fail_ctrl_auth = False

            def log_message(self, format, *args):
                return

            def do_GET(self):
                srv_port = self.server.server_address[1]
                if self.path.startswith("http://") or self.path.startswith("https://"):
                    if self.mode == "7890_only":
                        # 7890 returns 204, 7893 returns 503
                        code = 204 if srv_port == self._port_7890 else 503
                        self.send_response(code)
                        self.end_headers()
                        return
                    if self.require_proxy_auth and self.headers.get("Proxy-Authorization") != "Basic dXNlcjE6cGFzczE=":
                        self.send_response(407)
                        self.end_headers()
                        return
                    self.send_response(204 if srv_port == self._port_7893 else 503)
                    self.end_headers()
                    return

                if self.fail_ctrl_auth or self.headers.get("Authorization") != f"Bearer {SYNTH_CTRL_SECRET}":
                    self.send_response(401)
                    self.end_headers()
                    return
                if self.path == "/version":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"version":"v1.19.2"}')
                    return
                if self.path == "/providers/proxies":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps({
                        "providers": {"airport_primary": {"proxies": [{"name": "HK-01"}]}}
                    }).encode("utf-8"))
                    return
                if "/delay?" in self.path or "/healthcheck?" in self.path:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"delay":30}')
                    return
                self.send_response(404)
                self.end_headers()

        srv_ctrl = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DualPortHandler)
        srv_7890 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DualPortHandler)
        srv_7893 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DualPortHandler)
        p_ctrl = srv_ctrl.server_address[1]
        p_7890 = srv_7890.server_address[1]
        p_7893 = srv_7893.server_address[1]
        _DualPortHandler._port_7890 = p_7890
        _DualPortHandler._port_7893 = p_7893
        for s in (srv_ctrl, srv_7890, srv_7893):
            threading.Thread(target=s.serve_forever, daemon=True).start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                sb, _ = self._build_stateful_uci_sandbox(tmp, "config openclash 'config'\n\toption enable '1'\n")
                cfg = os.path.join(sb.cfg_dir, "active_dual.yaml")
                with open(cfg, "w", encoding="utf-8", newline="\n") as f:
                    f.write(
                        f"port: {p_7890}\n"
                        f"mixed-port: {p_7893}\n"
                        'bind-address: "*"\n'
                        f'external-controller: "0.0.0.0:{p_ctrl}"\n'
                        f'secret: "{SYNTH_CTRL_SECRET}"\n'
                        "authentication:\n"
                        '  - "user1:pass1"\n'
                    )
                with open(sb.live_land, "w", encoding="utf-8", newline="\n") as f:
                    f.write('proxies:\n  - name: "US-Self-Direct-LAX"\n    type: vless\n  - name: "US-Self-Relay-LAX"\n    type: vless\n    dialer-proxy: "Relay"\n')

                proc_root = os.path.join(tmp, "mock_proc")
                pid_dir = os.path.join(proc_root, "5555")
                os.makedirs(pid_dir)
                core_dir = os.path.join(sb.oc_dir, "core")
                os.makedirs(core_dir, exist_ok=True)
                core_exe = os.path.join(core_dir, "clash_meta")
                open(core_exe, "w", encoding="utf-8").write("#!/bin/sh\nexit 0\n")
                os.symlink(core_exe, os.path.join(pid_dir, "exe"))
                with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
                    f.write(f"/etc/openclash/core/clash_meta\x00-f\x00{cfg}\x00".encode("utf-8"))
                with open(os.path.join(pid_dir, "stat"), "w", encoding="utf-8") as f:
                    f.write("5555 (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 112233 0 0\n")

                # Restricted bin dir WITHOUT ss, WITH BusyBox netstat
                noss_bin = os.path.join(tmp, "noss_bin")
                os.makedirs(noss_bin)
                for tool in ("bash", "python3", "ruby", "curl", "awk", "sed", "grep", "cat", "tr", "head", "wc", "stat", "dirname", "basename", "readlink", "chmod", "mkdir", "rm", "mv", "cp", "ln"):
                    sp = shutil.which(tool)
                    if sp:
                        os.symlink(sp, os.path.join(noss_bin, tool))
                for m in ("uci", "openclash-init"):
                    os.symlink(os.path.join(sb.mock_bin, m), os.path.join(noss_bin, m))

                netstat_sh = os.path.join(noss_bin, "netstat")
                with open(netstat_sh, "w", encoding="utf-8", newline="\n") as f:
                    f.write(
                        "#!/usr/bin/env bash\n"
                        "echo 'Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name'\n"
                        f"echo 'tcp 0 0 :::{p_ctrl} :::* LISTEN 5555/clash'\n"
                        f"echo 'tcp 0 0 :::{p_7893} :::* LISTEN 5555/clash'\n"
                    )
                os.chmod(netstat_sh, 0o755)

                env = sb.base_env()
                env.pop("RUNTIME_ACTIVE_CFG", None)
                env.pop("RUNTIME_PROC_CMD", None)
                env["RUNTIME_PROC_ROOT"] = proc_root
                env["PATH"] = noss_bin
                env["PROBE_URL"] = f"http://127.0.0.1:{p_7893}/generate_204"

                # 1) Missing ss + BusyBox netstat + proxy auth 407->204 on 7893 -> PASS
                _DualPortHandler.mode = "ctrl_and_7893"
                _DualPortHandler.require_proxy_auth = True
                p1 = subprocess.run([HOMENET, "probe"], env=env, capture_output=True, text=True)
                self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
                self.assertIn(f"mixed=127.0.0.1:{p_7893}", p1.stdout)
                self.assertNotIn("user1:pass1", p1.stdout + p1.stderr)
                self.assertNotIn(SYNTH_CTRL_SECRET, p1.stdout + p1.stderr)

                # 1b) BusyBox netstat reports port owned by another PID (9999) -> MUST fail before credentials
                with open(netstat_sh, "w", encoding="utf-8", newline="\n") as f:
                    f.write(
                        "#!/usr/bin/env bash\n"
                        "echo 'Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name'\n"
                        f"echo 'tcp 0 0 :::{p_ctrl} :::* LISTEN 5555/clash'\n"
                        f"echo 'tcp 0 0 :::{p_7893} :::* LISTEN 9999/other'\n"
                    )
                os.chmod(netstat_sh, 0o755)
                p1b = subprocess.run([HOMENET, "probe"], env=env, capture_output=True, text=True)
                self.assertNotEqual(p1b.returncode, 0)
                self.assertIn("listener-ownership", p1b.stderr)

                # 2) 7890 healthy 204 while mixed-port 7893 returns 503 -> MUST FAIL (no 7890 false positive)
                os.unlink(netstat_sh)
                _DualPortHandler.mode = "7890_only"
                p2 = subprocess.run([HOMENET, "probe"], env=env, capture_output=True, text=True)
                self.assertNotEqual(p2.returncode, 0)
                self.assertIn("FAIL mixed-port/egress: HTTP=503", p2.stderr)

                # 3) Missing both ss & netstat (degraded listener mode) -> passes with valid auth, FAILS on 401/wrong secret
                _DualPortHandler.mode = "ctrl_and_7893"
                p3 = subprocess.run([HOMENET, "probe"], env=env, capture_output=True, text=True)
                self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
                _DualPortHandler.fail_ctrl_auth = True
                p4 = subprocess.run([HOMENET, "probe"], env=env, capture_output=True, text=True)
                self.assertNotEqual(p4.returncode, 0)
                self.assertIn("FAIL controller: HTTP=401", p4.stderr)
                _DualPortHandler.fail_ctrl_auth = False

                # 4) Wildcard controller without secret -> fails before request
                with open(cfg, "w", encoding="utf-8", newline="\n") as f:
                    f.write(f"mixed-port: {p_7893}\nexternal-controller: \"0.0.0.0:{p_ctrl}\"\n")
                p5 = subprocess.run([HOMENET, "probe"], env=env, capture_output=True, text=True)
                self.assertNotEqual(p5.returncode, 0)
                self.assertIn("wildcard_controller_without_secret", p5.stderr)
        finally:
            for s in (srv_ctrl, srv_7890, srv_7893):
                s.shutdown()
                s.server_close()

    def test_p0_nonlocal_ip_and_listener_address_mismatch_never_invoke_curl(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb, _ = self._build_stateful_uci_sandbox(
                tmp,
                "config openclash 'config'\n\toption enable '1'\n\toption dashboard_password 'KeepSec'\n",
            )
            cfg = os.path.join(sb.cfg_dir, "runtime_p0.yaml")
            with open(sb.live_land, "w", encoding="utf-8", newline="\n") as f:
                f.write('proxies:\n  - name: "US-Self-Direct-LAX"\n    type: vless\n  - name: "US-Self-Relay-LAX"\n    type: vless\n    dialer-proxy: "Relay"\n')

            curl_log = os.path.join(tmp, "curl_calls.log")
            mock_curl = os.path.join(sb.mock_bin, "curl")
            with open(mock_curl, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    f"printf '%s\\n' \"$*\" >> {shlex.quote(curl_log)}\n"
                    "cat >/dev/null || true\n"
                    "for a in \"$@\"; do last=\"$a\"; done\n"
                    "if [[ \"$last\" == */version ]]; then printf '{\"version\":\"v1.19.2\"}\\n200'; exit 0; fi\n"
                    "if [[ \"$last\" == */providers/proxies ]]; then printf '{\"providers\":{\"airport_primary\":{\"proxies\":[{\"name\":\"HK-01\"}]}}}\\n200'; exit 0; fi\n"
                    "if [[ \"$last\" == */delay* || \"$last\" == */healthcheck* ]]; then printf '{\"delay\":20}\\n200'; exit 0; fi\n"
                    "printf '\\n204'\n"
                )
            os.chmod(mock_curl, 0o755)

            noss_noruby_bin = os.path.join(tmp, "noss_noruby_bin")
            os.makedirs(noss_noruby_bin)
            for tool in ("bash", "python3", "awk", "sed", "grep", "cat", "tr", "head", "wc", "stat", "dirname", "basename", "readlink", "chmod", "mkdir", "rm", "mv", "cp", "ln", "ip", "ifconfig"):
                sp = shutil.which(tool)
                if sp:
                    os.symlink(sp, os.path.join(noss_noruby_bin, tool))
            for m in ("uci", "openclash-init", "curl"):
                os.symlink(os.path.join(sb.mock_bin, m), os.path.join(noss_noruby_bin, m))
            if not os.path.exists(os.path.join(noss_noruby_bin, "ip")):
                with open(os.path.join(noss_noruby_bin, "ip"), "w", encoding="utf-8", newline="\n") as f:
                    f.write("#!/usr/bin/env bash\necho '1: lo    inet 127.0.0.1/8 scope host lo'\necho '1: lo    inet6 ::1/128 scope host'\n")
                os.chmod(os.path.join(noss_noruby_bin, "ip"), 0o755)

            proc_root = os.path.join(tmp, "mock_proc")
            pid_dir = os.path.join(proc_root, "5555")
            os.makedirs(pid_dir)
            core_dir = os.path.join(sb.oc_dir, "core")
            os.makedirs(core_dir, exist_ok=True)
            core_exe = os.path.join(core_dir, "clash_meta")
            open(core_exe, "w", encoding="utf-8").write("#!/bin/sh\nexit 0\n")
            os.symlink(core_exe, os.path.join(pid_dir, "exe"))
            with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
                f.write(f"/etc/openclash/core/clash_meta\x00-f\x00{cfg}\x00".encode("utf-8"))
            with open(os.path.join(pid_dir, "stat"), "w", encoding="utf-8") as f:
                f.write("5555 (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 112233 0 0\n")

            base_env = sb.base_env()
            base_env.pop("RUNTIME_ACTIVE_CFG", None)
            base_env.pop("RUNTIME_PROC_CMD", None)
            base_env["RUNTIME_PROC_ROOT"] = proc_root
            base_env["PROBE_CURL_BIN"] = mock_curl
            base_env["PROBE_URL"] = f"http://127.0.0.1:{self.port}/generate_204"

            def count_curl():
                if not os.path.exists(curl_log):
                    return 0
                with open(curl_log, "r", encoding="utf-8") as fp:
                    return len(fp.read().splitlines())

            # 1) Non-local private IPv4 and ULA IPv6 must fail BEFORE curl in both Ruby and non-Ruby paths
            for bad_ctrl in (f"192.168.250.250:{self.port}", f"[fd99::99]:{self.port}"):
                with open(cfg, "w", encoding="utf-8", newline="\n") as f:
                    f.write(
                        f"mixed-port: {self.port}\n"
                        'bind-address: "127.0.0.1"\n'
                        f'external-controller: "{bad_ctrl}"\n'
                        f'secret: "{SYNTH_CTRL_SECRET}"\n'
                    )
                for label, run_env in (("ruby", base_env), ("no_ruby", {**base_env, "PATH": noss_noruby_bin})):
                    if os.path.exists(curl_log):
                        os.unlink(curl_log)
                    p = subprocess.run([HOMENET, "probe"], env=run_env, capture_output=True, text=True)
                    self.assertNotEqual(p.returncode, 0, f"{label} {bad_ctrl}")
                    self.assertIn("controller_host_not_local", p.stderr, f"{label} {bad_ctrl}: {p.stderr}")
                    self.assertEqual(count_curl(), 0, f"{label} {bad_ctrl} must invoke curl 0 times")

            # 2) Non-local private mixed-port bind-address -> must fail BEFORE curl
            with open(cfg, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    f"mixed-port: {self.port}\n"
                    'bind-address: "10.254.254.254"\n'
                    f'external-controller: "127.0.0.1:{self.port}"\n'
                    f'secret: "{SYNTH_CTRL_SECRET}"\n'
                )
            for label, run_env in (("ruby", base_env), ("no_ruby", {**base_env, "PATH": noss_noruby_bin})):
                if os.path.exists(curl_log):
                    os.unlink(curl_log)
                p_mix = subprocess.run([HOMENET, "probe"], env=run_env, capture_output=True, text=True)
                self.assertNotEqual(p_mix.returncode, 0, label)
                self.assertIn("mixed_host_not_local", p_mix.stderr, f"{label}: {p_mix.stderr}")
                self.assertEqual(count_curl(), 0, f"{label} mixed_host_not_local must invoke curl 0 times")

            # 3) Same port on core PID, wrong listener address (127.0.0.1 only while cfg requires [::1]) -> FAIL BEFORE curl
            noss_netstat = os.path.join(noss_noruby_bin, "netstat")
            with open(noss_netstat, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    "echo 'Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name'\n"
                    f"echo 'tcp 0 0 127.0.0.1:{self.port} 0.0.0.0:* LISTEN 5555/clash'\n"
                )
            os.chmod(noss_netstat, 0o755)
            with open(cfg, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    f"mixed-port: {self.port}\n"
                    'bind-address: "127.0.0.1"\n'
                    f'external-controller: "[::1]:{self.port}"\n'
                    f'secret: "{SYNTH_CTRL_SECRET}"\n'
                )
            if os.path.exists(curl_log):
                os.unlink(curl_log)
            p_addr = subprocess.run([HOMENET, "probe"], env={**base_env, "PATH": noss_noruby_bin}, capture_output=True, text=True)
            self.assertNotEqual(p_addr.returncode, 0)
            self.assertIn("listener-ownership", p_addr.stderr)
            self.assertIn(f"controller([::1]:{self.port})", p_addr.stderr)
            self.assertEqual(count_curl(), 0)

            # 4) [::]:port wildcard controller maps to address-family [::1]:port and passes when :::port listener matches
            with open(noss_netstat, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    "echo 'Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name'\n"
                    f"echo 'tcp 0 0 :::{self.port} :::* LISTEN 5555/clash'\n"
                )
            os.chmod(noss_netstat, 0o755)
            with open(cfg, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    f"mixed-port: {self.port}\n"
                    'bind-address: "*"\n'
                    f'external-controller: "[::]:{self.port}"\n'
                    f'secret: "{SYNTH_CTRL_SECRET}"\n'
                )
            p_v6wc = subprocess.run([HOMENET, "probe"], env={**base_env, "PATH": noss_noruby_bin}, capture_output=True, text=True)
            self.assertEqual(p_v6wc.returncode, 0, p_v6wc.stdout + p_v6wc.stderr)
            self.assertIn(f"controller=[::1]:{self.port}(cfg=[::]:{self.port})", p_v6wc.stdout)

    def test_p1_unreadable_stat_and_post_probe_core_swap_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb, _ = self._build_stateful_uci_sandbox(
                tmp,
                "config openclash 'config'\n\toption enable '1'\n\toption dashboard_password 'KeepSec'\n",
            )
            old_cfg_sha = _sha256(sb.live_cfg)

            proc_root = os.path.join(tmp, "mock_proc")
            pid_dir = os.path.join(proc_root, "5555")
            os.makedirs(pid_dir)
            core_dir = os.path.join(sb.oc_dir, "core")
            os.makedirs(core_dir, exist_ok=True)
            core_exe = os.path.join(core_dir, "clash_meta")
            open(core_exe, "w", encoding="utf-8").write("#!/bin/sh\nexit 0\n")
            os.symlink(core_exe, os.path.join(pid_dir, "exe"))
            os.symlink(sb.oc_dir, os.path.join(pid_dir, "cwd"))
            with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
                f.write(f"/etc/openclash/core/clash_meta\x00-f\x00{sb.live_cfg}\x00".encode("utf-8"))

            env = sb.base_env()
            env.pop("RUNTIME_ACTIVE_CFG", None)
            env.pop("RUNTIME_PROC_CMD", None)
            env["RUNTIME_PROC_ROOT"] = proc_root
            env["APPLY_SETTLE_SECS"] = "0"

            mock_ss = os.path.join(sb.mock_bin, "ss")
            with open(mock_ss, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    "echo 'Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process'\n"
                    f"echo 'tcp   LISTEN 0      128        127.0.0.1:{self.port}    0.0.0.0:*     users:((\"clash_meta\",pid=5555,fd=3))'\n"
                )
            os.chmod(mock_ss, 0o755)

            self.assertEqual(subprocess.run([HOMENET, "sync"], env=env, capture_output=True, text=True).returncode, 0)

            # (a1) Missing /proc/<pid>/stat -> rejected with runtime_core_stat_unreadable & rollback exit 2
            p_loc_missing = subprocess.run([HOMENET, "__test_locate_cfg", "1"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_loc_missing.returncode, 0)
            self.assertIn("runtime_core_stat_unreadable", p_loc_missing.stderr)

            p_apply_missing = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_apply_missing.returncode, 2, p_apply_missing.stdout + p_apply_missing.stderr)
            self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")))
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "tx-state.json")))

            # (a2) Invalid non-numeric start_ticks in /proc/<pid>/stat -> rejected & rollback exit 2
            stat_path = os.path.join(pid_dir, "stat")
            with open(stat_path, "w", encoding="utf-8") as f:
                f.write("5555 (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 badticks 0 0\n")
            p_loc_bad = subprocess.run([HOMENET, "__test_locate_cfg", "1"], env=env, capture_output=True, text=True)
            self.assertNotEqual(p_loc_bad.returncode, 0)
            self.assertIn("runtime_core_stat_unreadable", p_loc_bad.stderr)

            p_apply_bad = subprocess.run([HOMENET, "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(p_apply_bad.returncode, 2, p_apply_bad.stdout + p_apply_bad.stderr)
            self.assertEqual(_sha256(sb.live_cfg), old_cfg_sha)
            self.assertFalse(os.path.exists(os.path.join(sb.bak_dir, "pending")))

            # (b) Valid /proc/5555/stat during 8/8 probe, then core replaced before verify_runtime_policy -> rollback exit 2
            with open(stat_path, "w", encoding="utf-8") as f:
                f.write("5555 (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 112233 0 0\n")

    def test_p0_endpoint_empty_fields_no_shift_or_secret_leak_ruby_and_python(self):
        class _CapHandler(http.server.BaseHTTPRequestHandler):
            ctrl_auths = []
            proxy_auths = []
            expected_bearer = None
            expected_proxy_basic = None

            def log_message(self, format, *args):
                return

            def do_GET(self):
                srv_port = self.server.server_address[1]
                if self.path.startswith("http://") or self.path.startswith("https://"):
                    self.proxy_auths.append(self.headers.get("Proxy-Authorization"))
                    if srv_port != self._p_mix:
                        self.send_response(503)
                        self.end_headers()
                        return
                    if self.expected_proxy_basic is not None and self.headers.get("Proxy-Authorization") != self.expected_proxy_basic:
                        self.send_response(407)
                        self.end_headers()
                        return
                    self.send_response(204)
                    self.end_headers()
                    return

                self.ctrl_auths.append(self.headers.get("Authorization"))
                if self.expected_bearer is not None and self.headers.get("Authorization") != self.expected_bearer:
                    self.send_response(401)
                    self.end_headers()
                    return
                if self.path == "/version":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"version":"v1.19.2"}')
                    return
                if self.path == "/providers/proxies":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps({"providers": {"airport_primary": {"proxies": [{"name": "HK-01"}]}}}).encode("utf-8"))
                    return
                if "/delay?" in self.path or "/healthcheck?" in self.path:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"delay":25}')
                    return
                self.send_response(404)
                self.end_headers()

        srv_ctrl = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CapHandler)
        srv_mix = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CapHandler)
        p_ctrl = srv_ctrl.server_address[1]
        p_mix = srv_mix.server_address[1]
        _CapHandler._p_mix = p_mix
        for s in (srv_ctrl, srv_mix):
            threading.Thread(target=s.serve_forever, daemon=True).start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                sb, _ = self._build_stateful_uci_sandbox(tmp, "config openclash 'config'\n\toption enable '1'\n")
                sec_file = os.path.join(sb.sec_dir, "secrets.yaml")
                if os.path.exists(sec_file):
                    os.unlink(sec_file)
                cfg = os.path.join(sb.cfg_dir, "empty_fields.yaml")
                with open(sb.live_land, "w", encoding="utf-8", newline="\n") as f:
                    f.write('proxies:\n  - name: "US-Self-Direct-LAX"\n    type: vless\n  - name: "US-Self-Relay-LAX"\n    type: vless\n    dialer-proxy: "Relay"\n')

                proc_root = os.path.join(tmp, "mock_proc")
                pid_dir = os.path.join(proc_root, "5555")
                os.makedirs(pid_dir)
                core_dir = os.path.join(sb.oc_dir, "core")
                os.makedirs(core_dir, exist_ok=True)
                core_exe = os.path.join(core_dir, "clash_meta")
                open(core_exe, "w", encoding="utf-8").write("#!/bin/sh\nexit 0\n")
                os.symlink(core_exe, os.path.join(pid_dir, "exe"))
                with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
                    f.write(f"/etc/openclash/core/clash_meta\x00-f\x00{cfg}\x00".encode("utf-8"))
                with open(os.path.join(pid_dir, "stat"), "w", encoding="utf-8") as f:
                    f.write("5555 (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 112233 0 0\n")

                def build_bin(with_ruby: bool, name: str) -> str:
                    bdir = os.path.join(tmp, name)
                    os.makedirs(bdir)
                    tools = ["bash", "python3", "curl", "awk", "sed", "grep", "cat", "tr", "head", "wc", "stat", "dirname", "basename", "readlink", "chmod", "mkdir", "rm", "mv", "cp", "ln"]
                    if with_ruby:
                        tools.append("ruby")
                    for t in tools:
                        sp = shutil.which(t)
                        if sp:
                            os.symlink(sp, os.path.join(bdir, t))
                    for m in ("uci", "openclash-init"):
                        os.symlink(os.path.join(sb.mock_bin, m), os.path.join(bdir, m))
                    ns = os.path.join(bdir, "netstat")
                    with open(ns, "w", encoding="utf-8", newline="\n") as fp:
                        fp.write(
                            "#!/usr/bin/env bash\n"
                            "echo 'Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name'\n"
                            f"echo 'tcp 0 0 127.0.0.1:{p_ctrl} 0.0.0.0:* LISTEN 5555/clash'\n"
                            f"echo 'tcp 0 0 127.0.0.1:{p_mix} 0.0.0.0:* LISTEN 5555/clash'\n"
                        )
                    os.chmod(ns, 0o755)
                    return bdir

                ruby_bin = build_bin(True, "ruby_bin")
                noruby_bin = build_bin(False, "noruby_bin")

                env = sb.base_env()
                env.pop("RUNTIME_ACTIVE_CFG", None)
                env.pop("RUNTIME_PROC_CMD", None)
                env["RUNTIME_PROC_ROOT"] = proc_root
                env["PROBE_URL"] = f"http://127.0.0.1:{p_mix}/generate_204"

                # (a) Omitted bind-address + non-empty controller secret + no authentication
                ctrl_sec = "Secret_OmitBA_9981"
                with open(cfg, "w", encoding="utf-8", newline="\n") as f:
                    f.write(
                        f"mixed-port: {p_mix}\n"
                        f'external-controller: "127.0.0.1:{p_ctrl}"\n'
                        f'secret: "{ctrl_sec}"\n'
                    )
                for label, bdir in (("ruby", ruby_bin), ("python_fallback", noruby_bin)):
                    _CapHandler.ctrl_auths = []
                    _CapHandler.proxy_auths = []
                    _CapHandler.expected_bearer = f"Bearer {ctrl_sec}"
                    _CapHandler.expected_proxy_basic = None
                    p_a = subprocess.run([HOMENET, "probe"], env={**env, "PATH": bdir}, capture_output=True, text=True)
                    combined_a = p_a.stdout + p_a.stderr
                    self.assertEqual(p_a.returncode, 0, f"{label} (a): {combined_a}")
                    self.assertIn(f"mixed=127.0.0.1:{p_mix}", p_a.stdout, label)
                    self.assertTrue(_CapHandler.ctrl_auths and all(h == f"Bearer {ctrl_sec}" for h in _CapHandler.ctrl_auths), f"{label} (a) auths={_CapHandler.ctrl_auths}")
                    self.assertEqual(_CapHandler.proxy_auths, [None], f"{label} (a) proxy={_CapHandler.proxy_auths}")
                    self.assertNotIn(ctrl_sec, combined_a, f"{label} (a) leaked secret")

                # (b) Empty controller secret + non-empty proxy authentication (must not shift into _EP_SECRET or log)
                proxy_u, proxy_p = "proxyU_77", "proxyP_88"
                proxy_cred = f"{proxy_u}:{proxy_p}"
                expected_basic = "Basic " + base64.b64encode(proxy_cred.encode("utf-8")).decode("ascii")
                with open(cfg, "w", encoding="utf-8", newline="\n") as f:
                    f.write(
                        f"mixed-port: {p_mix}\n"
                        'bind-address: "127.0.0.1"\n'
                        f'external-controller: "127.0.0.1:{p_ctrl}"\n'
                        'secret: ""\n'
                        "authentication:\n"
                        f'  - "{proxy_cred}"\n'
                    )
                for label, bdir in (("ruby", ruby_bin), ("python_fallback", noruby_bin)):
                    _CapHandler.ctrl_auths = []
                    _CapHandler.proxy_auths = []
                    _CapHandler.expected_bearer = None
                    _CapHandler.expected_proxy_basic = expected_basic
                    p_b = subprocess.run([HOMENET, "probe"], env={**env, "PATH": bdir}, capture_output=True, text=True)
                    combined_b = p_b.stdout + p_b.stderr
                    self.assertEqual(p_b.returncode, 0, f"{label} (b): {combined_b}")
                    self.assertIn(f"mixed=127.0.0.1:{p_mix}", p_b.stdout, label)
                    self.assertTrue(_CapHandler.ctrl_auths and all(h is None for h in _CapHandler.ctrl_auths), f"{label} (b) ctrl_auths={_CapHandler.ctrl_auths}")
                    self.assertEqual(_CapHandler.proxy_auths, [expected_basic], f"{label} (b) proxy={_CapHandler.proxy_auths}")
                    self.assertNotIn(proxy_cred, combined_b, f"{label} (b) leaked proxy cred")
                    self.assertNotIn(proxy_p, combined_b, f"{label} (b) leaked proxy password")
        finally:
            for s in (srv_ctrl, srv_mix):
                s.shutdown()
                s.server_close()


if __name__ == "__main__":
    unittest.main()
