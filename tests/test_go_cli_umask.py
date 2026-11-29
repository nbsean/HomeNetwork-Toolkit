#!/usr/bin/env python3
"""G3: the Go binary sets its own umask 077 (user ruling on the S3-1 seam).

The bash seam execs Go after `umask 077`; after PR-G4 Go is called directly,
with the caller's umask (often 022). These cases call the Go binary directly
(never through bash homenet) under umask 022 and assert that what it writes
is private: directories 0700, state / artifact files 0600.

Covered write paths: native `sync` (staging generation), native `apply`
(snapshot, pending/last/tx-state.json), `__rpcd call task_start_*`
(run dir, task.lock, task file).

Run with HOMENET_GO_BINARY=<path> (or HOMENET_GO_BIN). Linux only.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("HOMENET_GO_BINARY") or os.environ.get("HOMENET_GO_BIN") or ""
TPL = os.path.join(REPO, "openclash", "OpenClash-v3.1.2-Final.example.yaml")
UUID = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])

SECRETS = (
    'controller_secret: "UmaskSyntheticCtrl987654"\n'
    'controller_bind: "127.0.0.1:9090"\n'
    'proxy_bind: "127.0.0.1"\n'
    "subscriptions:\n"
    '  primary: "https://example.invalid/sub"\n'
    "vps_nodes:\n"
    '  - name: "LAX"\n'
    '    region: "US"\n'
    '    server: "us.example.invalid"\n'
    '    port: "443"\n'
    f'    uuid: "{UUID}"\n'
    '    sni: "www.microsoft.com"\n'
    f'    public_key: "{"M" * 43}"\n'
    '    short_id: "01234567"\n'
)


def mode(p: str) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def w(path: str, body: str, m: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(body)
    os.chmod(path, m)


def umask022():
    os.umask(0o022)


@unittest.skipIf(sys.platform == "win32" or not BIN, "needs the linux Go binary (HOMENET_GO_BINARY)")
class TestGoBinaryUmask(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.t = t
        self.oc = os.path.join(t, "etc", "openclash")
        self.sec = os.path.join(self.oc, "sec_providers")
        self.cfg_dir = os.path.join(self.oc, "config")
        self.bdir = os.path.join(t, "backups")
        self.bin = os.path.join(t, "bin")
        for d in (self.sec, self.cfg_dir, os.path.join(self.oc, "rule_provider"), os.path.join(t, "etc", "config"), self.bin):
            os.makedirs(d, exist_ok=True)
        os.chmod(self.sec, 0o700)
        w(os.path.join(self.sec, "secrets.yaml"), SECRETS, 0o600)
        self.live_cfg = os.path.join(self.cfg_dir, "OpenClash-v3.1.2-Final.yaml")
        w(self.live_cfg, "mixed-port: 7890\n# OLD\n", 0o600)
        w(os.path.join(self.sec, "landing_nodes.yaml"), "proxies: []\n", 0o600)
        w(os.path.join(t, "etc", "config", "openclash"), "config openclash 'config'\n", 0o600)
        w(os.path.join(self.bin, "uci"), "#!/bin/sh\n[ \"$1\" = -q ] && { echo 0; exit 0; }\nexit 0\n", 0o755)
        w(os.path.join(self.bin, "openclash-init"), "#!/bin/sh\nexit 0\n", 0o755)
        self.env = dict(os.environ)
        self.env.update({
            "PATH": self.bin + os.pathsep + os.environ.get("PATH", ""),
            "OPENCLASH_DIR": self.oc, "BACKUP_DIR": self.bdir, "MAIN_TPL": TPL,
            "CORE_BIN": os.path.join(self.bin, "absent-core"),
            "OPENCLASH_INIT": os.path.join(self.bin, "openclash-init"),
            "NETWORK_INIT": os.path.join(self.bin, "absent-network"),
            "SNAPSHOT_ROOT": t, "RESTORE_ROOT": t, "MIN_FREE_MIB": "0",
            "APPLY_ALLOW_NONROOT": "1", "APPLY_SETTLE_SECS": "0", "PROBE_ATTEMPTS": "1",
            "PROBE_SERVICE_CMD": "true", "RUNTIME_ACTIVE_CFG": self.live_cfg,
            "PROBE_URL": "http://127.0.0.1:9/generate_204",
            "HOMENET_RUN_DIR": os.path.join(t, "run"), "HOMENET_BACKUP_DIR": self.bdir,
            "HOMENET_OPENCLASH_DIR": self.oc,
        })
        self.env.pop("HOMENET_IMPL", None)

    def tearDown(self):
        self.tmp.cleanup()

    def go(self, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
        return subprocess.run([BIN, *args], env=self.env, input=stdin, capture_output=True, text=True,
                              timeout=120, preexec_fn=umask022)

    def assert_private_tree(self, root: str) -> None:
        for d, dirs, files in os.walk(root):
            self.assertEqual(mode(d), 0o700, d)
            for f in files:
                p = os.path.join(d, f)
                if not os.path.islink(p):
                    self.assertEqual(mode(p) & 0o077, 0, f"{p} mode {oct(mode(p))}")

    def test_sync_generation_is_private_under_umask_022(self):
        p = self.go("sync")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        staging = os.path.join(self.sec, ".staging")
        self.assert_private_tree(staging)
        gens = os.listdir(os.path.join(staging, "generations"))
        self.assertEqual(len(gens), 1, gens)
        for name in os.listdir(os.path.join(staging, "generations", gens[0])):
            self.assertEqual(mode(os.path.join(staging, "generations", gens[0], name)), 0o600, name)
        self.assertEqual(mode(os.path.join(staging, "active-generation.json")), 0o600)

    def test_apply_state_files_are_private_under_umask_022(self):
        self.assertEqual(self.go("sync").returncode, 0)
        # PROBE_SERVICE_CMD=false: the probe fails and so does the restore
        # health check, so the transaction ends with exit 3 and keeps
        # pending + tx-state.json on disk for inspection.
        self.env["PROBE_SERVICE_CMD"] = "false"
        p = self.go("apply")
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertEqual(mode(self.bdir), 0o700)
        for name in ("pending", "tx-state.json", ".homenet.lock"):
            self.assertEqual(mode(os.path.join(self.bdir, name)), 0o600, name)
        snaps = [n for n in os.listdir(self.bdir) if n.startswith("openclash-backup-")]
        self.assertTrue(snaps)
        for n in snaps:
            self.assertEqual(mode(os.path.join(self.bdir, n)), 0o600, n)
        self.assert_private_files(self.bdir)

    def test_successful_apply_last_marker_private(self):
        self.assertEqual(self.go("sync").returncode, 0)
        # Successful apply: probe seam via a stub curl answering every call.
        w(os.path.join(self.bin, "curl"), "#!/bin/sh\ncat >/dev/null\nlast=\"\"\nfor a; do last=\"$a\"; done\n"
          "case \"$last\" in *generate_204) printf '\\n204' ;; *providers/proxies) printf '{\"providers\":{\"airport_primary\":{\"proxies\":[1]}}}\\n200' ;;"
          " *delay*|*healthcheck*) printf '{\"delay\":5}\\n200' ;; *) printf '{}\\n200' ;; esac\n", 0o755)
        w(os.path.join(self.bin, "nslookup"), "#!/bin/sh\nexit 0\n", 0o755)
        self.env["PROBE_URL"] = "http://203.0.113.1/generate_204"
        p = self.go("apply")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(mode(os.path.join(self.bdir, "last")), 0o600)
        self.assert_private_files(self.bdir)
        self.assertEqual(mode(self.live_cfg), 0o600)

    def assert_private_files(self, d: str) -> None:
        self.assertEqual(mode(d), 0o700)
        for n in os.listdir(d):
            p = os.path.join(d, n)
            if os.path.isfile(p):
                self.assertEqual(mode(p) & 0o077, 0, f"{n} {oct(mode(p))}")

    def test_task_start_files_are_private_under_umask_022(self):
        p = self.go("__rpcd", "call", "task_start_probe", stdin="{}")
        self.assertEqual(p.stderr, "")
        m = json.loads(p.stdout)
        self.assertTrue(m["ok"], m)
        run = self.env["HOMENET_RUN_DIR"]
        deadline = time.time() + 60
        while time.time() < deadline:
            st = json.loads(self.go("__rpcd", "call", "task_status", stdin=json.dumps({"task_id": m["task_id"]})).stdout)
            if st.get("state") not in ("queued", "running"):
                break
            time.sleep(0.1)
        self.assertEqual(mode(run), 0o700)
        self.assertEqual(mode(os.path.join(run, "tasks")), 0o700)
        self.assertEqual(mode(os.path.join(run, "task.lock")), 0o600)
        for n in os.listdir(os.path.join(run, "tasks")):
            self.assertEqual(mode(os.path.join(run, "tasks", n)), 0o600, n)


if __name__ == "__main__":
    unittest.main()
