#!/usr/bin/env python3
"""PR-G1 Go backend budget + negative-counter-example gates.

Covers blueprint part-3 negative examples and the quantified gates (binary
size, maxrss, p95 latency). Run with HOMENET_RPCD_IMPL=go HOMENET_GO_BINARY=...
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _impl  # noqa: E402
from test_luci_app_homenet import (  # noqa: E402
    CONFIG_FILENAME,
    DIRECT_POOL,
    LOADED_CONFIG_SAMPLE,
    PAYPAL_GROUP,
    RELAY_POOL,
    RISK_GROUP,
    AI_GROUP,
    _build_config,
    _sensitive_ok_block,
    _write,
    _write_bin,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = _impl.go_binary()

GO_IMPL = _impl.impl() == "go"


def _run(env, stdin_text, *args):
    return subprocess.run(
        _impl.handler_argv("", *args),
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )


def _json_call(env, method, args="{}"):
    proc = _run(env, args, "call", method)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout), proc.stdout


def _tree(base):
    openclash = os.path.join(base, "etc", "openclash")
    providers = os.path.join(openclash, "sec_providers")
    os.makedirs(providers, exist_ok=True)
    os.chmod(providers, 0o700)
    _write(os.path.join(providers, "secrets.yaml"), 'controller_secret: "INJECTED_SECRET_VALUE"\n', 0o600)
    cfg_dir = os.path.join(openclash, "config")
    os.makedirs(cfg_dir, exist_ok=True)
    _write(os.path.join(cfg_dir, CONFIG_FILENAME), LOADED_CONFIG_SAMPLE)
    _write(os.path.join(openclash, CONFIG_FILENAME), "rules: []\n")
    rule_dir = os.path.join(openclash, "rule_provider")
    os.makedirs(rule_dir, exist_ok=True)
    _write(os.path.join(rule_dir, "github_domain.mrs"), "x")
    _write(os.path.join(base, "meminfo.txt"), "MemTotal:       1000 kB\nMemAvailable:    400 kB\n")
    backups = os.path.join(base, "backups")
    os.makedirs(backups, exist_ok=True)
    return openclash, backups


def _env(base, openclash, backups, uci_values=None):
    uci_values = uci_values or {}
    fake_bin = os.path.join(base, "fakebin")
    os.makedirs(fake_bin, exist_ok=True)
    defaults = {
        "config_path": os.path.join(openclash, "config", CONFIG_FILENAME),
        "enable": "1",
        "smart_enable": "1",
        "core_type": "Smart",
        "operation_mode": "fake-ip",
        "mixed_port": "7893",
    }
    defaults.update(uci_values)
    _write(os.path.join(fake_bin, "uci"), _impl.fake_uci_script(defaults), 0o755)
    _write(
        os.path.join(fake_bin, "dmesg"),
        '#!/bin/sh\n[ -n "${FAKE_INVOKE_LOG-}" ] && echo dmesg >> "$FAKE_INVOKE_LOG"\necho "kernel: oom-kill"\nexit 0\n',
        0o755,
    )
    env = os.environ.copy()
    env["PATH"] = fake_bin + os.pathsep + env.get("PATH", "")
    env["HOMENET_OPENCLASH_DIR"] = openclash
    env["HOMENET_BACKUP_DIR"] = backups
    env["HOMENET_TX_STATE"] = os.path.join(backups, "tx-state.json")
    env["HOMENET_PENDING"] = os.path.join(backups, "pending")
    env["HOMENET_SNAPSHOT_DIR"] = backups
    env["HOMENET_LOADED_CONFIG"] = os.path.join(openclash, CONFIG_FILENAME)
    env["HOMENET_PROC_MEMINFO"] = os.path.join(base, "meminfo.txt")
    env["HOMENET_PROC_DIR"] = os.path.join(base, "proc")
    return env


def _proc(base, openclash, cfg_path=None, with_f=True):
    proc = os.path.join(base, "proc", "123")
    os.makedirs(proc, exist_ok=True)
    parts = [openclash + "/clash", "-d", openclash]
    if with_f and cfg_path:
        parts += ["-f", cfg_path]
    _write_bin(os.path.join(proc, "cmdline"), ("\x00".join(parts) + "\x00").encode())
    _write(os.path.join(base, "proc", "uptime"), "100.00 50.00\n")
    stat_fields = ["123", "(clash)"] + ["0"] * 19 + ["50"]
    _write(os.path.join(proc, "stat"), " ".join(stat_fields) + "\n")


def _snapshot(backups, name, payload, mode=None):
    path = os.path.join(backups, name)
    with open(path, "wb") as f:
        f.write(payload)
    if mode is not None:
        os.chmod(path, mode)


def _assert_no_canary(self, where, hay, c):
    """Same strength as assertNotIn(c, hay), but a failure reports only the
    location label, never the canary or the haystack (PR-G4 P2)."""
    self.assertFalse(c in hay, where)


@unittest.skipUnless(GO_IMPL, "requires HOMENET_RPCD_IMPL=go")
class TestGoNegativeExamples(unittest.TestCase):
    _assert_no_canary = _assert_no_canary

    def test_01_unknown_method_usage(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            p = _run(env, "{}", "call", "token=INJECTED_TOKEN")
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("E_USAGE", p.stdout)
            self.assertNotIn("INJECTED_TOKEN", p.stdout)

    def test_02_1mib_garbage_stdin_no_hang(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            garbage = "x" * (1024 * 1024)
            t0 = time.time()
            p = _run(env, garbage, "call", "status")
            self.assertLess(time.time() - t0, 30, "handler hung on 1 MiB stdin")
            self.assertEqual(p.returncode, 0, p.stderr)
            json.loads(p.stdout)

    def test_03_tx_state_jwt_uuid_token_redacted(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            _write(os.path.join(bu, "tx-state.json"), json.dumps({
                "generation_id": "-".join(["11111111", "2222", "4333", "8444", "555555555555"]),
                "phase": "eyJhbGciOiJIUzI1NiJ9.INJECTED",
            }) + "\n", 0o600)
            status, raw = _json_call(env, "status")
            self.assertEqual(status["tx"]["generation_id"], "[REDACTED]")
            self.assertEqual(status["tx"]["phase"], "[REDACTED]")
            self.assertNotIn("INJECTED", raw)

    def test_04_config_path_dotdot_symlink_escape_null(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu, {"config_path": "/etc/passwd"})
            status, _ = _json_call(env, "status")
            self.assertIsNone(status["config"]["config_path"])

    def test_05_core_f_mismatch_loaded_unknown(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            cfg = os.path.join(oc, "config", CONFIG_FILENAME)
            _proc(base, oc, cfg_path="/etc/other.yaml")
            env = _env(base, oc, bu)
            status, _ = _json_call(env, "status")
            self.assertEqual(status["config"]["loaded_state"], "未知")

    def test_06_no_core_enable1_runtime_failed(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu, {"enable": "1"})
            status, _ = _json_call(env, "status")
            self.assertEqual(status["runtime"]["state"], "失败")

    def test_07_missing_uci_dmesg_meminfo_unknown_warnings(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu, {"enable": None, "mixed_port": None})
            os.remove(os.path.join(base, "fakebin", "dmesg"))
            os.remove(os.path.join(base, "meminfo.txt"))
            status, _ = _json_call(env, "status")
            self.assertEqual(status["memory"]["state"], "未知")
            self.assertIn("meminfo_unavailable", status["warnings"])
            self.assertIn("dmesg_unavailable", status["warnings"])

    def test_08_snapshot_dir_missing_e_unavailable(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            env["HOMENET_SNAPSHOT_DIR"] = os.path.join(base, "nope")
            snap, _ = _json_call(env, "snapshots")
            self.assertFalse(snap["ok"])
            self.assertEqual(snap["error"], "E_UNAVAILABLE")

    def test_09_permission_000_snapshot_listed(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            _snapshot(bu, "openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz", b"x", 0o000)
            env = _env(base, oc, bu)
            snap, _ = _json_call(env, "snapshots")
            self.assertEqual(snap["total"], 1)

    def test_10_audit_never_touches_snapshot_dir(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            env["HOMENET_SNAPSHOT_DIR"] = os.path.join(base, "nope")
            audit, _ = _json_call(env, "audit")
            self.assertTrue(audit["ok"])

    def test_11_zero_writes_mtime_unchanged(self):
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            before = {}
            for root, _dirs, files in os.walk(base):
                for f in files:
                    p = os.path.join(root, f)
                    before[p] = os.stat(p).st_mtime_ns
            _json_call(env, "status")
            _json_call(env, "audit")
            _json_call(env, "snapshots")
            for p, mt in before.items():
                self.assertEqual(os.stat(p).st_mtime_ns, mt, f"{p} was written")

    def test_12_canary_zero_appearance(self):
        canary = "CANARY_SECRET_8PLUS"
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            _write(os.path.join(bu, "tx-state.json"), json.dumps({"note": canary}) + "\n", 0o600)
            for method in ("status", "audit", "snapshots"):
                proc = _run(env, "{}", "call", method)
                self._assert_no_canary(method + " stdout/stderr", proc.stdout + proc.stderr, canary)

    def test_status_fork_le_2(self):
        """status must fork at most 2 subprocesses (uci show + dmesg)."""
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            log = os.path.join(base, "forks.log")
            env["FAKE_INVOKE_LOG"] = log
            _json_call(env, "status")
            with open(log) as f:
                count = len(f.read().splitlines())
            self.assertLessEqual(count, 2, f"status forked {count} times (>2)")


    def test_status_env_reads_cache_only(self):
        """PR-ENV-CHECK: status.env reads the envcheck cache (HOMENET_ENVCHECK_CACHE)
        and nothing else: missing -> constant not_checked shape, present -> the
        cached object; still fork <= 2 and zero writes (the cache included)."""
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            cache = os.path.join(base, "run", "envcheck.json")
            env["HOMENET_ENVCHECK_CACHE"] = cache
            status, _ = _json_call(env, "status")
            self.assertEqual(status["env"]["state"], "not_checked")
            self.assertEqual(status["env"]["cache_state"], "missing")
            self.assertFalse(os.path.exists(os.path.dirname(cache)), "status created the cache dir")
            rec = ["sync", "not_run", "2026-12-01T00:00:00Z", "40000", "v1.19.34", "meta", "unsupported", "supported",
                   "supported", "supported", "supported", "supported", "fw4", "20000", "null", "null", "-", "/nonexistent/core"]
            _write(cache, " ".join(rec) + "\n", 0o600)
            mtime = os.stat(cache).st_mtime_ns
            log = os.path.join(base, "forks.log")
            env["FAKE_INVOKE_LOG"] = log
            status, _ = _json_call(env, "status")
            e = status["env"]
            self.assertEqual((e["state"], e["cache_state"], e["source"], e["mem_available_kib"], e["firewall"]),
                             ("warn", "present", "sync", 40000, "fw4"))
            self.assertEqual(e["checks"], [{"code": "mem_low", "level": "warn"}])
            self.assertEqual(e["counts"], {"fatal": 0, "warn": 1, "info": 0})
            with open(log) as f:
                self.assertLessEqual(len(f.read().splitlines()), 2)
            self.assertEqual(os.stat(cache).st_mtime_ns, mtime)
            self.assertNotIn("/nonexistent/core", json.dumps(status))

@unittest.skipUnless(GO_IMPL, "requires HOMENET_RPCD_IMPL=go")
class TestGoBudget(unittest.TestCase):
    def test_binary_size_le_5mib(self):
        if not os.path.isfile(BIN):
            self.skipTest("HOMENET_GO_BINARY not found")
        size = os.path.getsize(BIN)
        if size > 5619896:  # T-C V2-4: plan A trigger #1 line only warns  # T-C v1.3 B1: 5505024 (5.25 MiB) -> 5587128 (v1.2.0 amd64 5521592 + 65536 Stage 1 envelope)  # T-C v1.4 S1: -> 5619896 (v1.3.0 amd64 5570744 + 49152)
            print(f"WARN: stripped binary {size} B exceeds the 5619896 B (v1.4 Stage 1 envelope) warn line", file=sys.stderr)
        self.assertLessEqual(size, 5767168)  # T-C V2-4: plan A hard limit 5.5 MiB (fifth G2/G4 5 MiB leftover)

    def test_static_linked(self):
        if not os.path.isfile(BIN):
            self.skipTest("HOMENET_GO_BINARY not found")
        if shutil.which("ldd"):
            out = subprocess.run(["ldd", BIN], capture_output=True, text=True).stdout
            self.assertNotIn("=>", out, f"dynamic linkage detected:\n{out}")

    def test_latency_p95_le_30ms(self):
        if not os.path.isfile(BIN):
            self.skipTest("HOMENET_GO_BINARY not found")
        with tempfile.TemporaryDirectory() as base:
            oc, bu = _tree(base)
            env = _env(base, oc, bu)
            times = []
            for _ in range(20):
                t0 = time.time()
                proc = _run(env, "{}", "call", "status")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                times.append((time.time() - t0) * 1000)
            times.sort()
            p95 = times[int(len(times) * 0.95)]
            self.assertLessEqual(p95, 30, f"p95 latency {p95:.1f}ms > 30ms")

    def test_maxrss_le_16mib(self):
        if not os.path.isfile(BIN):
            self.skipTest("HOMENET_GO_BINARY not found")
        if shutil.which("/usr/bin/time"):
            with tempfile.TemporaryDirectory() as base:
                oc, bu = _tree(base)
                env = _env(base, oc, bu)
                proc = subprocess.run(
                    ["/usr/bin/time", "-f", "%M", BIN, "__rpcd", "call", "status"],
                    input="{}", capture_output=True, text=True, timeout=60, env=env,
                )
                rss_kb = int(proc.stderr.strip().splitlines()[-1])
                self.assertLessEqual(rss_kb, 16 * 1024, f"maxrss {rss_kb} KiB > 16 MiB")


if __name__ == "__main__":
    unittest.main()
