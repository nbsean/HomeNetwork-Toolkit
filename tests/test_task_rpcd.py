#!/usr/bin/env python3
"""G3 P2 task rpcd negatives 7/8 and gates against the real go binary.

Run with HOMENET_RPCD_IMPL=go HOMENET_GO_BINARY=<path>. Every case drives
`homenet __rpcd call <method>` exactly as rpcd would, in an isolated tree;
the detached `__task-run` runner is the same binary.

Negative 7: E_BUSY while a task is active; kill -9 of the runner -> task_status
stale=true and not succeeded; illegal rollback snapshot -> E_INVALID_PARAM;
tx-state present -> E_PENDING_TX for non-rollback.
Negative 8: timed_out (deadline) is covered by the go unit tests
(internal/task, in-package deadline override; no production env knob);
here: task files <= 16, canary credentials never in task file or log_tail,
rpcd stdout EOF is not held by the background runner, runner stdio is
/dev/null. Gates: task_start_* p95 <= 50 ms (30 calls), runner maxrss.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _impl  # noqa: E402
from helpers import v4_fixture  # noqa: E402

GO = _impl.impl() == "go"
BIN = _impl.go_binary()
CANARY = "CANARYTASK8pw2Q"
CANARY_PAT = "github" + "_pat_" + "TASKCANARY0123456789abcdefgh"


def _sandbox_pids(base: str) -> list[int]:
    """Live (non-zombie) processes whose environment points HOMENET_RUN_DIR
    into base: detached __task-run runners and their stub children."""
    needle = ("HOMENET_RUN_DIR=" + os.path.join(base, "run")).encode()
    pids = []
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) == os.getpid():
            continue
        try:
            with open(f"/proc/{name}/environ", "rb") as fh:
                env = fh.read().split(b"\0")
            with open(f"/proc/{name}/stat", "rb") as fh:
                zombie = fh.read().rsplit(b")", 1)[1].split()[0] == b"Z"
        except OSError:
            continue
        if needle in env and not zombie:
            pids.append(int(name))
    return pids


@contextlib.contextmanager
def _tmpdir():
    """TemporaryDirectory whose teardown first SIGKILLs and waits (bounded)
    for every runner/child still working in it, so cleanup never races a
    runner writing tasks/ (teardown only; no assertion depends on it)."""
    with tempfile.TemporaryDirectory() as base:
        try:
            yield base
        finally:
            end = time.time() + 10
            while True:
                pids = _sandbox_pids(base)
                if not pids or time.time() >= end:
                    break
                for pid in pids:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass
                time.sleep(0.05)


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return fh.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except OSError:
        return False


def _w(path: str, body: str, mode: int = 0o600) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(path, mode)


class Box:
    def __init__(self, base: str):
        self.base = base
        self.run = os.path.join(base, "run")
        self.bdir = os.path.join(base, "backups")
        self.oc = os.path.join(base, "etc", "openclash")
        self.bin = os.path.join(base, "bin")
        os.makedirs(self.bdir, mode=0o700)
        os.makedirs(self.bin)
        self.env = dict(os.environ)
        self.env.update({
            "PATH": self.bin + os.pathsep + os.environ.get("PATH", ""),
            "HOMENET_RUN_DIR": self.run, "HOMENET_BACKUP_DIR": self.bdir, "BACKUP_DIR": self.bdir,
            "HOMENET_OPENCLASH_DIR": self.oc, "OPENCLASH_DIR": self.oc,
            "HOMENET_TX_STATE": os.path.join(self.bdir, "tx-state.json"),
            "HOMENET_PENDING": os.path.join(self.bdir, "pending"),
            "NETWORK_INIT": os.path.join(self.bin, "absent"), "OPENCLASH_INIT": os.path.join(self.bin, "absent"),
            "HOMENET_ETC": os.path.join(base, "etc", "homenet"),
            "HOMENET_SHARE_DIR": os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "CORE_BIN": os.path.join(self.bin, "core"),
        })

    def call(self, method: str, stdin: str = "{}", env: dict | None = None) -> tuple[dict, subprocess.CompletedProcess]:
        p = subprocess.run([BIN, "__rpcd", "call", method], input=stdin, capture_output=True, text=True,
                           timeout=30, env=env or self.env)
        assert p.stderr == "", p.stderr
        assert p.stdout.count("\n") == 1, p.stdout
        return json.loads(p.stdout), p

    def status(self, tid: str) -> dict:
        return self.call("task_status", json.dumps({"task_id": tid}))[0]

    def wait(self, tid: str, pred, timeout: float = 30) -> dict:
        end = time.time() + timeout
        st = {}
        while time.time() < end:
            st = self.status(tid)
            if pred(st):
                return st
            time.sleep(0.05)
        raise AssertionError(f"timeout waiting on {tid}: {st}")

    def settle(self, tid: str, timeout: float = 30) -> dict:
        """wait(final) plus the runner's exit: the runner writes its final
        state while still holding task.lock and releases it only when the
        process exits, so a back-to-back task_start must wait for that."""
        st = self.wait(tid, final, timeout)
        with open(os.path.join(self.run, "tasks", tid + ".json"), encoding="utf-8") as fh:
            pid = int(json.load(fh).get("runner_pid") or 0)
        end = time.time() + timeout
        while pid and _alive(pid) and time.time() < end:
            time.sleep(0.01)
        return st

    def stage(self):
        subprocess.run([BIN, "sync"], env=self.env, check=True, capture_output=True)
        result, _ = self.call("render_report")
        return result["generation_id"]

    def tasks(self) -> list[str]:
        d = os.path.join(self.run, "tasks")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def managed(self, sub_url: str = "https://sub.example.invalid/x") -> None:
        v4_fixture.write_minimal_intent(BIN, self.env, sub_url)


def sleeping_task(tc: unittest.TestCase, box: Box) -> str:
    """A sync whose core version probe (core stub) blocks: the runner stays running."""
    box.managed()
    box.stage()
    _w(os.path.join(box.bin, "core"), "#!/bin/sh\nsleep 50\n", 0o755)
    m, _ = box.call("task_start_sync", "")
    tc.assertTrue(m["ok"], m)
    return m["task_id"]


def _assert_no_canary(self: unittest.TestCase, where: str, hay: str, c: str) -> None:
    """Same strength as assertNotIn(c, hay), but a failure reports only the
    location label, never the canary or the haystack (PR-G4 P2)."""
    self.assertFalse(c in hay, where)


def final(st: dict) -> bool:
    return st.get("state") not in ("queued", "running")


def _running_runner_pid(box: Box, tid: str) -> int:
    with open(os.path.join(box.run, "tasks", tid + ".json"), encoding="utf-8") as fh:
        return int(json.load(fh)["runner_pid"])


@unittest.skipUnless(GO and os.path.isfile(BIN), "requires HOMENET_RPCD_IMPL=go and HOMENET_GO_BINARY")
class TestTaskRpcdNegatives(unittest.TestCase):
    _assert_no_canary = _assert_no_canary

    def _sleeping_task(self, box: Box) -> str:
        return sleeping_task(self, box)

    def test_n7_busy_stale_after_kill9_invalid_snapshot_pending_tx(self) -> None:
        with _tmpdir() as base:
            box = Box(base)
            snap = "openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz"
            tid = self._sleeping_task(box)
            st = box.wait(tid, lambda s: s["state"] == "running")
            self.assertFalse(st["stale"])
            for method in ("task_start_probe", "task_start_sync", "task_start_apply", "task_start_rollback"):
                args = {"generation_id": box.call("render_report")[0]["generation_id"]} if method == "task_start_apply" else {}
                r, _ = box.call(method, json.dumps(args))
                self.assertEqual((r["ok"], r["code"]), (False, "E_BUSY"), r)
            pid = _running_runner_pid(box, tid)
            os.kill(pid, signal.SIGKILL)
            st = box.wait(tid, lambda s: s["stale"] is True)
            self.assertNotEqual(st["state"], "succeeded")
            self.assertEqual(st["state"], "running")
            for bad in ("my.tar.gz", "../" + snap, "-" + snap, "openclash-backup-x\n.tar.gz", ".."):
                r, _ = box.call("task_start_rollback", json.dumps({"snapshot": bad}))
                self.assertEqual(r["code"], "E_INVALID_PARAM", (bad, r))
            _w(os.path.join(box.bdir, "tx-state.json"), "{}\n")
            for method in ("task_start_probe", "task_start_sync", "task_start_apply"):
                args = {"generation_id": box.call("render_report")[0]["generation_id"]} if method == "task_start_apply" else {}
                r, _ = box.call(method, json.dumps(args))
                self.assertEqual(r["code"], "E_PENDING_TX", r)
            r, _ = box.call("task_start_rollback", json.dumps({"snapshot": snap}))
            self.assertTrue(r["ok"], r)

    def test_n8_task_files_capped_at_16(self) -> None:
        with _tmpdir() as base:
            box = Box(base)
            for _ in range(20):
                m, _ = box.call("task_start_rollback", "")
                self.assertTrue(m["ok"], m)
                box.settle(m["task_id"])
                self.assertLessEqual(len(box.tasks()), 16)
            self.assertEqual(len(box.tasks()), 16)

    def test_n8_canary_zero_hits_in_task_file_and_log_tail(self) -> None:
        with _tmpdir() as base:
            box = Box(base)
            # The subscription URL carries both canaries; the core stub prints
            # one on stderr and fails, so the sync fails with output to redact.
            box.managed(f"https://sub.example.invalid/x?token={CANARY}&pat={CANARY_PAT}")
            _w(os.path.join(box.bin, "core"), f"#!/bin/sh\necho 'password: {CANARY}' >&2\nexit 22\n", 0o755)
            m, _ = box.call("task_start_sync", "")
            self.assertTrue(m["ok"], m)
            st = box.wait(m["task_id"], final)
            self.assertEqual(st["state"], "failed", st)
            self.assertTrue(st["log_tail"], st)
            with open(os.path.join(box.run, "tasks", m["task_id"] + ".json"), encoding="utf-8") as fh:
                raw_file = fh.read()
            view = json.dumps(st)
            for c in (CANARY, CANARY_PAT):
                self._assert_no_canary("task file", raw_file, c)
                self._assert_no_canary("task_status view", view, c)
            for line in st["log_tail"]:
                self.assertLessEqual(len(line.encode()), 256)

    def test_n8_rpcd_stdout_eof_not_held_by_runner(self) -> None:
        with _tmpdir() as base:
            box = Box(base)
            box.managed()
            _w(os.path.join(box.bin, "core"), "#!/bin/sh\nsleep 50\n", 0o755)
            t0 = time.time()
            p = subprocess.Popen([BIN, "__rpcd", "call", "task_start_sync"], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=box.env)
            out, err = p.communicate(b"{}", timeout=10)  # returns only at EOF on both pipes
            elapsed = time.time() - t0
            self.assertLess(elapsed, 2.0, f"rpcd pipes held for {elapsed:.2f}s")
            m = json.loads(out)
            self.assertTrue(m["ok"], m)
            self.assertEqual(err, b"")
            st = box.wait(m["task_id"], lambda s: s["state"] == "running")
            self.assertFalse(st["stale"], "runner must still be alive after rpcd EOF")
            pid = _running_runner_pid(box, m["task_id"])
            for fd in ("0", "1", "2"):
                self.assertEqual(os.readlink(f"/proc/{pid}/fd/{fd}"), "/dev/null", fd)
            with open(f"/proc/{pid}/stat") as fh:
                fields = fh.read().rsplit(")", 1)[1].split()
            self.assertEqual(int(fields[3]), pid, "runner must lead its own session (Setsid)")  # session id
            os.kill(pid, signal.SIGKILL)

    def test_rpcd_task_methods_zero_backup_dir_writes(self) -> None:
        """task_start_probe + task_status + the probe runner: BACKUP_DIR untouched."""
        with _tmpdir() as base:
            box = Box(base)
            _w(os.path.join(box.bdir, "last"), "x\n")
            _w(os.path.join(box.bin, "curl"), "#!/bin/sh\nexit 7\n", 0o755)
            snap = lambda: {n: os.stat(os.path.join(box.bdir, n)).st_mtime_ns for n in os.listdir(box.bdir)}
            before = snap()
            m, _ = box.call("task_start_probe", "")
            self.assertTrue(m["ok"], m)
            box.wait(m["task_id"], final)
            self.assertEqual(before, snap(), "task layer / rpcd wrote to BACKUP_DIR")

    def test_killed_runner_children_do_not_hold_task_slot(self) -> None:
        """kill -9 of the runner frees task.lock although its curl child lives on."""
        with _tmpdir() as base:
            box = Box(base)
            tid = self._sleeping_task(box)
            box.wait(tid, lambda s: s["state"] == "running")
            time.sleep(0.3)  # let the runner fork its curl child
            os.kill(_running_runner_pid(box, tid), signal.SIGKILL)
            box.wait(tid, lambda s: s["stale"] is True)
            m, _ = box.call("task_start_probe", "")
            self.assertTrue(m["ok"], f"orphaned child kept the task slot: {m}")


@unittest.skipUnless(GO and os.path.isfile(BIN), "requires HOMENET_RPCD_IMPL=go and HOMENET_GO_BINARY")
class TestTaskRpcdGates(unittest.TestCase):
    # T-FLAKE-3: p95 ceiling for task_start_* in ms. Local / dedicated
    # hardware keeps the strict 50 ms gate; shared CI runners (GITHUB_ACTIONS
    # or CI == "true") get 250 ms because their scheduling jitter produced
    # first-run p95 of 51-181 ms (max 186 ms) on otherwise-green revisions.
    # A real synchronous block (seconds) still fails on CI.
    P95_CEILING_MS_LOCAL = 50
    P95_CEILING_MS_CI = 250
    WARMUP_CALLS = 3

    def test_task_start_p95_le_50ms(self) -> None:
        """amd64 gate: 30 task_start_* calls after 3 untimed warm-up calls,
        p95 <= 50 ms locally / on dedicated hardware; on shared CI runners
        (GITHUB_ACTIONS or CI == "true") the ceiling is 250 ms to absorb
        runner jitter while still catching a seconds-long synchronous block."""
        on_ci = os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("CI") == "true"
        ceiling = self.P95_CEILING_MS_CI if on_ci else self.P95_CEILING_MS_LOCAL
        with _tmpdir() as base:
            box = Box(base)
            for _ in range(self.WARMUP_CALLS):
                m, _ = box.call("task_start_rollback", "{}")
                self.assertTrue(m["ok"], m)
                box.settle(m["task_id"])
            times = []
            for _ in range(30):
                t0 = time.perf_counter()
                m, _ = box.call("task_start_rollback", "{}")
                times.append((time.perf_counter() - t0) * 1000)
                self.assertTrue(m["ok"], m)
                box.settle(m["task_id"])
            times.sort()
            p95 = times[int(len(times) * 0.95) - 1]
            print(
                f"task_start_* latency p95={p95:.2f}ms max={times[-1]:.2f}ms (n=30) ceiling={ceiling}ms",
                file=sys.stderr,
            )
            self.assertLessEqual(p95, ceiling, f"p95 {p95:.1f} ms > {ceiling} ms")

    def test_runner_maxrss_le_64mib(self) -> None:
        """Peak RSS (VmHWM) of a live __task-run runner stays under 64 MiB."""
        with _tmpdir() as base:
            box = Box(base)
            m = {"task_id": sleeping_task(self, box)}
            box.wait(m["task_id"], lambda s: s["state"] == "running")
            pid = _running_runner_pid(box, m["task_id"])
            time.sleep(0.3)
            with open(f"/proc/{pid}/status") as fh:
                hwm = next(int(ln.split()[1]) for ln in fh if ln.startswith("VmHWM:"))
            os.kill(pid, signal.SIGKILL)
            print(f"__task-run VmHWM={hwm} KiB", file=sys.stderr)
            self.assertLessEqual(hwm, 64 * 1024)


def _session(params: dict | None = None, value=None) -> str:
    """Arguments as rpcd's HTTP /ubus bridge delivers them: the caller's
    params plus the injected ubus_rpc_session (PR-G3.3, blueprint part 2 C3)."""
    body = {"ubus_rpc_session": value}
    body.update(params or {})
    return json.dumps(body)


@unittest.skipUnless(GO and os.path.isfile(BIN), "requires HOMENET_RPCD_IMPL=go and HOMENET_GO_BINARY")
class TestTaskRpcdSessionInjection(unittest.TestCase):
    """PR-G3.3: the 5 P2 methods strip exactly ubus_rpc_session (string only)
    before the §2.2 whitelist; the live session value leaves no trace."""

    _assert_no_canary = _assert_no_canary

    START = ("task_start_probe", "task_start_sync", "task_start_apply", "task_start_rollback")
    SNAP = "openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz"

    def _box(self, base: str) -> Box:
        box = Box(base)
        box.env.update({"PROBE_ATTEMPTS": "1", "PROBE_CURL_BIN": os.path.join(box.bin, "absent")})
        return box

    def _start(self, box: Box, method: str, stdin: str) -> tuple[dict, subprocess.CompletedProcess]:
        for _ in range(250):  # E_BUSY only while the previous runner is exiting
            m, p = box.call(method, stdin)
            if m.get("code") != "E_BUSY":
                return m, p
            time.sleep(0.02)
        raise AssertionError(f"{method}: task slot never freed")

    def test_session_valid_on_5_methods_and_canary_zero_hits(self) -> None:
        canary = os.urandom(16).hex()  # 32 hex, built at run time
        with _tmpdir() as base:
            box = self._box(base)
            seen = []
            for method, params in [(m, None) for m in self.START] + [("task_start_rollback", {"snapshot": self.SNAP})]:
                if method == "task_start_apply":
                    box.managed()
                    params = {"generation_id": box.stage()}
                m, p = self._start(box, method, _session(params, canary))
                self.assertEqual((m["ok"], m["state"], m["method"]), (True, "queued", method), m)
                self._assert_no_canary(method + " start stdout/stderr", p.stdout + p.stderr, canary)
                path = os.path.join(box.run, "tasks", m["task_id"] + ".json")
                with open(path, encoding="utf-8") as fh:
                    rec = json.load(fh)
                self.assertEqual(rec.get("params", {}), params or {}, method)
                st, sp = box.call("task_status", _session({"task_id": m["task_id"]}, canary))
                self.assertEqual((st["ok"], st["task_id"]), (True, m["task_id"]), st)
                self._assert_no_canary(method + " task_status stdout/stderr", sp.stdout + sp.stderr, canary)
                st = box.settle(m["task_id"])
                self._assert_no_canary(method + " log_tail", json.dumps(st["log_tail"]), canary)
                self._assert_no_canary(method + " settled status", json.dumps(st), canary)
                seen.append(path)
            nf, p = box.call("task_status", _session({"task_id": "t-20261128T010203Z-aaaaaaaa"}, canary))
            self.assertEqual(nf["code"], "E_NOT_FOUND", nf)
            self._assert_no_canary("task_status not-found stdout/stderr", p.stdout + p.stderr, canary)
            hits = 0
            for root, _dirs, files in os.walk(box.run):
                for name in files:
                    with open(os.path.join(root, name), "rb") as fh:
                        hits += fh.read().count(canary.encode())
            print(f"session canary hits in stdout/stderr/task files/log_tail: {hits} "
                  f"({len(seen)} tasks)", file=sys.stderr)
            self.assertEqual(hits, 0)

    def test_session_non_string_and_other_keys_rejected(self) -> None:
        canary = os.urandom(16).hex()
        tid = {"task_id": "t-20261128T010203Z-aaaaaaaa"}
        with _tmpdir() as base:
            box = self._box(base)
            for method in self.START + ("task_status",):
                extra = tid if method == "task_status" else None
                for bad in (12345, {"s": "x"}, ["x"], None, True):
                    r, _ = box.call(method, _session(extra, bad))
                    self.assertEqual(r["code"], "E_INVALID_PARAM", (method, bad, r))
                for key in ("ubus_foo", "ubus_rpc_session_x", "UBUS_RPC_SESSION"):
                    r, p = box.call(method, _session({**(extra or {}), key: "v"}, canary))
                    self.assertEqual(r["code"], "E_INVALID_PARAM", (method, key, r))
                    self._assert_no_canary(method + " key " + key + " stdout/stderr", p.stdout + p.stderr, canary)
            r, p = box.call("task_status", _session(None, canary))
            self.assertEqual(r["code"], "E_INVALID_PARAM", r)
            self._assert_no_canary("task_status without task_id stdout", p.stdout, canary)
            r, p = box.call("task_start_rollback", _session({"snapshot": "../" + self.SNAP}, canary))
            self.assertEqual(r["code"], "E_INVALID_PARAM", r)
            self._assert_no_canary("task_start_rollback bad snapshot stdout", p.stdout, canary)
            self.assertFalse(os.path.exists(box.run), "rejected calls must not touch the run dir")

    def test_session_read_only_methods_pass(self) -> None:
        canary = os.urandom(16).hex()
        with _tmpdir() as base:
            box = self._box(base)
            for method in ("status", "snapshots"):
                r, p = box.call(method, _session(None, canary))
                self.assertEqual((r["ok"], r["method"]), (True, method), r)
                self._assert_no_canary(method + " stdout/stderr", p.stdout + p.stderr, canary)


if __name__ == "__main__":
    unittest.main()
