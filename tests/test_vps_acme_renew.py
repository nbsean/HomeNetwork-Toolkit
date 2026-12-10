#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""v4.0.0: vps/acme-renew.sh after the fixed-unit restart/verify coupling was
removed. A throwaway root, a fake acme.sh / lego client, a fake systemctl and
real openssl-made pairs; expiry, locking and interrupted installs are covered.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import unittest

from helpers.acme_harness import (
    AcmeHarness, CRT_REL, KEY_REL, STATE_REL, SVC_REL, TMR_REL, VSVC_REL, VTMR_REL, WSTLS_HOST,
)

ACME = AcmeHarness.acme_path()


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("openssl"),
                     "POSIX sandbox with openssl (Linux CI runner)")
class TestAcmeRenew(unittest.TestCase):
    def setUp(self) -> None:
        self.h = AcmeHarness()
        self.addCleanup(self.h.close)

    # ---- helpers ----
    def _issue(self, tag: str = "a", days: int = 80, method: str = "dns") -> subprocess.CompletedProcess:
        self.h.client()
        self.h.pair(tag, days)
        self.h.next_pair(tag)
        self.h.clear("systemctl")
        args = ["issue", "--host", WSTLS_HOST]
        if method == "dns":
            args += ["--dns-provider", "dns_example"]
        else:
            args += ["--method", "http"]
        return self.h.acme(*args)

    def _install_expiring(self, tag: str = "a") -> None:
        self.h.pair(tag, 5)
        self.h.install_pair(tag)
        self.h.write_state()

    def _cert_sha(self, rel: str) -> str:
        der = subprocess.run(["openssl", "x509", "-in", os.path.join(self.h.root, rel), "-outform", "DER"],
                             capture_output=True, check=True).stdout
        return hashlib.sha256(der).hexdigest()

    def _no_secret(self, res: subprocess.CompletedProcess) -> None:
        out = res.stdout + res.stderr
        self.assertNotIn("PRIVATE KEY", out)
        self.assertNotIn("-----BEGIN", out)

    def _no_service_touch(self) -> None:
        log = self.h.log("systemctl")
        self.assertNotIn("restart", log)
        self.assertNotIn("start ", log)

    # ---- issue ----
    def test_issue_installs_pair_without_restart(self) -> None:
        res = self._issue()
        self.assertEqual(res.returncode, 0, res.stderr)
        self._no_secret(res)
        self.assertIn("--issue -d %s --dns dns_example" % WSTLS_HOST, self.h.log("acme"))
        self.assertEqual(self.h.read(CRT_REL), open(os.path.join(self.h.pairs, "a", "crt"), "rb").read())
        self.assertEqual(self.h.read(KEY_REL), open(os.path.join(self.h.pairs, "a", "key"), "rb").read())
        self.assertEqual(self.h.mode(KEY_REL), 0o600)
        self.assertEqual(self.h.mode(CRT_REL), 0o644)
        self.assertEqual(self.h.mode(STATE_REL), 0o600)
        self.assertEqual(self.h.tls_files(), [WSTLS_HOST + ".crt", WSTLS_HOST + ".key"])
        self._no_service_touch()
        self.assertNotIn("s_client", self.h.log("systemctl"))
        st = self.h.state()
        self.assertEqual(set(st), {"host", "method", "dns_provider", "client", "not_after", "last_renew", "last_result"})
        self.assertEqual((st["host"], st["method"], st["dns_provider"], st["client"], st["last_result"]),
                         (WSTLS_HOST, "dns", "dns_example", "acme.sh", "issued"))
        self.assertRegex(st["not_after"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertNotIn("BEGIN", self.h.read(STATE_REL).decode())
        self.assertIn("OnCalendar=daily", self.h.read(TMR_REL).decode())
        self.assertIn("Persistent=true", self.h.read(TMR_REL).decode())
        self.assertIn("ExecStart=/bin/sh /var/lib/homenet-deploy/acme-renew.sh renew", self.h.read(SVC_REL).decode())
        self.assertEqual(self.h.read("var/lib/homenet-deploy/acme-renew.sh"), open(ACME, "rb").read())
        self.assertIn("enable --now homenet-acme-renew.timer", self.h.log("systemctl"))
        self.assertFalse(self.h.exists(VTMR_REL))
        self.assertFalse(self.h.exists(VSVC_REL))
        self.assertFalse(self.h.exists("var/lib/homenet-deploy/cleanup.lock"))

    def test_issue_http_method_uses_standalone(self) -> None:
        res = self._issue(method="http")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--issue -d %s --standalone" % WSTLS_HOST, self.h.log("acme"))
        self.assertEqual(self.h.state()["method"], "http")
        self.assertEqual(self.h.state()["dns_provider"], "")

    def test_issue_client_failure_changes_nothing(self) -> None:
        self.h.client()
        self.h.pair("a", 80)
        self.h.next_pair("a")
        open(os.path.join(self.h.logdir, "acme-fail"), "w").close()
        before = self.h.snapshot()
        res = self.h.acme("issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.h.snapshot(), before)
        self.assertFalse(self.h.exists(STATE_REL))

    def test_issue_mismatched_pair_refused(self) -> None:
        self.h.client()
        self.h.pair("a", 80)
        self.h.pair("b", 80)
        nd = os.path.join(self.h.logdir, "next")
        os.makedirs(nd, exist_ok=True)
        shutil.copy(os.path.join(self.h.pairs, "a", "crt"), os.path.join(nd, "crt"))
        shutil.copy(os.path.join(self.h.pairs, "b", "key"), os.path.join(nd, "key"))
        res = self.h.acme("issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("does not match", res.stderr)
        self.assertFalse(self.h.exists(CRT_REL))

    def test_issue_encrypted_key_refused(self) -> None:
        self.h.client()
        self.h.pair("a", 80)
        enc = os.path.join(self.h.pairs, "a", "key.enc")
        subprocess.run(["openssl", "pkey", "-in", os.path.join(self.h.pairs, "a", "key"), "-aes256", "-passout", "pass:",
                        "-out", enc], check=True, capture_output=True)
        nd = os.path.join(self.h.logdir, "next")
        os.makedirs(nd, exist_ok=True)
        shutil.copy(os.path.join(self.h.pairs, "a", "crt"), os.path.join(nd, "crt"))
        shutil.copy(enc, os.path.join(nd, "key"))
        res = self.h.acme("issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("passphrase-protected", res.stderr)
        self.assertFalse(self.h.exists(CRT_REL))

    # ---- renew ----
    def test_renew_not_due_changes_nothing(self) -> None:
        self.assertEqual(self._issue(days=80).returncode, 0)
        crt = self.h.read(CRT_REL)
        self.h.clear("systemctl")
        self.h.clear("acme")
        res = self.h.acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("not renewed", res.stdout)
        self.assertEqual(self.h.read(CRT_REL), crt)
        self.assertEqual(self.h.log("acme"), "")
        self._no_service_touch()

    def test_renew_same_bytes_is_noop(self) -> None:
        self.assertEqual(self._issue(days=80).returncode, 0)
        self.h.clear("systemctl")
        res = self.h.acme("renew", "--force")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("unchanged", res.stdout)
        self.assertEqual(self.h.log("systemctl"), "", "a same-bytes renewal must not touch systemd")

    def test_renew_installs_changed_pair_without_restart(self) -> None:
        self._install_expiring("a")
        self.h.client()
        self.h.pair("b", 80)
        self.h.next_pair("b")
        self.h.clear("systemctl")
        res = self.h.acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--renew -d %s" % WSTLS_HOST, self.h.log("acme"))
        self.assertEqual(self.h.read(CRT_REL), open(os.path.join(self.h.pairs, "b", "crt"), "rb").read())
        self._no_service_touch()
        self.assertEqual(self.h.state()["last_result"], "renewed")
        self.assertFalse(self.h.exists("etc/homenet-xray/tls/.%s.crt.prev" % WSTLS_HOST))
        self.assertFalse(self.h.exists("etc/homenet-xray/tls/.%s.key.prev" % WSTLS_HOST))
        self._no_secret(res)

    def test_renew_client_copy_fresh_installs_without_client_call(self) -> None:
        self._install_expiring("a")
        self.h.client()
        self.h.pair("b", 80)
        d = os.path.join(self.h.home, ".acme.sh", WSTLS_HOST + "_ecc")
        os.makedirs(d, exist_ok=True)
        for f, dst in (("crt", "fullchain.cer"), ("key", WSTLS_HOST + ".key")):
            shutil.copy(os.path.join(self.h.pairs, "b", f), os.path.join(d, dst))
        res = self.h.acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("client not called", res.stdout)
        self.assertEqual(self.h.log("acme"), "")
        self.assertEqual(self.h.read(CRT_REL), open(os.path.join(self.h.pairs, "b", "crt"), "rb").read())

    def test_renew_force_is_explicit_only(self) -> None:
        self.assertEqual(self._issue(days=80).returncode, 0)
        self.h.pair("b", 80)
        self.h.next_pair("b")
        self.h.clear("acme")
        self.h.clear("systemctl")
        res = self.h.acme("renew", "--force")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--force", self.h.log("acme"))
        self._no_service_touch()
        self.h.clear("acme")
        res = self.h.acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.h.log("acme"), "", "the timer path never forces the client")

    def test_lego_issue_and_renew(self) -> None:
        self.h.lego()
        self.h.pair("a", 5)
        self.h.next_pair("a")
        res = self.h.acme("issue", "--host", WSTLS_HOST, "--method", "http")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--http", self.h.log("lego"))
        self.assertEqual(self.h.state()["client"], "lego")
        self.h.pair("b", 80)
        self.h.next_pair("b")
        res = self.h.acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("run", self.h.log("lego"))
        self.assertEqual(self.h.read(CRT_REL), open(os.path.join(self.h.pairs, "b", "crt"), "rb").read())

    # ---- status ----
    def test_status_reports_disk_fingerprint_and_pair(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        res = self.h.acme("status")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("certificate: present", res.stdout)
        self.assertIn("certificate_sha256: " + self._cert_sha(CRT_REL), res.stdout)
        self.assertIn("certificate_key_pair: match", res.stdout)
        self._no_secret(res)
        # a replaced key is reported as a mismatch, nothing is touched
        shutil.copy(os.path.join(self.h.pairs, "a", "crt"), os.path.join(self.h.root, CRT_REL))
        self.h.pair("b", 80)
        with open(os.path.join(self.h.root, KEY_REL), "wb") as fh:
            fh.write(open(os.path.join(self.h.pairs, "b", "key"), "rb").read())
        res = self.h.acme("status")
        self.assertIn("certificate_key_pair: mismatch", res.stdout)

    # ---- verify / timer ----
    def test_verify_is_noop_and_removes_old_units(self) -> None:
        self.h.make_verify_units()
        self.h.clear("systemctl")
        res = self.h.acme("verify")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.h.exists(VSVC_REL))
        self.assertFalse(self.h.exists(VTMR_REL))
        self._no_service_touch()
        self.assertIn("no longer needed", res.stdout)

    def test_verify_without_state_still_ok(self) -> None:
        res = self.h.acme("verify")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("done", res.stdout)

    def test_install_timer_idempotent_and_cleans_verify_units(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        first = self.h.read(TMR_REL)
        self.h.make_verify_units()
        self.h.clear("systemctl")
        res = self.h.acme("install-timer")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.h.read(TMR_REL), first, "an unchanged timer is not rewritten")
        self.assertFalse(self.h.exists(VSVC_REL))
        self.assertFalse(self.h.exists(VTMR_REL))
        self.assertNotIn("restart", self.h.log("systemctl"))
        res = self.h.acme("install-timer")
        self.assertEqual(res.returncode, 0, res.stderr)

    # ---- interrupted install ----
    def test_interrupted_install_heals_pair(self) -> None:
        self.assertEqual(self._issue(days=80).returncode, 0)
        tls = os.path.join(self.h.root, "etc/homenet-xray/tls")
        prev_crt = os.path.join(tls, "." + WSTLS_HOST + ".crt.prev")
        prev_key = os.path.join(tls, "." + WSTLS_HOST + ".key.prev")
        shutil.copy(os.path.join(tls, WSTLS_HOST + ".crt"), prev_crt)
        shutil.copy(os.path.join(tls, WSTLS_HOST + ".key"), prev_key)
        self.h.pair("b", 80)
        with open(os.path.join(tls, WSTLS_HOST + ".key"), "wb") as fh:
            fh.write(open(os.path.join(self.h.pairs, "b", "key"), "rb").read())
        res = self.h.acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("previous pair restored", res.stdout)
        self.assertEqual(self.h.read(CRT_REL), open(os.path.join(self.h.pairs, "a", "crt"), "rb").read())
        self.assertEqual(self.h.read(KEY_REL), open(os.path.join(self.h.pairs, "a", "key"), "rb").read())
        self.assertFalse(self.h.exists("etc/homenet-xray/tls/.%s.crt.prev" % WSTLS_HOST))

    # ---- failures / validation ----
    def test_renew_client_failure_keeps_pair(self) -> None:
        self._install_expiring("a")
        self.h.client()
        self.h.pair("b", 80)
        self.h.next_pair("b")
        open(os.path.join(self.h.logdir, "acme-fail"), "w").close()
        crt = self.h.read(CRT_REL)
        res = self.h.acme("renew")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.h.read(CRT_REL), crt)
        self.assertEqual(self.h.state()["last_result"], "client_failed")

    def test_no_client_refused(self) -> None:
        before = self.h.snapshot()
        res = self.h.acme("issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no ACME client", res.stderr)
        self.assertEqual(self.h.snapshot(), before)

    def test_invalid_host_and_args_refused(self) -> None:
        self.h.client()
        before = self.h.snapshot()
        cases = [
            ("issue", "--host", "Bad_Host", "--dns-provider", "dns_example"),
            ("issue", "--host", WSTLS_HOST, "--method", "dns"),
            ("issue", "--host", WSTLS_HOST, "--method", "http", "--dns-provider", "dns_example"),
            ("renew", "--days", "0"), ("renew", "--days", "90"), ("renew", "--bogus"),
        ]
        for args in cases:
            with self.subTest(args=args):
                res = self.h.acme(*args)
                self.assertNotEqual(res.returncode, 0, args)
        self.assertEqual(self.h.snapshot(), before)

    # ---- locking ----
    def test_renew_respects_lock(self) -> None:
        self._install_expiring("a")
        self.h.client()
        lock = os.path.join(self.h.root, "var/lib/homenet-deploy/cleanup.lock")
        os.makedirs(lock, exist_ok=True)
        sleeper = subprocess.Popen(["sleep", "30"])
        try:
            with open(os.path.join(lock, "pid"), "w") as fh:
                fh.write("%d\n" % sleeper.pid)
            res = self.h.acme("renew")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("already running", res.stderr)
        finally:
            sleeper.kill()
            sleeper.wait()

    def test_stale_lock_recovered(self) -> None:
        self.h.pair("a", 80)
        self.h.install_pair("a")
        self.h.write_state()
        self.h.client()
        lock = os.path.join(self.h.root, "var/lib/homenet-deploy/cleanup.lock")
        os.makedirs(lock, exist_ok=True)
        with open(os.path.join(lock, "pid"), "w") as fh:
            fh.write("999999\n")
        res = self.h.acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.h.exists("var/lib/homenet-deploy/cleanup.lock"))

    def test_sigterm_releases_lock(self) -> None:
        self._install_expiring("a")
        body = """#!/bin/sh
echo "$*" >> "$FAKE_LOG/acme"
touch "$FAKE_LOG/sleeping"
sleep 30
"""
        self.h.exe(os.path.join(self.h.home, ".acme.sh", "acme.sh"), body)
        self.h.pair("b", 80)
        self.h.next_pair("b")
        proc = subprocess.Popen(["sh", ACME, "renew"], env=self.h.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            deadline = time.time() + 10
            while time.time() < deadline and not os.path.exists(os.path.join(self.h.logdir, "sleeping")):
                time.sleep(0.1)
            self.assertTrue(os.path.exists(os.path.join(self.h.logdir, "sleeping")), "client was not called")
            self.assertTrue(self.h.exists("var/lib/homenet-deploy/cleanup.lock"))
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=10)
            self.assertFalse(self.h.exists("var/lib/homenet-deploy/cleanup.lock"), "lock must be released on SIGTERM")
        finally:
            if proc.poll() is None:
                proc.kill()

    def test_issue_from_stdin_refused(self) -> None:
        self.h.client()
        self.h.pair("a", 80)
        self.h.next_pair("a")
        script = open(ACME, encoding="utf-8").read()
        res = subprocess.run(["sh", "-s", "issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example"],
                             env=self.h.env(), input=script, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("run this script from a file path", res.stderr)
        self.assertFalse(self.h.exists(CRT_REL))

    def test_need_tools_requires_openssl(self) -> None:
        self._install_expiring("a")
        self.h.client()
        restricted = os.path.join(self.h.tmp.name, "restricted-bin")
        os.makedirs(restricted, exist_ok=True)
        for tool in ("sed", "date", "cmp", "awk", "grep", "sha256sum", "mktemp", "head", "wc",
                     "rm", "cp", "mv", "mkdir", "chmod", "cat", "tr", "systemctl"):
            src = os.path.join(self.h.bin, tool) if tool == "systemctl" else shutil.which(tool)
            self.assertIsNotNone(src, tool)
            os.symlink(src, os.path.join(restricted, tool))
        env = self.h.env({"PATH": restricted})
        res = subprocess.run(["/bin/sh", ACME, "renew"], env=env, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("required tool missing: openssl", res.stderr)


if __name__ == "__main__":
    unittest.main()
