#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""v1.3 B3c: vps/acme-renew.sh (own-domain certificate issue / renewal for
the vless-ws-tls node) and the deploy-node.sh cleanup hooks, in a temporary
root with a fake ACME client (an acme.sh stub that copies a locally made
pair), a fake systemctl and a fake ss. No ACME directory, DNS provider or
network is ever contacted; the pairs are throwaway self-made certificates.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from test_vps_deploy_script import FAKE_XRAY, FAKES, FIXTURE_SCRIPT, SCRIPT, WSTLS_HOST, install_fake_openssl

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACME = os.path.join(REPO_ROOT, "vps", "acme-renew.sh")
STATE_REL = "etc/homenet-xray/acme-state.json"
CRT_REL = "etc/homenet-xray/tls/%s.crt" % WSTLS_HOST
KEY_REL = "etc/homenet-xray/tls/%s.key" % WSTLS_HOST
SVC_REL = "etc/systemd/system/homenet-acme-renew.service"
TMR_REL = "etc/systemd/system/homenet-acme-renew.timer"
WS_UNIT = "homenet-xray-wstls.service"

# systemctl: the B2 per-unit MainPID model, plus per-unit enable state, a
# one-shot restart failure (fail-restart-once) and the cleanup verbs.
SYSTEMCTL = """#!/bin/sh
echo "$*" >> "$FAKE_LOG/systemctl"
last=""
for a in "$@"; do case "$a" in --*) ;; *) last=$a ;; esac; done
case "$1" in
  is-active) [ -f "$FAKE_LOG/active" ] ;;
  is-enabled) [ -f "$FAKE_LOG/enabled/$last" ] ;;
  enable) mkdir -p "$FAKE_LOG/enabled"; touch "$FAKE_LOG/enabled/$last" ;;
  restart|start)
    touch "$FAKE_LOG/active"
    if [ -f "$FAKE_LOG/fail-restart-once" ]; then rm -f "$FAKE_LOG/fail-restart-once"; exit 1; fi
    # v2.3.2: a (re)started unit loads the pair on disk (FAKE_LOG/served, used with FAKE_LOG/sticky)
    [ -f "$FAKE_LOG/tls-mode-after-restart" ] && mv -f "$FAKE_LOG/tls-mode-after-restart" "$FAKE_LOG/tls-mode"
    case "$2" in homenet-xray-*) mkdir -p "$FAKE_LOG/served"; cp "$HOMENET_DEPLOY_ROOT"/etc/homenet-xray/tls/*.crt "$HOMENET_DEPLOY_ROOT"/etc/homenet-xray/tls/*.key "$FAKE_LOG/served/" 2>/dev/null || true ;; esac
    grep -qx "$2" "$FAKE_LOG/started" 2>/dev/null || printf '%s\\n' "$2" >> "$FAKE_LOG/started" ;;
  show) [ "$2 $3" = "-p MainPID" ] && printf 'MainPID=%s\\n' "$(printf '%s' "$4" | cksum | awk '{print $1}')" ;;
  stop|disable|daemon-reload) [ -f "$FAKE_LOG/fail-$1" ] && exit 1; exit 0 ;;
  *) exit 0 ;;
esac
"""

# The operator's ACME client (acme.sh stub): logs its arguments and, on
# --issue / --renew, puts FAKE_LOG/next/{crt,key} where acme.sh keeps an
# ECC pair. FAKE_LOG/acme-fail makes it fail.
FAKE_CLIENT = """#!/bin/sh
echo "$*" >> "$FAKE_LOG/acme"
[ -f "$FAKE_LOG/acme-fail" ] && exit 1
dom=""
prev=""
for a in "$@"; do [ "$prev" = -d ] && dom=$a; prev=$a; done
[ -n "$dom" ] || exit 1
d="$HOME/.acme.sh/${dom}_ecc"
mkdir -p "$d"
cp "$FAKE_LOG/next/crt" "$d/fullchain.cer"
cp "$FAKE_LOG/next/key" "$d/$dom.key"
"""

# The operator's lego (stub on PATH): logs its arguments and, on run /
# renew, puts FAKE_LOG/next/{crt,key} under <--path>/certificates.
FAKE_LEGO = """#!/bin/sh
echo "$*" >> "$FAKE_LOG/lego"
[ -f "$FAKE_LOG/acme-fail" ] && exit 1
dom="" dir="" prev=""
for a in "$@"; do [ "$prev" = --domains ] && dom=$a; [ "$prev" = --path ] && dir=$a; prev=$a; done
[ -n "$dom" ] && [ -n "$dir" ] || exit 1
mkdir -p "$dir/certificates"
cp "$FAKE_LOG/next/crt" "$dir/certificates/$dom.crt"
cp "$FAKE_LOG/next/key" "$dir/certificates/$dom.key"
"""


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("openssl"), "POSIX sh sandbox with openssl (Linux CI runner)")
class TestAcmeRenew(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = self.tmp.name
        self.root = os.path.join(base, "root")
        self.bin = os.path.join(base, "bin")
        self.log = os.path.join(base, "log")
        self.home = os.path.join(base, "home")
        self.pairs = os.path.join(base, "pairs")
        for d in (self.root, self.bin, self.log, self.home, self.pairs):
            os.makedirs(d)
        for name, body in FAKES.items():
            self._exe(os.path.join(self.bin, name), body)
        self._exe(os.path.join(self.bin, "systemctl"), SYSTEMCTL)
        install_fake_openssl(self.bin)  # v1.3 A3h: s_client models the unit

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # ---- helpers ----
    def _exe(self, path: str, body: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)
        os.chmod(path, 0o755)

    def _env(self) -> dict:
        return {"PATH": self.bin + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOMENET_DEPLOY_ROOT": self.root,
                "FAKE_LOG": self.log, "FAKE_PORT": "443", "HOME": self.home, "LC_ALL": "C"}

    def _acme(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["sh", ACME, *args], env=self._env(), capture_output=True, text=True, timeout=120)

    def _cleanup(self, *args: str) -> subprocess.CompletedProcess:
        # v3.0.0: cleanup runs the trimmed script under test; the fixture only deploys
        return subprocess.run(["sh", SCRIPT, *args], env=self._env(), capture_output=True, text=True, timeout=60)

    def _deploy(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["sh", FIXTURE_SCRIPT, *args], env=self._env(), capture_output=True, text=True, timeout=60)

    def _log(self, name: str) -> str:
        p = os.path.join(self.log, name)
        return open(p, encoding="utf-8").read() if os.path.exists(p) else ""

    def _clear(self, name: str) -> None:
        p = os.path.join(self.log, name)
        if os.path.exists(p):
            os.truncate(p, 0)

    def _read(self, rel: str) -> bytes:
        return open(os.path.join(self.root, rel), "rb").read()

    def _exists(self, rel: str) -> bool:
        return os.path.exists(os.path.join(self.root, rel))

    def _snapshot(self) -> dict:
        out = {}
        for d, _, files in os.walk(self.root):
            for f in files:
                p = os.path.join(d, f)
                st = os.stat(p)
                out[os.path.relpath(p, self.root)] = (open(p, "rb").read(), st.st_mtime_ns, stat.S_IMODE(st.st_mode))
        return out

    def _pair(self, tag: str, days: int) -> tuple:
        """A throwaway self-made pair for WSTLS_HOST valid for `days` days."""
        d = os.path.join(self.pairs, tag)
        os.makedirs(d, exist_ok=True)
        crt, key = os.path.join(d, "crt"), os.path.join(d, "key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", str(days), "-subj", "/CN=" + WSTLS_HOST, "-keyout", key, "-out", crt],
                       check=True, capture_output=True, timeout=60)
        return open(crt, "rb").read(), open(key, "rb").read()

    def _next(self, tag: str) -> None:
        nd = os.path.join(self.log, "next")
        os.makedirs(nd, exist_ok=True)
        for f in ("crt", "key"):
            shutil.copy(os.path.join(self.pairs, tag, f), os.path.join(nd, f))

    def _client(self) -> None:
        self._exe(os.path.join(self.home, ".acme.sh", "acme.sh"), FAKE_CLIENT)

    def _deploy_wstls(self) -> None:
        """A deployed vless-ws-tls node on 443 with the operator's pair."""
        self._exe(os.path.join(self.root, "usr/local/lib/homenet-xray/xray"), FAKE_XRAY)
        with open(FIXTURE_SCRIPT, encoding="utf-8") as fh:
            text = fh.read()
        ver = re.search(r'^XRAY_VERSION="([^"]+)"', text, re.M).group(1)
        sha = re.search(r'^XRAY_SHA256_64="([0-9a-f]{64})"', text, re.M).group(1)
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        os.makedirs(state, exist_ok=True)
        with open(os.path.join(state, "xray.installed"), "w", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (ver, sha))
        crt, key = self._pair("op", 60)
        tls = os.path.join(self.root, "etc/homenet-xray/tls")
        os.makedirs(tls, exist_ok=True)
        open(os.path.join(tls, WSTLS_HOST + ".crt"), "wb").write(crt)
        open(os.path.join(tls, WSTLS_HOST + ".key"), "wb").write(key)
        res = self._deploy("--protocol", "vless-ws-tls", "--port", "443", "--host", WSTLS_HOST, "--path", "/edge-a1",
                           "--transport", "ws", "--node-name", "jp3", "--region", "JP", "--vps-id", "7")
        self.assertEqual(res.returncode, 0, res.stderr)

    def _issue(self, tag="a", days=80) -> subprocess.CompletedProcess:
        self._deploy_wstls()
        self._client()
        self._pair(tag, days)
        self._next(tag)
        self._clear("systemctl")
        return self._acme("issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example")

    def _unit_serves_nothing(self) -> None:
        """the running unit answers with no usable certificate until its next restart"""
        self._sticky()
        d = os.path.join(self.log, "served")
        os.makedirs(d, exist_ok=True)
        for e in (".crt", ".key"):
            with open(os.path.join(d, WSTLS_HOST + e), "w") as f:
                f.write("x\n")

    def _state(self) -> dict:
        return json.loads(self._read(STATE_REL))

    def _no_secret(self, res: subprocess.CompletedProcess) -> None:
        out = res.stdout + res.stderr
        self.assertNotIn("PRIVATE" " KEY", out)
        self.assertNotIn("-----BEGIN", out)

    # ---- issue ----
    def test_issue_installs_restarts_checks_and_writes_state(self) -> None:
        res = self._issue()
        self.assertEqual(res.returncode, 0, res.stderr)
        self._no_secret(res)
        self.assertIn("--issue -d %s --dns dns_example" % WSTLS_HOST, self._log("acme"))
        new_crt = open(os.path.join(self.pairs, "a", "crt"), "rb").read()
        self.assertEqual(self._read(CRT_REL), new_crt)
        self.assertEqual(self._read(KEY_REL), open(os.path.join(self.pairs, "a", "key"), "rb").read())
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, KEY_REL)).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, STATE_REL)).st_mode), 0o600)
        self.assertIn("restart " + WS_UNIT, self._log("systemctl"))
        self.assertIn("show -p MainPID " + WS_UNIT, self._log("systemctl"))
        self.assertIn("port 443 owned", res.stdout)
        st = self._state()
        self.assertEqual(set(st), {"host", "method", "dns_provider", "client", "not_after", "last_renew", "last_result"})
        self.assertEqual((st["host"], st["method"], st["dns_provider"], st["client"], st["last_result"]),
                         (WSTLS_HOST, "dns", "dns_example", "acme.sh", "issued"))
        self.assertRegex(st["not_after"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        raw = self._read(STATE_REL).decode()
        self.assertNotIn("BEGIN", raw)
        self.assertNotIn(self.home, raw, "nothing from the client's directory")
        # the timer is installed with issue
        self.assertIn("OnCalendar=daily", self._read(TMR_REL).decode())
        self.assertIn("Persistent=true", self._read(TMR_REL).decode())
        self.assertIn("RandomizedDelaySec=", self._read(TMR_REL).decode())
        self.assertIn("ExecStart=/bin/sh /var/lib/homenet-deploy/acme-renew.sh renew", self._read(SVC_REL).decode())
        self.assertEqual(self._read("var/lib/homenet-deploy/acme-renew.sh"), open(ACME, "rb").read())
        self.assertIn("enable --now homenet-acme-renew.timer", self._log("systemctl"))
        # no leftovers; the firewall tools were never called
        tls = os.listdir(os.path.join(self.root, "etc/homenet-xray/tls"))
        self.assertEqual(sorted(tls), [WSTLS_HOST + ".crt", WSTLS_HOST + ".key"])
        self.assertEqual(self._log("fw"), "")
        self.assertFalse(self._exists("var/lib/homenet-deploy/cleanup.lock"))
        st_out = self._acme("status")
        self.assertEqual(st_out.returncode, 0, st_out.stderr)
        self.assertIn("homenet-acme: last_result: issued", st_out.stdout)
        self.assertIn("homenet-acme: timer: installed", st_out.stdout)
        self._no_secret(st_out)

    def test_issue_http_method_uses_standalone(self) -> None:
        self._deploy_wstls()
        self._client()
        self._pair("a", 80)
        self._next("a")
        res = self._acme("issue", "--host", WSTLS_HOST, "--method", "http")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--issue -d %s --standalone" % WSTLS_HOST, self._log("acme"))
        self.assertEqual((self._state()["method"], self._state()["dns_provider"]), ("http", ""))

    # ---- renew ----
    def test_renew_not_due_changes_nothing(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        before = self._snapshot()
        self._clear("systemctl")
        self._clear("acme")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("not renewed", res.stdout)
        self.assertEqual(self._log("acme"), "", "the client is not called")
        self.assertNotIn("restart", self._log("systemctl"))
        self.assertEqual(self._snapshot(), before)

    def test_renew_same_bytes_no_restart(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        self._clear("systemctl")
        crt = self._read(CRT_REL)
        res = self._acme("renew", "--host", WSTLS_HOST, "--days", "89")  # due, the client returns the same pair
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--renew -d %s --ecc" % WSTLS_HOST, self._log("acme"))
        self.assertNotIn("--force", self._log("acme"))
        self.assertIn("unchanged: no restart", res.stdout)
        self.assertNotIn("restart", self._log("systemctl"))
        self.assertEqual(self._read(CRT_REL), crt)
        self.assertEqual(self._state()["last_result"], "unchanged")

    def _sticky(self) -> None:
        """the unit keeps serving the pair it loaded at its last restart (xray between re-reads)"""
        open(os.path.join(self.log, "sticky"), "w").close()

    def _reread(self) -> None:
        """the unit re-reads the files on disk (xray's hourly reload)"""
        os.makedirs(os.path.join(self.log, "served"), exist_ok=True)
        tls = os.path.join(self.root, "etc/homenet-xray/tls")
        for e in (".crt", ".key"):
            shutil.copy(os.path.join(tls, WSTLS_HOST + e), os.path.join(self.log, "served", WSTLS_HOST + e))

    def test_renew_changed_does_not_restart_and_schedules_the_check(self) -> None:
        """v2.3.2: the running unit serves the previous pair: no restart, the
        previous pair is kept, the one-shot check is armed"""
        self.assertEqual(self._issue("a", 10).returncode, 0)  # expires within 30 days
        self._sticky()
        self._pair("b", 80)
        self._next("b")
        self._clear("systemctl")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self._no_secret(res)
        self.assertEqual(self._read(CRT_REL), open(os.path.join(self.pairs, "b", "crt"), "rb").read())
        sc = self._log("systemctl")
        self.assertNotIn("restart " + WS_UNIT, sc)
        self.assertIn("restart homenet-acme-verify.timer", sc)
        self.assertIn("not restarted", res.stdout)
        self.assertIn("OnActiveSec=70min", self._read("etc/systemd/system/homenet-acme-verify.timer").decode())
        self.assertIn("acme-renew.sh verify", self._read("etc/systemd/system/homenet-acme-verify.service").decode())
        self.assertTrue(self._exists("etc/homenet-xray/tls/." + WSTLS_HOST + ".crt.prev"))
        self.assertEqual(self._state()["last_result"], "renewed")
        self.assertIn("renew_result: renewed", res.stdout)

    def test_verify_after_reload_passes_without_restart(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._sticky()
        self._pair("b", 80)
        self._next("b")
        self.assertEqual(self._acme("renew").returncode, 0)
        self._reread()                       # xray picked the new pair up
        self._clear("systemctl")
        res = self._acme("verify")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("serves the new certificate (no restart was needed)", res.stdout)
        self.assertNotIn("restart " + WS_UNIT, self._log("systemctl"))
        self.assertFalse(self._exists("etc/homenet-xray/tls/." + WSTLS_HOST + ".crt.prev"))
        want = hashlib.sha256(self._read(CRT_REL) + self._read(KEY_REL)).hexdigest()
        self.assertEqual(self._read("var/lib/homenet-deploy/wstls.tls").decode().strip(), want)

    def test_verify_restarts_when_the_old_pair_is_still_served(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._sticky()
        self._pair("b", 80)
        self._next("b")
        self.assertEqual(self._acme("renew").returncode, 0)
        self._clear("systemctl")             # no re-read happened
        res = self._acme("verify")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("still serves another certificate: restarting it", res.stdout)
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 1)
        self.assertIn("new certificate served", res.stdout)
        self.assertFalse(self._exists("etc/homenet-xray/tls/." + WSTLS_HOST + ".crt.prev"))
        self.assertEqual(self._read(CRT_REL), open(os.path.join(self.pairs, "b", "crt"), "rb").read())

    def test_verify_restores_the_previous_pair_when_the_restart_fails(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        old = (self._read(CRT_REL), self._read(KEY_REL))
        self._sticky()
        self._pair("b", 80)
        self._next("b")
        self.assertEqual(self._acme("renew").returncode, 0)
        open(os.path.join(self.log, "fail-restart-once"), "w").close()
        self._clear("systemctl")
        res = self._acme("verify")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("previous pair restored", res.stderr)
        self.assertIn("previous certificate restored, %s running" % WS_UNIT, res.stdout)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 2)
        self.assertEqual(self._state()["last_result"], "rolled_back")
        self.assertEqual(sorted(os.listdir(os.path.join(self.root, "etc/homenet-xray/tls"))),
                         [WSTLS_HOST + ".crt", WSTLS_HOST + ".key"])

    def test_renew_changed_restarts_when_the_unit_does_not_serve_the_old_pair(self) -> None:
        """the running unit serves neither pair (e.g. stopped): restart + check now, as before"""
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._pair("b", 80)
        self._next("b")
        os.remove(os.path.join(self.log, "active"))
        self._clear("systemctl")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        sc = self._log("systemctl")
        self.assertIn("restart " + WS_UNIT, sc)
        self.assertIn("show -p MainPID " + WS_UNIT, sc)
        self.assertEqual(self._state()["last_result"], "renewed")
        # review P2-4: wstls.tls records the served pair, so a later deploy
        # with the same bytes does not restart again
        want = hashlib.sha256(self._read(CRT_REL) + self._read(KEY_REL)).hexdigest()
        self.assertEqual(self._read("var/lib/homenet-deploy/wstls.tls").decode().strip(), want)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, "var/lib/homenet-deploy/wstls.tls")).st_mode), 0o600)
        self._clear("systemctl")
        dep = self._deploy("--protocol", "vless-ws-tls", "--port", "443", "--host", WSTLS_HOST, "--path", "/edge-a1",
                           "--transport", "ws", "--node-name", "jp3", "--region", "JP", "--vps-id", "7")
        self.assertEqual(dep.returncode, 0, dep.stderr)
        self.assertNotIn("restart", self._log("systemctl"))

    def test_renew_due_calls_client_without_force(self) -> None:
        """Review P2-2: a due certificate calls the client exactly once and
        never with --force (the timer must not burn CA rate limits)."""
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._pair("b", 80)
        self._next("b")
        self._clear("acme")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self._log("acme"), "--renew -d %s --ecc\n" % WSTLS_HOST)

    def test_renew_not_due_client_copy_installed_without_client_call(self) -> None:
        """Review P2-2: the installed pair is due but the client's own copy
        (e.g. renewed by the client's own cron) is not: no client call, the
        fresher copy is installed, restart + ownership check."""
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._pair("b", 80)
        d = os.path.join(self.home, ".acme.sh", WSTLS_HOST + "_ecc")
        shutil.copy(os.path.join(self.pairs, "b", "crt"), os.path.join(d, "fullchain.cer"))
        shutil.copy(os.path.join(self.pairs, "b", "key"), os.path.join(d, WSTLS_HOST + ".key"))
        self._clear("acme")
        self._clear("systemctl")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("client not called", res.stdout)
        self.assertEqual(self._log("acme"), "", "no client invocation")
        self.assertEqual(self._read(CRT_REL), open(os.path.join(self.pairs, "b", "crt"), "rb").read())
        self.assertIn("restart " + WS_UNIT, self._log("systemctl"))
        self.assertEqual(self._state()["last_result"], "renewed")
        again = self._acme("renew")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("not renewed", again.stdout)
        self.assertEqual(self._log("acme"), "")

    def test_renew_force_is_explicit_only(self) -> None:
        self.assertEqual(self._issue("a", 80).returncode, 0)
        self._clear("acme")
        res = self._acme("renew", "--force")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self._log("acme"), "--renew -d %s --force --ecc\n" % WSTLS_HOST)
        self.assertNotIn("--force", self._read(SVC_REL).decode(), "the timer never forces")
        for args in (["renew", "--force", "--force"], ["issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example", "--force"]):
            with self.subTest(args=args):
                self.assertEqual(self._acme(*args).returncode, 1)

    # ---- lego and client detection (review P2-5) ----
    def _lego(self) -> None:
        self._exe(os.path.join(self.bin, "lego"), FAKE_LEGO)

    def test_lego_issue_and_renew(self) -> None:
        self._deploy_wstls()
        self._lego()
        self._pair("a", 10)
        self._next("a")
        res = self._acme("issue", "--host", WSTLS_HOST, "--dns-provider", "cloudflare")
        self.assertEqual(res.returncode, 0, res.stderr)
        lego_dir = os.path.join(self.home, ".lego")
        self.assertEqual(self._log("lego"), "--path %s --accept-tos --domains %s --dns cloudflare run\n" % (lego_dir, WSTLS_HOST))
        self.assertEqual(self._state()["client"], "lego")
        self.assertEqual(self._read(CRT_REL), open(os.path.join(self.pairs, "a", "crt"), "rb").read())
        self._pair("b", 80)
        self._next("b")
        self._clear("lego")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self._log("lego"), "--path %s --accept-tos --domains %s --dns cloudflare renew --days 30\n" % (lego_dir, WSTLS_HOST))
        self.assertEqual(self._read(CRT_REL), open(os.path.join(self.pairs, "b", "crt"), "rb").read())
        self._clear("lego")
        self.assertEqual(self._acme("renew").returncode, 0)
        self.assertEqual(self._log("lego"), "", "not due: lego not called")

    def test_client_detection_order(self) -> None:
        """~/.acme.sh/acme.sh, then acme.sh on PATH, then lego on PATH."""
        self._lego()
        self.assertIn("client: lego", self._acme("status").stdout)
        self._exe(os.path.join(self.bin, "acme.sh"), FAKE_CLIENT)
        self.assertIn("client: acme.sh", self._acme("status").stdout)
        os.remove(os.path.join(self.bin, "acme.sh"))
        self._client()
        self.assertIn("client: acme.sh", self._acme("status").stdout)
        # an issued lego certificate is never renewed with another client
        self._deploy_wstls()
        os.remove(os.path.join(self.home, ".acme.sh", "acme.sh"))
        self._pair("a", 10)
        self._next("a")
        self.assertEqual(self._acme("issue", "--host", WSTLS_HOST, "--dns-provider", "cloudflare").returncode, 0)
        self._client()
        res = self._acme("renew")
        self.assertEqual(res.returncode, 1)
        self.assertIn("issued with lego", res.stderr)
        self.assertEqual(self._log("acme"), "")

    def test_restart_failure_restores_previous_pair(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._unit_serves_nothing()  # v2.3.2: otherwise renew would not restart (the check comes later)
        old = (self._read(CRT_REL), self._read(KEY_REL))
        self._pair("b", 80)
        self._next("b")
        open(os.path.join(self.log, "fail-restart-once"), "w").close()
        self._clear("systemctl")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("previous pair restored", res.stderr)
        self.assertIn("previous certificate restored, %s running" % WS_UNIT, res.stdout)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 2)
        self.assertEqual(self._state()["last_result"], "rolled_back")
        self.assertEqual(sorted(os.listdir(os.path.join(self.root, "etc/homenet-xray/tls"))),
                         [WSTLS_HOST + ".crt", WSTLS_HOST + ".key"])

    def test_ownership_check_failure_restores_previous_pair(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._unit_serves_nothing()  # v2.3.2: otherwise renew would not restart (the check comes later)
        old = (self._read(CRT_REL), self._read(KEY_REL))
        self._pair("b", 80)
        self._next("b")
        with open(os.path.join(self.log, "holder"), "w", encoding="utf-8") as fh:
            fh.write("4242\n")  # another process holds the port
        res = self._acme("renew")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("does not own port 443", res.stderr)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
        self.assertEqual(self._state()["last_result"], "rolled_back")

    # ---- v1.3 A3h: pair check before install, TLS handshake after restart ----
    def _next_mismatch(self, crt_tag: str, key_tag: str) -> None:
        """The client hands over crt_tag's certificate with key_tag's key."""
        nd = os.path.join(self.log, "next")
        os.makedirs(nd, exist_ok=True)
        shutil.copy(os.path.join(self.pairs, crt_tag, "crt"), os.path.join(nd, "crt"))
        shutil.copy(os.path.join(self.pairs, key_tag, "key"), os.path.join(nd, "key"))

    def _tls_mode(self, mode: str, after_restart: bool = False) -> None:
        name = "tls-mode-after-restart" if after_restart else "tls-mode"
        with open(os.path.join(self.log, name), "w", encoding="utf-8") as fh:
            fh.write(mode)

    def test_issue_mismatched_pair_refused_nothing_changed(self) -> None:
        self._deploy_wstls()
        self._client()
        self._pair("a", 80)
        self._pair("b", 80)
        self._next_mismatch("a", "b")
        self._clear("systemctl")
        before = self._snapshot()
        res = self._acme("issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("does not match its private key; nothing installed, nothing changed", res.stderr)
        self._no_secret(res)
        self.assertEqual(self._snapshot(), before)
        self.assertFalse(self._exists(STATE_REL))
        self.assertNotIn("restart", self._log("systemctl"))

    def _enc_key(self, tag: str, form: str) -> str:
        """A passphrase-protected copy of pairs/<tag>/key (PKCS#8 or traditional)."""
        key = os.path.join(self.pairs, tag, "key")
        enc = key + "." + form
        args = ["openssl", "pkey", "-in", key, "-out", enc, "-aes256", "-passout", "pass:p1-test-only"]
        if form == "traditional":
            args.insert(2, "-traditional")
        subprocess.run(args, check=True, capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertIn("ENCRYPTED", open(enc, encoding="utf-8").read())
        return enc

    def _refused_no_prompt(self, *cmd: str) -> None:
        """Run with no TTY (stdin /dev/null, new session): refused at once,
        nothing changed, no restart, no handshake, no passphrase prompt."""
        self._clear("systemctl")
        self._clear("s_client")
        before = self._snapshot()
        t0 = time.monotonic()
        res = subprocess.run(["sh", ACME, *cmd], env=self._env(), capture_output=True, text=True, timeout=120,
                             stdin=subprocess.DEVNULL, start_new_session=True)
        self.assertLess(time.monotonic() - t0, 30, "refused at once, never waits for a passphrase")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("private key for %s is passphrase-protected; nothing installed, nothing changed" % WSTLS_HOST, res.stderr)
        self.assertNotIn("pass phrase", (res.stdout + res.stderr).lower())
        self._no_secret(res)
        self.assertEqual(self._snapshot(), before, "files or state changed")
        self.assertNotIn("restart", self._log("systemctl"))
        self.assertEqual(self._log("s_client"), "")

    def test_issue_encrypted_key_refused_without_prompt(self) -> None:
        """(v1.4 P1) issue: the client hands over a passphrase-protected key."""
        self._deploy_wstls()
        self._client()
        self._pair("a", 80)
        for form in ("pkcs8", "traditional"):
            with self.subTest(form=form):
                self._next("a")
                shutil.copy(self._enc_key("a", form), os.path.join(self.log, "next", "key"))
                self._refused_no_prompt("issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example")
                self.assertFalse(self._exists(STATE_REL))

    def test_renew_encrypted_key_refused_without_prompt(self) -> None:
        """(v1.4 P1) renew, from the client and from its fresher own copy."""
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._pair("b", 80)
        for via in ("client", "fresh_copy"):
            for form in ("pkcs8", "traditional"):
                with self.subTest(via=via, form=form):
                    self._next("b")
                    shutil.copy(self._enc_key("b", form), os.path.join(self.log, "next", "key"))
                    if via == "fresh_copy":
                        d = os.path.join(self.home, ".acme.sh", WSTLS_HOST + "_ecc")
                        shutil.copy(os.path.join(self.log, "next", "crt"), os.path.join(d, "fullchain.cer"))
                        shutil.copy(os.path.join(self.log, "next", "key"), os.path.join(d, WSTLS_HOST + ".key"))
                    self._refused_no_prompt("renew")

    def test_renew_mismatched_pair_refused_nothing_changed(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._pair("b", 80)
        self._pair("c", 80)
        for via in ("client", "fresh_copy"):
            with self.subTest(via=via):
                self._next_mismatch("b", "c")
                if via == "fresh_copy":
                    # the client's own fresher copy is installed without calling it
                    d = os.path.join(self.home, ".acme.sh", WSTLS_HOST + "_ecc")
                    shutil.copy(os.path.join(self.log, "next", "crt"), os.path.join(d, "fullchain.cer"))
                    shutil.copy(os.path.join(self.log, "next", "key"), os.path.join(d, WSTLS_HOST + ".key"))
                self._clear("systemctl")
                self._clear("s_client")
                before = self._snapshot()
                res = self._acme("renew")
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn("does not match its private key", res.stderr)
                self._no_secret(res)
                self.assertEqual(self._snapshot(), before, "files or state changed")
                self.assertNotIn("restart", self._log("systemctl"))
                self.assertEqual(self._log("s_client"), "")

    def test_issue_handshake_verified_happy_path(self) -> None:
        res = self._issue()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("s_client -connect 127.0.0.1:443 -servername %s" % WSTLS_HOST, self._log("s_client"))
        self.assertEqual(self._state()["last_result"], "issued")

    def test_handshake_failure_restores_previous_pair(self) -> None:
        """After the restart the unit keeps its port but the handshake fails,
        presents another certificate or hangs (timeout 5): the previous pair
        is restored byte for byte, restarted, re-verified, rc != 0."""
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._unit_serves_nothing()  # v2.3.2: otherwise renew would not restart (the check comes later)
        old = (self._read(CRT_REL), self._read(KEY_REL))
        tls = os.path.join(self.root, "etc/homenet-xray/tls")
        old_modes = tuple(stat.S_IMODE(os.stat(os.path.join(tls, WSTLS_HOST + e)).st_mode) for e in (".crt", ".key"))
        self._pair("other", 80)
        shutil.copy(os.path.join(self.pairs, "other", "crt"), os.path.join(self.log, "other.crt"))
        for n, mode in enumerate(("fail-once", "other-once", "hang-once")):
            with self.subTest(mode=mode):
                tag = "b%d" % n
                self._unit_serves_nothing()  # fresh for each mode
                self._pair(tag, 80)
                self._next(tag)
                self._tls_mode(mode, after_restart=True)  # v2.3.2: the fault hits the handshake after the restart
                self._clear("systemctl")
                self._clear("s_client")
                t0 = time.monotonic()
                res = self._acme("renew", "--force")
                self.assertLess(time.monotonic() - t0, 60, "the handshake is bounded")
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn("failed the TLS handshake check", res.stderr)
                self.assertIn("TLS handshake on 127.0.0.1:443 did not complete", res.stdout)
                self.assertIn("previous certificate restored, %s running" % WS_UNIT, res.stdout)
                self._no_secret(res)
                self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
                self.assertEqual(tuple(stat.S_IMODE(os.stat(os.path.join(tls, WSTLS_HOST + e)).st_mode)
                                       for e in (".crt", ".key")), old_modes)
                self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 2)
                # v2.3.2: 1 check of the served pair before the restart, 1 after it, 1 after the restore
                self.assertEqual(self._log("s_client").count("-connect 127.0.0.1:443"), 3, "re-verified after restore")
                self.assertEqual(self._state()["last_result"], "rolled_back")
                self.assertEqual(sorted(os.listdir(tls)), [WSTLS_HOST + ".crt", WSTLS_HOST + ".key"])

    def test_handshake_still_failing_after_restore_reported(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._unit_serves_nothing()  # v2.3.2: otherwise renew would not restart (the check comes later)
        old = (self._read(CRT_REL), self._read(KEY_REL))
        self._pair("b", 80)
        self._next("b")
        self._tls_mode("fail")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("still does not own port 443 or fails the TLS handshake check", res.stdout)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
        self.assertEqual(self._state()["last_result"], "rolled_back")

    def test_need_tools_requires_openssl_and_timeout(self) -> None:
        text = open(ACME, encoding="utf-8").read()
        self.assertIn("for t in openssl timeout cmp sed date systemctl ss awk grep sha256sum; do", text)
        self.assertIn("timeout 5 openssl s_client -connect \"127.0.0.1:$1\" -servername \"$2\" </dev/null", text)
        dep = open(FIXTURE_SCRIPT, encoding="utf-8").read()
        for fn in ("pair_ok() {", "tls_ok() {"):
            a = text[text.index(fn):text.index("\n}\n", text.index(fn))]
            b = dep[dep.index(fn):dep.index("\n}\n", dep.index(fn))]
            self.assertEqual(a, b, "%s differs between acme-renew.sh and deploy-node.sh" % fn)
        # v1.4 P1: enc_key (one line) and its comment block are duplicated
        # byte for byte too; pair_ok calls it first
        for doc in (text, dep):
            self.assertEqual(doc.count("\nenc_key() {"), 1)
        lo = "# enc_key KEY: "
        a = text[text.index(lo):text.index("\n", text.index("\nenc_key() {") + 1)]
        b = dep[dep.index(lo):dep.index("\n", dep.index("\nenc_key() {") + 1)]
        self.assertEqual(a, b, "enc_key differs between acme-renew.sh and deploy-node.sh")
        self.assertIn("enc_key() { grep -Eq '^-+BEGIN ENCRYPTED PRIVATE KEY|^Proc-Type: 4,ENCRYPTED' \"$1\" 2>/dev/null; }", a)
        for doc in (text, dep):
            fn = doc[doc.index("pair_ok() {"):doc.index("\n}\n", doc.index("pair_ok() {"))]
            self.assertTrue(fn.startswith("pair_ok() {\n\tenc_key \"$2\" && return 1\n"), fn)

    def test_client_failure_keeps_pair(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        old = self._read(CRT_REL)
        open(os.path.join(self.log, "acme-fail"), "w").close()
        self._clear("systemctl")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 1)
        self.assertEqual(self._read(CRT_REL), old)
        self.assertNotIn("restart", self._log("systemctl"))
        self.assertEqual(self._state()["last_result"], "client_failed")

    # ---- refusals ----
    def test_no_client_refused_unchanged(self) -> None:
        self._deploy_wstls()
        self._pair("a", 80)
        self._next("a")
        before = self._snapshot()
        self._clear("systemctl")
        res = self._acme("issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example")
        self.assertEqual(res.returncode, 1)
        self.assertIn("no ACME client found", res.stderr)
        self.assertIn("never downloads", res.stderr)
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(self._log("systemctl"), "")
        self.assertEqual(self._log("curl"), "", "nothing downloaded")

    def test_invalid_host_and_args_refused_unchanged(self) -> None:
        self._deploy_wstls()
        self._client()
        self._pair("a", 80)
        self._next("a")
        before = self._snapshot()
        bad = [["issue", "--host", h, "--dns-provider", "dns_example"]
               for h in ("", "single", "Edge.example.net", "192.0.2.1", "a..example.net", "-a.example.net",
                         "acme.example.net", "a b.example.net", "a;b.example.net", "x" * 64 + ".example.net")]
        bad += [["issue", "--host", WSTLS_HOST], ["issue", "--host", WSTLS_HOST, "--dns-provider", "Dns-CF"],
                ["issue", "--host", WSTLS_HOST, "--method", "tls"],
                ["issue", "--host", WSTLS_HOST, "--method", "http", "--dns-provider", "dns_example"],
                ["issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example", "--days", "0"],
                ["issue", "--host", WSTLS_HOST, "--host", WSTLS_HOST, "--dns-provider", "dns_example"],
                ["issue"], ["renew"], ["install-timer"], ["bogus"], [], ["status", "--host", WSTLS_HOST]]
        for args in bad:
            with self.subTest(args=args):
                res = self._acme(*args)
                self.assertEqual(res.returncode, 1, res.stdout)
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(self._log("acme"), "", "the client is never called")

    def test_renew_respects_cleanup_lock(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        lock = os.path.join(self.root, "var/lib/homenet-deploy/cleanup.lock")
        os.makedirs(lock)
        with open(os.path.join(lock, "pid"), "w", encoding="utf-8") as fh:
            fh.write("%d\n" % os.getpid())  # a live cleanup
        self._clear("acme")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 1)
        self.assertIn("already running", res.stderr)
        self.assertEqual(self._log("acme"), "")

    def test_stale_lock_after_kill_is_recovered(self) -> None:
        """Review P2-1: a renewal killed by systemd (TimeoutStartSec, SIGKILL)
        leaves cleanup.lock with a dead pid; the next run steals it."""
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self.assertIn("TimeoutStartSec=30min", self._read(SVC_REL).decode())
        dead = subprocess.Popen(["sh", "-c", "exit 0"])
        dead.wait()
        lock = os.path.join(self.root, "var/lib/homenet-deploy/cleanup.lock")
        os.makedirs(lock)
        with open(os.path.join(lock, "pid"), "w", encoding="utf-8") as fh:
            fh.write("%d\n" % dead.pid)
        self._pair("b", 80)
        self._next("b")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self._state()["last_result"], "renewed")
        self.assertFalse(os.path.exists(lock))
        self.assertEqual([f for f in os.listdir(os.path.dirname(lock)) if "lock" in f], [])

    def test_sigterm_releases_lock(self) -> None:
        """Review P2-1: SIGTERM (systemd stop / timeout) exits through the
        EXIT trap, so the lock does not outlive the run."""
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._exe(os.path.join(self.home, ".acme.sh", "acme.sh"), "#!/bin/sh\necho \"$*\" >> \"$FAKE_LOG/acme\"\nexec sleep 30\n")
        self._clear("acme")
        proc = subprocess.Popen(["sh", ACME, "renew"], env=self._env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        lock = os.path.join(self.root, "var/lib/homenet-deploy/cleanup.lock")
        for _ in range(100):
            if self._log("acme"):
                break
            subprocess.run(["sleep", "0.1"])
        self.assertTrue(os.path.exists(lock))
        os.killpg(proc.pid, signal.SIGTERM)  # systemd KillMode=control-group
        self.assertEqual(proc.wait(timeout=60), 143)
        self.assertFalse(os.path.exists(lock))

    def test_issue_from_stdin_refused_unchanged(self) -> None:
        """Review P2-5: run from a pipe / stdin, $0 is not this file: refuse
        before anything changes (the timer needs a copy of the script)."""
        self._deploy_wstls()
        self._client()
        self._pair("a", 80)
        self._next("a")
        before = self._snapshot()
        self._clear("systemctl")
        with open(ACME, "rb") as fh:
            res = subprocess.run(["sh", "-s", "issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example"], stdin=fh,
                                 env=self._env(), capture_output=True, timeout=120)
        self.assertEqual(res.returncode, 1)
        self.assertIn(b"run this script from a file path", res.stderr)
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(self._log("acme"), "")
        self.assertEqual(self._log("systemctl"), "")

    # ---- timer ----
    def test_install_timer_idempotent(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        before = self._snapshot()
        self._clear("systemctl")
        res = self._acme("install-timer")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("renewal timer unchanged", res.stdout)
        self.assertEqual(self._snapshot(), before)
        self.assertNotIn("daemon-reload", self._log("systemctl"))
        os.remove(os.path.join(self.root, TMR_REL))
        res = self._acme("install-timer")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("renewal timer installed", res.stdout)
        self.assertTrue(self._exists(TMR_REL))

    # ---- deploy-node.sh cleanup hooks ----
    def _assert_acme_gone(self) -> None:
        for rel in (SVC_REL, TMR_REL, STATE_REL, "var/lib/homenet-deploy/acme-renew.sh"):
            self.assertFalse(self._exists(rel), rel)
        sc = self._log("systemctl")
        self.assertIn("stop homenet-acme-renew.timer", sc)
        self.assertIn("disable homenet-acme-renew.timer", sc)
        self.assertIn("stop homenet-acme-renew.service", sc)
        self.assertEqual(self._log("fw"), "", "the firewall is never touched")

    def test_remove_wstls_with_a_pending_check_drops_it(self) -> None:
        """v2.3.2: removing the node while the one-shot check is armed removes it and the kept previous pair"""
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._sticky()
        self._pair("b", 80)
        self._next("b")
        self.assertEqual(self._acme("renew").returncode, 0)
        self.assertTrue(self._exists("etc/systemd/system/homenet-acme-verify.timer"))
        res = self._cleanup("--remove", "vless-ws-tls")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self._exists("etc/systemd/system/homenet-acme-verify.timer"))
        self.assertFalse(self._exists("etc/systemd/system/homenet-acme-verify.service"))
        self.assertFalse(self._exists("etc/homenet-xray/tls/." + WSTLS_HOST + ".crt.prev"))
        self.assertTrue(self._exists(CRT_REL), "issued pair kept")
    def test_remove_wstls_drops_timer_and_state_keeps_cert(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        crt, key = self._read(CRT_REL), self._read(KEY_REL)
        self._clear("systemctl")
        res = self._cleanup("--remove", "vless-ws-tls")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("certificate renewal timer removed", res.stdout)
        self._assert_acme_gone()
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), (crt, key), "issued pair kept")
        before = self._snapshot()
        again = self._cleanup("--remove", "vless-ws-tls")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(self._snapshot(), before)

    def test_uninstall_drops_timer_and_state_keeps_cert(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        crt = self._read(CRT_REL)
        self._clear("systemctl")
        res = self._cleanup("--uninstall")
        self.assertEqual(res.returncode, 0, res.stderr)
        self._assert_acme_gone()
        self.assertEqual(self._read(CRT_REL), crt)
        self.assertFalse(self._exists("var/lib/homenet-deploy"))

    def test_purge_tls_removes_cert(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        res = self._cleanup("--remove", "vless-ws-tls", "--purge-tls")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("purged", res.stdout)
        self._assert_acme_gone()
        self.assertFalse(self._exists(CRT_REL))
        self.assertFalse(self._exists(KEY_REL))
        self.assertFalse(self._exists("etc/homenet-xray/tls"))

    def test_uninstall_purge_tls_removes_everything(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        res = self._cleanup("--uninstall", "--purge-tls")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self._exists("etc/homenet-xray"))

    def test_purge_tls_option_validation(self) -> None:
        self.assertEqual(self._issue().returncode, 0)
        before = self._snapshot()
        for args in (["--remove", "hysteria2", "--purge-tls"], ["--remove", "vless-ws-tls", "--purge-tls", "--purge-tls"],
                     ["--purge-tls"], ["--protocol", "vless-ws-tls", "--purge-tls"]):
            with self.subTest(args=args):
                res = self._cleanup(*args)
                self.assertEqual(res.returncode, 1, res.stdout)
        self.assertEqual(self._snapshot(), before)


if __name__ == "__main__":
    unittest.main()
