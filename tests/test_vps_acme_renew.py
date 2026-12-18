#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""v1.3 B3c: vps/acme-renew.sh (own-domain certificate issue / renewal for
the vless-ws-tls node) and the deploy-node.sh cleanup hooks, in a temporary
root with a fake ACME client (an acme.sh stub that copies a locally made
pair), a fake systemctl and a fake ss. No ACME directory, DNS provider or
network is ever contacted; the pairs are throwaway self-made certificates.
"""

from __future__ import annotations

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
from pathlib import Path

from helpers.acme_fixture import FAKES, WSTLS_HOST, install_fake_openssl

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACME = os.path.join(REPO_ROOT, "vps", "acme-renew.sh")
STATE_REL = "etc/homenet-xray/acme-state.json"
CRT_REL = "etc/homenet-xray/tls/%s.crt" % WSTLS_HOST
KEY_REL = "etc/homenet-xray/tls/%s.key" % WSTLS_HOST
SVC_REL = "etc/systemd/system/homenet-acme-renew.service"
TMR_REL = "etc/systemd/system/homenet-acme-renew.timer"
WS_UNIT = "homenet-node-jp3.service"

# systemctl: the B2 per-unit MainPID model, plus per-unit enable state, a
# one-shot restart failure (fail-restart-once) and the cleanup verbs.
SYSTEMCTL = """#!/bin/sh
echo "$*" >> "$FAKE_LOG/systemctl"
last=""
for a in "$@"; do case "$a" in --*) ;; *) last=$a ;; esac; done
case "$1" in
  is-active) [ -f "$FAKE_LOG/active" ] || exit 3 ;;
  is-enabled) [ -f "$FAKE_LOG/enabled/$last" ] ;;
  enable) mkdir -p "$FAKE_LOG/enabled"; touch "$FAKE_LOG/enabled/$last" ;;
  restart|start)
    case "$2" in *.timer) exit 0 ;; esac
    touch "$FAKE_LOG/active"
    if [ -f "$FAKE_LOG/fail-restart-once" ]; then rm -f "$FAKE_LOG/fail-restart-once"; exit 1; fi
    # v2.3.2: a (re)started unit loads the pair on disk (FAKE_LOG/served, used with FAKE_LOG/sticky)
    [ -f "$FAKE_LOG/tls-mode-after-restart" ] && mv -f "$FAKE_LOG/tls-mode-after-restart" "$FAKE_LOG/tls-mode"
    case "$2" in homenet-node-*) mkdir -p "$FAKE_LOG/served"; cp "$HOMENET_DEPLOY_ROOT"/etc/homenet-xray/tls/*.crt "$HOMENET_DEPLOY_ROOT"/etc/homenet-xray/tls/*.key "$FAKE_LOG/served/" 2>/dev/null || true ;; esac
    grep -qx "$2" "$FAKE_LOG/started" 2>/dev/null || printf '%s\\n' "$2" >> "$FAKE_LOG/started" ;;
  show) if [ "$3" = ActiveState ]; then
      if [ -f "$FAKE_LOG/stopped-during-verification" ]; then echo inactive; else echo active; fi
      exit 0
    fi
    [ "$2 $3" = "-p MainPID" ] && printf 'MainPID=%s\\n' "$(printf '%s' "$4" | cksum | awk '{print $1}')" ;;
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

    def _log(self, name: str) -> str:
        p = os.path.join(self.log, name)
        return Path(p).read_text(encoding="utf-8") if os.path.exists(p) else ""

    def _clear(self, name: str) -> None:
        p = os.path.join(self.log, name)
        if os.path.exists(p):
            os.truncate(p, 0)

    def _read(self, rel: str) -> bytes:
        return Path(self.root, rel).read_bytes()

    def _exists(self, rel: str) -> bool:
        return os.path.exists(os.path.join(self.root, rel))

    def _snapshot(self) -> dict:
        out = {}
        for d, _, files in os.walk(self.root):
            for f in files:
                p = os.path.join(d, f)
                st = os.stat(p)
                out[os.path.relpath(p, self.root)] = (Path(p).read_bytes(), st.st_mtime_ns, stat.S_IMODE(st.st_mode))
        return out

    def _pair(self, tag: str, days: int) -> tuple:
        """A throwaway self-made pair for WSTLS_HOST valid for `days` days."""
        d = os.path.join(self.pairs, tag)
        os.makedirs(d, exist_ok=True)
        crt, key = os.path.join(d, "crt"), os.path.join(d, "key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", str(days), "-subj", "/CN=" + WSTLS_HOST, "-keyout", key, "-out", crt],
                       check=True, capture_output=True, timeout=60)
        return Path(crt).read_bytes(), Path(key).read_bytes()

    def _next(self, tag: str) -> None:
        nd = os.path.join(self.log, "next")
        os.makedirs(nd, exist_ok=True)
        for f in ("crt", "key"):
            shutil.copy(os.path.join(self.pairs, tag, f), os.path.join(nd, f))

    def _client(self) -> None:
        self._exe(os.path.join(self.home, ".acme.sh", "acme.sh"), FAKE_CLIENT)

    def _deploy_wstls(self) -> None:
        """A deployed vless-ws-tls node on 443 with the operator's pair."""
        unit_dir = os.path.join(self.root, "etc/systemd/system")
        state_dir = os.path.join(self.root, "etc/homenet-nodes")
        os.makedirs(unit_dir, exist_ok=True)
        os.makedirs(state_dir, exist_ok=True)
        locks = os.path.join(self.root, "var/lib/homenet-deploy")
        os.makedirs(locks, exist_ok=True)
        open(os.path.join(locks, "nodes.lock"), "a").close()
        with open(os.path.join(unit_dir, WS_UNIT), "w") as unit:
            unit.write("ExecStart=/usr/local/lib/homenet-nodes/xray-1/xray run -c /etc/homenet-nodes/jp3/config.json\n")
        with open(os.path.join(state_dir, "nodes.json"), "w") as state:
            json.dump({"nodes":[{"name":"jp3","port":443,"runtime":"host","proto":"vless-ws-tls","cert":"own","cert_host":WSTLS_HOST}]}, state)
        self._exe(os.path.join(self.log, "active"), "")
        self._exe(os.path.join(self.log, "started"), WS_UNIT + "\n")
        crt, key = self._pair("op", 60)
        tls = os.path.join(self.root, "etc/homenet-xray/tls")
        os.makedirs(tls, exist_ok=True)
        Path(tls, WSTLS_HOST + ".crt").write_bytes(crt)
        Path(tls, WSTLS_HOST + ".key").write_bytes(key)

    def _issue(self, tag="a", days=80) -> subprocess.CompletedProcess:
        self._deploy_wstls()
        self._client()
        self._pair(tag, days)
        self._next(tag)
        self._clear("systemctl")
        issued = self._acme("issue", "--host", WSTLS_HOST, "--dns-provider", "dns_example")
        if issued.returncode == 0:
            verified = self._acme("verify")
            self.assertEqual(verified.returncode, 0, verified.stderr)
        return issued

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
    def test_issue_installs_checks_and_writes_state(self) -> None:
        res = self._issue()
        self.assertEqual(res.returncode, 0, res.stderr)
        self._no_secret(res)
        self.assertIn("--issue -d %s --dns dns_example" % WSTLS_HOST, self._log("acme"))
        new_crt = Path(self.pairs, "a", "crt").read_bytes()
        self.assertEqual(self._read(CRT_REL), new_crt)
        self.assertEqual(self._read(KEY_REL), Path(self.pairs, "a", "key").read_bytes())
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, KEY_REL)).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, STATE_REL)).st_mode), 0o600)
        self.assertNotIn("restart " + WS_UNIT, self._log("systemctl"))
        self.assertIn("show -p MainPID " + WS_UNIT, self._log("systemctl"))
        self.assertIn("TLS verification scheduled", res.stdout)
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
        self.assertIn("ExecStart=/bin/sh /var/lib/homenet-deploy/acme-renew-v4.sh renew", self._read(SVC_REL).decode())
        self.assertEqual(self._read("var/lib/homenet-deploy/acme-renew-v4.sh"), Path(ACME).read_bytes())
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
        self._reread()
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
        self.assertEqual(self._read(CRT_REL), Path(self.pairs, "b", "crt").read_bytes())
        sc = self._log("systemctl")
        self.assertNotIn("restart " + WS_UNIT, sc)
        self.assertIn("restart homenet-acme-verify.timer", sc)
        self.assertIn("not restarted", res.stdout)
        self.assertIn("OnActiveSec=70min", self._read("etc/systemd/system/homenet-acme-verify.timer").decode())
        self.assertIn("acme-renew-v4.sh verify", self._read("etc/systemd/system/homenet-acme-verify.service").decode())
        self.assertTrue(self._exists("etc/homenet-xray/tls/." + WSTLS_HOST + ".crt.prev"))
        self.assertEqual(self._state()["last_result"], "renewed")
        self.assertIn("renew_result: renewed", res.stdout)

    def test_timer_failure_preserves_installed_pair(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        old = self._read(CRT_REL), self._read(KEY_REL)
        self._pair("b", 80)
        self._next("b")
        open(os.path.join(self.log, "fail-daemon-reload"), "w").close()
        res = self._acme("renew")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)

    def _pending(self) -> Path:
        return Path(self.root, "var/lib/homenet-deploy", "verify-" + WSTLS_HOST)

    def _clock(self, seconds: int) -> None:
        self._exe(os.path.join(self.bin, "date"),
                  '#!/bin/sh\nif [ "$1" = +%%s ]; then echo %d; else exec /bin/date "$@"; fi\n' % seconds)

    def test_missed_check_resumes_without_issuing_or_resetting_the_deadline(self):
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._sticky()
        self._pair("b", 80)
        self._next("b")
        self._clock(2000000000)
        self.assertEqual(self._acme("renew").returncode, 0)
        pending = self._pending().read_bytes()
        self.assertEqual(self._pending().stat().st_mode & 0o777, 0o600)
        self.assertIn("verification: pending", self._acme("status").stdout)
        self._clear("systemctl")
        self._clear("acme")
        self._clock(2000003600)
        timer = Path(self.root, "etc/systemd/system/homenet-acme-verify.timer")
        timer.unlink()
        self.assertEqual(self._acme("renew", "--force").returncode, 0)
        self.assertIn("OnActiveSec=600s", timer.read_text())
        self.assertEqual(self._pending().read_bytes(), pending)
        self.assertNotIn("restart " + WS_UNIT, self._log("systemctl"))
        self._clock(2000004201)
        self._exe(os.path.join(self.bin, "flock"), "#!/bin/sh\nexit 1\n")
        res = self._acme("verify")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("busy", res.stderr)
        self.assertEqual(self._pending().read_bytes(), pending)
        os.unlink(os.path.join(self.bin, "flock"))
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("verification: pending", self._acme("status").stdout)
        self.assertFalse(self._pending().exists())
        self.assertEqual(self._acme("renew").returncode, 0)
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 1)
        self.assertEqual(self._log("acme"), "")
        self._no_secret(res)

    def test_killed_after_pair_change_resumes_when_stopped(self):
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._pair("b", 80)
        self._next("b")
        self._clock(2000000000)
        fixture = Path(self.root, "interrupted.sh")
        hook = '\tmv -f "$NEW_CRT" "$DST_CRT"'
        text = Path(ACME).read_text()
        self.assertEqual(text.count(hook + "\n"), 1)
        fixture.write_text(text.replace(hook + "\n", hook + "\n\tkill -9 $$\n"))
        p = subprocess.run(["sh", fixture, "renew"], env=self._env(), capture_output=True, timeout=20)
        self.assertEqual(p.returncode, -9)
        self.assertTrue(self._pending().exists())
        self.assertEqual(self._state()["last_result"], "issued")
        self._clear("systemctl")
        self._clear("acme")
        os.remove(os.path.join(self.log, "active"))
        self._clock(2000004201)
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self._state()["last_result"], "renewed")
        self.assertNotIn("restart " + WS_UNIT, self._log("systemctl"))
        self.assertFalse(self._pending().exists())
        self.assertEqual(self._log("acme"), "")

    def test_real_loopback_handshake_after_renewal(self) -> None:
        self._loopback_renewal(stale=False)

    def test_real_loopback_stale_leaf_requires_one_restart(self) -> None:
        self._loopback_renewal(stale=True)

    def _loopback_renewal(self, *, stale: bool) -> None:
        import socket
        import ssl
        from concurrent.futures import ThreadPoolExecutor

        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._pair("b", 80)
        self._next("b")
        self._clock(2000000000)
        self.assertEqual(self._acme("renew").returncode, 0)
        self._clock(2000004201)
        self._clear("acme")
        # Leave the ACME client and service manager simulated. Use the actual
        # openssl client and both old and new leaves on a loopback listener.
        os.unlink(os.path.join(self.bin, "openssl"))
        self._clear("systemctl")
        seen = []
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        installed = (os.path.join(self.root, CRT_REL), os.path.join(self.root, KEY_REL))
        if stale:
            server.load_cert_chain(Path(self.pairs, "a", "crt"), Path(self.pairs, "a", "key"))
        else:
            server.load_cert_chain(*installed)
        server.set_servername_callback(lambda _sock, name, _ctx: seen.append(name))
        with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(8)
            port = listener.getsockname()[1]
            path = os.path.join(self.root, "etc/homenet-nodes/nodes.json")
            with open(path) as f:
                state = json.load(f)
            state["nodes"][0]["port"] = port
            with open(path, "w") as f:
                json.dump(state, f)

            def handshake():
                with listener.accept()[0] as conn:
                    conn.settimeout(5)
                    if stale and "restart " + WS_UNIT in self._log("systemctl"):
                        server.load_cert_chain(*installed)
                    with server.wrap_socket(conn, server_side=True) as secured:
                        secured.recv(1)
                        # Return close_notify even for clients closing on stdin EOF.
                        try:
                            secured.unwrap().close()
                        except (ssl.SSLError, OSError):
                            pass

            def serve():
                handshake()
                if stale:
                    # Only the simulated unit restart makes the next connection
                    # see the new leaf. The fingerprint comparison is real.
                    handshake()

            done = pool.submit(serve)
            env = dict(self._env(), FAKE_PORT=str(port))
            res = subprocess.run(["sh", ACME, "renew"], env=env, capture_output=True, text=True, timeout=20)
            done.result()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(seen, [WSTLS_HOST] * (2 if stale else 1))
        self.assertFalse(self._pending().exists())
        self.assertEqual(self._log("acme"), "")
        self.assertIn("new certificate served" if stale else "no restart was needed", res.stdout)
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), int(stale))
        self.assertEqual(self._read(CRT_REL), Path(self.pairs, "b", "crt").read_bytes())
        self._no_secret(res)

    def test_verify_rechecks_disk_pair_even_if_running_service_loaded_new_leaf(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        old = (self._read(CRT_REL), self._read(KEY_REL))
        self._sticky()
        self._pair("b", 80)
        self._next("b")
        self.assertEqual(self._acme("renew").returncode, 0)
        self._reread()
        self._clear("systemctl")
        with open(os.path.join(self.root, KEY_REL), "wb") as f:
            f.write(old[1])
        res = self._acme("verify")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
        self.assertEqual(self._state()["last_result"], "rolled_back")
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 1)
        self.assertIn("previous pair restored", res.stderr)
        self._no_secret(res)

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
        self.assertFalse(self._exists("var/lib/homenet-deploy/wstls.tls"))

    def test_verify_restarts_when_the_old_pair_is_still_served(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._sticky()
        self._pair("b", 80)
        self._next("b")
        self.assertEqual(self._acme("renew").returncode, 0)
        self._clear("systemctl")             # no re-read happened
        res = self._acme("verify")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("did not pass the TLS check; restarting it", res.stdout)
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 1)
        self.assertIn("new certificate served", res.stdout)
        self.assertFalse(self._exists("etc/homenet-xray/tls/." + WSTLS_HOST + ".crt.prev"))
        self.assertEqual(self._read(CRT_REL), Path(self.pairs, "b", "crt").read_bytes())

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
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 1)
        self.assertEqual(self._state()["last_result"], "rolled_back")
        self.assertEqual(sorted(os.listdir(os.path.join(self.root, "etc/homenet-xray/tls"))),
                         [WSTLS_HOST + ".crt", WSTLS_HOST + ".key"])

    def test_interrupted_rollback_retries_without_issuing(self):
        self.assertEqual(self._issue("a", 10).returncode, 0)
        old = self._read(CRT_REL), self._read(KEY_REL)
        self._sticky()
        self._pair("b", 80)
        self._next("b")
        self.assertEqual(self._acme("renew").returncode, 0)
        Path(self.log, "fail-restart-once").touch()
        self._clear("acme")
        fixture = Path(self.root, "rollback.sh")
        hook = 'mv -f "$NEW_KEY" "$DST_KEY" || die "cannot restore private key"'
        text = Path(ACME).read_text()
        self.assertIn(hook, text)
        fixture.write_text(text.replace(hook + "\n", hook + "\n\tkill -9 $$\n"))
        p = subprocess.run(["sh", fixture, "verify"], env=self._env(), capture_output=True, timeout=20)
        self.assertEqual(p.returncode, -9)
        self.assertTrue(self._pending().exists())
        self._clear("systemctl")
        os.remove(os.path.join(self.log, "active"))
        # Interrupt recovery a second time, immediately after the other rename.
        hook = 'mv -f "$NEW_CRT" "$DST_CRT" || die "cannot restore certificate"'
        self.assertIn(hook, text)
        fixture.write_text(text.replace(hook + "\n", hook + "\n\tkill -9 $$\n"))
        p = subprocess.run(["sh", fixture, "renew"], env=self._env(), capture_output=True, timeout=20)
        self.assertEqual(p.returncode, -9)
        self.assertTrue(self._pending().exists())
        final = self._acme("renew")
        self.assertEqual(final.returncode, 0)
        self.assertIn("verification=rolled_back", final.stdout)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
        self.assertEqual(self._state()["last_result"], "rolled_back")
        self.assertNotIn("restart " + WS_UNIT, self._log("systemctl"))
        self.assertFalse(self._pending().exists())
        self.assertEqual(self._log("acme"), "")

    def test_renew_leaves_stopped_service_stopped(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._pair("b", 80)
        self._next("b")
        os.remove(os.path.join(self.log, "active"))
        self._clear("systemctl")
        self.assertEqual(self._acme("renew").returncode, 0)
        self.assertEqual(self._acme("verify").returncode, 0)
        self.assertNotIn("restart " + WS_UNIT, self._log("systemctl"))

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
        self.assertEqual(self._read(CRT_REL), Path(self.pairs, "b", "crt").read_bytes())
        self.assertNotIn("restart " + WS_UNIT, self._log("systemctl"))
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
        self.assertEqual(self._acme("verify").returncode, 0)
        self.assertEqual(self._read(CRT_REL), Path(self.pairs, "a", "crt").read_bytes())
        self._pair("b", 80)
        self._next("b")
        self._clear("lego")
        res = self._acme("renew")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self._log("lego"), "--path %s --accept-tos --domains %s --dns cloudflare renew --days 30\n" % (lego_dir, WSTLS_HOST))
        self.assertEqual(self._read(CRT_REL), Path(self.pairs, "b", "crt").read_bytes())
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
        self.assertEqual(self._acme("renew").returncode, 0)
        res = self._acme("verify")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("previous pair restored", res.stderr)
        self.assertIn("previous certificate restored, %s running" % WS_UNIT, res.stdout)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 2)
        self.assertEqual(self._state()["last_result"], "rolled_back")
        self.assertEqual(sorted(os.listdir(os.path.join(self.root, "etc/homenet-xray/tls"))),
                         [WSTLS_HOST + ".crt", WSTLS_HOST + ".key"])

    def test_stopped_service_is_not_revived_during_rollback(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._unit_serves_nothing()
        old = self._read(CRT_REL), self._read(KEY_REL)
        self._pair("b", 80)
        self._next("b")
        self.assertEqual(self._acme("renew").returncode, 0)
        for marker in ("fail-restart-once", "stopped-during-verification"):
            open(os.path.join(self.log, marker), "w").close()
        self._clear("systemctl")
        res = self._acme("verify")
        self.assertEqual(res.returncode, 1)
        self.assertIn("inactive, left untouched", res.stdout)
        self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 1)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)

    def test_ownership_check_failure_restores_previous_pair(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._unit_serves_nothing()  # v2.3.2: otherwise renew would not restart (the check comes later)
        old = (self._read(CRT_REL), self._read(KEY_REL))
        self._pair("b", 80)
        self._next("b")
        with open(os.path.join(self.log, "holder"), "w", encoding="utf-8") as fh:
            fh.write("4242\n")  # another process holds the port
        self.assertEqual(self._acme("renew").returncode, 0)
        res = self._acme("verify")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("does not own port 443", res.stdout)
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
        self.assertIn("ENCRYPTED", Path(enc).read_text(encoding="utf-8"))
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
                self.assertEqual(self._acme("renew", "--force").returncode, 0)
                res = self._acme("verify")
                self.assertLess(time.monotonic() - t0, 60, "the handshake is bounded")
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn("TLS check", res.stderr)
                self.assertIn("TLS handshake on 127.0.0.1:443 did not complete", res.stdout)
                self.assertIn("previous certificate restored, %s running" % WS_UNIT, res.stdout)
                self._no_secret(res)
                self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
                self.assertEqual(tuple(stat.S_IMODE(os.stat(os.path.join(tls, WSTLS_HOST + e)).st_mode)
                                       for e in (".crt", ".key")), old_modes)
                self.assertEqual(self._log("systemctl").count("restart " + WS_UNIT), 2)
                # v2.3.2: 1 check of the served pair before the restart, 1 after it, 1 after the restore
                self.assertEqual(self._log("s_client").count("-connect 127.0.0.1:443"), 4, "checked before and after rollback restart")
                self.assertEqual(self._state()["last_result"], "rolled_back")
                self.assertEqual(sorted(os.listdir(tls)), [WSTLS_HOST + ".crt", WSTLS_HOST + ".key"])

    def test_handshake_still_failing_after_restore_reported(self) -> None:
        self.assertEqual(self._issue("a", 10).returncode, 0)
        self._unit_serves_nothing()  # v2.3.2: otherwise renew would not restart (the check comes later)
        old = (self._read(CRT_REL), self._read(KEY_REL))
        self._pair("b", 80)
        self._next("b")
        self._tls_mode("fail")
        self.assertEqual(self._acme("renew").returncode, 0)
        res = self._acme("verify")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("still does not own port 443 or fails the TLS handshake check", res.stdout)
        self.assertEqual((self._read(CRT_REL), self._read(KEY_REL)), old)
        self.assertEqual(self._state()["last_result"], "rolled_back")

    def test_need_tools_requires_openssl_and_timeout(self) -> None:
        text = Path(ACME).read_text(encoding="utf-8")
        self.assertIn("for t in openssl timeout cmp sed date systemctl ss awk grep sha256sum; do", text)
        self.assertIn("timeout 5 openssl s_client -connect \"127.0.0.1:$1\" -servername \"$2\" </dev/null", text)
        self.assertIn('pair_ok() {\n\tenc_key "$2" && return 1', text)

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
        self.assertEqual([f for f in os.listdir(os.path.dirname(lock)) if "lock" in f], ["nodes.lock"])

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


if __name__ == "__main__":
    unittest.main()
