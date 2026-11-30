#!/usr/bin/env python3
"""PR-V2-5 (ruling R6): vps/deploy-vless-reality.sh runs twice in a temporary
root with a fake systemctl, a fake Xray binary and fake ss/ip/curl/unzip on
PATH. The second run must change nothing, a changed config must keep a .bak,
the export must validate (nodes_sha256 over the canonical nodes, export path
== the Go constant), no output may carry the private key, and a download
whose sha256 does not match the pinned .dgst value must fail closed.
Real-VPS deployment stays NOT_TESTED (no device in CI).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO_ROOT, "vps", "deploy-vless-reality.sh")
DEPLOY_GO = os.path.join(REPO_ROOT, "internal", "nezha", "deploy.go")
EXPORT_GO = os.path.join(REPO_ROOT, "internal", "nezha", "export.go")

PRIV = "P" * 42 + "q"
PUB = "Q" * 42 + "r"
UUID = "-".join(("1" * 8, "2" * 4, "4" + "3" * 3, "8" + "4" * 3, "5" * 12))

FAKES = {
    "systemctl": """#!/bin/sh
echo "$*" >> "$FAKE_LOG/systemctl"
case "$1" in
  is-active) [ -f "$FAKE_LOG/active" ] ;;
  restart|start) touch "$FAKE_LOG/active" ;;
  *) exit 0 ;;
esac
""",
    "ss": """#!/bin/sh
[ -f "$FAKE_LOG/active" ] && echo "LISTEN 0 4096 0.0.0.0:$FAKE_PORT 0.0.0.0:*"
exit 0
""",
    "ip": """#!/bin/sh
echo "192.0.2.1 via 198.51.100.1 dev eth0 src 198.51.100.20 uid 0"
""",
    "uname": """#!/bin/sh
echo x86_64
""",
    "curl": """#!/bin/sh
echo "curl $*" >> "$FAKE_LOG/curl"
while [ $# -gt 0 ]; do [ "$1" = -o ] && { printf 'not the real release' > "$2"; }; shift; done
exit 0
""",
    "unzip": """#!/bin/sh
echo unzip >> "$FAKE_LOG/unzip"
exit 1
""",
}

FAKE_XRAY = """#!/bin/sh
case "$1" in
  x25519)
    if [ "$2" = -i ]; then [ "$3" = "%(priv)s" ] || exit 1; echo "PrivateKey: $3"; echo "Password: %(pub)s"; echo "Hash32: x"
    else echo "PrivateKey: %(priv)s"; echo "Password: %(pub)s"; fi ;;
  uuid) echo "%(uuid)s" ;;
  *) exit 2 ;;
esac
""" % {"priv": PRIV, "pub": PUB, "uuid": UUID}

ARGS = ["--port", "443", "--sni", "www.example.com", "--dest", "www.example.com:443",
        "--node-name", "jp1", "--region", "JP", "--vps-id", "7"]


@unittest.skipUnless(sys.platform.startswith("linux"), "POSIX sh sandbox runs on the Linux CI runner")
class TestDeployScriptIdempotent(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = self.tmp.name
        self.root = os.path.join(base, "root")
        self.bin = os.path.join(base, "bin")
        self.log = os.path.join(base, "log")
        for d in (self.root, self.bin, self.log):
            os.makedirs(d)
        for name, body in FAKES.items():
            self._exe(os.path.join(self.bin, name), body)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _exe(self, path: str, body: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)
        os.chmod(path, 0o755)

    def _preinstall_xray(self) -> None:
        text = open(SCRIPT, encoding="utf-8").read()
        ver = re.search(r'^XRAY_VERSION="([^"]+)"', text, re.M).group(1)
        sha = re.search(r'^XRAY_SHA256_64="([0-9a-f]{64})"', text, re.M).group(1)
        self._exe(os.path.join(self.root, "usr/local/lib/homenet-xray/xray"), FAKE_XRAY)
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        os.makedirs(state, exist_ok=True)
        with open(os.path.join(state, "xray.installed"), "w", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (ver, sha))

    def _run(self, args=ARGS, port="443") -> subprocess.CompletedProcess:
        env = {"PATH": self.bin + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOMENET_DEPLOY_ROOT": self.root,
               "FAKE_LOG": self.log, "FAKE_PORT": port, "LC_ALL": "C"}
        return subprocess.run(["sh", SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)

    def _snapshot(self) -> dict:
        out = {}
        for d, _, files in os.walk(self.root):
            for f in files:
                p = os.path.join(d, f)
                st = os.stat(p)
                out[os.path.relpath(p, self.root)] = (open(p, "rb").read(), st.st_mtime_ns, stat.S_IMODE(st.st_mode))
        return out

    def _log(self, name: str) -> str:
        p = os.path.join(self.log, name)
        return open(p, encoding="utf-8").read() if os.path.exists(p) else ""

    def test_two_runs_idempotent_and_export_valid(self) -> None:
        self._preinstall_xray()
        first = self._run()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue(first.stdout.rstrip().endswith("homenet-deploy: done"))
        self.assertIn("restart homenet-xray-reality.service", self._log("systemctl"))
        snap = self._snapshot()
        os.truncate(os.path.join(self.log, "systemctl"), 0)

        second = self._run()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("service unchanged", second.stdout)
        self.assertIn("export unchanged", second.stdout)
        self.assertEqual(self._snapshot(), snap, "second run changed files")
        sc = self._log("systemctl")
        self.assertNotIn("restart", sc)
        self.assertNotIn("daemon-reload", sc)
        self.assertFalse([k for k in snap if k.endswith(".bak")], "no .bak when nothing was replaced")
        self.assertEqual(self._log("curl"), "", "pinned Xray already installed: no download")

        for out in (first.stdout + first.stderr, second.stdout + second.stderr):
            self.assertNotIn(PRIV, out)
            self.assertNotIn(UUID, out)

        export_rel = re.search(r'ExportPath = "([^"]+)"', open(EXPORT_GO, encoding="utf-8").read()).group(1).lstrip("/")
        remote_rel = re.search(r'RemoteScript = "([^"]+)"', open(DEPLOY_GO, encoding="utf-8").read()).group(1)
        self.assertEqual(os.path.basename(remote_rel), os.path.basename(SCRIPT))
        export = os.path.join(self.root, export_rel)
        self.assertEqual(stat.S_IMODE(os.stat(export).st_mode), 0o600)
        raw = open(export, encoding="utf-8").read()
        self.assertNotIn(PRIV, raw)
        self.assertNotIn("private", raw.lower())
        doc = json.loads(raw)
        self.assertEqual(sorted(doc), ["generated_at", "nodes", "nodes_sha256", "schema", "version", "vps_id"])
        self.assertEqual((doc["schema"], doc["version"], doc["vps_id"]), ("homenet.node-export", 1, 7))
        canon = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.assertEqual(hashlib.sha256(canon.encode("utf-8")).hexdigest(), doc["nodes_sha256"])
        node = doc["nodes"][0]
        self.assertEqual((node["public_key"], node["uuid"], node["server"], node["port"], node["protocol"]), (PUB, UUID, "198.51.100.20", "443", "vless-reality"))

        conf = os.path.join(self.root, "etc/homenet-xray/vless-reality.json")
        self.assertEqual(stat.S_IMODE(os.stat(conf).st_mode), 0o600)
        self.assertIn(PRIV, open(conf, encoding="utf-8").read())
        keys = os.path.join(self.root, "var/lib/homenet-deploy/reality.env")
        self.assertEqual(stat.S_IMODE(os.stat(keys).st_mode), 0o600)

    def test_changed_config_keeps_bak_and_keys(self) -> None:
        self._preinstall_xray()
        self.assertEqual(self._run().returncode, 0)
        conf = os.path.join(self.root, "etc/homenet-xray/vless-reality.json")
        old = open(conf, encoding="utf-8").read()
        args = list(ARGS)
        args[1] = "24443"
        third = self._run(args, port="24443")
        self.assertEqual(third.returncode, 0, third.stderr)
        self.assertEqual(open(conf + ".bak", encoding="utf-8").read(), old)
        self.assertIn('"port": 24443', open(conf, encoding="utf-8").read())
        self.assertIn(UUID, open(conf, encoding="utf-8").read(), "keys kept across runs")
        self.assertIn("service restarted", third.stdout)

    def test_xray_sha256_mismatch_fails_closed(self) -> None:
        res = self._run()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("sha256 mismatch", res.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/local/lib/homenet-xray/xray")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/homenet-export/nodes.v1.json")))
        self.assertEqual(self._log("unzip"), "", "nothing unpacked after a mismatch")
        self.assertIn("--proto =https", self._log("curl"))

    def test_rejects_injected_arguments(self) -> None:
        self._preinstall_xray()
        for i, bad in ((3, "a;b.com"), (5, "x.com:443;id"), (7, "Bad"), (9, "XX"), (1, "80"), (11, "07")):
            args = list(ARGS)
            args[i] = bad
            res = self._run(args)
            self.assertNotEqual(res.returncode, 0, bad)
            self.assertFalse(os.path.exists(os.path.join(self.root, "etc/homenet-xray/vless-reality.json")))

    def _tree(self) -> list:
        out = []
        for d, dirs, files in os.walk(self.root):
            for n in dirs + files:
                p = os.path.join(d, n)
                st = os.lstat(p)
                body = open(p, "rb").read() if stat.S_ISREG(st.st_mode) else b""
                out.append((os.path.relpath(p, self.root), stat.S_IMODE(st.st_mode), st.st_mtime_ns, body))
        return sorted(out)

    def test_missing_ss_ip_cmp_fails_closed_before_any_change(self) -> None:
        """User ruling Q3: ss, ip and cmp are checked first; with any one of
        them missing the script exits non-zero and the root is unchanged."""
        self._preinstall_xray()
        tools = ["sha256sum", "awk", "sed", "od", "head", "mktemp", "cmp", "mkdir", "chmod", "cat", "grep",
                 "tr", "date", "dirname", "rm", "cp", "mv", "uname"]
        sh = shutil.which("sh")
        self.assertTrue(sh)
        for missing in ("ss", "ip", "cmp"):
            with self.subTest(missing=missing):
                sysd = os.path.join(self.tmp.name, "sys-" + missing)
                fake = os.path.join(self.tmp.name, "fake-" + missing)
                os.makedirs(sysd)
                os.makedirs(fake)
                for t in tools:
                    if t != missing and t not in FAKES:
                        src = shutil.which(t)
                        self.assertTrue(src, t)
                        os.symlink(src, os.path.join(sysd, t))
                for name, body in FAKES.items():
                    if name != missing:
                        self._exe(os.path.join(fake, name), body)
                before = self._tree()
                env = {"PATH": fake + ":" + sysd, "HOMENET_DEPLOY_ROOT": self.root, "FAKE_LOG": self.log,
                       "FAKE_PORT": "443", "LC_ALL": "C"}
                res = subprocess.run([sh, SCRIPT, *ARGS], env=env, capture_output=True, text=True, timeout=60)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("missing tool: " + missing, res.stderr)
                self.assertNotIn("homenet-deploy: done", res.stdout)
                self.assertEqual(self._tree(), before, "root changed although %s is missing" % missing)
                self.assertEqual(self._log("systemctl"), "")
                self.assertEqual(self._log("curl"), "")
        text = open(SCRIPT, encoding="utf-8").read()
        check = text.index("for t in sha256sum awk sed od head mktemp systemctl ss ip cmp; do")
        self.assertLess(check, text.index("mkdir -p"))
        self.assertLess(check, text.index("while [ $# -gt 0 ]"))

    def test_pinned_version_and_hashes_shape(self) -> None:
        text = open(SCRIPT, encoding="utf-8").read()
        self.assertRegex(text, r'(?m)^XRAY_VERSION="v\d+\.\d+\.\d+"$')
        self.assertRegex(text, r'(?m)^XRAY_SHA256_64="[0-9a-f]{64}"$')
        self.assertRegex(text, r'(?m)^XRAY_SHA256_ARM64="[0-9a-f]{64}"$')
        self.assertIn('[ "$GOT" = "$WANT" ] || die', text)


if __name__ == "__main__":
    unittest.main()
