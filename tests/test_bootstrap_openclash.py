#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""v1.3 B2: scripts/bootstrap-openclash.sh runs in a temporary root
(HOMENET_BOOTSTRAP_ROOT) with fake opkg / apk on PATH. --check is the
default and changes nothing; --apply installs only the missing packages
through the (fake) package manager, never passes --force-*, never touches
firewall / network / dhcp / OpenClash config, pins a local OpenClash IPK by
sha256 and refuses GL.iNet firmware (one vendor board always). No real router,
no network: stub-based, like tests/test_vps_deploy_script.py.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO_ROOT, "scripts", "bootstrap-openclash.sh")

FAKE_OPKG = """#!/bin/sh
echo "opkg $*" >> "$FAKE_LOG/pm"
case "$1" in
  update) exit 0 ;;
  install)
    shift
    for p in "$@"; do
      case "$p" in -*) echo "flag $p" >> "$FAKE_LOG/pm"; exit 9 ;; esac
      n=${p##*/}; n=${n%%_*}
      : > "$HOMENET_BOOTSTRAP_ROOT/usr/lib/opkg/info/$n.control"
      [ -n "${FAKE_TOUCH:-}" ] && echo changed >> "$HOMENET_BOOTSTRAP_ROOT/$FAKE_TOUCH"
    done
    exit 0 ;;
esac
exit 3
"""

FAKE_APK = """#!/bin/sh
echo "apk $*" >> "$FAKE_LOG/pm"
case "$1" in
  update) exit 0 ;;
  add) shift; for p in "$@"; do echo "P:$p" >> "$HOMENET_BOOTSTRAP_ROOT/lib/apk/db/installed"; done; exit 0 ;;
esac
exit 3
"""

ALL = ["bash", "curl", "ca-bundle", "ip-full", "jsonfilter", "kmod-tun", "unzip", "ruby", "ruby-yaml", "dnsmasq-full"]


@unittest.skipUnless(sys.platform.startswith("linux"), "POSIX sh sandbox runs on the Linux CI runner")
class TestBootstrapOpenClash(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        b = self.tmp.name
        self.root, self.bin, self.log = (os.path.join(b, d) for d in ("root", "bin", "log"))
        for d in (self.root, self.bin, self.log):
            os.makedirs(d)
        self._w("etc/openwrt_release", "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n")
        self._w("etc/opkg.conf", "dest root /\noption check_signature\n")
        self._w("tmp/sysinfo/board_name", "generic-x86-64\n")  # a clean x86 OpenWrt identity
        os.makedirs(os.path.join(self.root, "usr/lib/opkg/info"))
        self._exe(os.path.join(self.root, "sbin/fw4"), "#!/bin/sh\n")
        self._exe(os.path.join(self.bin, "opkg"), FAKE_OPKG)
        for f, body in (("etc/config/firewall", "config zone\n\toption name 'lan'\n"), ("etc/config/network", "config interface 'lan'\n"),
                        ("etc/config/openclash", "config openclash 'config'\n"), ("etc/openclash/config/user.yaml", "mode: rule\n")):
            self._w(f, body)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _w(self, rel: str, body: str) -> None:
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(body)

    def _exe(self, path: str, body: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)
        os.chmod(path, 0o755)

    def _run(self, *args, extra=None) -> subprocess.CompletedProcess:
        env = {"PATH": self.bin + ":/usr/bin:/bin", "HOMENET_BOOTSTRAP_ROOT": self.root, "FAKE_LOG": self.log, "LC_ALL": "C"}
        env.update(extra or {})
        return subprocess.run(["sh", SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)

    def _tree(self) -> dict:
        out = {}
        for d, _, files in os.walk(self.root):
            for f in files:
                p = os.path.join(d, f)
                with open(p, "rb") as fh:
                    out[os.path.relpath(p, self.root)] = (fh.read(), os.stat(p).st_mtime_ns)
        return out

    def _pm(self) -> str:
        p = os.path.join(self.log, "pm")
        if not os.path.exists(p):
            return ""
        with open(p, encoding="utf-8") as fh:
            return fh.read()

    def _have(self, *pkgs) -> None:
        for p in pkgs:
            self._w("usr/lib/opkg/info/%s.control" % p, "Package: %s\n" % p)

    def test_check_is_default_and_changes_nothing(self) -> None:
        before = self._tree()
        for args in ((), ("--check",)):
            res = self._run(*args)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("bootstrap: firewall: fw4", res.stdout)
            self.assertIn("package manager: opkg (signature check enabled)", res.stdout)
            self.assertIn("missing packages: bash curl ca-bundle ip-full jsonfilter kmod-tun unzip ruby ruby-yaml kmod-nft-tproxy dnsmasq-full", res.stdout)
            self.assertIn("check only: nothing changed", res.stdout)
        self.assertEqual(self._tree(), before)
        self.assertEqual(self._pm(), "", "--check never calls the package manager")

    def test_fw3_detection_uses_iptables_tproxy(self) -> None:
        os.remove(os.path.join(self.root, "sbin/fw4"))
        self._exe(os.path.join(self.root, "sbin/fw3"), "#!/bin/sh\n")
        self._w("etc/openwrt_release", "DISTRIB_RELEASE='21.02.7'\n")
        res = self._run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("firewall: fw3", res.stdout)
        self.assertIn("iptables-mod-tproxy", res.stdout)
        self.assertNotIn("kmod-nft-tproxy", res.stdout)

    def test_apply_installs_missing_idempotent_never_touches_config(self) -> None:
        self._have("bash", "curl")
        protected = {k: v for k, v in self._tree().items() if k.startswith(("etc/config", "etc/openclash"))}
        res = self._run("--apply")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("opkg install ca-bundle ip-full jsonfilter kmod-tun unzip ruby ruby-yaml kmod-nft-tproxy dnsmasq-full", self._pm())
        self.assertNotIn("flag", self._pm(), "no --force-* option")
        self.assertIn("protected config unchanged", res.stdout)
        self.assertTrue(res.stdout.rstrip().endswith("bootstrap: done"))
        self.assertEqual({k: v for k, v in self._tree().items() if k in protected}, protected)
        before = self._tree()
        os.truncate(os.path.join(self.log, "pm"), 0)
        again = self._run("--apply")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("dependencies already installed", again.stdout)
        self.assertEqual(self._pm(), "", "second run installs nothing")
        self.assertEqual(self._tree(), before)

    def test_apply_detects_a_protected_config_change(self) -> None:
        res = self._run("--apply", extra={"FAKE_TOUCH": "etc/config/firewall"})
        self.assertEqual(res.returncode, 1)
        self.assertIn("protected config changed during install: /etc/config/firewall", res.stderr)

    def test_dnsmasq_never_swapped(self) -> None:
        self._have(*[p for p in ALL if p != "dnsmasq-full"], "kmod-nft-tproxy", "dnsmasq")
        res = self._run("--apply")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("dnsmasq-full: action_required", res.stdout)
        self.assertNotIn("remove", self._pm())
        self.assertNotIn("dnsmasq", self._pm())

    def test_apply_refuses_without_signature_check(self) -> None:
        self._w("etc/opkg.conf", "dest root /\n")
        before = self._tree()
        res = self._run("--apply")
        self.assertEqual(res.returncode, 1)
        self.assertIn("signature check is disabled", res.stderr)
        self.assertEqual(self._tree(), before)
        self.assertEqual(self._pm(), "")

    def test_openclash_ipk_sha256_pinned(self) -> None:
        self._have(*ALL, "kmod-nft-tproxy")
        ipk = "/tmp/luci-app-openclash_0.0.0_all.ipk"
        self._w(ipk.lstrip("/"), "synthetic ipk bytes\n")
        good = hashlib.sha256(b"synthetic ipk bytes\n").hexdigest()
        bad = self._run("--apply", "--openclash-ipk", ipk, "--openclash-sha256", "0" * 64)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("sha256 mismatch (fail closed)", bad.stderr)
        self.assertEqual(self._pm(), "")
        for args in (("--openclash-ipk", ipk), ("--openclash-sha256", good), ("--openclash-ipk", "rel.ipk", "--openclash-sha256", good),
                     ("--openclash-ipk", ipk, "--openclash-sha256", good.upper())):
            self.assertEqual(self._run("--apply", *args).returncode, 1, args)
        ok = self._run("--apply", "--openclash-ipk", ipk, "--openclash-sha256", good)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("luci-app-openclash installed from the pinned local IPK", ok.stdout)
        again = self._run("--apply", "--openclash-ipk", ipk, "--openclash-sha256", good)
        self.assertIn("already installed: local IPK not reinstalled", again.stdout)

    def test_gl_inet_refused_vendor_board_always(self) -> None:
        self._w("etc/glversion", "4.x\n")
        before = self._tree()
        res = self._run()
        self.assertEqual(res.returncode, 1)
        self.assertIn("GL.iNet firmware detected", res.stderr)
        self.assertEqual(self._run("--force").returncode, 0)
        self._w("tmp/sysinfo/board_name", "glinet,gl-be3600\n")
        before = self._tree()
        for args in ((), ("--force",), ("--apply", "--force")):
            res = self._run(*args)
            self.assertEqual(res.returncode, 1, args)
            self.assertIn("unsupported vendor board detected", res.stderr)
        self.assertEqual(self._tree(), before)
        self.assertEqual(self._pm(), "")

    def test_vendor_board_detected_from_every_identity_source(self) -> None:
        """Review P2-2: the vendor board is refused whatever source names it
        (board_name, sysinfo model, device-tree model with its NUL, or the
        board.json model id / name), --force or not; the default x86 board
        name stays allowed."""
        os.remove(os.path.join(self.root, "tmp/sysinfo/board_name"))
        cases = {
            "board_name": ("tmp/sysinfo/board_name", "glinet,gl-be3600\n"),
            "sysinfo model": ("tmp/sysinfo/model", "GL.iNet GL-BE3600\n"),
            "device-tree": ("proc/device-tree/model", "GL.iNet GL-BE3600\x00"),
            "board.json id": ("etc/board.json", '{\n\t"model": {\n\t\t"id": "glinet,gl-be3600",\n\t\t"name": "Router"\n\t}\n}\n'),
            "board.json name": ("etc/board.json", '{\n\t"model": {\n\t\t"id": "x",\n\t\t"name": "GL.iNet GL-BE3600"\n\t}\n}\n'),
        }
        for label, (rel, body) in cases.items():
            with self.subTest(source=label):
                self._w(rel, body)
                before = self._tree()
                for args in ((), ("--force",), ("--apply", "--force")):
                    res = self._run(*args)
                    self.assertEqual(res.returncode, 1, (label, args))
                    self.assertIn("unsupported vendor board detected", res.stderr)
                self.assertEqual(self._tree(), before)
                os.remove(os.path.join(self.root, rel))
        self.assertEqual(self._pm(), "")

    def test_gl_inet_model_without_board_name_refused(self) -> None:
        os.remove(os.path.join(self.root, "tmp/sysinfo/board_name"))
        self._w("proc/device-tree/model", "GL.iNet GL-MT6000\x00")
        res = self._run()
        self.assertEqual(res.returncode, 1)
        self.assertIn("GL.iNet firmware detected", res.stderr)
        self.assertEqual(self._run("--force").returncode, 0)

    def test_unknown_identity_refused_unless_force(self) -> None:
        os.remove(os.path.join(self.root, "tmp/sysinfo/board_name"))
        before = self._tree()
        res = self._run()
        self.assertEqual(res.returncode, 1)
        self.assertIn("device model unknown", res.stderr)
        self.assertEqual(self._tree(), before)
        res = self._run("--force")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("check only: nothing changed", res.stdout)

    def test_apk_package_manager(self) -> None:
        os.makedirs(os.path.join(self.root, "lib/apk/db"))
        self._w("lib/apk/db/installed", "P:bash\n")
        os.makedirs(os.path.join(self.root, "etc/apk/keys"))
        self._w("etc/apk/keys/openwrt.pem", "synthetic key placeholder\n")
        self._exe(os.path.join(self.bin, "apk"), FAKE_APK)
        res = self._run("--apply")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("package manager: apk", res.stdout)
        self.assertIn("apk add curl", self._pm())

    def test_bad_usage_and_old_release(self) -> None:
        for args in (("--bogus",), ("--openclash-ipk",)):
            self.assertEqual(self._run(*args).returncode, 1, args)
        self._w("etc/openwrt_release", "DISTRIB_RELEASE='19.07.10'\n")
        res = self._run()
        self.assertEqual(res.returncode, 1)
        self.assertIn("older than 21.02", res.stderr)

    def test_script_static_safety(self) -> None:
        with open(SCRIPT, encoding="utf-8") as fh:
            text = fh.read()
        self.assertTrue(text.startswith("#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n"))
        # code lines only (the header documents what is never done)
        low = "\n".join(ln for ln in text.lower().splitlines() if not ln.lstrip().startswith("#"))
        for bad in ("wget ", "curl -", "uclient-fetch", "--force-", "opkg remove", "apk del", "uci set", "uci commit",
                    "fw4 reload", "/etc/init.d/firewall", "bash -c"):
            self.assertNotIn(bad, low, bad)
        self.assertNotIn("q" + "wrt", text.lower())  # neutral terminology (no vendor firmware name)


if __name__ == "__main__":
    unittest.main()
