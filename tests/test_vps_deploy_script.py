#!/usr/bin/env python3
"""PR-V2-5 (ruling R6) + Stage 4 PR-C: vps/deploy-node.sh runs twice in a temporary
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
import time
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO_ROOT, "vps", "deploy-node.sh")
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
  restart|start)
    touch "$FAKE_LOG/active"; [ -f "$FAKE_LOG/fail-restart" ] && exit 1
    grep -qx "$2" "$FAKE_LOG/started" 2>/dev/null || printf '%s\\n' "$2" >> "$FAKE_LOG/started" ;;
  show) [ "$2 $3" = "-p MainPID" ] && printf 'MainPID=%s\\n' "$(printf '%s' "$4" | cksum | awk '{print $1}')" ;;
  *) exit 0 ;;
esac
""",
    # v1.3 B2: with a "p" flag each listener names its owner: one line per
    # started unit with its MainPID (the systemctl fake derives it from the
    # unit name), or only FAKE_LOG/holder (another process) when it exists.
    "ss": """#!/bin/sh
echo "$*" >> "$FAKE_LOG/ss"
[ -f "$FAKE_LOG/active" ] || exit 0
case "$1" in
  *p*)
    if [ -f "$FAKE_LOG/holder" ]; then pids=$(cat "$FAKE_LOG/holder")
    else pids=$(while IFS= read -r u; do printf '%s' "$u" | cksum | awk '{print $1}'; done < "$FAKE_LOG/started"); fi
    for pid in $pids; do echo "LISTEN 0 4096 0.0.0.0:$FAKE_PORT 0.0.0.0:* users:((\\"xray\\",pid=$pid,fd=3))"; done ;;
  *) echo "LISTEN 0 4096 0.0.0.0:$FAKE_PORT 0.0.0.0:*" ;;
esac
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
  tls)
    echo "$*" >> "$FAKE_LOG/xray-tls"
    if [ "$2" = cert ]; then
      dom="" file=""
      for a in "$@"; do case "$a" in --domain=*) dom=${a#--domain=} ;; --file=*) file=${a#--file=} ;; esac; done
      [ -n "$dom" ] && [ -n "$file" ] || exit 1
      printf -- '-----BEGIN CERTIFICATE-----\\nU1lOVEhDRVJU%%s\\n-----END CERTIFICATE-----\\n' "$dom" > "$file.crt"
      printf -- '-----BEGIN PRIVATE'' KEY-----\\nU1lOVEhLRVk%%s\\n-----END PRIVATE'' KEY-----\\n' "$dom" > "$file.key"
    elif [ "$2" = hash ]; then
      crt=${3#--cert=}
      printf 'Leaf SHA256:  %%s\\n' "$(sha256sum "$crt" | cut -d' ' -f1)"
    else exit 2; fi ;;
  *) exit 2 ;;
esac
""" % {"priv": PRIV, "pub": PUB, "uuid": UUID}

# v1.3 A3h: openssl on PATH. Every subcommand but s_client runs the real
# openssl (pair check, DER hashes); s_client models the vless-ws-tls unit:
# with the unit active it serves the installed pair for -servername (and
# fails like xray when that pair does not match). FAKE_LOG/tls-mode
# overrides it: fail (handshake error), other (serves FAKE_LOG/other.crt),
# hang (never answers; the script's timeout must end it); a "-once" suffix
# applies the mode to one handshake only.
FAKE_OPENSSL = """#!/bin/sh
REAL='%s'
[ "$1" = s_client ] || exec "$REAL" "$@"
echo "$*" >> "$FAKE_LOG/s_client"
sn="" prev=""
for a in "$@"; do [ "$prev" = -servername ] && sn=$a; prev=$a; done
mode=$(cat "$FAKE_LOG/tls-mode" 2>/dev/null) || mode=serve
case "$mode" in *-once) rm -f "$FAKE_LOG/tls-mode"; mode=${mode%%-once} ;; esac
case "$mode" in
  hang) exec sleep 60 ;;
  fail) echo "handshake failure" >&2; exit 1 ;;
  other) echo "CONNECTED(00000003)"; "$REAL" x509 -in "$FAKE_LOG/other.crt"; exit 0 ;;
esac
[ -f "$FAKE_LOG/active" ] || exit 1
d="$HOMENET_DEPLOY_ROOT/etc/homenet-xray/tls"
crt="$d/$sn.crt" key="$d/$sn.key"
# v2.3.2: FAKE_LOG/served/ holds the pair the unit loaded at its last restart
# (written by the fake systemctl when FAKE_LOG/sticky exists): the unit keeps
# serving it until the next restart, like xray between its hourly re-reads
if [ -f "$FAKE_LOG/sticky" ] && [ -f "$FAKE_LOG/served/$sn.crt" ]; then
  crt="$FAKE_LOG/served/$sn.crt" key="$FAKE_LOG/served/$sn.key"
fi
a=$("$REAL" x509 -noout -pubkey -in "$crt" 2>/dev/null) || exit 1
b=$("$REAL" pkey -pubout -in "$key" 2>/dev/null) || exit 1
[ -n "$a" ] && [ "$a" = "$b" ] || exit 1
echo "CONNECTED(00000003)"
"$REAL" x509 -in "$crt"
"""


def install_fake_openssl(bin_dir: str) -> None:
    """Put FAKE_OPENSSL on bin_dir when a real openssl exists."""
    real = shutil.which("openssl")
    if not real:
        return
    path = os.path.join(bin_dir, "openssl")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(FAKE_OPENSSL % os.path.realpath(real))
    os.chmod(path, 0o755)


def make_pair(d: str, cn: str, days: int = 60) -> tuple:
    """A throwaway self-made EC pair (crt path, key path) generated in-test."""
    os.makedirs(d, exist_ok=True)
    crt, key = os.path.join(d, "crt"), os.path.join(d, "key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", str(days), "-subj", "/CN=" + cn, "-keyout", key, "-out", crt],
                   check=True, capture_output=True, timeout=60)
    return crt, key


HY2_ARGS = ["--protocol", "hysteria2", "--port", "8443", "--sni", "", "--dest", "",
            "--node-name", "jp2", "--region", "JP", "--vps-id", "7"]
HOST_RE = re.compile(r"^[a-z][a-z0-9]{7,11}\.local$")
# hysteria2 names generated since the .internal change (legacy .local sets are kept)
HOST_INTERNAL_RE = re.compile(r"^[a-z][a-z0-9]{7,11}\.internal$")
# Hosts a self-signed certificate must never name (no impersonation).
VENDOR_DOMAINS = ("bing.com", "apple.com", "microsoft.com", "google.com", "cloudflare.com", "amazon.com", "yahoo.com",
                  "icloud.com", "office.com", "live.com", "amd.com", "nvidia.com", "samsung.com", "speedtest.net")

# The vless-reality outputs of the pre-PR-C script (deploy-vless-reality.sh
# at dev 15af1b7), frozen: same input -> same bytes. %(sid)s is the random
# short id the run kept in reality.env.
VLESS_CONF_GOLDEN = """{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "tag": "homenet-reality",
    "listen": "0.0.0.0",
    "port": 443,
    "protocol": "vless",
    "settings": {"clients": [{"id": "%(uuid)s", "flow": "xtls-rprx-vision"}], "decryption": "none"},
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {"dest": "www.example.com:443", "serverNames": ["www.example.com"], "privateKey": "%(priv)s", "shortIds": ["%(sid)s"]}
    }
  }],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}
"""
VLESS_UNIT_GOLDEN = """[Unit]
Description=HomeNetwork Toolkit VLESS-Reality (homenet-xray)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/lib/homenet-xray/xray run -config /etc/homenet-xray/vless-reality.json
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""
VLESS_NODES_GOLDEN = ('[{"fingerprint":"chrome","flow":"xtls-rprx-vision","name":"jp1","port":"443","protocol":"vless-reality",'
                      '"public_key":"%(pub)s","region":"JP","server":"198.51.100.20","short_id":"%(sid)s","sni":"www.example.com","uuid":"%(uuid)s"}]')

ARGS = ["--protocol", "vless-reality", "--port", "443", "--sni", "www.example.com", "--dest", "www.example.com:443",
        "--node-name", "jp1", "--region", "JP", "--vps-id", "7"]
EXPORT_REL = "etc/homenet-export/nodes.v1.json"
# v1.3 B2: the operator's CDN / own domain of the vless-ws-tls tests (RFC 2606)
WSTLS_HOST = "edge.example.net"

# The released deploy-vless-reality.sh (homenet 1.0.0-9..16), executed by
# the upgrade tests. A committed fixture, not `git show 15af1b7:` at run
# time: the CI checkout is shallow (actions/checkout depth 1) and a source
# tarball has no history. It is pinned to the git blob id of
# 15af1b7:vps/deploy-vless-reality.sh, so it cannot drift.
LEGACY_SCRIPT = os.path.join(REPO_ROOT, "tests", "fixtures", "deploy-vless-reality.15af1b7.sh")
LEGACY_BLOB = "55b069a44545d119c10bcb274211b44ea945fb7d"
# v3.0.0: the trimmed script no longer deploys, so the setup uses the frozen
# 2.4.5 deploy script; only the cleanup modes are under test.
FIXTURE_SCRIPT = os.path.join(REPO_ROOT, "tests", "fixtures", "deploy-node-2.4.5.sh")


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
        with open(FIXTURE_SCRIPT, encoding="utf-8") as fh:
            text = fh.read()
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
        return subprocess.run(["sh", FIXTURE_SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)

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

    def _tree(self) -> list:
        out = []
        for d, dirs, files in os.walk(self.root):
            for n in dirs + files:
                p = os.path.join(d, n)
                st = os.lstat(p)
                body = open(p, "rb").read() if stat.S_ISREG(st.st_mode) else b""
                out.append((os.path.relpath(p, self.root), stat.S_IMODE(st.st_mode), st.st_mtime_ns, body))
        return sorted(out)

    def _fw(self, kind: str) -> None:
        """Fake read-only firewall tools: ufw / nft / iptables log every call;
        kind selects which one reports an active ruleset."""
        rules = {
            "ufw-open": ("ufw", "#!/bin/sh\necho \"ufw $*\" >> \"$FAKE_LOG/fw\"\nprintf 'Status: active\\n\\nTo Action From\\n8443/udp ALLOW Anywhere\\n'\n"),
            "ufw-closed": ("ufw", "#!/bin/sh\necho \"ufw $*\" >> \"$FAKE_LOG/fw\"\nprintf 'Status: active\\n\\nTo Action From\\n22/tcp ALLOW Anywhere\\n'\n"),
            "nft-closed": ("nft", "#!/bin/sh\necho \"nft $*\" >> \"$FAKE_LOG/fw\"\nprintf 'table inet filter {\\n chain input {\\n  type filter hook input priority 0; policy drop;\\n  tcp dport 22 accept\\n }\\n}\\n'\n"),
            "nft-open": ("nft", "#!/bin/sh\necho \"nft $*\" >> \"$FAKE_LOG/fw\"\nprintf 'table inet filter {\\n chain input {\\n  type filter hook input priority 0; policy drop;\\n  udp dport { 443, 8443 } accept\\n }\\n}\\n'\n"),
            "iptables-closed": ("iptables", "#!/bin/sh\necho \"iptables $*\" >> \"$FAKE_LOG/fw\"\nprintf -- '-P INPUT DROP\\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\\n'\n"),
        }
        silent = "#!/bin/sh\necho \"%s $*\" >> \"$FAKE_LOG/fw\"\nexit 1\n"
        for tool in ("ufw", "nft", "iptables"):
            self._exe(os.path.join(self.bin, tool), silent % tool)
        if kind in rules:
            tool, body = rules[kind]
            self._exe(os.path.join(self.bin, tool), body)

    def _export(self) -> dict:
        return json.loads(open(os.path.join(self.root, "etc/homenet-export/nodes.v1.json"), encoding="utf-8").read())

    def _run_legacy(self, args=None) -> subprocess.CompletedProcess:
        """Run the released script itself (fixture == blob of 15af1b7)."""
        args = [a for a in ARGS[2:]] if args is None else args
        env = {"PATH": self.bin + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOMENET_DEPLOY_ROOT": self.root,
               "FAKE_LOG": self.log, "FAKE_PORT": "443", "LC_ALL": "C"}
        return subprocess.run(["sh", LEGACY_SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)

    def _legacy_deployed(self) -> bytes:
        self._preinstall_xray()
        self._fw("none")
        res = self._run_legacy()
        self.assertEqual(res.returncode, 0, res.stderr)
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        self.assertEqual([f for f in os.listdir(state) if f.startswith("node.")], [], "the released script writes no fragment")
        return open(os.path.join(self.root, EXPORT_REL), "rb").read()

    @staticmethod
    def _nodes_bytes(raw: bytes) -> bytes:
        m = re.match(rb'^\{"schema":"homenet\.node-export","version":1,"vps_id":7,"generated_at":"[^"]+","nodes":(\[.*\]),"nodes_sha256":"([0-9a-f]{64})"\}\n$', raw)
        assert m, raw[:80]
        return m.group(1)

    def _hy2_set(self) -> dict:
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        return {f: open(os.path.join(state, f), "rb").read() for f in ("hysteria2.env", "hy2.crt", "hy2.key", "hy2.ok")}

    def _assert_hy2_consistent(self, s: dict) -> None:
        host = re.search(rb"^HOST=(.*)$", s["hysteria2.env"], re.M).group(1).decode()
        fp = hashlib.sha256(s["hy2.crt"]).hexdigest()
        seal = "HOST=%s\nFP=%s\nKEY=%s\nENV=%s\n" % (host, fp, hashlib.sha256(s["hy2.key"]).hexdigest(),
                                                   hashlib.sha256(s["hysteria2.env"]).hexdigest())
        self.assertEqual(s["hy2.ok"].decode(), seal)
        self.assertIn(host.encode(), s["hy2.crt"], "certificate names HOST")
        self.assertIn(host.encode(), s["hy2.key"], "key belongs to the certificate")
        node = [n for n in self._export()["nodes"] if n["protocol"] == "hysteria2"][0]
        self.assertEqual((node["fingerprint"], node["sni"]), (fp, host))
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        for f in s:
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(state, f)).st_mode), 0o600, f)
        self.assertEqual([d for d in os.listdir(state) if d.startswith(".hy2.")], [], "no staging leftover")

    def _cleanup_systemctl(self) -> None:
        """systemctl fake for cleanup: stop/disable/daemon-reload log and
        succeed (a fail-<verb> marker makes them fail); cat reports a unit as
        known when a known/<unit> marker exists."""
        self._exe(os.path.join(self.bin, "systemctl"), """#!/bin/sh
echo "$*" >> "$FAKE_LOG/systemctl"
case "$1" in
  stop|disable|daemon-reload)
    [ -f "$FAKE_LOG/fail-$1" ] && exit 1
    exit 0 ;;
  cat)
    [ -f "$FAKE_LOG/known/$2" ] || exit 1
    exit 0 ;;
  *) exit 0 ;;
esac
""")

    def _run_cleanup(self, args) -> subprocess.CompletedProcess:
        env = {"PATH": self.bin + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
               "HOMENET_DEPLOY_ROOT": self.root, "FAKE_LOG": self.log, "LC_ALL": "C"}
        return subprocess.run(["sh", SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)

    def _deploy_both(self) -> None:
        self._exe(os.path.join(self.bin, "systemctl"), FAKES["systemctl"])  # a cleanup fake may be installed
        self._preinstall_xray()
        self._fw("none")
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(self._run(HY2_ARGS, port="8443").returncode, 0)

    def test_cleanup_remove_hy2_keeps_vless(self) -> None:
        """(1) both deployed, remove hysteria2: the other protocol's unit,
        config, state and fragment stay byte-identical, the export is rebuilt
        with exactly the remaining node and a valid nodes_sha256, and only the
        target unit appears in the systemctl log."""
        self._deploy_both()
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        vless = {
            "conf": open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), "rb").read(),
            "unit": open(os.path.join(self.root, "etc/systemd/system/homenet-xray-reality.service"), "rb").read(),
            "frag": open(os.path.join(state, "node.vless-reality.json"), "rb").read(),
            "keys": open(os.path.join(state, "reality.env"), "rb").read(),
        }
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        self._cleanup_systemctl()
        res = self._run_cleanup(["--remove", "hysteria2"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(res.stdout.rstrip().endswith("homenet-deploy: done"))
        self.assertIn("export written", res.stdout)
        self.assertEqual(open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), "rb").read(), vless["conf"])
        self.assertEqual(open(os.path.join(self.root, "etc/systemd/system/homenet-xray-reality.service"), "rb").read(), vless["unit"])
        self.assertEqual(open(os.path.join(state, "node.vless-reality.json"), "rb").read(), vless["frag"])
        self.assertEqual(open(os.path.join(state, "reality.env"), "rb").read(), vless["keys"])
        for f in ("etc/homenet-xray/hysteria2.json", "etc/systemd/system/homenet-xray-hy2.service",
                  "var/lib/homenet-deploy/hysteria2.env", "var/lib/homenet-deploy/hy2.crt",
                  "var/lib/homenet-deploy/hy2.key", "var/lib/homenet-deploy/hy2.ok",
                  "var/lib/homenet-deploy/node.hysteria2.json"):
            self.assertFalse(os.path.exists(os.path.join(self.root, f)), f)
        doc = self._export()
        self.assertEqual([(n["protocol"], n["name"]) for n in doc["nodes"]], [("vless-reality", "jp1")])
        canon = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"))
        self.assertEqual(hashlib.sha256(canon.encode()).hexdigest(), doc["nodes_sha256"])
        self.assertEqual(doc["vps_id"], 7)
        sc = self._log("systemctl")
        self.assertIn("stop homenet-xray-hy2.service", sc)
        self.assertIn("disable homenet-xray-hy2.service", sc)
        self.assertNotIn("homenet-xray-reality.service", sc)
        self.assertTrue(os.path.exists(os.path.join(self.root, "usr/local/lib/homenet-xray/xray")))
        self.assertTrue(os.path.exists(os.path.join(state, "xray.installed")))

    def test_cleanup_last_node_deletes_export(self) -> None:
        """(2) removing the only node deletes nodes.v1.json (the schema needs
        1..16 nodes) instead of writing an empty list."""
        self._preinstall_xray()
        self.assertEqual(self._run().returncode, 0)
        self._cleanup_systemctl()
        res = self._run_cleanup(["--remove", "vless-reality"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("last node removed: export deleted", res.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.root, EXPORT_REL)))
        self.assertFalse(os.path.exists(os.path.join(self.root, "var/lib/homenet-deploy/node.vless-reality.json")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/homenet-xray/vless-reality.json")))

    def test_cleanup_uninstall_removes_all_managed(self) -> None:
        """(3) --uninstall leaves no managed file, removes empty managed dirs,
        preserves and reports unmanaged files."""
        self._deploy_both()
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        open(os.path.join(state, "deploy-node.sh"), "w").close()
        open(os.path.join(state, "deploy-vless-reality.sh"), "w").close()
        unmanaged = os.path.join(self.root, "etc/homenet-xray", "keep.txt")
        os.makedirs(os.path.dirname(unmanaged), exist_ok=True)
        with open(unmanaged, "wb") as fh:
            fh.write(b"operator data\n")
        self._cleanup_systemctl()
        res = self._run_cleanup(["--uninstall"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(res.stdout.rstrip().endswith("homenet-deploy: done"))
        for rel in ("usr/local/lib/homenet-xray/xray", "var/lib/homenet-deploy/xray.installed",
                    "var/lib/homenet-deploy/deploy-node.sh", "var/lib/homenet-deploy/deploy-vless-reality.sh",
                    "etc/homenet-export/nodes.v1.json", "etc/homenet-xray/vless-reality.json",
                    "etc/homenet-xray/hysteria2.json", "etc/systemd/system/homenet-xray-reality.service",
                    "etc/systemd/system/homenet-xray-hy2.service", "var/lib/homenet-deploy/node.vless-reality.json",
                    "var/lib/homenet-deploy/node.hysteria2.json"):
            self.assertFalse(os.path.exists(os.path.join(self.root, rel)), rel)
        for d in ("var/lib/homenet-deploy", "etc/homenet-export", "usr/local/lib/homenet-xray"):
            self.assertFalse(os.path.exists(os.path.join(self.root, d)), d)
        self.assertTrue(os.path.exists(unmanaged))
        self.assertEqual(open(unmanaged, "rb").read(), b"operator data\n")
        self.assertTrue(os.path.exists(os.path.join(self.root, "etc/homenet-xray")))
        self.assertIn("etc/homenet-xray not empty", res.stdout)

    def test_cleanup_idempotent_repeat(self) -> None:
        """(4) repeat runs of --remove and --uninstall change nothing,
        including file mtimes."""
        self._deploy_both()
        self._cleanup_systemctl()
        self.assertEqual(self._run_cleanup(["--remove", "hysteria2"]).returncode, 0)
        snap = self._snapshot()
        again = self._run_cleanup(["--remove", "hysteria2"])
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("nothing to remove for hysteria2", again.stdout)
        self.assertEqual(self._snapshot(), snap, "second --remove changed files")
        self.assertEqual(self._run_cleanup(["--uninstall"]).returncode, 0)
        snap2 = self._snapshot()
        again2 = self._run_cleanup(["--uninstall"])
        self.assertEqual(again2.returncode, 0, again2.stderr)
        self.assertIn("nothing to remove for vless-reality", again2.stdout)
        self.assertEqual(self._snapshot(), snap2, "second --uninstall changed files")

    def test_cleanup_unrelated_untouched(self) -> None:
        """(5) unrelated units/files stay byte-identical and never appear in
        any systemctl call."""
        self._deploy_both()
        unrelated = {
            "etc/systemd/system/xray.service": b"[Unit]\nDescription=dummy xray\n",
            "etc/systemd/system/xray@.service": b"[Unit]\nDescription=dummy xray@\n",
            "etc/systemd/system/sing-box-anytls.service": b"[Unit]\nDescription=dummy anytls\n",
            "usr/local/bin/xray": b"#!/bin/sh\nexit 0\n",
            "etc/xray/config.json": b'{"unmanaged": true}\n',
        }
        for rel, body in unrelated.items():
            p = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(body)
        self._cleanup_systemctl()
        self.assertEqual(self._run_cleanup(["--remove", "hysteria2"]).returncode, 0)
        self.assertEqual(self._run_cleanup(["--uninstall"]).returncode, 0)
        for rel, body in unrelated.items():
            self.assertEqual(open(os.path.join(self.root, rel), "rb").read(), body, rel)
        sc = self._log("systemctl")
        for name in ("xray.service", "xray@.service", "sing-box-anytls.service"):
            self.assertNotIn(name, sc)

    def test_cleanup_firewall_zero_calls(self) -> None:
        """(6) cleanup makes zero ufw/nft/iptables/ip6tables/firewall-cmd
        calls and never touches fake ruleset files."""
        self._deploy_both()
        for tool in ("ufw", "nft", "iptables", "ip6tables", "firewall-cmd"):
            self._exe(os.path.join(self.bin, tool), "#!/bin/sh\necho \"%s $*\" >> \"$FAKE_LOG/fw\"\nexit 1\n" % tool)
        rules = {
            "etc/nftables.conf": b"table inet filter { chain input { policy accept; } }\n",
            "etc/ufw/before.rules": b"*filter\nCOMMIT\n",
            "etc/iptables/rules.v4": b"*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n",
        }
        for rel, body in rules.items():
            p = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(body)
        os.truncate(os.path.join(self.log, "fw"), 0)
        self._cleanup_systemctl()
        self.assertEqual(self._run_cleanup(["--remove", "hysteria2"]).returncode, 0)
        self.assertEqual(self._run_cleanup(["--uninstall"]).returncode, 0)
        self.assertEqual(self._log("fw"), "", "cleanup called a firewall tool")
        for rel, body in rules.items():
            self.assertEqual(open(os.path.join(self.root, rel), "rb").read(), body, rel)

    def test_cleanup_legacy_vless_remove(self) -> None:
        """(7a) a legacy (1.0.0-9..16) vless-only deploy + --remove
        vless-reality migrates first, then removes the node."""
        self._legacy_deployed()
        self._cleanup_systemctl()
        res = self._run_cleanup(["--remove", "vless-reality"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("existing export migrated to per-protocol state", res.stdout)
        self.assertIn("last node removed: export deleted", res.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.root, EXPORT_REL)))
        self.assertFalse(os.path.exists(os.path.join(self.root, "var/lib/homenet-deploy/node.vless-reality.json")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/homenet-xray/vless-reality.json")))

    def test_cleanup_legacy_hy2_remove_keeps_vless(self) -> None:
        """(7b) legacy vless + new hy2, then --remove hysteria2: the vless
        node and config stay byte-identical."""
        old = self._legacy_deployed()
        vless = self._nodes_bytes(old)[1:-1]
        vconf = open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), "rb").read()
        self.assertEqual(self._run(HY2_ARGS, port="8443").returncode, 0)
        self._cleanup_systemctl()
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        res = self._run_cleanup(["--remove", "hysteria2"])
        self.assertEqual(res.returncode, 0, res.stderr)
        doc = self._export()
        self.assertEqual([(n["protocol"], n["name"]) for n in doc["nodes"]], [("vless-reality", "jp1")])
        canon = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"))
        self.assertEqual(hashlib.sha256(canon.encode()).hexdigest(), doc["nodes_sha256"])
        self.assertEqual(open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), "rb").read(), vconf)
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        self.assertEqual(open(os.path.join(state, "node.vless-reality.json"), "rb").read(), vless + b"\n")
        self.assertFalse(os.path.exists(os.path.join(state, "node.hysteria2.json")))
        self.assertNotIn("homenet-xray-reality.service", self._log("systemctl"))

    def test_cleanup_interruption_rerun_converges(self) -> None:
        """(8) a failure at each unit step leaves a rerun-converging state and
        never resurrects the removed node."""
        for fault in ("stop", "disable"):
            with self.subTest(fault=fault):
                self._deploy_both()
                state = os.path.join(self.root, "var/lib/homenet-deploy")
                before = self._snapshot()
                self._cleanup_systemctl()
                open(os.path.join(self.log, "fail-" + fault), "w").close()
                res = self._run_cleanup(["--remove", "hysteria2"])
                self.assertNotEqual(res.returncode, 0, fault)
                self.assertNotIn("homenet-deploy: done", res.stdout)
                self.assertEqual(self._snapshot(), before, "a %s failure changed files" % fault)
                os.remove(os.path.join(self.log, "fail-" + fault))
                res2 = self._run_cleanup(["--remove", "hysteria2"])
                self.assertEqual(res2.returncode, 0, res2.stderr)
                self.assertEqual([n["protocol"] for n in self._export()["nodes"]], ["vless-reality"])
                self.assertFalse(os.path.exists(os.path.join(state, "node.hysteria2.json")))
        # daemon-reload failure: the unit file is already dropped but the
        # export and fragment still carry the node; the rerun (systemd still
        # knows the unit) finishes without resurrecting it.
        with self.subTest(fault="daemon-reload"):
            self._deploy_both()
            state = os.path.join(self.root, "var/lib/homenet-deploy")
            self._cleanup_systemctl()
            open(os.path.join(self.log, "fail-daemon-reload"), "w").close()
            res = self._run_cleanup(["--remove", "hysteria2"])
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(self.root, "etc/systemd/system/homenet-xray-hy2.service")))
            self.assertTrue(os.path.exists(os.path.join(state, "node.hysteria2.json")))
            os.remove(os.path.join(self.log, "fail-daemon-reload"))
            known = os.path.join(self.log, "known")
            os.makedirs(known, exist_ok=True)
            open(os.path.join(known, "homenet-xray-hy2.service"), "w").close()
            res2 = self._run_cleanup(["--remove", "hysteria2"])
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual([n["protocol"] for n in self._export()["nodes"]], ["vless-reality"])
            self.assertFalse(os.path.exists(os.path.join(state, "node.hysteria2.json")))

    def test_retired_deploy_arguments_fail_and_change_nothing(self) -> None:
        """v3.0.0: the deploy modes are gone; old creation arguments must fail loudly
        (exit != 0) instead of exiting 0 for a no-op, and must not touch the tree."""
        self._deploy_both()                     # a v2.4.5-deployed state, fixture-built
        before = self._snapshot()
        for args in (ARGS, ["--protocol", "hysteria2"], [], ["--bogus"], ["--protocol", "vless-ws-tls"]):
            res = self._run_cleanup(args)
            self.assertNotEqual(res.returncode, 0, "retired arguments must fail: %r" % (args,))
            self.assertIn("retired", res.stderr, res.stderr)
        self.assertEqual(self._snapshot(), before, "a retired call must not change the tree")

    def test_cleanup_bad_usage_unchanged(self) -> None:
        """(9) unknown proto, mixed flags, extra args and bad --vps-id: rc != 0,
        zero change."""
        self._preinstall_xray()
        self.assertEqual(self._run().returncode, 0)
        before = self._tree()
        cases = [
            ["--remove", "tuic"],
            ["--remove", "anytls"],
            ["--remove"],
            ["--remove", "vless-reality", "--uninstall"],
            ["--remove", "vless-reality", "--protocol", "hysteria2", "--port", "8443", "--sni", "",
             "--dest", "", "--node-name", "x", "--region", "JP", "--vps-id", "7"],
            ["--remove", "vless-reality", "extra"],
            ["--uninstall", "--vps-id", "7"],
            ["--remove", "vless-reality", "--vps-id", "abc"],
            ["--remove", "vless-reality", "--vps-id", "0"],
            ["--vps-id", "7"],
        ]
        self._cleanup_systemctl()
        for args in cases:
            with self.subTest(args=args):
                res = self._run_cleanup(args)
                self.assertNotEqual(res.returncode, 0, args)
                self.assertNotIn("homenet-deploy: done", res.stdout)
                self.assertEqual(self._tree(), before, args)

    def test_cleanup_lock_live_refuses_stale_reclaimed(self) -> None:
        """(10) a live lock refuses (nothing changed); a stale lock is
        reclaimed and the removal proceeds."""
        self._preinstall_xray()
        self.assertEqual(self._run().returncode, 0)
        self._cleanup_systemctl()
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        lock = os.path.join(state, "cleanup.lock")

        live = subprocess.Popen(["sh", "-c", "sleep 30"])
        try:
            os.makedirs(lock)
            with open(os.path.join(lock, "pid"), "w") as fh:
                fh.write("%d\n" % live.pid)
            before = self._snapshot()
            res = self._run_cleanup(["--remove", "vless-reality"])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("another cleanup is already running", res.stderr)
            self.assertEqual(self._snapshot(), before, "a live lock must change nothing")
        finally:
            live.terminate()
            live.wait()
            shutil.rmtree(lock, ignore_errors=True)

        os.makedirs(lock)
        with open(os.path.join(lock, "pid"), "w") as fh:
            fh.write("999999999\n")
        res = self._run_cleanup(["--remove", "vless-reality"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/homenet-xray/vless-reality.json")))
        self.assertFalse(os.path.exists(lock))

    # ---- cleanup review fixes ----

    def test_cleanup_uninstall_removes_dl_staging_dirs(self) -> None:
        """(P1-1) a leftover xray download staging DIRECTORY (.dl.XXXXXX)
        does not abort --uninstall: it is removed, "done" is printed, and a
        repeat changes nothing. The script itself goes last."""
        self._deploy_both()
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        with open(os.path.join(state, "deploy-node.sh"), "w") as fh:
            fh.write("#!/bin/sh\n")
        dl = os.path.join(state, ".dl.ABC123")
        os.makedirs(dl)
        with open(os.path.join(dl, "x.zip"), "wb") as fh:
            fh.write(b"partial download")
        self._cleanup_systemctl()
        res = self._run_cleanup(["--uninstall"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(res.stdout.rstrip().endswith("homenet-deploy: done"))
        self.assertFalse(os.path.exists(dl))
        self.assertFalse(os.path.exists(state))
        snap = self._snapshot()
        again = self._run_cleanup(["--uninstall"])
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertTrue(again.stdout.rstrip().endswith("homenet-deploy: done"))
        self.assertEqual(self._snapshot(), snap, "second --uninstall changed files")
        self.assertFalse(os.path.exists(state))
        with open(SCRIPT, encoding="utf-8") as fh:  # v3.0.0: assertions read the script under test
            text = fh.read()
        body = text[text.index("remove_shared() {"):text.index("do_remove() {")]
        self.assertIn('rm -rf "$STATE_DIR"/.dl.*', body)
        self.assertLess(body.index('rm -rf "$STATE_DIR"/.dl.*'), body.index('rm -f "$SELF"'))
        self.assertLess(body.index('rm -f "$SELF"'), body.index("release_lock"))
        last_rm = max(i for i in range(len(body)) if body.startswith("rm -", i) and i < body.index("release_lock"))
        self.assertEqual(body.index('rm -f "$SELF"'), last_rm, "the script is the last managed file removed")

    def _lock_setup(self) -> tuple:
        self._exe(os.path.join(self.bin, "systemctl"), FAKES["systemctl"])  # a cleanup fake may be installed
        self._preinstall_xray()
        self.assertEqual(self._run().returncode, 0)
        self._cleanup_systemctl()
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        return state, os.path.join(state, "cleanup.lock")

    def test_cleanup_lock_without_pid_refused(self) -> None:
        """(P1-2) a lock dir with a missing or empty pid file is treated as
        held: refused, nothing changed, the lock stays."""
        state, lock = self._lock_setup()
        for body in (None, "", "abc\n"):
            with self.subTest(pid=body):
                shutil.rmtree(lock, ignore_errors=True)
                os.makedirs(lock)
                if body is not None:
                    with open(os.path.join(lock, "pid"), "w") as fh:
                        fh.write(body)
                before = self._tree()
                res = self._run_cleanup(["--remove", "vless-reality"])
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn("has no valid pid", res.stderr)
                self.assertEqual(self._tree(), before)
                self.assertEqual([f for f in os.listdir(state) if ".stale." in f], [])

    def _fake_mv(self, hook: str) -> None:
        """An mv wrapper that runs <hook> just before renaming cleanup.lock
        (the steal), then delegates to the real mv: a deterministic stand-in
        for another cleanup acting between observation and steal."""
        real = shutil.which("mv")
        self.assertTrue(real)
        self._exe(os.path.join(self.bin, "mv"), """#!/bin/sh
case "$1" in */cleanup.lock) %s ;; esac
exec %s "$@"
""" % (hook, real))

    def test_cleanup_lock_steal_dead_pid_reclaimed(self) -> None:
        """(P1-2) a stale lock (dead pid) is stolen by rename, not rm+mkdir;
        the removal proceeds, no .stale dir and no lock remain."""
        state, lock = self._lock_setup()
        self._fake_mv('echo "mv $*" >> "$FAKE_LOG/mv"')
        os.makedirs(lock)
        with open(os.path.join(lock, "pid"), "w") as fh:
            fh.write("999999999\n")
        res = self._run_cleanup(["--remove", "vless-reality"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("cleanup.lock.stale.", self._log("mv"), "the stale lock is renamed away")
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/homenet-xray/vless-reality.json")))
        self.assertFalse(os.path.exists(lock))
        if os.path.isdir(state):
            self.assertEqual([f for f in os.listdir(state) if "cleanup.lock" in f], [])

    def test_cleanup_lock_changed_before_steal_not_deleted(self) -> None:
        """(P1-2) the lock's pid changes between observation (dead) and the
        rename (another cleanup took it over): the lock is not deleted but
        put back, rc 1, nothing else changed."""
        state, lock = self._lock_setup()
        os.makedirs(lock)
        with open(os.path.join(lock, "pid"), "w") as fh:
            fh.write("999999999\n")
        self._fake_mv('printf "424242\\n" > "$1/pid"')
        before_files = self._snapshot()
        res = self._run_cleanup(["--remove", "vless-reality"])
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("another cleanup is already running", res.stderr)
        self.assertNotIn("homenet-deploy: done", res.stdout)
        self.assertTrue(os.path.isdir(lock), "the other cleanup's lock was deleted")
        self.assertEqual(open(os.path.join(lock, "pid")).read(), "424242\n")
        self.assertEqual([f for f in os.listdir(state) if ".stale." in f], [])
        after = self._snapshot()
        before_files.pop("var/lib/homenet-deploy/cleanup.lock/pid")
        after.pop("var/lib/homenet-deploy/cleanup.lock/pid")
        self.assertEqual(after, before_files)
        self.assertNotIn("stop", self._log("systemctl"))

    def test_cleanup_lock_release_only_own(self) -> None:
        """(P1-2) release_lock removes the lock only while it carries this
        cleanup's pid."""
        state, lock = self._lock_setup()
        self._exe(os.path.join(self.bin, "systemctl"), """#!/bin/sh
echo "$*" >> "$FAKE_LOG/systemctl"
[ "$1" = stop ] && printf '424242\\n' > "$HOMENET_DEPLOY_ROOT/var/lib/homenet-deploy/cleanup.lock/pid"
exit 0
""")
        res = self._run_cleanup(["--remove", "vless-reality"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(os.path.isdir(lock), "a lock now owned by another pid was removed")
        self.assertEqual(open(os.path.join(lock, "pid")).read(), "424242\n")

    def _restricted_path(self, tools, without) -> str:
        sysd = os.path.join(self.tmp.name, "sys-restricted")
        fake = os.path.join(self.tmp.name, "fake-restricted")
        os.makedirs(sysd)
        os.makedirs(fake)
        for t in tools:
            if t not in FAKES and t not in without:
                src = shutil.which(t)
                self.assertTrue(src, t)
                os.symlink(src, os.path.join(sysd, t))
        for name in FAKES:
            if name not in without:
                shutil.copy(os.path.join(self.bin, name), os.path.join(fake, name))
        return fake + ":" + sysd

    def test_cleanup_runs_without_deploy_only_tools(self) -> None:
        """(P2-1) cleanup keeps its narrower pre-check: no ss/ip/curl/unzip/
        cmp/od/head/mktemp is needed."""
        self._deploy_both()
        self._cleanup_systemctl()
        tools = ["sha256sum", "awk", "sed", "grep", "date", "mkdir", "chmod", "cat", "rm", "rmdir", "mv"]
        path = self._restricted_path(tools, ("ss", "ip", "curl", "unzip"))
        sh = shutil.which("sh")
        env = {"PATH": path, "HOMENET_DEPLOY_ROOT": self.root, "FAKE_LOG": self.log, "LC_ALL": "C"}
        res = subprocess.run([sh, SCRIPT, "--uninstall"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(res.stdout.rstrip().endswith("homenet-deploy: done"))
        self.assertFalse(os.path.exists(os.path.join(self.root, "var/lib/homenet-deploy")))

    def test_cleanup_empty_values_rejected(self) -> None:
        """(P2-2) --remove "" and --vps-id "" are rejected (rc 1, clear
        message), nothing changed."""
        self._preinstall_xray()
        self.assertEqual(self._run().returncode, 0)
        self._cleanup_systemctl()
        before = self._tree()
        cases = (
            (["--remove", ""], "invalid --remove protocol"),
            (["--remove", "", "--vps-id", "7"], "invalid --remove protocol"),
            (["--remove", "vless-reality", "--vps-id", ""], "invalid --vps-id"),
            (["--remove", "hysteria2", "--vps-id", ""], "invalid --vps-id"),
            (["--uninstall", "--vps-id", ""], "--vps-id is only valid with --remove"),
        )
        for args, msg in cases:
            with self.subTest(args=args):
                res = self._run_cleanup(args)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertEqual(res.stderr, "homenet-deploy: ERROR %s\n" % msg)
                self.assertEqual(res.stdout, "")
                self.assertEqual(self._tree(), before)
        self.assertEqual(self._log("systemctl").count("stop"), 0)

    # ---- hysteria2 certificate name: .internal default, --sni, legacy .local ----

    def _hy2_host(self) -> str:
        env = open(os.path.join(self.root, "var/lib/homenet-deploy/hysteria2.env"), encoding="utf-8").read()
        return re.search(r"^HOST=(.*)$", env, re.M).group(1)

    def _hy2_node(self) -> dict:
        return [n for n in self._export()["nodes"] if n["protocol"] == "hysteria2"][0]

    def _sni_args(self, sni: str) -> list:
        args = list(HY2_ARGS)
        args[5] = sni
        return args

    def _legacy_local_set(self, host: str) -> None:
        """A sealed hysteria2 set exactly as the pre-.internal script left
        it (random .local name), made with the same fake xray."""
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        os.makedirs(state, exist_ok=True)
        xray = os.path.join(self.root, "usr/local/lib/homenet-xray/xray")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "FAKE_LOG": self.log, "LC_ALL": "C"}
        subprocess.run([xray, "tls", "cert", "--json=false", "--domain=" + host, "--name=" + host, "--org=" + host,
                        "--expire=87600h", "--file=" + os.path.join(state, "hy2")], env=env, check=True)
        auth = "SynthHy2AuthLegacy" + "0" * 25
        with open(os.path.join(state, "hysteria2.env"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("HOST=%s\nAUTH=%s\n" % (host, auth))
        s = {f: open(os.path.join(state, f), "rb").read() for f in ("hysteria2.env", "hy2.crt", "hy2.key")}
        seal = "HOST=%s\nFP=%s\nKEY=%s\nENV=%s\n" % (host, hashlib.sha256(s["hy2.crt"]).hexdigest(),
                                                   hashlib.sha256(s["hy2.key"]).hexdigest(),
                                                   hashlib.sha256(s["hysteria2.env"]).hexdigest())
        with open(os.path.join(state, "hy2.ok"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(seal)
        for f in ("hysteria2.env", "hy2.crt", "hy2.key", "hy2.ok"):
            os.chmod(os.path.join(state, f), 0o600)
        os.truncate(os.path.join(self.log, "xray-tls"), 0)

    def _hy2_files(self) -> dict:
        snap = self._snapshot()
        return {k: v for k, v in snap.items() if os.path.basename(k) in ("hysteria2.env", "hy2.crt", "hy2.key", "hy2.ok")}

    def _fake_mv_race(self, hook_steal: str, hook_restore: str) -> None:
        """mv wrapper: <hook_steal> runs before the steal rename of
        cleanup.lock (the observed pid changes), the real mv runs, then
        <hook_restore> runs (another cleanup creates cleanup.lock right
        after the steal); any later mv touching a cleanup.lock.stale path
        first creates cleanup.lock if absent (the TOCTOU window of a
        check-then-mv restore)."""
        real = shutil.which("mv")
        self.assertTrue(real)
        self._exe(os.path.join(self.bin, "mv"), """#!/bin/sh
echo "mv $*" >> "$FAKE_LOG/mv"
L="$HOMENET_DEPLOY_ROOT/var/lib/homenet-deploy/cleanup.lock"
case "$1" in
  */cleanup.lock) %s; %s "$@"; rc=$?; %s; exit $rc ;;
esac
case "$*" in
  *cleanup.lock.stale.*) [ -e "$L" ] || { mkdir "$L"; printf '434343\\n' > "$L/pid"; } ;;
esac
exec %s "$@"
""" % (hook_steal, real, hook_restore, real))

    def test_cleanup_lock_restore_never_nests(self) -> None:
        """(a) the moved-away lock is never moved INTO a cleanup.lock that
        appeared meanwhile: rc 1, cleanup.lock holds only a pid file (the
        replacing cleanup's), no .stale directory remains, nothing else
        changed. before-restore: the lock appears between an existence
        check and the restore; after-steal: right after the steal."""
        for when, restore, want in (("before-restore", ":", "424242\n"),
                                     ("after-steal", 'mkdir "$L"; printf "434343\\n" > "$L/pid"', "434343\n")):
            with self.subTest(when=when):
                state, lock = self._lock_setup()
                os.makedirs(lock)
                with open(os.path.join(lock, "pid"), "w") as fh:
                    fh.write("999999999\n")
                self._fake_mv_race('printf "424242\\n" > "$1/pid"', restore)
                before = self._snapshot()
                before.pop("var/lib/homenet-deploy/cleanup.lock/pid")
                res = self._run_cleanup(["--remove", "vless-reality"])
                os.remove(os.path.join(self.bin, "mv"))
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn("another cleanup is already running", res.stderr)
                self.assertTrue(os.path.isdir(lock))
                self.assertEqual(os.listdir(lock), ["pid"], "a lock directory nested inside cleanup.lock")
                self.assertEqual(open(os.path.join(lock, "pid")).read(), want)
                self.assertEqual([f for f in os.listdir(state) if ".stale." in f], [])
                after = self._snapshot()
                after.pop("var/lib/homenet-deploy/cleanup.lock/pid")
                self.assertEqual(after, before)
                self.assertNotIn("stop", self._log("systemctl"))
                shutil.rmtree(lock)

    def test_cleanup_uninstall_removes_stale_lock_dirs(self) -> None:
        """(c) --uninstall removes leftover cleanup.lock.stale.* directories
        so the state directory itself can be removed."""
        self._deploy_both()
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        for n in ("12345", "67890"):
            d = os.path.join(state, "cleanup.lock.stale." + n)
            os.makedirs(d)
            with open(os.path.join(d, "pid"), "w") as fh:
                fh.write("999999999\n")
        self._cleanup_systemctl()
        res = self._run_cleanup(["--uninstall"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(res.stdout.rstrip().endswith("homenet-deploy: done"))
        self.assertFalse(os.path.exists(state))
        with open(SCRIPT, encoding="utf-8") as fh:  # v3.0.0: assertions read the script under test
            text = fh.read()
        body = text[text.index("remove_shared() {"):text.index("do_remove() {")]
        self.assertIn('rm -rf "$STATE_DIR"/cleanup.lock.stale.*', body)
        self.assertLess(body.index('rm -rf "$STATE_DIR"/cleanup.lock.stale.*'), body.index('rm -f "$SELF"'))

    def test_cleanup_uninstall_removes_stray_staging_copies(self) -> None:
        """(v1.4 P1) stray router-upload staging copies deploy-node.sh.new and
        acme-renew.sh.new (left when the best-effort rm after a failed sha
        check also failed) are removed by --uninstall, so the state directory
        goes; an unrelated *.new file elsewhere stays."""
        self._deploy_both()
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        for n in ("deploy-node.sh.new", "acme-renew.sh.new"):
            with open(os.path.join(state, n), "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n# partial upload\n")
        other = os.path.join(self.root, "etc/unrelated.new")
        os.makedirs(os.path.dirname(other), exist_ok=True)
        with open(other, "w", encoding="utf-8") as fh:
            fh.write("keep\n")
        self._cleanup_systemctl()
        res = self._run_cleanup(["--uninstall"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(res.stdout.rstrip().endswith("homenet-deploy: done"))
        self.assertFalse(os.path.exists(state), res.stdout)
        self.assertEqual(open(other, encoding="utf-8").read(), "keep\n")
        snap = self._snapshot()
        again = self._run_cleanup(["--uninstall"])
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(self._snapshot(), snap)
        with open(SCRIPT, encoding="utf-8") as fh:  # v3.0.0: assertions read the script under test
            text = fh.read()
        body = text[text.index("remove_shared() {"):text.index("do_remove() {")]
        line = 'rm -f "$STATE_DIR/deploy-node.sh.new" "$STATE_DIR/acme-renew.sh.new"'
        self.assertIn(line, body)
        self.assertLess(body.index(line), body.index('rm -f "$SELF"'))
        acme = text[text.index("remove_acme() {"):text.index("remove_shared() {")]
        self.assertIn('"$STATE_DIR/acme-renew.sh.new"', acme)

    def test_cleanup_remove_wstls_removes_stray_acme_staging_copy(self) -> None:
        """(v1.4 P1) --remove vless-ws-tls drops acme-renew.sh.new with the
        renewal state (remove_acme); deploy-node.sh.new is the next upload's
        and stays for the router's own mv."""
        self._preinstall_xray()
        self._wstls_cert()
        self.assertEqual(self._run(self._wstls_args()).returncode, 0)
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        for n in ("acme-renew.sh", "acme-renew.sh.new"):
            with open(os.path.join(state, n), "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n")
        self._cleanup_systemctl()
        res = self._run_cleanup(["--remove", "vless-ws-tls", "--vps-id", "7"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(os.path.exists(os.path.join(state, "acme-renew.sh.new")))
        self.assertFalse(os.path.exists(os.path.join(state, "acme-renew.sh")))

    def test_cleanup_duplicate_vps_id_rejected(self) -> None:
        """A repeated --vps-id is refused like a repeated --remove: rc 1,
        nothing changed."""
        self._preinstall_xray()
        self.assertEqual(self._run().returncode, 0)
        self._cleanup_systemctl()
        before = self._tree()
        for args in (["--remove", "vless-reality", "--vps-id", "7", "--vps-id", "7"],
                     ["--remove", "hysteria2", "--vps-id", "7", "--vps-id", "8"],
                     ["--vps-id", "7", "--vps-id", "7", "--remove", "vless-reality"]):
            with self.subTest(args=args):
                res = self._run_cleanup(args)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertEqual(res.stderr, "homenet-deploy: ERROR duplicate --vps-id\n")
                self.assertEqual(res.stdout, "")
                self.assertEqual(self._tree(), before)
        self.assertEqual(self._log("systemctl").count("stop"), 0)

    # ---- v1.3 B2: vless-ws-tls (VLESS + WS / XHTTP + TLS behind a CDN) ----

    def _wstls_args(self, transport="ws", host=WSTLS_HOST, path="/edge-a1") -> list:
        return ["--protocol", "vless-ws-tls", "--port", "443", "--host", host, "--path", path, "--transport", transport,
                "--node-name", "jp3", "--region", "JP", "--vps-id", "7"]

    def _wstls_pair(self, tag: str) -> tuple:
        """A throwaway pair for WSTLS_HOST made in-test (one per tag)."""
        if not shutil.which("openssl"):
            # CI images ship openssl: a missing one there is a broken runner,
            # not a reason to skip the vless-ws-tls coverage (v1.4 P1)
            if os.environ.get("CI"):
                self.fail("openssl is required for the vless-ws-tls tests when CI is set")
            self.skipTest("vless-ws-tls checks the pair with openssl")
        d = os.path.join(self.tmp.name, "pairs", tag)
        if not os.path.exists(os.path.join(d, "crt")):
            make_pair(d, WSTLS_HOST)
        return os.path.join(d, "crt"), os.path.join(d, "key")

    def _wstls_cert(self, tag="one", key_tag=None) -> None:
        """The operator's own certificate and key for WSTLS_HOST (made
        in-test); key_tag puts another pair's key beside it (mismatch)."""
        install_fake_openssl(self.bin)
        crt, _ = self._wstls_pair(tag)
        _, key = self._wstls_pair(key_tag or tag)
        d = os.path.join(self.root, "etc/homenet-xray/tls")
        os.makedirs(d, exist_ok=True)
        shutil.copy(crt, os.path.join(d, WSTLS_HOST + ".crt"))
        shutil.copy(key, os.path.join(d, WSTLS_HOST + ".key"))

    def _encrypt_key(self, key: str, form: str) -> str:
        """A passphrase-protected copy of key: PKCS#8 or traditional PEM."""
        out = key + "." + form
        args = ["openssl", "pkey", "-in", key, "-out", out, "-aes256", "-passout", "pass:p1-test-only"]
        if form == "traditional":
            args.insert(2, "-traditional")
        subprocess.run(args, check=True, capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
        head = open(out, encoding="utf-8").read()
        self.assertIn("ENCRYPTED", head)
        return out
