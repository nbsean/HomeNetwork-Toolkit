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
        args[3] = "24443"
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
        for i, bad in ((5, "a;b.com"), (7, "x.com:443;id"), (9, "Bad"), (11, "XX"), (3, "80"), (13, "07"), (1, "tuic"), (1, "anytls")):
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

    # ---- Stage 4 PR-C ----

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

    def test_vless_reality_output_unchanged(self) -> None:
        """Same input -> the same Xray config, unit and nodes as the
        pre-PR-C deploy-vless-reality.sh (frozen golden bytes)."""
        self._preinstall_xray()
        res = self._run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("firewall:", res.stdout)
        env = open(os.path.join(self.root, "var/lib/homenet-deploy/reality.env"), encoding="utf-8").read()
        sid = re.search(r"^SID=([0-9a-f]{16})$", env, re.M).group(1)
        v = {"uuid": UUID, "priv": PRIV, "pub": PUB, "sid": sid}
        self.assertEqual(open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), encoding="utf-8").read(), VLESS_CONF_GOLDEN % v)
        self.assertEqual(open(os.path.join(self.root, "etc/systemd/system/homenet-xray-reality.service"), encoding="utf-8").read(), VLESS_UNIT_GOLDEN)
        doc = self._export()
        nodes = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"))
        self.assertEqual(nodes, VLESS_NODES_GOLDEN % v)
        self.assertEqual(hashlib.sha256(nodes.encode()).hexdigest(), doc["nodes_sha256"])
        self.assertIn("-Hltn", self._log("ss"))
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/homenet-xray/hysteria2.json")))

    def test_hysteria2_deploy_idempotent_client_only_export(self) -> None:
        self._preinstall_xray()
        self._fw("none")
        first = self._run(HY2_ARGS, port="8443")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue(first.stdout.rstrip().endswith("homenet-deploy: done"))
        self.assertIn("restart homenet-xray-hy2.service", self._log("systemctl"))
        self.assertIn("-Hlun", self._log("ss"))
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        env = open(os.path.join(state, "hysteria2.env"), encoding="utf-8").read()
        host = re.search(r"^HOST=(.*)$", env, re.M).group(1)
        auth = re.search(r"^AUTH=(.*)$", env, re.M).group(1)
        self.assertRegex(host, HOST_INTERNAL_RE)
        self.assertRegex(auth, r"^[A-Za-z0-9_-]{43}$")
        tls = self._log("xray-tls")
        self.assertIn("--domain=%s " % host, tls)
        self.assertIn("--name=%s " % host, tls, "CN is the random name, never the xray default")
        self.assertIn("--json=false", tls)
        for f in ("hy2.crt", "hy2.key", "hysteria2.env"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(state, f)).st_mode), 0o600, f)
        crt = open(os.path.join(state, "hy2.crt"), "rb").read()
        fp = hashlib.sha256(crt).hexdigest()

        conf = json.loads(open(os.path.join(self.root, "etc/homenet-xray/hysteria2.json"), encoding="utf-8").read())
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, "etc/homenet-xray/hysteria2.json")).st_mode), 0o600)
        ib = conf["inbounds"][0]
        self.assertEqual((ib["protocol"], ib["port"], ib["settings"]["version"], ib["settings"]["clients"]), ("hysteria", 8443, 2, [{"auth": auth}]))
        ss = ib["streamSettings"]
        self.assertEqual((ss["network"], ss["hysteriaSettings"], ss["security"], ss["tlsSettings"]["alpn"]), ("hysteria", {"version": 2}, "tls", ["h3"]))
        self.assertEqual(ss["tlsSettings"]["certificates"], [{"certificateFile": "/var/lib/homenet-deploy/hy2.crt", "keyFile": "/var/lib/homenet-deploy/hy2.key"}])
        self.assertEqual(conf["outbounds"], [{"protocol": "freedom", "tag": "direct"}], "default freedom outbound, no allow rules")
        unit = open(os.path.join(self.root, "etc/systemd/system/homenet-xray-hy2.service"), encoding="utf-8").read()
        self.assertIn("-config /etc/homenet-xray/hysteria2.json", unit)

        raw = open(os.path.join(self.root, "etc/homenet-export/nodes.v1.json"), encoding="utf-8").read()
        for bad in ("PRIVATE KEY", "BEGIN", "private", "cert", "key\"", "U1lOVEhLRVk", "insecure", "skip-cert"):
            self.assertNotIn(bad, raw)
        doc = json.loads(raw)
        canon = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"))
        self.assertEqual(hashlib.sha256(canon.encode()).hexdigest(), doc["nodes_sha256"])
        self.assertEqual(doc["nodes"], [{"fingerprint": fp, "name": "jp2", "password": auth, "port": "8443", "protocol": "hysteria2",
                                         "region": "JP", "server": "198.51.100.20", "sni": host}])
        self.assertIn("homenet-deploy: firewall: unknown udp/8443", first.stdout)
        for out in (first.stdout, first.stderr):
            self.assertNotIn(auth, out)
            self.assertNotIn("U1lOVEhLRVk", out)

        snap = self._snapshot()
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        os.truncate(os.path.join(self.log, "xray-tls"), 0)
        second = self._run(HY2_ARGS, port="8443")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("service unchanged", second.stdout)
        self.assertIn("export unchanged", second.stdout)
        self.assertEqual(self._snapshot(), snap, "second run changed files (credentials reused, not rotated)")
        self.assertNotIn("tls cert", self._log("xray-tls"), "no new certificate on a re-run")
        self.assertIn("tls hash", self._log("xray-tls"), "pin re-derived from the kept certificate")
        self.assertNotIn("restart", self._log("systemctl"))

    def test_both_protocols_side_by_side_in_one_export(self) -> None:
        self._preinstall_xray()
        self._fw("none")
        self.assertEqual(self._run().returncode, 0)
        vless_conf = open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), encoding="utf-8").read()
        res = self._run(HY2_ARGS, port="8443")
        self.assertEqual(res.returncode, 0, res.stderr)
        doc = self._export()
        self.assertEqual([n["protocol"] for n in doc["nodes"]], ["vless-reality", "hysteria2"])
        self.assertEqual(open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), encoding="utf-8").read(), vless_conf)
        self.assertNotIn("restart homenet-xray-reality.service", self._log("systemctl").split("restart homenet-xray-hy2.service")[-1])
        clash = list(HY2_ARGS)
        clash[9] = "jp1"
        dup = self._run(clash, port="8443")
        self.assertNotEqual(dup.returncode, 0)
        self.assertIn("node name already used", dup.stderr)

    def test_hysteria2_rejects_sni_dest_and_bad_args(self) -> None:
        self._preinstall_xray()
        for i, bad in ((5, "a;b.com"), (7, "www.example.com:443"), (3, "80"), (9, "Bad"), (1, "Hysteria2")):
            args = list(HY2_ARGS)
            args[i] = bad
            res = self._run(args, port="8443")
            self.assertNotEqual(res.returncode, 0, bad)
            self.assertFalse(os.path.exists(os.path.join(self.root, "etc/homenet-xray/hysteria2.json")))
        self.assertEqual(self._log("xray-tls"), "")

    def test_hysteria2_firewall_report_only(self) -> None:
        for kind, want in (("ufw-open", "ok"), ("ufw-closed", "action_required"), ("nft-closed", "action_required"),
                           ("nft-open", "ok"), ("iptables-closed", "action_required"), ("none", "unknown")):
            with self.subTest(kind=kind):
                self._preinstall_xray()
                self._fw(kind)
                fw = os.path.join(self.log, "fw")
                if os.path.exists(fw):
                    os.remove(fw)
                res = self._run(HY2_ARGS, port="8443")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("homenet-deploy: firewall: %s udp/8443" % want, res.stdout)
                calls = self._log("fw").split("\n")
                allowed = {"ufw status", "nft list ruleset", "iptables -S INPUT", ""}
                self.assertEqual(set(calls) - allowed, set(), "only read-only firewall queries")

    def test_script_safety_asserts(self) -> None:
        text = open(SCRIPT, encoding="utf-8").read()
        low = text.lower()
        # v1.3 A3h: openssl only checks the vless-ws-tls pair and handshake
        # (pair_ok / tls_ok / tls_cert_hook); it never makes a certificate
        lo = low.index("# v1.3 a3h: the certificate's public key must be the key's")
        hi = low.index("\n}\n", low.index("tls_cert_hook() {")) + 3
        self.assertNotIn("openssl", low[:lo] + low[hi:])
        for verb in ("openssl req", "openssl genpkey", "openssl ecparam", "openssl genrsa", "-newkey"):
            self.assertNotIn(verb, low, "openssl never creates a certificate or key")
        self.assertNotIn("--open-firewall", low)
        self.assertNotIn("finalrules", low)
        self.assertNotIn('"action": "allow"', low)
        for net in ("10.0.0.0", "10.240.", "172.16.", "192.168.", "100.64.", "fc00::", "fe80::", "127.0.0.0"):
            self.assertNotIn(net, text, "no private-network allow rule")
        for dom in VENDOR_DOMAINS:
            self.assertNotIn(dom, low, "no impersonated vendor domain")
        self.assertNotIn("skip-cert-verify", low)
        self.assertNotIn("insecure", low)
        for verb in ("ufw allow", "ufw insert", "nft add", "nft insert", "iptables -a", "iptables -i ", "firewall-cmd"):
            self.assertNotIn(verb, low, "firewall is never modified")
        self.assertNotIn("tuic", low)
        self.assertNotIn("anytls", low)
        check = text.index("for t in sha256sum awk sed od head mktemp systemctl ss ip cmp; do")
        self.assertNotIn("openssl", text[check:text.index("done", check)])

    # ---- PR-C review P1: upgrade from the released deploy-vless-reality.sh ----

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

    def test_legacy_fixture_is_the_released_script(self) -> None:
        data = open(LEGACY_SCRIPT, "rb").read()
        self.assertEqual(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest(), LEGACY_BLOB)

    def test_upgrade_legacy_vless_then_hy2_keeps_both_nodes(self) -> None:
        """(a) released script deploys vless jp1, then hy2 jp2: both nodes,
        the vless node byte for byte."""
        old = self._legacy_deployed()
        vless = self._nodes_bytes(old)[1:-1]
        vconf = open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), "rb").read()
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        res = self._run(HY2_ARGS, port="8443")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("homenet-deploy: existing export migrated to per-protocol state", res.stdout)
        self.assertLessEqual(len(res.stdout.splitlines()), 8, "fits the router's 8-line remote log")
        raw = open(os.path.join(self.root, EXPORT_REL), "rb").read()
        nodes = self._nodes_bytes(raw)
        self.assertTrue(nodes.startswith(b"[" + vless + b",{"), nodes[:60])
        doc = json.loads(raw)
        self.assertEqual([(n["protocol"], n["name"]) for n in doc["nodes"]], [("vless-reality", "jp1"), ("hysteria2", "jp2")])
        self.assertEqual(hashlib.sha256(nodes).hexdigest(), doc["nodes_sha256"])
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        self.assertEqual(open(os.path.join(state, "node.vless-reality.json"), "rb").read(), vless + b"\n")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(state, "node.vless-reality.json")).st_mode), 0o600)
        self.assertFalse(os.path.exists(os.path.join(state, "node.migrating")))
        self.assertEqual(open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), "rb").read(), vconf)
        self.assertNotIn("homenet-xray-reality", self._log("systemctl"), "the vless service is not touched")
        again = self._run(HY2_ARGS, port="8443")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertNotIn("migrated", again.stdout, "migration runs once")
        self.assertIn("export unchanged", again.stdout)

    def test_upgrade_legacy_vless_same_name_hy2_refused(self) -> None:
        """(b) released script deploys vless jp1, then hy2 jp1: refused,
        nothing changes."""
        self._legacy_deployed()
        before = self._tree()
        clash = list(HY2_ARGS)
        clash[9] = "jp1"
        res = self._run(clash, port="8443")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("node name already used by another protocol", res.stderr)
        self.assertNotIn("homenet-deploy: done", res.stdout)
        self.assertEqual(self._tree(), before, "a refused deploy changes nothing (export included)")
        self.assertEqual(self._log("xray-tls"), "")

    def test_upgrade_legacy_vless_redeploy_byte_identical(self) -> None:
        """(c) released script, then the new script with the same vless
        arguments: config, unit and export stay byte for byte."""
        old = self._legacy_deployed()
        files = ("etc/homenet-xray/vless-reality.json", "etc/systemd/system/homenet-xray-reality.service", EXPORT_REL,
                 "var/lib/homenet-deploy/reality.env")
        want = {f: open(os.path.join(self.root, f), "rb").read() for f in files}
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        res = self._run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("service unchanged", res.stdout)
        self.assertIn("export unchanged", res.stdout)
        self.assertEqual({f: open(os.path.join(self.root, f), "rb").read() for f in files}, want)
        self.assertEqual(want[EXPORT_REL], old)
        env = want["var/lib/homenet-deploy/reality.env"].decode()
        sid = re.search(r"^SID=([0-9a-f]{16})$", env, re.M).group(1)
        v = {"uuid": UUID, "priv": PRIV, "pub": PUB, "sid": sid}
        self.assertEqual(want["etc/homenet-xray/vless-reality.json"].decode(), VLESS_CONF_GOLDEN % v)
        self.assertEqual(self._nodes_bytes(old).decode(), VLESS_NODES_GOLDEN % v)
        self.assertNotIn("restart", self._log("systemctl"))

    def test_upgrade_rejects_corrupt_legacy_export_unchanged(self) -> None:
        """(d) only an export, no fragment, and the export is unreadable or
        fails nodes_sha256: exit non-zero, no file changes."""
        old = self._legacy_deployed()
        nodes = self._nodes_bytes(old)
        node = nodes[1:-1]

        def resum(new_nodes: bytes) -> bytes:
            """The same export with other nodes and a correct nodes_sha256:
            refused by the node checks, not by the checksum."""
            body = old.replace(nodes, new_nodes)
            return re.sub(rb'"nodes_sha256":"[0-9a-f]{64}"', b'"nodes_sha256":"%s"' % hashlib.sha256(new_nodes).hexdigest().encode(), body)

        tampered = old.replace(b'"port":"443"', b'"port":"444"')
        self.assertNotEqual(tampered, old)
        cases = {
            "truncated": old[:-40] + b"\n",
            "sha_mismatch": tampered,
            "not_json": b"garbage\n",
            "two_lines": old + old,
            "unknown_key": resum(b"[" + node.replace(b'{"fingerprint":"chrome",', b'{"extra":"x","fingerprint":"chrome",') + b"]"),
            "unknown_protocol": resum(b"[" + node.replace(b'"vless-reality"', b'"tuic"') + b"]"),
            "dup_protocol": resum(b"[" + node + b"," + node.replace(b'"jp1"', b'"jp9"') + b"]"),
            "injection": resum(b"[" + node.replace(b'"name":"jp1"', b'"name":"jp1\\";id;\\""') + b"]"),
        }
        export = os.path.join(self.root, EXPORT_REL)
        for kind, body in cases.items():
            for args, port in ((HY2_ARGS, "8443"), (ARGS, "443")):
                with self.subTest(kind=kind, proto=args[1]):
                    with open(export, "wb") as fh:
                        fh.write(body)
                    before = self._tree()
                    res = self._run(args, port=port)
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("not migrated, nothing changed", res.stderr)
                    self.assertNotIn("homenet-deploy: done", res.stdout)
                    self.assertEqual(self._tree(), before, kind)
                    if kind in ("unknown_key", "unknown_protocol", "dup_protocol", "injection"):
                        self.assertNotIn("sha256 mismatch", res.stderr, "reached the node checks")

    def test_upgrade_interrupted_migration_is_redone(self) -> None:
        old = self._legacy_deployed()
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        open(os.path.join(state, "node.migrating"), "w").close()
        with open(os.path.join(state, "node.vless-reality.json"), "w") as fh:
            fh.write('{"half":"')
        res = self._run(HY2_ARGS, port="8443")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("migrated", res.stdout)
        self.assertFalse(os.path.exists(os.path.join(state, "node.migrating")))
        self.assertEqual(open(os.path.join(state, "node.vless-reality.json"), "rb").read(), self._nodes_bytes(old)[1:-1] + b"\n")
        self.assertEqual([n["protocol"] for n in self._export()["nodes"]], ["vless-reality", "hysteria2"])

    def test_upgrade_legacy_state_without_export_refuses_hy2(self) -> None:
        self._legacy_deployed()
        os.remove(os.path.join(self.root, EXPORT_REL))
        before = self._tree()
        res = self._run(HY2_ARGS, port="8443")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("redeploy --protocol vless-reality first", res.stderr)
        self.assertEqual(self._tree(), before)
        res = self._run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self._run(HY2_ARGS, port="8443").returncode, 0)
        self.assertEqual([n["name"] for n in self._export()["nodes"]], ["jp1", "jp2"])

    # ---- PR-C review P2-1: hysteria2 credential set switched as a whole ----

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

    def test_hysteria2_partial_or_mismatched_state_regenerated(self) -> None:
        """Strategy: an unsealed or mismatched set is never reused; the whole
        set is replaced (and reported), never a half-old one."""
        self._preinstall_xray()
        self._fw("none")
        self.assertEqual(self._run(HY2_ARGS, port="8443").returncode, 0)
        good = self._hy2_set()
        self._assert_hy2_consistent(good)
        state = os.path.join(self.root, "var/lib/homenet-deploy")

        def drop(f):
            return lambda: os.remove(os.path.join(state, f))

        def put(f, body):
            def w():
                with open(os.path.join(state, f), "wb") as fh:
                    fh.write(body)
            return w

        other = good["hy2.crt"].replace(b"U1lOVEhDRVJU", b"U1lOVEhDRVJV")
        crashes = {
            "no_seal": drop("hy2.ok"),
            "no_key": drop("hy2.key"),
            "no_cert": drop("hy2.crt"),
            "no_env": drop("hysteria2.env"),
            "foreign_cert": put("hy2.crt", other),
            "foreign_key": put("hy2.key", b"-----BEGIN PRIVATE" + b" KEY-----\nU1lOVEhLRVkx\n"),
            "env_edited": put("hysteria2.env", good["hysteria2.env"].replace(b"AUTH=", b"AUTH=x", 1)[:-2] + b"\n"),
            "seal_only": lambda: [os.remove(os.path.join(state, f)) for f in ("hy2.crt", "hy2.key", "hysteria2.env")],
            "staging_left": lambda: (drop("hy2.ok")(), os.makedirs(os.path.join(state, ".hy2.AbCdEf")),
                                     put(".hy2.AbCdEf/hy2.key", b"x")()),
        }
        prev = good
        for kind, crash in crashes.items():
            with self.subTest(kind=kind):
                crash()
                os.truncate(os.path.join(self.log, "xray-tls"), 0)
                res = self._run(HY2_ARGS, port="8443")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("hysteria2 state incomplete or inconsistent: replaced by a new hysteria2 certificate", res.stdout)
                self.assertIn("tls cert", self._log("xray-tls"))
                now = self._hy2_set()
                self._assert_hy2_consistent(now)
                self.assertNotEqual(now["hysteria2.env"], prev["hysteria2.env"], "a new set, not a half-old one")
                self.assertIn("service restarted", res.stdout)
                prev = now
        snap = self._snapshot()
        res = self._run(HY2_ARGS, port="8443")
        self.assertIn("service unchanged", res.stdout)
        self.assertEqual(self._snapshot(), snap, "a sealed set is reused")

    def test_pinned_version_and_hashes_shape(self) -> None:
        text = open(SCRIPT, encoding="utf-8").read()
        self.assertRegex(text, r'(?m)^XRAY_VERSION="v\d+\.\d+\.\d+"$')
        self.assertRegex(text, r'(?m)^XRAY_SHA256_64="[0-9a-f]{64}"$')
        self.assertRegex(text, r'(?m)^XRAY_SHA256_ARM64="[0-9a-f]{64}"$')
        self.assertIn('[ "$GOT" = "$WANT" ] || die', text)

    # ---- PR: cleanup modes (--remove / --uninstall), operator-only ----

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
        text = open(SCRIPT, encoding="utf-8").read()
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

    def test_deploy_missing_tool_wins_over_bad_args(self) -> None:
        """(P2-1) base precedence: on the deploy path the tool pre-check runs
        before argument parsing, so a missing tool is reported even when the
        arguments are invalid, and nothing changes."""
        tools = ["sha256sum", "awk", "sed", "od", "head", "mktemp", "cmp", "mkdir", "chmod", "cat", "grep",
                 "tr", "date", "dirname", "rm", "cp", "mv", "uname"]
        path = self._restricted_path(tools, ("ss",))
        sh = shutil.which("sh")
        bad = (["--protocol", "tuic"], list(ARGS[:3]) + ["80"] + list(ARGS[4:]), ["--bogus", "x"], ["--port"])
        before = self._tree()
        for args in bad:
            with self.subTest(args=args):
                env = {"PATH": path, "HOMENET_DEPLOY_ROOT": self.root, "FAKE_LOG": self.log, "LC_ALL": "C"}
                res = subprocess.run([sh, SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(res.stderr, "homenet-deploy: ERROR missing tool: ss\n")
                self.assertEqual(self._tree(), before)
        # with every tool present the same invocations report the argument
        res = self._run(["--protocol", "tuic"])
        self.assertIn("invalid --protocol", res.stderr)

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

    def test_hysteria2_fresh_default_name_is_internal(self) -> None:
        """A fresh hysteria2 deploy (the router's --sni '') names the
        certificate [a-z][a-z0-9]{7,11}.internal, never .local."""
        self._preinstall_xray()
        self._fw("none")
        res = self._run(HY2_ARGS, port="8443")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("new hysteria2 certificate (random neutral name) and auth created", res.stdout)
        host = self._hy2_host()
        self.assertRegex(host, HOST_INTERNAL_RE)
        self.assertNotRegex(host, HOST_RE)
        self.assertIn("--domain=%s " % host, self._log("xray-tls"))
        self._assert_hy2_consistent(self._hy2_set())
        self.assertEqual(self._hy2_node()["sni"], host)

    def test_hysteria2_legacy_local_set_kept_byte_identical(self) -> None:
        """No silent rotation: a sealed set with a legacy .local name is
        still valid and reused; cert, key, env, seal, export fingerprint and
        sni stay byte-identical and a redeploy restarts nothing."""
        self._preinstall_xray()
        self._fw("none")
        host = "lgcyhost01.local"
        self.assertRegex(host, HOST_RE)
        self._legacy_local_set(host)
        before = self._hy2_files()
        crt = before["var/lib/homenet-deploy/hy2.crt"][0]
        first = self._run(HY2_ARGS, port="8443")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertNotIn("hysteria2 certificate", first.stdout, "the legacy set is not replaced")
        self.assertNotIn("tls cert", self._log("xray-tls"))
        self.assertEqual(self._hy2_files(), before, "legacy set changed (bytes, mtime or mode)")
        node = self._hy2_node()
        self.assertEqual((node["sni"], node["fingerprint"]), (host, hashlib.sha256(crt).hexdigest()))
        snap = self._snapshot()
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        os.truncate(os.path.join(self.log, "xray-tls"), 0)
        again = self._run(HY2_ARGS, port="8443")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("service unchanged", again.stdout)
        self.assertIn("export unchanged", again.stdout)
        self.assertEqual(self._snapshot(), snap, "redeploy over a legacy .local set changed files")
        self.assertNotIn("restart", self._log("systemctl"))
        self.assertNotIn("tls cert", self._log("xray-tls"))
        self.assertEqual(self._hy2_node(), node)

    def test_hysteria2_remove_or_uninstall_then_deploy_is_internal(self) -> None:
        """A legacy .local set is replaced only after the operator removed
        it: --remove hysteria2 or --uninstall, then deploy -> .internal."""
        for mode in (["--remove", "hysteria2"], ["--uninstall"]):
            with self.subTest(mode=mode):
                self._preinstall_xray()
                self._fw("none")
                self._legacy_local_set("lgcyhost02.local")
                self.assertEqual(self._run(HY2_ARGS, port="8443").returncode, 0)
                self.assertEqual(self._hy2_host(), "lgcyhost02.local")
                self._exe(os.path.join(self.bin, "systemctl"), FAKES["systemctl"])
                res = self._run_cleanup(mode)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertFalse(os.path.exists(os.path.join(self.root, "var/lib/homenet-deploy/hysteria2.env")))
                self._preinstall_xray()
                res = self._run(HY2_ARGS, port="8443")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("new hysteria2 certificate (random neutral name)", res.stdout)
                self.assertRegex(self._hy2_host(), HOST_INTERNAL_RE)
                self.assertEqual(self._hy2_node()["sni"], self._hy2_host())

    def test_hysteria2_custom_sni_lifecycle(self) -> None:
        """--sni X (operator-only): fresh -> set named X; the same X again
        and then --sni '' reuse it unchanged; a different X replaces the
        whole set (new pin, reported)."""
        self._preinstall_xray()
        self._fw("none")
        first = self._run(self._sni_args("node1.example.org"), port="8443")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("new hysteria2 certificate (name from --sni) and auth created", first.stdout)
        self.assertEqual(self._hy2_host(), "node1.example.org")
        tls = self._log("xray-tls")
        for flag in ("--domain=", "--name=", "--org="):
            self.assertIn(flag + "node1.example.org ", tls)
        s1 = self._hy2_set()
        self._assert_hy2_consistent(s1)
        n1 = self._hy2_node()
        self.assertEqual((n1["sni"], n1["fingerprint"]), ("node1.example.org", hashlib.sha256(s1["hy2.crt"]).hexdigest()))
        for args in (self._sni_args("node1.example.org"), HY2_ARGS):
            with self.subTest(sni=args[5]):
                snap = self._snapshot()
                os.truncate(os.path.join(self.log, "systemctl"), 0)
                os.truncate(os.path.join(self.log, "xray-tls"), 0)
                res = self._run(args, port="8443")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("service unchanged", res.stdout)
                self.assertIn("export unchanged", res.stdout)
                self.assertNotIn("hysteria2 certificate", res.stdout)
                self.assertEqual(self._snapshot(), snap)
                self.assertNotIn("tls cert", self._log("xray-tls"))
                self.assertNotIn("restart", self._log("systemctl"))
        res = self._run(self._sni_args("node2.example.org"), port="8443")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("hysteria2 certificate name changed by --sni: replaced by a new hysteria2 certificate (name from --sni)", res.stdout)
        self.assertIn("service restarted", res.stdout)
        self.assertIn("export written", res.stdout)
        s2 = self._hy2_set()
        self._assert_hy2_consistent(s2)
        n2 = self._hy2_node()
        self.assertEqual(n2["sni"], "node2.example.org")
        self.assertNotEqual(n2["fingerprint"], n1["fingerprint"], "a new pin: clients must re-import")
        self.assertNotEqual(s2["hysteria2.env"], s1["hysteria2.env"])

    def test_hysteria2_sni_boundaries_accepted(self) -> None:
        """hy2_name accepts every vault.ValidDomain name that is lowercase,
        has 2+ labels and a non-numeric last label (63-byte label, 253 bytes
        total, inner hyphens, digits)."""
        self._preinstall_xray()
        self._fw("none")
        long253 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
        self.assertEqual(len(long253), 253)
        for name in ("a.bc", "x" * 63 + ".example.org", long253, "my-node-1.example-2.org", "1.2.3.4a", "n0de.internal"):
            with self.subTest(name=name[:20]):
                res = self._run(self._sni_args(name), port="8443")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(self._hy2_host(), name)
                self.assertEqual(self._hy2_node()["sni"], name)

    def test_hysteria2_invalid_sni_rejected_unchanged(self) -> None:
        """Every invalid --sni: rc != 0, "invalid --sni", zero change
        (tree incl. mtime and mode), no certificate made."""
        self._preinstall_xray()
        self._fw("none")
        self.assertEqual(self._run(HY2_ARGS, port="8443").returncode, 0)
        bad = [
            "a;b.com", "a$b.com", "a`b`.com", 'a"b.com', "a'b.com", "a\\b.com", "a b.com", "a.com\n", "a\nb.com",
            "a\tb.com", "a\x01b.com", "a|b.com", "a&b.com", "a>b.com", "a*b.com", "a?b.com", "a{b}.com", "a,b.com",
            "a/b.com", "a:b.com", "a=b.com", "a_b.com", "a@b.com", "a#b.com", "a%b.com",
            "Node1.example.org", "node1.EXAMPLE.org", "-a.example.org", "a-.example.org", "a.-b.org", "a.b-.org",
            "a..example.org", ".a.example.org", "a.example.org.", ".", "localhost", "node1",
            "x" * 64 + ".example.org", ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 62]),
            "1.2.3.4", "198.51.100.20", "a.123", "[::1]", "::1", "b\u00fccher.example.org", "\u0430.example.org",
            "my" + "cert.example.org", "pri" + "vkey.example.org", "ac" + "me.example.org", "a.k" + "ey.org",
            "full" + "chain.example.org", "be" + "gin.example.org",
        ]
        before = self._tree()
        os.truncate(os.path.join(self.log, "xray-tls"), 0)
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        for sni in bad:
            with self.subTest(sni=repr(sni)[:40]):
                res = self._run(self._sni_args(sni), port="8443")
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(res.stderr, "homenet-deploy: ERROR invalid --sni\n")
                self.assertNotIn("homenet-deploy: done", res.stdout)
                self.assertEqual(self._tree(), before)
        self.assertEqual(self._log("xray-tls"), "")
        self.assertEqual(self._log("systemctl"), "")

    def test_vless_sni_path_unchanged(self) -> None:
        """The hysteria2 name rule is not applied to vless-reality: its
        --sni keeps the old is_host check (uppercase still accepted as
        before, metacharacters still rejected)."""
        self._preinstall_xray()
        args = list(ARGS)
        args[5] = "Www.Example.com"
        res = self._run(args)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('"serverNames": ["Www.Example.com"]', open(os.path.join(self.root, "etc/homenet-xray/vless-reality.json"), encoding="utf-8").read())
        self.assertEqual(self._export()["nodes"][0]["sni"], "Www.Example.com")
        before = self._tree()
        for bad in ("a;b.com", "a b.com", "-a.com", "ab"):
            with self.subTest(sni=bad):
                args[5] = bad
                res = self._run(args)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("invalid --sni", res.stderr)
                self.assertEqual(self._tree(), before)

    # ---- cleanup polish (PR #28 review) ----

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
        text = open(SCRIPT, encoding="utf-8").read()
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
        text = open(SCRIPT, encoding="utf-8").read()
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

    def test_wstls_ws_deploy_idempotent_client_only_export(self) -> None:
        self._preinstall_xray()
        self._wstls_cert()
        first = self._run(self._wstls_args())
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue(first.stdout.rstrip().endswith("homenet-deploy: done"))
        self.assertIn("restart homenet-xray-wstls.service", self._log("systemctl"))
        self.assertIn("-Hltn", self._log("ss"))
        self.assertEqual(self._log("xray-tls"), "", "no self-signed certificate in CDN mode")
        self.assertNotIn("firewall:", first.stdout)
        cpath = os.path.join(self.root, "etc/homenet-xray/vless-ws-tls.json")
        self.assertEqual(stat.S_IMODE(os.stat(cpath).st_mode), 0o600)
        ib = json.loads(open(cpath, encoding="utf-8").read())["inbounds"][0]
        self.assertEqual((ib["protocol"], ib["port"], ib["settings"]), ("vless", 443, {"clients": [{"id": UUID}], "decryption": "none"}))
        ss = ib["streamSettings"]
        self.assertEqual((ss["network"], ss["security"], ss["wsSettings"]), ("ws", "tls", {"path": "/edge-a1", "host": WSTLS_HOST}))
        self.assertEqual(ss["tlsSettings"], {"serverName": WSTLS_HOST, "alpn": ["http/1.1"], "certificates": [
            {"certificateFile": "/etc/homenet-xray/tls/%s.crt" % WSTLS_HOST, "keyFile": "/etc/homenet-xray/tls/%s.key" % WSTLS_HOST}]})
        unit = open(os.path.join(self.root, "etc/systemd/system/homenet-xray-wstls.service"), encoding="utf-8").read()
        self.assertIn("-config /etc/homenet-xray/vless-ws-tls.json", unit)
        raw = open(os.path.join(self.root, EXPORT_REL), encoding="utf-8").read()
        for bad in ("BEGIN", "private", "cert", "key\"", "U1lOVEhPUEtFWQ", "insecure", "skip-cert"):
            self.assertNotIn(bad, raw)
        doc = json.loads(raw)
        canon = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"))
        self.assertEqual(hashlib.sha256(canon.encode()).hexdigest(), doc["nodes_sha256"])
        self.assertEqual(doc["nodes"], [{"fingerprint": "chrome", "host": WSTLS_HOST, "name": "jp3", "path": "/edge-a1", "port": "443",
                                         "protocol": "vless-ws-tls", "region": "JP", "server": WSTLS_HOST, "transport": "ws", "uuid": UUID}])
        state = os.path.join(self.root, "var/lib/homenet-deploy")
        for f in ("wstls.env", "wstls.ok", "wstls.tls"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(state, f)).st_mode), 0o600, f)

        snap = self._snapshot()
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        second = self._run(self._wstls_args())
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("service unchanged", second.stdout)
        self.assertIn("export unchanged", second.stdout)
        self.assertEqual(self._snapshot(), snap, "second run changed files (uuid reused, not rotated)")
        self.assertNotIn("restart", self._log("systemctl"))
        for out in (first.stdout + first.stderr, second.stdout + second.stderr):
            self.assertNotIn("U1lOVEhPUEtFWQ", out)

        # an operator-renewed certificate restarts the unit, nothing else changes
        self._wstls_cert("two")
        third = self._run(self._wstls_args())
        self.assertEqual(third.returncode, 0, third.stderr)
        self.assertIn("restart homenet-xray-wstls.service", self._log("systemctl"))
        self.assertEqual(json.loads(open(os.path.join(self.root, EXPORT_REL), encoding="utf-8").read())["nodes"], doc["nodes"])

    def test_wstls_xhttp_transport(self) -> None:
        self._preinstall_xray()
        self._wstls_cert()
        res = self._run(self._wstls_args("xhttp", path="/"))
        self.assertEqual(res.returncode, 0, res.stderr)
        ss = json.loads(open(os.path.join(self.root, "etc/homenet-xray/vless-ws-tls.json"), encoding="utf-8").read())["inbounds"][0]["streamSettings"]
        self.assertEqual((ss["network"], ss["xhttpSettings"], ss["tlsSettings"]["alpn"]),
                         ("xhttp", {"path": "/", "host": WSTLS_HOST, "mode": "auto"}, ["h2", "http/1.1"]))
        self.assertNotIn("wsSettings", ss)
        self.assertEqual(self._export()["nodes"][0]["transport"], "xhttp")

    def test_wstls_without_operator_cert_fails_closed_unchanged(self) -> None:
        """No certificate (or only one half, or not PEM): exit 1 before
        anything is created; never a self-signed fallback."""
        self._preinstall_xray()
        for setup in ("none", "crt_only", "not_pem"):
            with self.subTest(setup=setup):
                tls = os.path.join(self.root, "etc/homenet-xray/tls")
                shutil.rmtree(tls, ignore_errors=True)
                if setup != "none":
                    self._wstls_cert()
                if setup == "crt_only":
                    os.remove(os.path.join(tls, WSTLS_HOST + ".key"))
                if setup == "not_pem":
                    with open(os.path.join(tls, WSTLS_HOST + ".crt"), "w", encoding="utf-8") as fh:
                        fh.write("garbage\n")
                before = self._tree()
                res = self._run(self._wstls_args())
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn("no self-signed certificate" if setup != "crt_only" else "TLS key", res.stderr)
                self.assertEqual(self._tree(), before)
                self.assertEqual(self._log("xray-tls"), "")
                self.assertEqual(self._log("systemctl"), "")

    def test_wstls_invalid_inputs_rejected_unchanged(self) -> None:
        self._preinstall_xray()
        self._wstls_cert()
        before = self._tree()
        bad = [self._wstls_args(host=h) for h in ("", "single", "Edge.example.com", "192.0.2.1", "a..example.com",
                                                    "x;id.example.com", "cert.example.com", "-a.example.com")]
        bad += [self._wstls_args(path=p) for p in ("", "edge", "/a b", "/a/../b", "//a", "/a?x=1", "/a#f", "/a%20",
                                                    "/key", "/'x", "/" + "a" * 64, "/\u00e9")]
        bad += [self._wstls_args(transport=t) for t in ("", "WS", "grpc", "h2", "tcp")]
        bad += [self._wstls_args() + ["--sni", "www.example.com"], self._wstls_args() + ["--dest", "www.example.com:443"],
                self._wstls_args() + ["--tls-cert", "relative.crt"], self._wstls_args() + ["--tls-key", "/etc/../k"],
                ARGS + ["--host", WSTLS_HOST], HY2_ARGS + ["--path", "/x"], ARGS + ["--transport", "ws"]]
        for args in bad:
            with self.subTest(args=args):
                res = self._run(args)
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn("homenet-deploy: ERROR", res.stderr)
                self.assertEqual(self._tree(), before)
        self.assertEqual(self._log("systemctl"), "")

    def test_wstls_side_by_side_then_remove_keeps_others_and_cert(self) -> None:
        self._preinstall_xray()
        self._fw("none")
        self._wstls_cert()
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(self._run(HY2_ARGS, port="8443").returncode, 0)
        ws_args = self._wstls_args()
        ws_args[ws_args.index("--port") + 1] = "2053"  # review P1: not the Reality tcp port
        res = self._run(ws_args, port="2053")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([n["protocol"] for n in self._export()["nodes"]], ["vless-reality", "hysteria2", "vless-ws-tls"])
        # the cross-protocol node name rule covers the new protocol
        dup = self._run(ws_args[:-6] + ["--node-name", "jp1", "--region", "JP", "--vps-id", "7"], port="2053")
        self.assertEqual(dup.returncode, 1)
        self.assertIn("node name already used", dup.stderr)

        state = os.path.join(self.root, "var/lib/homenet-deploy")
        tls = os.path.join(self.root, "etc/homenet-xray/tls")
        certs = {f: open(os.path.join(tls, f), "rb").read() for f in os.listdir(tls)}
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        self._cleanup_systemctl()
        rm = self._run_cleanup(["--remove", "vless-ws-tls"])
        self.assertEqual(rm.returncode, 0, rm.stderr)
        self.assertIn("homenet-deploy: export nodes left: 2", rm.stdout)
        self.assertEqual([n["protocol"] for n in self._export()["nodes"]], ["vless-reality", "hysteria2"])
        for f in ("etc/homenet-xray/vless-ws-tls.json", "etc/systemd/system/homenet-xray-wstls.service",
                  "var/lib/homenet-deploy/wstls.env", "var/lib/homenet-deploy/wstls.ok", "var/lib/homenet-deploy/wstls.tls",
                  "var/lib/homenet-deploy/node.vless-ws-tls.json"):
            self.assertFalse(os.path.exists(os.path.join(self.root, f)), f)
        self.assertEqual({f: open(os.path.join(tls, f), "rb").read() for f in os.listdir(tls)}, certs, "operator certificate kept")
        sc = self._log("systemctl")
        self.assertIn("stop homenet-xray-wstls.service", sc)
        self.assertNotIn("homenet-xray-reality.service", sc)
        self.assertNotIn("homenet-xray-hy2.service", sc)
        self.assertTrue(os.path.exists(os.path.join(state, "reality.env")))
        self.assertTrue(os.path.exists(os.path.join(state, "hy2.ok")))
        before = self._snapshot()
        again = self._run_cleanup(["--remove", "vless-ws-tls"])
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("nothing to remove for vless-ws-tls", again.stdout)
        self.assertEqual(self._snapshot(), before, "files and mtimes unchanged")

    def test_wstls_tcp_port_conflict_with_reality_refused_unchanged(self) -> None:
        """Review P1: Reality on 443, then vless-ws-tls on 443 -> refused
        before anything changes (and the reverse order); hysteria2 (UDP) on
        443 beside vless-ws-tls on 443 is allowed."""
        self._preinstall_xray()
        self._wstls_cert()
        self.assertEqual(self._run().returncode, 0)  # vless-reality on 443
        before = self._snapshot()
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        res = self._run(self._wstls_args())
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("tcp port 443 already used by the vless-reality node", res.stderr)
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(self._log("systemctl"), "")
        # on another port it deploys
        args = self._wstls_args()
        args[args.index("--port") + 1] = "8443"
        self.assertEqual(self._run(args, port="8443").returncode, 0)
        # reverse: vless-reality onto the vless-ws-tls port is refused too
        rv = list(ARGS)
        rv[rv.index("--port") + 1] = "8443"
        res = self._run(rv, port="8443")
        self.assertEqual(res.returncode, 1)
        self.assertIn("tcp port 8443 already used by the vless-ws-tls node", res.stderr)

    def test_wstls_shares_port_number_with_hysteria2(self) -> None:
        self._preinstall_xray()
        self._fw("none")
        self._wstls_cert()
        hy = list(HY2_ARGS)
        hy[hy.index("--port") + 1] = "443"
        self.assertEqual(self._run(hy).returncode, 0)
        res = self._run(self._wstls_args())
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([n["port"] for n in self._export()["nodes"]], ["443", "443"])

    def test_wstls_port_held_by_another_process_fails(self) -> None:
        """Review P1: a listener that is not the new unit's MainPID (another
        process holds the port) never counts as the node running."""
        self._preinstall_xray()
        self._wstls_cert()
        with open(os.path.join(self.log, "holder"), "w", encoding="utf-8") as fh:
            fh.write("4242\n")
        res = self._run(self._wstls_args())
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("port 443 is held by another process, not homenet-xray-wstls.service", res.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, EXPORT_REL)), "no export for a node that is not running")
        self.assertFalse(os.path.exists(os.path.join(self.root, "var/lib/homenet-deploy/wstls.tls")))

    def test_wstls_cert_recorded_only_after_restart(self) -> None:
        """Review P2-1: a renewed certificate whose restart fails is not
        recorded, so the next run restarts again instead of reporting
        'service unchanged' while the old certificate is served."""
        self._preinstall_xray()
        self._wstls_cert()
        self.assertEqual(self._run(self._wstls_args()).returncode, 0)
        state = os.path.join(self.root, "var/lib/homenet-deploy/wstls.tls")
        with open(state, encoding="utf-8") as fh:
            old = fh.read()
        self._wstls_cert("two")
        open(os.path.join(self.log, "fail-restart"), "w").close()
        res = self._run(self._wstls_args())
        self.assertEqual(res.returncode, 1)
        self.assertIn("service restart failed", res.stderr)
        with open(state, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), old, "pair recorded before a successful restart")
        os.remove(os.path.join(self.log, "fail-restart"))
        os.truncate(os.path.join(self.log, "systemctl"), 0)
        res = self._run(self._wstls_args())
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("restart homenet-xray-wstls.service", self._log("systemctl"))
        with open(state, encoding="utf-8") as fh:
            self.assertNotEqual(fh.read(), old)

    def test_wstls_uninstall_removes_managed_keeps_operator_cert(self) -> None:
        self._preinstall_xray()
        self._wstls_cert()
        self.assertEqual(self._run(self._wstls_args()).returncode, 0)
        self._cleanup_systemctl()
        res = self._run_cleanup(["--uninstall"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, "var/lib/homenet-deploy")))
        self.assertFalse(os.path.exists(os.path.join(self.root, EXPORT_REL)))
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/homenet-xray/vless-ws-tls.json")))
        self.assertTrue(os.path.exists(os.path.join(self.root, "etc/homenet-xray/tls", WSTLS_HOST + ".key")))
        self.assertIn("not empty: left in place", res.stdout)

    def test_wstls_unsealed_uuid_set_replaced(self) -> None:
        self._preinstall_xray()
        self._wstls_cert()
        self.assertEqual(self._run(self._wstls_args()).returncode, 0)
        ok = os.path.join(self.root, "var/lib/homenet-deploy/wstls.ok")
        with open(ok, "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        res = self._run(self._wstls_args())
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("vless-ws-tls state incomplete or inconsistent: replaced by a new vless-ws-tls uuid created", res.stdout)
        os.remove(ok)
        res = self._run(self._wstls_args())
        self.assertIn("replaced by a new", res.stdout)
        res = self._run(self._wstls_args())
        self.assertNotIn("uuid created", res.stdout)

    # ---- v1.3 A3h: pair check before use, TLS handshake after restart ----

    def test_wstls_mismatched_pair_refused_unchanged(self) -> None:
        """A certificate beside an unrelated key: tls_cert_hook refuses it
        before anything changes (fresh deploy and a running node)."""
        self._preinstall_xray()
        for stage in ("fresh", "deployed"):
            with self.subTest(stage=stage):
                if stage == "deployed":
                    self._wstls_cert()
                    self.assertEqual(self._run(self._wstls_args()).returncode, 0)
                    os.truncate(os.path.join(self.log, "systemctl"), 0)
                    os.truncate(os.path.join(self.log, "s_client"), 0)
                self._wstls_cert("one", key_tag="two")
                before = self._tree()
                res = self._run(self._wstls_args())
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn("does not match the key", res.stderr)
                self.assertNotIn("BEGIN", res.stdout + res.stderr)
                self.assertEqual(self._tree(), before)
                self.assertEqual(self._log("systemctl"), "")
                self.assertEqual(self._log("s_client"), "")

    def test_wstls_handshake_checked_after_restart(self) -> None:
        """Happy path: the handshake presents the installed leaf; it is
        checked on every vless-ws-tls run, with the configured port / host."""
        self._preinstall_xray()
        self._wstls_cert()
        res = self._run(self._wstls_args())
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("homenet-deploy: TLS handshake ok", res.stdout)
        self.assertIn("s_client -connect 127.0.0.1:443 -servername %s" % WSTLS_HOST, self._log("s_client"))
        self.assertTrue(os.path.exists(os.path.join(self.root, "var/lib/homenet-deploy/wstls.tls")))

    def test_wstls_handshake_failure_fails_not_recorded(self) -> None:
        """A failed handshake, another certificate presented or a hanging
        handshake (bounded by timeout 5): rc 1, the new pair is not recorded,
        so the next run restarts again; the operator's pair is untouched."""
        self._preinstall_xray()
        self._wstls_cert()
        self.assertEqual(self._run(self._wstls_args()).returncode, 0)
        state = os.path.join(self.root, "var/lib/homenet-deploy/wstls.tls")
        old = open(state, encoding="utf-8").read()
        other, _ = self._wstls_pair("other")
        shutil.copy(other, os.path.join(self.log, "other.crt"))
        for mode in ("fail", "other", "hang"):
            with self.subTest(mode=mode):
                self._wstls_cert("two" if mode != "other" else "three")
                pair = (open(os.path.join(self.root, "etc/homenet-xray/tls", WSTLS_HOST + ".crt"), "rb").read(),
                        open(os.path.join(self.root, "etc/homenet-xray/tls", WSTLS_HOST + ".key"), "rb").read())
                with open(os.path.join(self.log, "tls-mode"), "w", encoding="utf-8") as fh:
                    fh.write(mode)
                os.truncate(os.path.join(self.log, "systemctl"), 0)
                t0 = time.monotonic()
                res = self._run(self._wstls_args())
                self.assertLess(time.monotonic() - t0, 30, "the handshake is bounded")
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn("TLS handshake on 127.0.0.1:443 did not complete", res.stderr)
                self.assertIn("restart homenet-xray-wstls.service", self._log("systemctl"))
                self.assertEqual(open(state, encoding="utf-8").read(), old, "pair recorded although TLS is broken")
                self.assertEqual((open(os.path.join(self.root, "etc/homenet-xray/tls", WSTLS_HOST + ".crt"), "rb").read(),
                                  open(os.path.join(self.root, "etc/homenet-xray/tls", WSTLS_HOST + ".key"), "rb").read()), pair)
                self.assertNotIn("BEGIN", res.stdout + res.stderr)
        os.remove(os.path.join(self.log, "tls-mode"))
        res = self._run(self._wstls_args())
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotEqual(open(state, encoding="utf-8").read(), old)

    def test_wstls_handshake_failure_says_unit_left_running(self) -> None:
        """(v1.4 P1) the handshake-failure message tells the operator the
        unit keeps running with their own pair; it is never stopped."""
        self._preinstall_xray()
        self._wstls_cert()
        with open(os.path.join(self.log, "tls-mode"), "w", encoding="utf-8") as fh:
            fh.write("fail")
        res = self._run(self._wstls_args())
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("TLS handshake on 127.0.0.1:443 did not complete with the certificate at "
                      "/etc/homenet-xray/tls/%s.crt; homenet-xray-wstls.service is left running with the operator's "
                      "certificate and key (unchanged, not recorded): fix the pair and rerun" % WSTLS_HOST, res.stderr)
        calls = self._log("systemctl").splitlines()
        self.assertIn("restart homenet-xray-wstls.service", calls)
        self.assertFalse([c for c in calls if c.startswith(("stop", "disable"))], calls)
        self.assertFalse(os.path.exists(os.path.join(self.root, "var/lib/homenet-deploy/wstls.tls")))
        self.assertNotIn("BEGIN", res.stdout + res.stderr)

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

    def test_wstls_encrypted_key_refused_without_prompt(self) -> None:
        """(v1.4 P1) a passphrase-protected key (PKCS#8 or traditional) is
        refused at once with no TTY: pair_ok never prompts, rc 1, nothing
        changed, no unit touched (fresh deploy and a running node)."""
        self._preinstall_xray()
        crt, key = self._wstls_pair("one")
        tls = os.path.join(self.root, "etc/homenet-xray/tls")
        env = {"PATH": self.bin + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOMENET_DEPLOY_ROOT": self.root,
               "FAKE_LOG": self.log, "FAKE_PORT": "443", "LC_ALL": "C"}
        for stage in ("fresh", "deployed"):
            for form in ("pkcs8", "traditional"):
                with self.subTest(stage=stage, form=form):
                    if stage == "deployed" and not os.path.exists(os.path.join(self.root, "var/lib/homenet-deploy/wstls.tls")):
                        self._wstls_cert()
                        self.assertEqual(self._run(self._wstls_args()).returncode, 0)
                    os.makedirs(tls, exist_ok=True)
                    shutil.copy(crt, os.path.join(tls, WSTLS_HOST + ".crt"))
                    shutil.copy(self._encrypt_key(key, form), os.path.join(tls, WSTLS_HOST + ".key"))
                    install_fake_openssl(self.bin)
                    for f in ("systemctl", "s_client"):
                        if os.path.exists(os.path.join(self.log, f)):
                            os.truncate(os.path.join(self.log, f), 0)
                    before = self._tree()
                    t0 = time.monotonic()
                    res = subprocess.run(["sh", SCRIPT, *self._wstls_args()], env=env, capture_output=True, text=True,
                                         timeout=60, stdin=subprocess.DEVNULL, start_new_session=True)
                    self.assertLess(time.monotonic() - t0, 20, "refused at once, never waits for a passphrase")
                    self.assertEqual(res.returncode, 1, res.stdout)
                    self.assertIn("is passphrase-protected (xray needs an unencrypted key); nothing changed", res.stderr)
                    self.assertNotIn("pass phrase", (res.stdout + res.stderr).lower())
                    self.assertNotIn("BEGIN", res.stdout + res.stderr)
                    self.assertEqual(self._tree(), before)
                    self.assertEqual(self._log("systemctl"), "")
                    self.assertEqual(self._log("s_client"), "")

    def test_pair_ok_encrypted_key_never_prompts(self) -> None:
        """(v1.4 P1) pair_ok alone, with the enc_key marker check bypassed,
        run without a TTY (stdin /dev/null, new session): even a key the
        marker check misses fails closed at once. openssl only prompts on a
        TTY, so this run alone cannot prove "never prompts"; the real guard is
        the literal assert that pair_ok calls openssl pkey with -passin pass:
        (and stdin /dev/null), which supplies the passphrase non-interactively."""
        crt, key = self._wstls_pair("one")
        enc = self._encrypt_key(key, "pkcs8")
        text = open(SCRIPT, encoding="utf-8").read()
        lo = text.index("pair_ok() {")
        fn = text[lo:text.index("\n}\n", lo) + 3]
        self.assertIn('openssl pkey -pubout -passin pass: -in "$2" </dev/null 2>/dev/null', fn)
        probe = "enc_key() { return 1; }\n" + fn + 'pair_ok "$1" "$2" && echo match || echo refused\n'
        for k, want in ((key, "match"), (enc, "refused")):
            t0 = time.monotonic()
            res = subprocess.run(["sh", "-c", probe, "sh", crt, k], capture_output=True, text=True, timeout=30,
                                 stdin=subprocess.DEVNULL, start_new_session=True)
            self.assertLess(time.monotonic() - t0, 10)
            self.assertEqual(res.stdout.strip(), want, res.stderr)
            self.assertNotIn("pass phrase", res.stderr.lower())

    def test_wstls_needs_openssl_and_timeout(self) -> None:
        """No openssl (or no timeout) on the VPS: vless-ws-tls fails closed
        before anything changes, never skipping the checks."""
        self._preinstall_xray()
        self._wstls_cert()
        tools = ["sha256sum", "awk", "sed", "od", "head", "mktemp", "cmp", "mkdir", "chmod", "cat", "grep",
                 "tr", "date", "dirname", "rm", "cp", "mv", "uname", "openssl", "timeout"]
        sh = shutil.which("sh")
        for missing in ("openssl", "timeout"):
            with self.subTest(missing=missing):
                shutil.rmtree(os.path.join(self.tmp.name, "sys-restricted"), ignore_errors=True)
                shutil.rmtree(os.path.join(self.tmp.name, "fake-restricted"), ignore_errors=True)
                path = self._restricted_path([t for t in tools if t != "openssl"], (missing,))
                if missing != "openssl":
                    shutil.copy(os.path.join(self.bin, "openssl"), os.path.join(self.tmp.name, "fake-restricted", "openssl"))
                before = self._tree()
                env = {"PATH": path, "HOMENET_DEPLOY_ROOT": self.root, "FAKE_LOG": self.log, "FAKE_PORT": "443", "LC_ALL": "C"}
                res = subprocess.run([sh, SCRIPT, *self._wstls_args()], env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn("needs openssl and timeout", res.stderr)
                self.assertIn("missing tool: " + missing, res.stderr)
                self.assertEqual(self._tree(), before)
                self.assertEqual(self._log("systemctl"), "")


if __name__ == "__main__":
    unittest.main()
