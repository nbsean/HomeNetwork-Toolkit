# SPDX-License-Identifier: GPL-3.0-or-later
"""v2.2.0: vps/discover-nodes.sh against synthetic xray / sing-box configurations
(host and "container" roots), through its HOMENET_DISCOVER_SOURCES test seam.

Checks: every supported inbound becomes a client-side node in the
homenet.node-export v1 format with a correct nodes_sha256; unsupported or
incomplete inbounds are skipped with a closed reason; no private key, key path
or certificate ever reaches the output; the output file is 0600; the script
refuses bad arguments; a run without usable nodes removes nothing else."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

from helpers.route_fixture import route_path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "vps", "discover-nodes.sh")

UUID = "11111111-2222-4333-" + "8444-777777777777"
PRIV = "P" * 43           # synthetic Reality private key (43 base64url chars)
PUB = "Q" * 43            # what the fake xray derives
PW = "Synth" + "AnytlsPw-0001"
HYPW = "Synth" + "Hy2Pw-0002"

FAKE_XRAY = """#!/bin/sh
# version: FAKE_XRAY_VERSION (default 26.11.9); x25519 -i <priv>: the xray >= 25 labels
if [ "$1" = version ]; then echo "Xray ${FAKE_XRAY_VERSION:-26.11.9} (Xray, Penetrates Everything.)"; exit 0; fi
if [ "$1" = x25519 ] && [ "$2" = -i ]; then
  printf 'PrivateKey: %s\\nPassword (PublicKey): {pub}\\nHash32: zzz\\n' "$3"
  exit 0
fi
exit 1
""".replace("{pub}", PUB)

def make_cert(d: str, cn: str) -> str:
    key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-days", "30", "-subj", "/CN=" + cn, "-addext", "subjectAltName=DNS:" + cn,
                    "-keyout", key, "-out", crt], check=True, capture_output=True)
    return crt


def leaf_sha256(crt: str) -> str:
    out = subprocess.run(["openssl", "x509", "-in", crt, "-outform", "DER"], check=True, capture_output=True).stdout
    return hashlib.sha256(out).hexdigest()


@unittest.skipUnless(shutil.which("python3") and shutil.which("openssl") and shutil.which("ip"), "needs python3, openssl, ip")
class TestDiscoverScript(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.route_path = route_path(self.tmp)
        self.out = os.path.join(self.tmp, "out")
        self.host = os.path.join(self.tmp, "host")       # host filesystem root
        self.cont = os.path.join(self.tmp, "container")  # a container's /proc/<pid>/root
        for d in (self.host + "/usr/local/etc/xray", self.host + "/etc/sb", self.cont + "/etc/sing-box", self.cont + "/etc/xray", self.tmp + "/bin"):
            os.makedirs(d)
        with open(self.tmp + "/bin/xray", "w") as f:
            f.write(FAKE_XRAY)
        os.chmod(self.tmp + "/bin/xray", 0o755)
        # host xray: reality (vision) + vless ws tls (public cert) + vmess http + dokodemo (ignored) + trojan (unsupported)
        self.ws_crt = make_cert(self.host + "/etc/sb", "cdn.example.com")
        xr = {"inbounds": [
            {"port": 443, "protocol": "vless", "settings": {"clients": [{"id": UUID, "flow": "xtls-rprx-vision"}], "decryption": "none"},
             "streamSettings": {"network": "tcp", "security": "reality",
                                "realitySettings": {"dest": "www.example.com:443", "serverNames": ["www.example.com"], "privateKey": PRIV, "shortIds": ["0123abcd"]}}},
            {"port": 2083, "protocol": "vless", "settings": {"clients": [{"id": UUID}], "decryption": "none"},
             "streamSettings": {"network": "ws", "security": "tls", "wsSettings": {"path": "/ws1"},
                                "tlsSettings": {"certificates": [{"certificateFile": "/etc/sb/c.pem", "keyFile": "/etc/sb/k.pem"}]}}},
            {"port": 8880, "protocol": "vmess", "settings": {"clients": [{"id": UUID, "alterId": 0}]},
             "streamSettings": {"network": "tcp", "tcpSettings": {"header": {"type": "http", "request": {"path": ["/v"], "headers": {"Host": ["h.example.com"]}}}}}},
            {"port": 10085, "protocol": "dokodemo-door", "settings": {}},
            {"port": 2443, "protocol": "trojan", "settings": {"clients": [{"password": "x"}]}},
            {"port": 9443, "protocol": "vmess", "settings": {"clients": [{"id": UUID, "alterId": 64}]}},
        ]}
        with open(self.host + "/usr/local/etc/xray/config.json", "w") as f:
            json.dump(xr, f)
        # host sing-box: anytls with a self-signed cert -> ca_sha256
        anyd = self.host + "/etc/sb/any"
        os.makedirs(anyd)
        self.any_crt = make_cert(anyd, "fixture.internal")
        sb = {"inbounds": [{"type": "anytls", "listen_port": 8443, "users": [{"name": "u", "password": PW}],
                            "tls": {"enabled": True, "server_name": "fixture.internal", "certificate_path": "/etc/sb/any/c.pem", "key_path": "/etc/sb/any/k.pem"}},
                           {"type": "mixed", "listen_port": 7890}]}
        with open(self.host + "/etc/sb/config.json", "w") as f:
            json.dump(sb, f)
        # "container" sing-box: hysteria2 (self-signed, pinned) + vless reality without a derivable key path (sing-box binary)
        self.hy_crt = make_cert(self.cont + "/etc/sing-box", "hy.internal")
        sbc = {"inbounds": [{"type": "hysteria2", "listen_port": 38443, "users": [{"password": HYPW}],
                             "tls": {"enabled": True, "certificate_path": "/etc/sing-box/c.pem", "key_path": "/etc/sing-box/k.pem"}}]}
        with open(self.cont + "/etc/sing-box/config.json", "w") as f:
            json.dump(sbc, f)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_script(self, sources: str, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.out, HOMENET_DISCOVER_SOURCES=sources,
                   PATH=self.tmp + "/bin:" + self.route_path)
        return subprocess.run(["sh", SCRIPT] + list(args), env=env, capture_output=True, text=True, timeout=60)

    def sources(self) -> str:
        return "\n".join([
            "xray||%s|/usr/local/etc/xray/config.json|%s/bin/xray" % (self.host, self.tmp),
            "sing-box||%s|/etc/sb/config.json|/nonexistent/sing-box" % self.host,
            "sing-box|abc123def456|%s|/etc/sing-box/config.json|/nonexistent/sing-box" % self.cont,
        ])

    def test_missing_dependencies_are_listed_and_nothing_written(self) -> None:
        d = tempfile.mkdtemp(dir=self.tmp)
        for tool in ("sh", "python3", "ip", "cat", "mkdir", "rm", "awk", "sed", "grep", "tr", "head", "mktemp", "chmod", "mv"):
            src = shutil.which(tool)
            if src:
                os.symlink(src, os.path.join(d, tool))
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.out, HOMENET_DISCOVER_SOURCES=self.sources(), PATH=d)
        p = subprocess.run([os.path.join(d, "sh"), SCRIPT, "--vps-id", "7", "--region", "JP"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 10, p.stderr)
        self.assertIn("homenet-discover: missing_dependency ss openssl", p.stderr)
        self.assertFalse(os.path.exists(self.out))
    def test_discovers_supported_nodes_client_side_only(self) -> None:
        r = self.run_script(self.sources(), "--vps-id", "29", "--region", "US")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("homenet-discover: done", r.stdout)
        path = os.path.join(self.out, "etc/homenet-export/discovered.v1.json")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path) as fh:
            raw = fh.read()
        doc = json.loads(raw)
        self.assertEqual(sorted(doc), ["generated_at", "nodes", "nodes_sha256", "schema", "version", "vps_id"])
        self.assertEqual((doc["schema"], doc["version"], doc["vps_id"]), ("homenet.node-export", 1, 29))
        canon = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.assertEqual(doc["nodes_sha256"], hashlib.sha256(canon.encode()).hexdigest())
        by = {n["name"]: n for n in doc["nodes"]}
        self.assertEqual(sorted(by), ["dk_hy_38443", "ex_at_8443", "ex_vm_8880", "ex_vr_443", "ex_vw_2083"])
        vr = by["ex_vr_443"]
        self.assertEqual(vr["server"], "192.0.2.29")
        self.assertNotIn("mlkem", vr)  # current Xray server: router default (on)
        self.assertEqual((vr["protocol"], vr["public_key"], vr["short_id"], vr["sni"], vr["flow"], vr["uuid"]),
                         ("vless-reality", PUB, "0123abcd", "www.example.com", "xtls-rprx-vision", UUID))
        vw = by["ex_vw_2083"]
        self.assertEqual((vw["protocol"], vw["host"], vw["server"], vw["path"], vw["transport"]), ("vless-ws-tls", "cdn.example.com", "cdn.example.com", "/ws1", "ws"))
        self.assertIn("ca_sha256", vw)  # synthetic cert is self-signed
        vm = by["ex_vm_8880"]
        self.assertEqual((vm["network"], vm["path"], vm["host"]), ("http", "/v", "h.example.com"))
        at = by["ex_at_8443"]
        self.assertEqual((at["password"], at["sni"], at["ca_sha256"]), (PW, "fixture.internal", leaf_sha256(self.any_crt)))
        hy = by["dk_hy_38443"]
        self.assertEqual((hy["password"], hy["fingerprint"], hy["sni"]), (HYPW, leaf_sha256(self.hy_crt), "hy.internal"))
        for n in doc["nodes"]:
            self.assertEqual(n["region"], "US")
            self.assertTrue(all(isinstance(v, str) and v for v in n.values()))
        low = raw.lower()
        for bad in ("-----begin", "private", PRIV.lower(), "k.pem", "c.pem", "key_path", "certificate"):
            self.assertNotIn(bad, low)
        skips = [l for l in r.stdout.splitlines() if " skip " in l]
        self.assertEqual(len(skips), 2, r.stdout)
        self.assertTrue(any("trojan 2443 unsupported_trojan" in l for l in skips))
        self.assertTrue(any("vmess 9443 no_aead_client" in l for l in skips))
        for secret in (UUID, PW, HYPW, PUB, PRIV):
            self.assertNotIn(secret, r.stdout + r.stderr)

    def test_shared_cert_parsed_once_and_refreshed_next_scan(self):
        from pathlib import Path
        config = Path(self.host, "etc/sb/config.json")
        inbound = json.loads(config.read_text())["inbounds"][0]
        config.write_text(json.dumps({"inbounds": [inbound, dict(inbound, listen_port=8444)]}))
        calls = Path(self.tmp, "calls")
        wrapper = Path(self.tmp, "bin/openssl")
        wrapper.write_text(f'#!/bin/sh\necho call >> "{calls}"\nexec "{shutil.which("openssl")}" "$@"\n')
        wrapper.chmod(0o700)
        source = self.sources().splitlines()[1]
        for generation in range(2):
            if generation:
                make_cert(str(Path(self.any_crt).parent), "rotated.internal")
            calls.write_text("")
            result = self.run_script(source, "--vps-id", "29", "--region", "US")
            self.assertEqual(result.returncode, 0)
            nodes = json.loads(Path(self.out, "etc/homenet-export/discovered.v1.json").read_text())["nodes"]
            self.assertEqual(len(nodes), 2)
            self.assertEqual({node["ca_sha256"] for node in nodes}, {leaf_sha256(self.any_crt)})
            self.assertEqual(calls.read_text().splitlines(), ["call"])

    def test_old_xray_server_gets_mlkem_off(self) -> None:
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.out, HOMENET_DISCOVER_SOURCES=self.sources(), FAKE_XRAY_VERSION="1.8.24",
                   PATH=self.tmp + "/bin:" + self.route_path)
        r = subprocess.run(["sh", SCRIPT, "--vps-id", "29", "--region", "US"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.out, "etc/homenet-export/discovered.v1.json")) as fh:
            doc = json.load(fh)
        vr = {n["name"]: n for n in doc["nodes"]}["ex_vr_443"]
        self.assertEqual(vr["mlkem"], "off")

    def test_missing_route_keeps_domain_node_only(self) -> None:
        with open(os.path.join(self.tmp, "route-tools", "ip"), "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        result = self.run_script(self.sources(), "--vps-id", "29", "--region", "US")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("no_public_ipv4", result.stdout)
        with open(os.path.join(self.out, "etc/homenet-export/discovered.v1.json")) as f:
            self.assertEqual([n["name"] for n in json.load(f)["nodes"]], ["ex_vw_2083"])

    def test_reality_without_xray_is_skipped(self) -> None:
        src = "xray||%s|/usr/local/etc/xray/config.json|/nonexistent/xray" % self.host
        env_path = "/usr/bin:/bin"
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.out, HOMENET_DISCOVER_SOURCES=src, PATH=env_path)
        r = subprocess.run(["sh", SCRIPT, "--vps-id", "29", "--region", "JP"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("skip vless-reality 443 public_key_not_derivable", r.stdout)
        with open(os.path.join(self.out, "etc/homenet-export/discovered.v1.json")) as fh:
            doc = json.load(fh)
        self.assertNotIn("ex_vr_443", [n["name"] for n in doc["nodes"]])

    def test_nothing_found_writes_nothing(self) -> None:
        r = self.run_script("xray||%s|/nope.json|/nonexistent/xray" % self.host, "--vps-id", "29", "--region", "US")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("homenet-discover: exported 0", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.out, "etc/homenet-export/discovered.v1.json")))

    def test_rejects_bad_arguments(self) -> None:
        for args in (["--vps-id", "0", "--region", "US"], ["--vps-id", "7", "--region", "XX"], ["--vps-id", "7"],
                     ["--vps-id", "7';id;'", "--region", "US"], ["--remove", "x"]):
            r = self.run_script(self.sources(), *args)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertFalse(os.path.exists(os.path.join(self.out, "etc/homenet-export/discovered.v1.json")))

    def test_script_never_writes_outside_export(self) -> None:
        with open(SCRIPT) as fh:
            text = fh.read()
        for bad in ("systemctl ", "docker run", "docker rm", "docker stop", "ufw ", "iptables", "nft ", "rm -rf /", "> /etc/"):
            self.assertNotIn(bad, text)


if __name__ == "__main__":
    unittest.main()
