# SPDX-License-Identifier: GPL-3.0-or-later
"""v2.3.0: vps/node-manager.sh in its test mode (HOMENET_NODES_FAKE=1: docker,
firewall and systemd calls are only logged) under a temporary root.

Checks: closed arguments; add / edit / remove / list / upgrade / front; the
SNI front config (shared port, distinct SNI, private loopback ports); port
conflicts; firewall rules opened once per port with the homenet tag and
closed only when the last node leaves; the client export (homenet.node-
export v1, correct nodes_sha256, no private material) and the status file
(no credential); state and file permissions; the lock."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "vps", "node-manager.sh")


@unittest.skipUnless(shutil.which("python3") and shutil.which("ip"), "needs python3 and ip")
class TestNodeManager(unittest.TestCase):
    def setUp(self) -> None:
        self.r = tempfile.mkdtemp()

    def tearDown(self) -> None:
        shutil.rmtree(self.r, ignore_errors=True)

    def nm(self, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1")
        return subprocess.run(["sh", SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)

    def ok(self, *args: str) -> str:
        p = self.nm(*args)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertIn("homenet-nodes: done", p.stdout)
        return p.stdout

    def calls(self) -> list[str]:
        try:
            with open(os.path.join(self.r, "fake-calls.log")) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def jload(self, rel: str) -> dict:
        with open(os.path.join(self.r, rel)) as f:
            return json.load(f)

    def reality(self, name: str = "r1", sni: str = "www.example.com", port: str | None = None) -> str:
        a = ["add", "--vps-id", "29", "--proto", "vless-reality", "--name", name, "--region", "US", "--sni", sni, "--dest", sni + ":443"]
        if port:
            a += ["--port", port]
        return self.ok(*a)

    def test_rejects_bad_arguments(self) -> None:
        for args in (["bogus", "--vps-id", "29"], ["list"], ["list", "--vps-id", "0"], ["list", "--vps-id", "29", "--x", "1"],
                     ["add", "--vps-id", "29", "--proto", "socks", "--name", "a", "--region", "US"],
                     ["add", "--vps-id", "29", "--proto", "anytls", "--name", "Bad-Name", "--region", "US"],
                     ["add", "--vps-id", "29", "--proto", "anytls", "--name", "a", "--region", "XX"],
                     ["add", "--vps-id", "29", "--proto", "anytls", "--name", "a", "--region", "US", "--port", "80"],
                     ["add", "--vps-id", "29", "--proto", "vless-reality", "--name", "a", "--region", "US"],
                     ["add", "--vps-id", "29", "--proto", "vmess-ws", "--name", "a", "--region", "US"],
                     ["add", "--vps-id", "29", "--proto", "vmess-ws", "--name", "a", "--region", "US", "--port", "443"],
                     ["remove", "--vps-id", "29", "--name", "nope"], ["front", "--vps-id", "29", "--port", "22"]):
            p = self.nm(*args)
            self.assertNotEqual(p.returncode, 0, args)
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/nodes.json")))

    def test_shared_front_port_and_firewall(self) -> None:
        self.reality()
        self.ok("add", "--vps-id", "29", "--proto", "anytls", "--name", "a1", "--region", "US")
        self.ok("add", "--vps-id", "29", "--proto", "hysteria2", "--name", "h1", "--region", "US")
        self.ok("add", "--vps-id", "29", "--proto", "vmess-ws", "--name", "v1", "--region", "US", "--port", "30080")
        # same SNI on the shared port is refused; another TLS port conflict too
        self.assertNotEqual(self.nm("add", "--vps-id", "29", "--proto", "vless-reality", "--name", "r2", "--region", "US",
                                    "--sni", "www.example.com", "--dest", "www.example.com:443").returncode, 0)
        self.assertNotEqual(self.nm("add", "--vps-id", "29", "--proto", "vmess-ws", "--name", "v2", "--region", "US", "--port", "30080").returncode, 0)
        with open(os.path.join(self.r, "etc/homenet-nodes/front/nginx.conf")) as f:
            conf = f.read()
        self.assertIn("ssl_preread on;", conf)
        self.assertIn("listen 443 reuseport;", conf)
        self.assertIn("www.example.com 127.0.0.1:20000;", conf)
        self.assertEqual(conf.count("127.0.0.1:2000"), 3)  # two routes + default
        st = self.jload("etc/homenet-nodes/nodes.json")
        by = {n["name"]: n for n in st["nodes"]}
        self.assertEqual((by["r1"]["private_port"], by["a1"]["private_port"]), (20000, 20001))
        self.assertNotIn("private_port", by["h1"])
        fw = [c for c in self.calls() if c.startswith("ufw allow")]
        self.assertEqual(fw, ["ufw allow 443/tcp comment homenet:443/tcp", "ufw allow 443/udp comment homenet:443/udp",
                              "ufw allow 30080/tcp comment homenet:30080/tcp"])
        # a shared port closes only with its last node
        self.ok("remove", "--vps-id", "29", "--name", "r1")
        self.assertFalse(any(c.startswith("ufw --force delete allow 443/tcp") for c in self.calls()))
        self.ok("remove", "--vps-id", "29", "--name", "a1")
        self.assertIn("ufw --force delete allow 443/tcp", self.calls())
        self.assertTrue(any(c == "docker rm -f hn-front" for c in self.calls()))
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/front/nginx.conf")))

    def test_export_status_and_permissions(self) -> None:
        self.reality()
        self.ok("add", "--vps-id", "29", "--proto", "hysteria2", "--name", "h1", "--region", "JP", "--port", "30443")
        self.ok("add", "--vps-id", "29", "--proto", "ss2022", "--name", "s1", "--region", "US", "--port", "30388")
        with open(os.path.join(self.r, "etc/homenet-export/nodes.v1.json")) as fh:
            raw = fh.read()
        doc = json.loads(raw)
        self.assertEqual((doc["schema"], doc["version"], doc["vps_id"]), ("homenet.node-export", 1, 29))
        canon = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.assertEqual(doc["nodes_sha256"], hashlib.sha256(canon.encode()).hexdigest())
        names = [n["name"] for n in doc["nodes"]]
        self.assertEqual(names, ["r1", "h1"])  # ss2022 is not a router node protocol: status only
        for bad in ("private", "-----begin", "privkey", '"key"'):
            self.assertNotIn(bad, raw.lower())
        r1 = doc["nodes"][0]
        self.assertEqual((r1["protocol"], r1["port"], r1["flow"], len(r1["public_key"])), ("vless-reality", "443", "xtls-rprx-vision", 43))
        status = self.jload("etc/homenet-export/status.v1.json")
        self.assertEqual([n["name"] for n in status["nodes"]], ["r1", "h1", "s1"])
        with open(os.path.join(self.r, "etc/homenet-export/status.v1.json")) as fh:
            st_raw = fh.read()
        state = self.jload("etc/homenet-nodes/nodes.json")
        for n in state["nodes"]:
            for v in n["creds"].values():
                self.assertNotIn(v, st_raw)
        for rel, mode in (("etc/homenet-nodes", 0o700), ("etc/homenet-nodes/nodes.json", 0o600),
                          ("etc/homenet-export/nodes.v1.json", 0o600), ("etc/homenet-export/status.v1.json", 0o600)):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.r, rel)).st_mode), mode, rel)
        out = self.ok("list", "--vps-id", "29")
        for n in state["nodes"]:
            for v in n["creds"].values():
                self.assertNotIn(v, out)

    def test_edit_rotate_upgrade_front(self) -> None:
        self.ok("add", "--vps-id", "29", "--proto", "anytls", "--name", "a1", "--region", "US")
        before = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["creds"]["password"]
        self.ok("edit", "--vps-id", "29", "--name", "a1", "--port", "30443")
        n = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]
        self.assertEqual((n["port"], n["creds"]["password"]), (30443, before))
        self.assertNotIn("private_port", n)
        self.ok("edit", "--vps-id", "29", "--name", "a1", "--rotate", "yes")
        self.assertNotEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["creds"]["password"], before)
        # front port: refused while a node shares it, allowed when none does
        self.ok("front", "--vps-id", "29", "--port", "8443")
        self.reality(port="8443")
        self.assertNotEqual(self.nm("front", "--vps-id", "29", "--port", "443").returncode, 0)
        st = self.jload("etc/homenet-nodes/nodes.json")
        st["nodes"][0]["image"] = "ghcr.io/xtls/xray-core@sha256:" + "0" * 64
        with open(os.path.join(self.r, "etc/homenet-nodes/nodes.json"), "w") as f:
            json.dump(st, f)
        out = self.ok("upgrade", "--vps-id", "29")
        self.assertIn("upgraded", out)
        self.assertTrue(any(c.startswith("docker pull ") for c in self.calls()))

    def test_takeover_of_one_click_node(self) -> None:
        """deploy:<protocol> moves a deploy-node.sh node into Docker with its own credentials (VPS-local)"""
        uid = "11111111-2222-4333-" + "8444-888888888888"
        os.makedirs(os.path.join(self.r, "var/lib/homenet-deploy"))
        os.makedirs(os.path.join(self.r, "etc/homenet-xray"))
        frag = {"fingerprint": "chrome", "host": "edge.example.com", "name": "ws1", "path": "/ws", "port": "2083", "protocol": "vless-ws-tls",
                "region": "US", "server": "edge.example.com", "transport": "ws", "uuid": uid}
        with open(os.path.join(self.r, "var/lib/homenet-deploy/node.vless-ws-tls.json"), "w") as f:
            json.dump(frag, f)
        cfg = {"inbounds": [{"port": 2083, "protocol": "vless", "settings": {"clients": [{"id": uid}], "decryption": "none"},
                             "streamSettings": {"network": "ws", "security": "tls", "wsSettings": {"path": "/ws", "host": "edge.example.com"}}}]}
        with open(os.path.join(self.r, "etc/homenet-xray/vless-ws-tls.json"), "w") as f:
            json.dump(cfg, f)
        self.ok("list", "--vps-id", "29")
        st = self.jload("etc/homenet-export/status.v1.json")
        self.assertEqual(st["legacy"], [{"protocol": "vless-ws-tls", "port": 2083}])
        self.assertNotEqual(self.nm("takeover", "--vps-id", "29", "--source", "deploy:anytls").returncode, 0)
        out = self.ok("takeover", "--vps-id", "29", "--source", "deploy:vless-ws-tls")
        self.assertIn("takeover deploy:vless-ws-tls -> dvw_2083", out)
        calls = self.calls()
        self.assertIn("systemctl stop homenet-xray-wstls.service", calls)
        self.assertIn("systemctl disable homenet-xray-wstls.service", calls)
        n = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]
        self.assertEqual((n["name"], n["port"], n["creds"]["uuid"], n["origin"]), ("dvw_2083", 2083, uid, "takeover:homenet-xray-wstls.service"))
        self.assertEqual(self.jload("etc/homenet-export/status.v1.json")["legacy"], [])
        names = [x["name"] for x in self.jload("etc/homenet-export/nodes.v1.json")["nodes"]]
        self.assertEqual(names, ["dvw_2083"])  # the old entry is not exported twice
        self.assertNotIn(uid, out)
        self.ok("restore", "--vps-id", "29", "--name", "dvw_2083")
        self.assertIn("systemctl start homenet-xray-wstls.service", self.calls())

    def test_host_rules_match_the_router(self) -> None:
        """--sni / --host follow nezha.hy2Name, --dest follows nezha.validHost plus a port"""
        base = ["add", "--vps-id", "29", "--proto", "vless-reality", "--region", "US"]
        for i, (sni, dest, ok) in enumerate((("a.b", "a.b:443", True), ("x.123", "www.example.com:443", False),
                                             ("Www.example.com", "www.example.com:443", False), ("www.example.com", "WWW.Example.com:443", True),
                                             ("acme.example.com", "www.example.com:443", False), ("www.example.com", "www.example.com:0443", False))):
            p = self.nm(*base, "--name", "r%d" % i, "--sni", sni, "--dest", dest, "--port", str(30000 + i))
            self.assertEqual(p.returncode == 0, ok, (sni, dest, p.stderr))

    def test_takeover_refuses_unusable_original_before_stopping(self) -> None:
        os.makedirs(os.path.join(self.r, "var/lib/homenet-deploy"))
        os.makedirs(os.path.join(self.r, "etc/homenet-xray"))
        frag = {"host": "Bad_Host.example.com", "name": "ws1", "path": "/ws", "port": "2083", "protocol": "vless-ws-tls",
                "region": "US", "server": "x", "transport": "ws", "uuid": "11111111-2222-4333-" + "8444-888888888888"}
        with open(os.path.join(self.r, "var/lib/homenet-deploy/node.vless-ws-tls.json"), "w") as f:
            json.dump(frag, f)
        cfg = {"inbounds": [{"port": 2083, "settings": {"clients": [{"id": frag["uuid"]}]}, "streamSettings": {}}]}
        with open(os.path.join(self.r, "etc/homenet-xray/vless-ws-tls.json"), "w") as f:
            json.dump(cfg, f)
        p = self.nm("takeover", "--vps-id", "29", "--source", "deploy:vless-ws-tls")
        self.assertEqual(p.returncode, 4, p.stderr)
        self.assertFalse(any(c.startswith("systemctl") for c in self.calls()))
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/nodes.json")))

    def _bin_without(self, *drop: str) -> str:
        """a fresh PATH directory with links to the real tools except the dropped ones"""
        d = tempfile.mkdtemp(dir=self.r)
        for tool in ("sh", "python3", "ip", "ss", "openssl", "docker", "systemctl", "apt-get", "dpkg", "cat", "mkdir", "rm"):
            src = shutil.which(tool)
            if src and tool not in drop:
                os.symlink(src, os.path.join(d, tool))
        return d

    def test_missing_dependencies_are_listed_and_nothing_changes(self) -> None:
        d = self._bin_without("ss", "openssl")
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1", PATH=d)
        p = subprocess.run([os.path.join(d, "sh"), SCRIPT, "add", "--vps-id", "29", "--proto", "anytls", "--name", "a1", "--region", "US"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 10, p.stderr)
        self.assertIn("homenet-nodes: missing_dependency ss openssl", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc")))
        self.assertEqual(self.calls(), [])
        # install-docker needs neither docker nor ss / openssl (dpkg is checked even in test mode)
        d2 = self._bin_without("docker", "ss", "openssl", "dpkg")
        env["PATH"] = d2
        p = subprocess.run([os.path.join(d2, "sh"), SCRIPT, "install-docker", "--vps-id", "29"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 10, p.stderr)
        self.assertIn("homenet-nodes: missing_dependency dpkg\n", p.stderr)

    def test_lock_refuses_concurrent_runs(self) -> None:
        os.makedirs(os.path.join(self.r, "var/lib/homenet-deploy/nodes.lock"))
        p = self.nm("list", "--vps-id", "29")
        self.assertEqual(p.returncode, 9)
        self.assertIn("another node operation", p.stderr)

    def test_never_touches_foreign_rules_or_ssh(self) -> None:
        with open(SCRIPT) as f:
            text = f.read()
        for bad in ("ufw reset", "ufw disable", "iptables -F", "nft flush ruleset", "--dport 22", "22/tcp", "ufw default"):
            self.assertNotIn(bad, text)
        self.assertIn('"homenet:%d/%s"', text)


if __name__ == "__main__":
    unittest.main()
