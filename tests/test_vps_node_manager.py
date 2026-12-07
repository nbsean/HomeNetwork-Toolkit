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
