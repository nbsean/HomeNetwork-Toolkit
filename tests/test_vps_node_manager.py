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
        self.assertIn("default 127.0.0.1:20000;", conf)  # unknown SNI: to the Reality node (its camouflage)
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

    def test_front_closes_unknown_sni_without_reality(self) -> None:
        self.ok("add", "--vps-id", "29", "--proto", "anytls", "--name", "a1", "--region", "US")
        with open(os.path.join(self.r, "etc/homenet-nodes/front/nginx.conf")) as f:
            conf = f.read()
        self.assertIn("default 127.0.0.1:1;", conf)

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

    def _one_click_ws(self, host: str = "edge.example.com") -> str:
        """a deploy-node.sh vless-ws-tls node (fragment + server config) under the test root"""
        uid = "11111111-2222-4333-" + "8444-888888888888"
        os.makedirs(os.path.join(self.r, "var/lib/homenet-deploy"), exist_ok=True)
        os.makedirs(os.path.join(self.r, "etc/homenet-xray"), exist_ok=True)
        frag = {"fingerprint": "chrome", "host": host, "name": "ws1", "path": "/ws", "port": "2083", "protocol": "vless-ws-tls",
                "region": "US", "server": host, "transport": "ws", "uuid": uid}
        with open(os.path.join(self.r, "var/lib/homenet-deploy/node.vless-ws-tls.json"), "w") as f:
            json.dump(frag, f)
        with open(os.path.join(self.r, "var/lib/homenet-deploy/deploy-node.sh"), "w") as f:
            f.write("#!/bin/sh\n")
        cfg = {"inbounds": [{"port": 2083, "protocol": "vless", "settings": {"clients": [{"id": uid}], "decryption": "none"},
                             "streamSettings": {"network": "ws", "security": "tls", "wsSettings": {"path": "/ws", "host": host}}}]}
        with open(os.path.join(self.r, "etc/homenet-xray/vless-ws-tls.json"), "w") as f:
            json.dump(cfg, f)
        return uid

    def test_host_method_runs_every_protocol_as_a_service(self) -> None:
        """v2.4.0: the host method is node-manager's own systemd runtime (no Docker, no deploy-node.sh),
        every protocol, several nodes of one protocol, each on its own port"""
        specs = [("vless-reality", "hr1", "31101", ["--sni", "www.example.com"]),
                 ("vless-ws-tls", "hw1", "31102", ["--host", "edge.example.net", "--path", "/w1", "--transport", "ws"]),
                 ("vmess-ws", "hv1", "31103", ["--path", "/v1"]),
                 ("hysteria2", "hh1", "31104", []),
                 ("anytls", "ha1", "31105", []),
                 ("anytls", "ha2", "31106", []),
                 ("ss2022", "hs1", "31107", [])]
        for proto, name, port, extra in specs:
            self.ok("add", "--vps-id", "29", "--method", "host", "--proto", proto, "--name", name, "--region", "JP", "--port", port, *extra)
        calls = self.calls()
        self.assertFalse(any(c.startswith("docker ") and "hn-front" not in c for c in calls), calls)
        self.assertFalse(any(c.startswith("deploy-node.sh") for c in calls))
        self.assertEqual([c for c in calls if c.startswith("install ")], ["install xray 26.11.9", "install sing-box 1.14.5"])
        st = self.jload("etc/homenet-nodes/nodes.json")
        self.assertEqual({n["runtime"] for n in st["nodes"]}, {"host"})
        for proto, name, port, _ in specs:
            unit = open(os.path.join(self.r, "etc/systemd/system/homenet-node-%s.service" % name)).read()
            eng = "sing-box" if proto in ("anytls", "ss2022") else "xray"
            ver = "1.14.5" if eng == "sing-box" else "26.11.9"
            self.assertIn("ExecStart=/usr/local/lib/homenet-nodes/%s-%s/%s run -c /etc/homenet-nodes/%s/config.json" % (eng, ver, eng, name), unit)
            self.assertIn("NoNewPrivileges=true", unit)
            self.assertIn("systemctl restart homenet-node-%s.service" % name, calls)
            cfg = json.load(open(os.path.join(self.r, "etc/homenet-nodes/%s/config.json" % name)))
            ib = cfg["inbounds"][0]
            self.assertEqual(ib.get("port", ib.get("listen_port")), int(port))
            self.assertNotIn("/etc/hn/", json.dumps(cfg), "host configs use real paths")
            self.assertIn("ufw allow %s/%s comment homenet:%s/%s" % (port, "udp" if proto == "hysteria2" else "tcp", port,
                                                                     "udp" if proto == "hysteria2" else "tcp"), calls)
        status = {n["name"]: n for n in self.jload("etc/homenet-export/status.v1.json")["nodes"]}
        self.assertEqual((status["ha2"]["source"], status["ha2"]["engine"], status["ha2"]["version"], status["ha2"]["actions"]),
                         ("host", "sing-box", "1.14.5", ["edit", "remove"]))
        exp = {n["name"] for n in self.jload("etc/homenet-export/nodes.v1.json")["nodes"]}
        self.assertEqual(exp, {"hr1", "hw1", "hv1", "hh1", "ha1", "ha2"})   # ss2022 is not a router node protocol

    def test_host_method_needs_its_own_port(self) -> None:
        p = self.nm("add", "--vps-id", "29", "--method", "host", "--proto", "anytls", "--name", "a9", "--region", "JP")
        self.assertNotEqual(p.returncode, 0)
        p = self.nm("add", "--vps-id", "29", "--method", "host", "--proto", "anytls", "--name", "a9", "--region", "JP", "--port", "443")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("own port", p.stderr)

    def test_host_node_edit_remove_upgrade(self) -> None:
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "hysteria2", "--name", "h1", "--region", "JP", "--port", "31201")
        self.ok("edit", "--vps-id", "29", "--name", "h1", "--port", "31202")
        n = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]
        self.assertEqual((n["port"], n["runtime"]), (31202, "host"))
        self.assertFalse(any(c.startswith("docker run") for c in self.calls()), "edited in place, not taken over")
        # an older binary version: upgrade moves it onto the pinned one, the old one is pruned
        st = self.jload("etc/homenet-nodes/nodes.json")
        st["nodes"][0]["bin_version"] = "26.1.1"
        os.makedirs(os.path.join(self.r, "usr/local/lib/homenet-nodes/xray-26.1.1"), exist_ok=True)
        open(os.path.join(self.r, "usr/local/lib/homenet-nodes/xray-26.1.1/xray"), "w").close()
        json.dump(st, open(os.path.join(self.r, "etc/homenet-nodes/nodes.json"), "w"))
        self.ok("list", "--vps-id", "29")
        self.assertEqual(self.jload("etc/homenet-export/status.v1.json")["nodes"][0]["version"], "outdated")
        out = self.ok("upgrade", "--vps-id", "29")
        self.assertIn("node h1 upgraded 26.11.9", out)
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["bin_version"], "26.11.9")
        self.assertFalse(os.path.exists(os.path.join(self.r, "usr/local/lib/homenet-nodes/xray-26.1.1")))
        out = self.ok("remove", "--vps-id", "29", "--name", "h1")
        self.assertIn("systemctl disable homenet-node-h1.service", self.calls())
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/systemd/system/homenet-node-h1.service")))
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/h1")))
        self.assertFalse(os.path.exists(os.path.join(self.r, "usr/local/lib/homenet-nodes/xray-26.11.9")), "unused binary pruned")
        self.assertIn("ufw --force delete allow 31202/udp", self.calls())

    def test_host_node_upgrade_rolls_back(self) -> None:
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "anytls", "--name", "u1", "--region", "JP", "--port", "31301")
        st = self.jload("etc/homenet-nodes/nodes.json")
        st["nodes"][0]["bin_version"] = "1.13.0"
        os.makedirs(os.path.join(self.r, "usr/local/lib/homenet-nodes/sing-box-1.13.0"), exist_ok=True)
        open(os.path.join(self.r, "usr/local/lib/homenet-nodes/sing-box-1.13.0/sing-box"), "w").close()
        json.dump(st, open(os.path.join(self.r, "etc/homenet-nodes/nodes.json"), "w"))
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1", HOMENET_NODES_FAKE_UNHEALTHY="u1")
        p = subprocess.run(["sh", SCRIPT, "upgrade", "--vps-id", "29"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("node u1 upgrade_failed_rolled_back", p.stdout)
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["bin_version"], "1.13.0")
        unit = open(os.path.join(self.r, "etc/systemd/system/homenet-node-u1.service")).read()
        self.assertIn("/sing-box-1.13.0/sing-box run", unit)
        self.assertFalse(os.path.exists(os.path.join(self.r, "usr/local/lib/homenet-nodes/sing-box-1.14.5")), "unused new binary pruned")

    def test_host_method_without_docker_installs_no_docker(self) -> None:
        """the host method never needs Docker; edits of host nodes neither"""
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "ss2022", "--name", "s1", "--region", "JP", "--port", "31401")
        self.ok("edit", "--vps-id", "29", "--name", "s1", "--rotate", "yes")
        self.assertFalse(any(c.startswith("docker") or c.startswith("apt-get") for c in self.calls() if "hn-front" not in c))

    def _third_party(self, members=("ex_vr_9443", "ex_vm_38080"), others=()):
        """a discovered third-party group (one systemd service running two inbounds)"""
        uid = "11111111-2222-4333-" + "8444-777777777777"
        cfg_dir = os.path.join(self.r, "panel")
        os.makedirs(cfg_dir, exist_ok=True)
        cfg = os.path.join(cfg_dir, "config.json")
        with open(cfg, "w") as f:
            json.dump({"inbounds": [
                {"port": 9443, "protocol": "vless", "settings": {"clients": [{"id": uid, "flow": "xtls-rprx-vision"}]},
                 "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                     "dest": "www.example.com:443", "serverNames": ["www.example.com"], "privateKey": "K" * 43, "shortIds": ["ab12"]}}},
                {"port": 38080, "protocol": "vmess", "settings": {"clients": [{"id": uid, "alterId": 0}]},
                 "streamSettings": {"network": "ws", "wsSettings": {"path": "/v"}}}]}, f)
        disc = [{"name": "ex_vr_9443", "protocol": "vless-reality", "port": "9443", "uuid": uid, "public_key": "Q" * 43, "short_id": "ab12",
                 "sni": "www.example.com", "region": "US", "server": "192.0.2.1", "fingerprint": "chrome"},
                {"name": "ex_vm_38080", "protocol": "vmess", "port": "38080", "uuid": uid, "network": "ws", "path": "/v",
                 "region": "US", "server": "192.0.2.1"}]
        os.makedirs(os.path.join(self.r, "etc/homenet-export"), exist_ok=True)
        with open(os.path.join(self.r, "etc/homenet-export/discovered.v1.json"), "w") as f:
            json.dump({"nodes": [d for d in disc if d["name"] in members]}, f)
        os.makedirs(os.path.join(self.r, "var/lib/homenet-deploy"), exist_ok=True)
        with open(os.path.join(self.r, "var/lib/homenet-deploy/discovered-owners.json"), "w") as f:
            json.dump({"nodes": {m: {"group": "g0123456789", "kind": "xray", "cfg": cfg, "base": "",
                                     "port": m.rsplit("_", 1)[1], "protocol": next(d["protocol"] for d in disc if d["name"] == m)} for m in members},
                       "groups": {"g0123456789": {"type": "systemd", "id": "x-ui.service", "pid": "1", "kind": "xray",
                                                  "members": list(members), "others": list(others)}}}, f)
        return uid

    def test_third_party_group_takeover_keeps_names_and_credentials(self) -> None:
        uid = self._third_party()
        self.ok("list", "--vps-id", "29")
        st = self.jload("etc/homenet-export/status.v1.json")
        third = {n["name"]: n for n in st["nodes"] if n["source"] == "third"}
        self.assertEqual(sorted(third), ["ex_vm_38080", "ex_vr_9443"])
        self.assertEqual(third["ex_vm_38080"]["protocol"], "vmess-ws")
        self.assertEqual(st["groups"][0]["members"], ["ex_vm_38080", "ex_vr_9443"])
        out = self.ok("edit", "--vps-id", "29", "--name", "ex_vr_9443", "--region", "JP")
        self.assertIn("group g0123456789 systemd members=ex_vr_9443,ex_vm_38080", out)
        calls = self.calls()
        self.assertIn("systemctl stop x-ui.service", calls)
        self.assertIn("systemctl disable x-ui.service", calls)
        nodes = {n["name"]: n for n in self.jload("etc/homenet-nodes/nodes.json")["nodes"]}
        self.assertEqual(sorted(nodes), ["ex_vm_38080", "ex_vr_9443"])
        self.assertEqual((nodes["ex_vr_9443"]["creds"]["uuid"], nodes["ex_vr_9443"]["region"], nodes["ex_vm_38080"]["proto"]),
                         (uid, "JP", "vmess-ws"))
        self.ok("restore", "--vps-id", "29", "--name", "ex_vm_38080")
        self.assertIn("systemctl start x-ui.service", self.calls())
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"], [])

    def test_third_party_remove_disables_the_group_and_restore_starts_it(self) -> None:
        self._third_party()
        out = self.ok("remove", "--vps-id", "29", "--name", "ex_vm_38080")
        self.assertIn("removed ex_vr_9443", out)
        self.assertIn("removed ex_vm_38080", out)
        self.assertIn("systemctl stop x-ui.service", self.calls())
        self.assertTrue(os.path.exists(os.path.join(self.r, "panel/config.json")))   # nothing deleted
        st = self.jload("etc/homenet-export/status.v1.json")
        states = {n["name"]: (n["state"], n["actions"]) for n in st["nodes"]}
        self.assertEqual(states["ex_vr_9443"], ("disabled", ["restore", "remove", "archive"]))   # v2.5.0: the record can be removed too
        self.ok("restore", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertIn("systemctl enable x-ui.service", self.calls())

    def test_disabled_third_party_node_can_be_removed_and_is_importable_after_a_restart(self) -> None:
        """v2.5.0: a disabled group is stopped; removing the node drops the record only,
        and a program started again is found (and importable) by the next discovery"""
        self._third_party()
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["groups"]["g0123456789"]["state"], "disabled")
        self.assertTrue(os.path.exists(os.path.join(self.r, "panel/config.json")))    # nothing deleted
        before = len(self.calls())
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        calls = self.calls()[before:]
        self.assertFalse([c for c in calls if c.startswith("systemctl start")], calls)  # the program stays stopped
        st = self.jload("etc/homenet-nodes/nodes.json")
        self.assertNotIn("ex_vr_9443", (st["groups"].get("g0123456789") or {}).get("member_info") or {})
        self.assertNotIn("ex_vr_9443", [x["name"] for x in self.jload("etc/homenet-export/discovered.v1.json")["nodes"]])
        owners = self.jload("var/lib/homenet-deploy/discovered-owners.json")
        self.assertNotIn("ex_vr_9443", owners["nodes"])
        status = self.jload("etc/homenet-export/status.v1.json")
        self.assertNotIn("ex_vr_9443", [n["name"] for n in status["nodes"]])
        self.assertTrue(os.path.exists(os.path.join(self.r, "panel/config.json")))
        # the program started again: the next discovery lists it and it can be imported
        self._third_party(members=["ex_vr_9443"])
        self.ok("list", "--vps-id", "29")
        row = next(n for n in self.jload("etc/homenet-export/status.v1.json")["nodes"] if n["name"] == "ex_vr_9443")
        self.assertNotEqual(row["state"], "disabled")          # the stale record is dropped: a normal node again
        self.assertIn("takeover", row["actions"])
        self.assertEqual(row["blocked"], {})

    def test_restore_works_after_a_discovery_cleared_the_owner_map(self) -> None:
        """v2.5.0 review: a disable recorded before the last discovery is only in member_info"""
        self._third_party()
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        # a later discovery found something else running: the owner map no longer has the node
        with open(os.path.join(self.r, "var/lib/homenet-deploy/discovered-owners.json"), "w") as f:
            json.dump({"nodes": {"other_node": {"group": "gOTHER", "kind": "xray"}},
                       "groups": {"gOTHER": {"type": "systemd", "id": "other.service", "members": ["other_node"]}}}, f)
        self.assertTrue(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/nodes.json")))
        out = self.ok("restore", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertIn("restored ex_vr_9443", out)
        self.assertIn("systemctl start x-ui.service", self.calls())
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["groups"], {})

    def test_listing_again_does_not_clear_the_disabled_state(self) -> None:
        """v2.4.4 review: the owner map still names the group right after a disable, so a
        plain `list` must not treat that as "the program started again" — the restore
        button would vanish while the program is still stopped"""
        self._third_party()
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        for _ in range(2):
            self.ok("list", "--vps-id", "29")
            st = self.jload("etc/homenet-nodes/nodes.json")
            self.assertEqual(st["groups"]["g0123456789"]["state"], "disabled")
            row = next(n for n in self.jload("etc/homenet-export/status.v1.json")["nodes"] if n["name"] == "ex_vr_9443")
            self.assertEqual((row["state"], row["actions"]), ("disabled", ["restore", "remove", "archive"]))
        # and the program really is still stopped: restore starts it
        out = self.ok("restore", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertIn("systemctl start x-ui.service", self.calls())
        self.assertIn("restored ex_vr_9443", out)

    def test_removing_another_record_does_not_clear_a_disabled_one(self) -> None:
        """v2.4.4 review: rewriting the owner map for an unrelated removal must not look like a
        fresh discovery (its mtime means "a discovery ran"), or the next list would drop the
        disabled record and the restore entry would vanish again"""
        self._third_party()
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")      # disable the group
        self.ok("remove", "--vps-id", "29", "--name", "ex_vm_38080")     # drop one record: owner map rewritten
        self.ok("list", "--vps-id", "29")
        grp = self.jload("etc/homenet-nodes/nodes.json")["groups"]["g0123456789"]
        self.assertEqual(grp["state"], "disabled")
        self.assertEqual(sorted(grp.get("member_info") or {}), ["ex_vr_9443"])
        row = next(n for n in self.jload("etc/homenet-export/status.v1.json")["nodes"] if n["name"] == "ex_vr_9443")
        self.assertEqual((row["state"], row["actions"]), ("disabled", ["restore", "remove", "archive"]))

    def test_removing_one_disabled_member_keeps_the_others(self) -> None:
        """v2.5.0 review: members and member_info stay in step; the group goes with its last member"""
        self._third_party()
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        st = self.jload("etc/homenet-nodes/nodes.json")
        grp = st["groups"]["g0123456789"]
        self.assertEqual(sorted(grp.get("members") or []), ["ex_vm_38080"])
        self.assertEqual(sorted(grp.get("member_info") or {}), ["ex_vm_38080"])
        status = self.jload("etc/homenet-export/status.v1.json")
        self.assertEqual([n["name"] for n in status["nodes"]], ["ex_vm_38080"])
        self.assertEqual(status["groups"][0]["members"], ["ex_vm_38080"])     # no stale member
        self.assertEqual([n["actions"] for n in status["nodes"]], [["restore", "remove", "archive"]])
        self.ok("remove", "--vps-id", "29", "--name", "ex_vm_38080")
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["groups"], {})

    def test_removing_the_last_member_drops_the_group_record(self) -> None:
        self._third_party(members=["ex_vr_9443"])
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["groups"], {})

    def test_ws_paths_are_generated_when_omitted(self) -> None:
        """v2.5.0: the path field is optional for both WS protocols"""
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "vless-ws-tls", "--name", "w1", "--region", "US",
                "--port", "31101", "--host", "edge.example.net", "--transport", "ws")
        self.ok("add", "--vps-id", "29", "--proto", "vmess-ws", "--name", "v1", "--region", "US", "--port", "30081")
        nodes = {n["name"]: n for n in self.jload("etc/homenet-nodes/nodes.json")["nodes"]}
        for name in ("w1", "v1"):
            self.assertRegex(nodes[name]["path"], r"^/[0-9a-f]{8}$")
            self.assertNotRegex(nodes[name]["path"], r"(//|\.\.)")
        self.assertNotEqual(nodes["w1"]["path"], nodes["v1"]["path"])
        exp = {n["name"]: n for n in self.jload("etc/homenet-export/nodes.v1.json")["nodes"]}
        self.assertEqual(exp["w1"]["path"], nodes["w1"]["path"])       # the client config carries it
        self.assertEqual(exp["v1"]["path"], nodes["v1"]["path"])
        # an explicit path still wins
        self.ok("add", "--vps-id", "29", "--proto", "vmess-ws", "--name", "v2", "--region", "US", "--port", "30082", "--path", "/mine")
        self.assertEqual({n["name"]: n for n in self.jload("etc/homenet-nodes/nodes.json")["nodes"]}["v2"]["path"], "/mine")

    def _stopped_third_party(self) -> str:
        """a stopped systemd service (v4.0.0 discovery.v2 model): visible, not exportable"""
        uid = "11111111-2222-4333-" + "8444-666666666666"
        cfg_dir = os.path.join(self.r, "panel")
        os.makedirs(cfg_dir, exist_ok=True)
        cfg = os.path.join(cfg_dir, "stopped.json")
        with open(cfg, "w") as f:
            json.dump({"inbounds": [{"port": 38081, "protocol": "vmess",
                                     "settings": {"clients": [{"id": uid, "alterId": 0}]},
                                     "streamSettings": {"network": "ws", "wsSettings": {"path": "/s"}}}]}, f)
        unit_path = os.path.join(self.r, "etc/systemd/system/stopped.service")
        os.makedirs(os.path.dirname(unit_path), exist_ok=True)
        with open(unit_path, "w") as f:
            f.write("[Unit]\nDescription=stopped\n")
        name, gid = "ex_vm_38081", "g012345678a"
        os.makedirs(os.path.join(self.r, "var/lib/homenet-deploy"), exist_ok=True)
        disc = {"schema": "homenet.discovery", "version": 2, "vps_id": 29, "nodes": [
            {"name": name, "id": "0123456789abcdef", "state": "stopped", "source": "systemd",
             "owner": {"type": "systemd", "id": "stopped.service"}, "cfg": cfg, "kind": "xray", "exportable": False,
             "fields": {"protocol": "vmess", "port": "38081", "uuid": uid, "network": "ws", "path": "/s",
                        "region": "US", "server": "192.0.2.1"}}],
            "stopped": [name], "candidates": [{"source": "disk", "file": "/srv/other.json", "protocol": "vmess",
                                               "port": 9000, "reason": "no_runtime_or_owner_evidence"}],
            "conflicts": [], "scan": {"requested": True, "partial": False, "reasons": []}}
        with open(os.path.join(self.r, "var/lib/homenet-deploy/discovery.v2.json"), "w") as f:
            json.dump(disc, f)
        with open(os.path.join(self.r, "var/lib/homenet-deploy/discovered-owners.json"), "w") as f:
            json.dump({"schema": "homenet.discovered-owners", "version": 2,
                       "nodes": {name: {"group": gid, "kind": "xray", "cfg": cfg, "base": "", "port": "38081",
                                        "protocol": "vmess", "id": "0123456789abcdef", "state": "stopped"}},
                       "groups": {gid: {"type": "systemd", "id": "stopped.service", "kind": "xray",
                                        "members": [], "stopped": [name], "others": [], "state": "stopped",
                                        "unit_path": unit_path}},
                       "candidates": [], "conflicts": []}, f)
        return name

    def test_stopped_third_party_is_visible_and_ignore_touches_nothing(self) -> None:
        name = self._stopped_third_party()
        self.ok("list", "--vps-id", "29")
        st = self.jload("etc/homenet-export/status.v1.json")
        row = {n["name"]: n for n in st["nodes"]}[name]
        self.assertEqual((row["state"], row["source"], row["actions"]), ("stopped", "third", ["takeover", "ignore", "archive"]))
        self.assertTrue(st["candidates"])
        self.assertNotIn(name, [n["name"] for n in (self.jload("etc/homenet-export/nodes.v1.json")["nodes"]
                                                   if os.path.exists(os.path.join(self.r, "etc/homenet-export/nodes.v1.json")) else [])])
        self.ok("ignore", "--vps-id", "29", "--name", name)
        st = self.jload("etc/homenet-export/status.v1.json")
        self.assertNotIn(name, [n["name"] for n in st["nodes"]])
        self.assertFalse(any(c.startswith("docker ") or (c.startswith("systemctl ") and c not in
                                                         ("systemctl is-active homenet-acme-renew.service",
                                                          "systemctl is-enabled stopped.service"))
                             for c in self.calls()), "ignore must not touch the host")
        disc = self.jload("var/lib/homenet-deploy/discovery.v2.json")
        self.assertNotIn(name, [n.get("name") for n in disc["nodes"]])
        own = self.jload("var/lib/homenet-deploy/discovered-owners.json")
        self.assertNotIn(name, own["nodes"])

    def test_stopped_third_party_takeover_failure_keeps_it_stopped(self) -> None:
        name = self._stopped_third_party()
        p = self.nm_env({"HOMENET_NODES_FAKE_UNHEALTHY": "ex_vm_38081"}, "takeover", "--vps-id", "29", "--name", name)
        self.assertNotEqual(p.returncode, 0)
        calls = self.calls()
        self.assertIn("systemctl stop stopped.service", calls)
        self.assertNotIn("systemctl start stopped.service", calls, "a stopped original must not be started on failure")
        self.assertEqual(self.nm("takeover", "--vps-id", "29", "--name", "nope").returncode, 3)

    def test_stopped_third_party_takeover_then_restore_keeps_the_unit_stopped(self) -> None:
        name = self._stopped_third_party()
        self.ok("takeover", "--vps-id", "29", "--name", name)
        calls = self.calls()
        self.assertIn("systemctl stop stopped.service", calls)
        self.assertNotIn("systemctl start stopped.service", calls)
        managed = self.jload("etc/homenet-nodes/nodes.json")["nodes"]
        self.assertIn(name, [n["name"] for n in managed])
        st = self.jload("etc/homenet-export/status.v1.json")
        self.assertEqual({n["name"]: n["state"] for n in st["nodes"]}[name], "running")
        self.ok("restore", "--vps-id", "29", "--name", name)
        self.assertNotIn("systemctl start stopped.service", self.calls(), "an originally stopped unit stays stopped")

    def test_archive_preview_execute_and_restore_without_starting_stopped_unit(self) -> None:
        name = self._stopped_third_party()
        cfg = os.path.join(self.r, "panel/stopped.json")
        unit_path = os.path.join(self.r, "etc/systemd/system/stopped.service")
        keep = os.path.join(self.r, "panel/keep.crt")   # a non-exclusive file must survive
        open(keep, "w").write("cert\n")
        self.ok("list", "--vps-id", "29")
        row = {n["name"]: n for n in self.jload("etc/homenet-export/status.v1.json")["nodes"]}[name]
        self.assertIn("archive", row["actions"])
        pv = row["archive_preview"]
        self.assertEqual(sorted(pv["files"]), sorted([cfg, unit_path]))
        self.assertEqual(pv["unit"], unit_path)
        self.assertEqual(self.nm("archive", "--vps-id", "29", "--name", name, "--confirm", "a" + "0" * 12).returncode, 4)
        self.assertTrue(os.path.exists(cfg), "a stale confirmation must change nothing")
        self.ok("archive", "--vps-id", "29", "--name", name, "--confirm", pv["id"])
        aid = pv["id"]
        adir = os.path.join(self.r, "etc/homenet-nodes/archive", aid)
        self.assertFalse(os.path.exists(cfg))
        self.assertFalse(os.path.exists(unit_path))
        self.assertTrue(os.path.exists(os.path.join(adir, "manifest.json")))
        self.assertTrue(os.path.exists(os.path.join(adir, "files" + cfg)))
        self.assertTrue(os.path.exists(keep), "non-exclusive files stay in place")
        st = self.jload("etc/homenet-export/status.v1.json")
        self.assertEqual([a["id"] for a in st["archives"]], [aid])
        self.assertNotIn(name, [n["name"] for n in st["nodes"]])
        self.ok("unarchive", "--vps-id", "29", "--id", aid)
        self.assertTrue(os.path.exists(cfg))
        self.assertTrue(os.path.exists(unit_path))
        self.assertEqual(stat.S_IMODE(os.stat(cfg).st_mode), 0o644)
        calls = self.calls()
        self.assertIn("systemctl daemon-reload", calls)
        self.assertNotIn("systemctl start stopped.service", calls, "an originally stopped unit stays stopped")
        self.assertNotIn("systemctl enable stopped.service", calls)
        st = self.jload("etc/homenet-export/status.v1.json")
        self.assertEqual(st["archives"], [])

    def test_archive_restore_stops_when_the_original_path_is_occupied(self) -> None:
        name = self._stopped_third_party()
        cfg = os.path.join(self.r, "panel/stopped.json")
        self.ok("list", "--vps-id", "29")
        pv = {n["name"]: n for n in self.jload("etc/homenet-export/status.v1.json")["nodes"]}[name]["archive_preview"]
        self.ok("archive", "--vps-id", "29", "--name", name, "--confirm", pv["id"])
        open(cfg, "w").write("someone else\n")
        p = self.nm("unarchive", "--vps-id", "29", "--id", pv["id"])
        self.assertEqual(p.returncode, 8, p.stderr + p.stdout)
        self.assertIn("homenet-nodes: restore_conflict", p.stderr)
        self.assertEqual(open(cfg).read(), "someone else\n")
        m = self.jload("etc/homenet-nodes/archive/%s/manifest.json" % pv["id"])
        self.assertEqual(m["status"], "archived")

    def test_archive_failure_is_retryable(self) -> None:
        name = self._stopped_third_party()
        self.ok("list", "--vps-id", "29")
        pv = {n["name"]: n for n in self.jload("etc/homenet-export/status.v1.json")["nodes"]}[name]["archive_preview"]
        p = self.nm_env({"HOMENET_NODES_FAKE_FAIL": "systemctl stop"}, "archive", "--vps-id", "29",
                        "--name", name, "--confirm", pv["id"])
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("homenet-nodes: archive_failed", p.stderr)
        m = self.jload("etc/homenet-nodes/archive/%s/manifest.json" % pv["id"])
        self.assertEqual(m["status"], "failed")
        self.assertTrue(os.path.exists(os.path.join(self.r, "panel/stopped.json")))
        self.ok("archive", "--vps-id", "29", "--name", name, "--confirm", pv["id"])
        m = self.jload("etc/homenet-nodes/archive/%s/manifest.json" % pv["id"])
        self.assertEqual(m["status"], "archived")

    def test_group_with_unsupported_inbounds_can_only_be_disabled(self) -> None:
        self._third_party(others=[{"protocol": "trojan", "port": "2443", "reason": "unsupported_trojan"}])
        self.ok("list", "--vps-id", "29")
        n = next(x for x in self.jload("etc/homenet-export/status.v1.json")["nodes"] if x["name"] == "ex_vr_9443")
        self.assertEqual((n["actions"], n["blocked"]["edit"]), (["remove", "archive"], "group_has_unsupported_inbounds"))
        p = self.nm("takeover", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertEqual(p.returncode, 4)
        self.assertEqual([c for c in self.calls() if not (c.startswith("systemctl is-enabled ") or c == "systemctl is-active homenet-acme-renew.service")], [])

    def test_status_forms_are_typed(self) -> None:
        self.ok("list", "--vps-id", "29")
        f = self.jload("etc/homenet-export/status.v1.json")["forms"]
        self.assertEqual([m["id"] for m in f["methods"]], ["docker", "host"])
        types = {fl["type"] for m in f["methods"] for p in m["protocols"] for fl in p["fields"]}
        self.assertTrue(types <= {"name", "region", "port", "host", "dest", "path", "enum", "flag"}, types)
        self.assertEqual([p["id"] for p in f["methods"][1]["protocols"]],
                         ["vless-reality", "vless-ws-tls", "anytls", "hysteria2", "vmess-ws", "ss2022"])   # v2.4.0: every protocol
        self.assertTrue(all(fl["key"] != "port" or fl["required"] for p in f["methods"][1]["protocols"] for fl in p["fields"]),
                        "host nodes need their own port")
    def _runs(self, name: str) -> int:
        return sum(1 for c in self.calls() if c.startswith("docker run") and "--name hn-" + name + " " in c + " ")

    def test_edit_starts_the_container_once(self) -> None:
        """review 2026-12-08: a successful edit started the new container, then apply_nodes started it again"""
        self.ok("add", "--vps-id", "29", "--proto", "anytls", "--name", "e1", "--region", "US", "--port", "31001")
        n0 = self._runs("e1")
        self.ok("edit", "--vps-id", "29", "--name", "e1", "--port", "31002")
        self.assertEqual(self._runs("e1") - n0, 1)
        n = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]
        self.assertEqual(n["port"], 31002)
        self.assertEqual(self.jload("etc/homenet-export/nodes.v1.json")["nodes"][0]["port"], "31002")

    def test_edit_rotate_rollback_restores_the_pinned_pair(self) -> None:
        """review 2026-12-08: rotate writes a new self-signed pair; a failed start must put the old one
        back so the old pin still matches the served certificate"""
        self.ok("add", "--vps-id", "29", "--proto", "hysteria2", "--name", "h1", "--region", "US", "--port", "31003")
        d = os.path.join(self.r, "etc/homenet-nodes/h1")
        old = {f: open(os.path.join(d, f), "rb").read() for f in ("tls.crt", "tls.key", "config.json")}
        pin = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["pin"]
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1", HOMENET_NODES_FAKE_UNHEALTHY="h1")
        p = subprocess.run(["sh", SCRIPT, "edit", "--vps-id", "29", "--name", "h1", "--rotate", "yes"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 6, p.stdout + p.stderr)
        self.assertIn("previous settings are back", p.stderr)
        for f, b in old.items():
            self.assertEqual(open(os.path.join(d, f), "rb").read(), b, f)
        st = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]
        self.assertEqual(st["pin"], pin)
        self.assertEqual(self.jload("etc/homenet-export/nodes.v1.json")["nodes"][0]["fingerprint"], pin)

    def test_edit_export_failure_touches_nothing(self) -> None:
        self.ok("add", "--vps-id", "29", "--proto", "anytls", "--name", "e2", "--region", "US", "--port", "31004")
        d = os.path.join(self.r, "etc/homenet-nodes/e2")
        old = {f: open(os.path.join(d, f), "rb").read() for f in ("tls.crt", "tls.key", "config.json")}
        n0 = self._runs("e2")
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1", HOMENET_NODES_FAKE_NOEXPORT="e2")
        p = subprocess.run(["sh", SCRIPT, "edit", "--vps-id", "29", "--name", "e2", "--rotate", "yes"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
        self.assertEqual(self._runs("e2"), n0, "the running container was not touched")
        for f, b in old.items():
            self.assertEqual(open(os.path.join(d, f), "rb").read(), b, f)

    def test_add_export_failure_leaves_no_directory(self) -> None:
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1", HOMENET_NODES_FAKE_NOEXPORT="x1")
        p = subprocess.run(["sh", SCRIPT, "add", "--vps-id", "29", "--proto", "anytls", "--name", "x1", "--region", "US", "--port", "31005"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/x1")))
        self.assertFalse(any(c.startswith("docker run") for c in self.calls()))

    def _nm_env(self, extra: dict, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1", **extra)
        return subprocess.run(["sh", SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)

    def _old_bin(self, name: str, eng: str, ver: str) -> None:
        st = self.jload("etc/homenet-nodes/nodes.json")
        for n in st["nodes"]:
            if n["name"] == name:
                n["bin_version"] = ver
        json.dump(st, open(os.path.join(self.r, "etc/homenet-nodes/nodes.json"), "w"))
        d = os.path.join(self.r, "usr/local/lib/homenet-nodes/%s-%s" % (eng, ver))
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, eng), "w").close()

    def test_host_upgrade_is_not_reported_when_the_new_binary_does_not_run(self) -> None:
        """review 2026-12-08: systemctl failed, the old process still listened, yet 'upgraded' was
        reported and the new version recorded (and the old binary pruned)"""
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "hysteria2", "--name", "u2", "--region", "JP", "--port", "31501")
        self._old_bin("u2", "xray", "26.1.0")
        old_bin = "/usr/local/lib/homenet-nodes/xray-26.1.0/xray"
        for fail in ("systemctl daemon-reload", "systemctl enable", "systemctl restart"):
            with self.subTest(fail=fail):
                p = self._nm_env({"HOMENET_NODES_FAKE_FAIL": fail, "HOMENET_NODES_FAKE_RUNNING_BIN": self.r + old_bin},
                                 "upgrade", "--vps-id", "29")
                # the same command also fails for the rollback: the node is not running, the action fails
                self.assertEqual(p.returncode, 7, p.stdout + p.stderr)
                self.assertIn("upgrade_summary upgraded=0 rolled_back=0 failed=1", p.stdout)
                self.assertIn("u2", p.stderr)
                self.assertNotIn("node u2 upgraded", p.stdout)
                self.assertIn("node u2 upgrade_failed_", p.stdout)
                self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["bin_version"], "26.1.0")
                self.assertTrue(os.path.exists(self.r + old_bin), "the old binary is kept")
        # every systemctl step works but the old process keeps running: not upgraded, back on the old version
        p = self._nm_env({"HOMENET_NODES_FAKE_RUNNING_BIN": self.r + old_bin}, "upgrade", "--vps-id", "29")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("node u2 upgraded", p.stdout)
        self.assertIn("node u2 upgrade_failed_rolled_back", p.stdout)
        self.assertIn("upgrade_summary upgraded=0 rolled_back=1 failed=0", p.stdout)
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["bin_version"], "26.1.0")
        self.assertTrue(os.path.exists(self.r + old_bin))

    def test_host_remove_keeps_the_record_when_the_service_does_not_stop(self) -> None:
        """review 2026-12-08: a failed stop / disable still dropped the node and its files"""
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "anytls", "--name", "r1", "--region", "JP", "--port", "31601")
        for fail in ("systemctl stop", "systemctl disable"):
            with self.subTest(fail=fail):
                p = self._nm_env({"HOMENET_NODES_FAKE_FAIL": fail}, "remove", "--vps-id", "29", "--name", "r1")
                self.assertEqual(p.returncode, 6, p.stdout)
                self.assertIn("try again", p.stderr)
                self.assertEqual([n["name"] for n in self.jload("etc/homenet-nodes/nodes.json")["nodes"]], ["r1"])
                self.assertTrue(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/r1/config.json")))
                self.assertTrue(os.path.exists(os.path.join(self.r, "etc/systemd/system/homenet-node-r1.service")))
                self.assertTrue(os.path.exists(os.path.join(self.r, "usr/local/lib/homenet-nodes/sing-box-1.14.5")))
        self.ok("remove", "--vps-id", "29", "--name", "r1")      # a retry works
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"], [])

    def test_failed_first_create_leaves_nothing_and_can_be_retried(self) -> None:
        """review 2026-12-08: a first start that failed left an enabled unit and the config behind"""
        for method, extra in (("host", {"HOMENET_NODES_FAKE_UNHEALTHY": "c1"}), ("host", {"HOMENET_NODES_FAKE_FAIL": "systemctl restart"}),
                              ("docker", {"HOMENET_NODES_FAKE_UNHEALTHY": "c1"}), ("docker", {"HOMENET_NODES_FAKE_FAIL": "docker run"})):
            with self.subTest(method=method, extra=extra):
                try:
                    os.unlink(os.path.join(self.r, "etc/homenet-nodes/.fake-unhealthy-used"))
                except OSError:
                    pass
                p = self._nm_env(extra, "add", "--vps-id", "29", "--method", method, "--proto", "anytls", "--name", "c1",
                                 "--region", "JP", "--port", "31701")
                self.assertEqual(p.returncode, 6, p.stdout + p.stderr)
                self.assertIn("nothing was kept", p.stderr)
                st = self.jload("etc/homenet-nodes/nodes.json") if os.path.exists(os.path.join(self.r, "etc/homenet-nodes/nodes.json")) else {"nodes": []}
                self.assertEqual(st["nodes"], [])
                self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/c1")))
                self.assertFalse(os.path.exists(os.path.join(self.r, "etc/systemd/system/homenet-node-c1.service")))
                if method == "docker":
                    self.assertIn("docker rm -f hn-c1", self.calls())
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "anytls", "--name", "c1", "--region", "JP", "--port", "31701")
        self.assertEqual([n["name"] for n in self.jload("etc/homenet-nodes/nodes.json")["nodes"]], ["c1"])

    def test_docker_edit_rolls_back_when_docker_run_fails(self) -> None:
        """review 2026-12-08: a failing docker run exited before the rollback"""
        self.ok("add", "--vps-id", "29", "--proto", "anytls", "--name", "e5", "--region", "US", "--port", "31801")
        d = os.path.join(self.r, "etc/homenet-nodes/e5")
        old = open(os.path.join(d, "config.json")).read()
        # only the first docker run (the new settings) fails; the previous container is started again
        open(os.path.join(self.r, "fake-calls.log"), "w").close()
        p = self._nm_env({"HOMENET_NODES_FAKE_FAIL_ONCE": "docker run"}, "edit", "--vps-id", "29", "--name", "e5", "--port", "31802")
        self.assertEqual(p.returncode, 6, p.stdout + p.stderr)
        self.assertIn("previous settings are back", p.stderr)
        self.assertNotIn("but the node is not running", p.stderr)
        self.assertEqual(open(os.path.join(d, "config.json")).read(), old)
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["port"], 31801)
        runs = [c for c in self.calls() if c.startswith("docker run") and "--name hn-e5 " in c]
        self.assertEqual(len(runs), 2, "the new container failed, the previous one was started again")
        self.assertEqual(json.load(open(os.path.join(d, "config.json")))["inbounds"][0]["listen_port"], 31801)

    def test_firewall_close_failure_keeps_the_marker_and_is_retried(self) -> None:
        self.ok("add", "--vps-id", "29", "--proto", "vmess-ws", "--name", "f1", "--region", "US", "--port", "31901")
        mark = os.path.join(self.r, "etc/homenet-nodes/fw-31901-tcp")
        self.assertTrue(os.path.exists(mark))
        p = self._nm_env({"HOMENET_NODES_FAKE_FAIL": "ufw --force delete"}, "remove", "--vps-id", "29", "--name", "f1")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("firewall close_failed 31901/tcp", p.stdout)
        self.assertTrue(os.path.exists(mark), "the marker stays, so the rule is still ours")
        out = self.ok("list", "--vps-id", "29")
        self.assertFalse(os.path.exists(mark), "closed on the next run")

    def test_failed_first_create_whose_cleanup_fails_stays_retryable(self) -> None:
        """review 2026-12-08 (2, 3): acceptance chain. A VPS that already has a node list; a first
        create fails at the start and stopping the service fails too ->
        the published status (no extra list) shows the node as cleanup_failed with "remove" ->
        a binary prune keeps the binary its unit references -> remove succeeds -> same name re-created"""
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "ss2022", "--name", "old1", "--region", "JP", "--port", "32000")
        before = self.jload("etc/homenet-export/status.v1.json")
        self.assertEqual([n["name"] for n in before["nodes"]], ["old1"])
        # the restart fails (so no running version is ever recorded) and the stop fails too
        p = self._nm_env({"HOMENET_NODES_FAKE_FAIL": "systemctl restart homenet-node-k1|systemctl stop homenet-node-k1"},
                         "add", "--vps-id", "29", "--method", "host", "--proto", "anytls", "--name", "k1", "--region", "JP", "--port", "32001")
        self.assertEqual(p.returncode, 6, p.stdout + p.stderr)
        self.assertIn("cleanup_failed", p.stderr)
        self.assertNotIn("nothing was kept", p.stderr)
        # published at once: the file the router reads, without running "list"
        status = {n["name"]: n for n in self.jload("etc/homenet-export/status.v1.json")["nodes"]}
        self.assertEqual((status["k1"]["state"], status["k1"]["actions"], status["k1"]["blocked"]),
                         ("cleanup_failed", ["remove"], {"edit": "cleanup_failed"}))
        self.assertIn("old1", status)
        exp = [n["name"] for n in self.jload("etc/homenet-export/nodes.v1.json")["nodes"]] if os.path.exists(
            os.path.join(self.r, "etc/homenet-export/nodes.v1.json")) else []
        self.assertNotIn("k1", exp)
        st = self.jload("etc/homenet-nodes/nodes.json")
        k1 = next(n for n in st["nodes"] if n["name"] == "k1")
        self.assertEqual((k1.get("cleanup"), k1.get("bin_version", ""), k1.get("unit_version")), ("failed", "", "1.14.5"))
        unit = os.path.join(self.r, "etc/systemd/system/homenet-node-k1.service")
        sbin = os.path.join(self.r, "usr/local/lib/homenet-nodes/sing-box-1.14.5/sing-box")
        self.assertTrue(os.path.exists(unit) and os.path.exists(sbin))
        self.assertTrue(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/k1/config.json")))
        # an action that prunes binaries (remove of the other sing-box node) keeps the one k1's unit uses
        self.ok("remove", "--vps-id", "29", "--name", "old1")
        self.assertTrue(os.path.exists(sbin), "the binary the cleanup_failed unit references is kept")
        self.assertNotEqual(self.nm("edit", "--vps-id", "29", "--name", "k1", "--port", "32002").returncode, 0)
        self.ok("remove", "--vps-id", "29", "--name", "k1")        # the console's "remove"
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"], [])
        self.assertFalse(os.path.exists(unit))
        self.assertFalse(os.path.exists(sbin), "pruned once no unit references it")
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "anytls", "--name", "k1", "--region", "JP", "--port", "32001")
        self.assertEqual([n["name"] for n in self.jload("etc/homenet-nodes/nodes.json")["nodes"]], ["k1"])

    def test_upgrade_failure_names_every_node_in_one_last_line(self) -> None:
        """review 2026-12-08 (3): the router keeps only the last lines of the VPS output; the failed
        nodes are named in one fixed-format last line"""
        for i in range(9):
            self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "ss2022", "--name", "n%d" % i, "--region", "JP",
                    "--port", str(32200 + i))
        self._old_bin("n0", "sing-box", "1.13.0")
        p = self._nm_env({"HOMENET_NODES_FAKE_FAIL": "systemctl restart homenet-node-n0"}, "upgrade", "--vps-id", "29")
        self.assertEqual(p.returncode, 7, p.stdout + p.stderr)
        last = p.stderr.strip().splitlines()[-1]
        self.assertEqual(last, "homenet-nodes: error: upgrade_failed_nodes n0")

    def test_firewalld_reload_failure_keeps_the_marker_until_runtime_is_closed(self) -> None:
        """review 2026-12-08 (2): the permanent rule was removed, --reload failed; the retry saw no
        permanent rule, skipped the reload and dropped the marker while the runtime rule stayed"""
        fb = os.path.join(self.r, "fakefw")
        os.makedirs(fb, exist_ok=True)
        state = os.path.join(self.r, "fw-state")
        os.makedirs(state, exist_ok=True)
        # a small firewall-cmd model: permanent and runtime port lists, --reload copies permanent -> runtime;
        # FW_RELOAD_FAIL makes --reload fail
        script = """#!/bin/sh
S='%s'
touch "$S/perm" "$S/live"
case "$*" in
  --state) echo running; exit 0 ;;
  "--permanent --list-ports") tr '\n' ' ' < "$S/perm"; echo; exit 0 ;;
  --list-ports) tr '\n' ' ' < "$S/live"; echo; exit 0 ;;
  --permanent\ --add-port=*) echo "${2#--add-port=}" >> "$S/perm"; exit 0 ;;
  --permanent\ --remove-port=*) grep -vx "${2#--remove-port=}" "$S/perm" > "$S/p.tmp"; mv "$S/p.tmp" "$S/perm"; exit 0 ;;
  --reload) [ -f "$S/reload-fail" ] && exit 1; cp "$S/perm" "$S/live"; exit 0 ;;
esac
exit 1
""" % state
        with open(os.path.join(fb, "firewall-cmd"), "w") as f:
            f.write(script)
        os.chmod(os.path.join(fb, "firewall-cmd"), 0o755)
        env = {"PATH": fb + ":" + os.environ["PATH"], "HOMENET_NODES_REAL_FW": "firewalld"}
        p = self._nm_env(env, "add", "--vps-id", "29", "--proto", "vmess-ws", "--name", "w1", "--region", "US", "--port", "32101")
        self.assertEqual(p.returncode, 0, p.stderr)
        live = lambda: open(os.path.join(state, "live")).read().split()
        self.assertEqual(live(), ["32101/tcp"])
        mark = os.path.join(self.r, "etc/homenet-nodes/fw-32101-tcp")
        open(os.path.join(state, "reload-fail"), "w").close()
        p = self._nm_env(env, "remove", "--vps-id", "29", "--name", "w1")
        self.assertIn("firewall close_failed 32101/tcp firewalld", p.stdout)
        self.assertTrue(os.path.exists(mark))
        p = self._nm_env(env, "list", "--vps-id", "29")        # reload still failing: marker kept
        self.assertTrue(os.path.exists(mark), "runtime rule still open, marker kept")
        self.assertEqual(live(), ["32101/tcp"])
        os.unlink(os.path.join(state, "reload-fail"))
        p = self._nm_env(env, "list", "--vps-id", "29")
        self.assertIn("firewall closed 32101/tcp firewalld", p.stdout)
        self.assertFalse(os.path.exists(mark))
        self.assertEqual(live(), [])

    def test_lock_refuses_concurrent_runs(self) -> None:
        """v2.3.2: an flock held by another process refuses; the lock is released with the process"""
        import fcntl
        path = os.path.join(self.r, "var/lib/homenet-deploy/nodes.lock")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            p = self.nm("list", "--vps-id", "29")
            self.assertEqual(p.returncode, 9)
            self.assertIn("another node operation", p.stderr)
        finally:
            os.close(fd)
        self.ok("list", "--vps-id", "29")  # free again once the holder is gone

    def test_stale_lock_directory_of_older_versions_is_cleared(self) -> None:
        os.makedirs(os.path.join(self.r, "var/lib/homenet-deploy/nodes.lock"))
        self.ok("list", "--vps-id", "29")

    def test_hysteria2_never_uses_the_own_domain_pair(self) -> None:
        """v2.3.2: an own-domain pair named like the SNI must not replace the pinned self-signed one"""
        tls = os.path.join(self.r, "etc/homenet-xray/tls")
        os.makedirs(tls, exist_ok=True)
        for ext in ("crt", "key"):
            with open(os.path.join(tls, "hy.example.com." + ext), "w") as f:
                f.write("x\n")
        self.ok("add", "--vps-id", "29", "--proto", "hysteria2", "--name", "h1", "--region", "US", "--port", "8443", "--sni", "hy.example.com")
        n = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]
        self.assertEqual((n["cert"], len(n["pin"])), ("self", 64))
        exp = self.jload("etc/homenet-export/nodes.v1.json")["nodes"][0]
        self.assertEqual(exp["fingerprint"], n["pin"])
        self.assertNotIn("homenet.cert=", " ".join(self.calls()))

    def test_multi_user_third_party_inbound_can_only_be_disabled(self) -> None:
        """v2.3.2: rebuilding would keep one user only, so takeover / edit are refused"""
        self._third_party()
        cfg = os.path.join(self.r, "panel/config.json")
        doc = json.load(open(cfg))
        doc["inbounds"][0]["settings"]["clients"].append({"id": "11111111-2222-4333-" + "8444-666666666666", "flow": "xtls-rprx-vision"})
        json.dump(doc, open(cfg, "w"))
        self.ok("list", "--vps-id", "29")
        n = next(x for x in self.jload("etc/homenet-export/status.v1.json")["nodes"] if x["name"] == "ex_vr_9443")
        self.assertEqual((n["actions"], n["blocked"]["takeover"]), (["remove", "archive"], "multiple_users"))
        p = self.nm("takeover", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertEqual(p.returncode, 4)
        self.assertFalse(any(c.startswith("systemctl stop") for c in self.calls()))

    def test_vps_scripts_are_printable_ascii(self) -> None:
        """the router uploads only printable ASCII scripts (nezha.scriptOK)"""
        for name in ("node-manager.sh", "discover-nodes.sh", "acme-renew.sh"):
            with open(os.path.join(ROOT, "vps", name), "rb") as f:
                data = f.read()
            bad = [i for i, c in enumerate(data) if c >= 0x7f or (c < 0x20 and c not in (9, 10))]
            self.assertEqual(bad[:3], [], name)
            self.assertLessEqual(len(data), 128 << 10, name)

    def test_never_touches_foreign_rules_or_ssh(self) -> None:
        with open(SCRIPT) as f:
            text = f.read()
        for bad in ("ufw reset", "ufw disable", "iptables -F", "nft flush ruleset", "--dport 22", "22/tcp", "ufw default"):
            self.assertNotIn(bad, text)
        self.assertIn('"homenet:%d/%s"', text)

    # ---- v4.0.0: one-time handover of the previous major's files ----
    def nm_env(self, env: dict, *args: str) -> subprocess.CompletedProcess:
        base = dict(os.environ, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1")
        base.update(env)
        return subprocess.run(["sh", SCRIPT, *args], env=base, capture_output=True, text=True, timeout=60)

    def ddir(self, *p: str) -> str:
        return os.path.join(self.r, "var/lib/homenet-deploy", *p)

    def unit(self, name: str) -> str:
        return os.path.join(self.r, "etc/systemd/system", name)

    def add_reality(self) -> subprocess.CompletedProcess:
        return self.nm("add", "--vps-id", "29", "--proto", "vless-reality", "--name", "r1",
                       "--region", "US", "--sni", "www.example.com", "--dest", "www.example.com:443")

    def test_handover_archives_retired_script_and_cleans_pending_verify(self) -> None:
        import glob
        os.makedirs(self.ddir(), exist_ok=True)
        open(self.ddir("deploy-node.sh"), "w").write("#!/bin/sh\n")
        open(self.ddir("deploy-node.sh.new"), "w").write("new\n")
        os.makedirs(os.path.dirname(self.unit("x")), exist_ok=True)
        for u in ("homenet-acme-verify.timer", "homenet-acme-verify.service"):
            open(self.unit(u), "w").write("[Unit]\n")
        self.reality()
        self.assertFalse(os.path.exists(self.ddir("deploy-node.sh")))
        self.assertFalse(os.path.exists(self.ddir("deploy-node.sh.new")))
        for u in ("homenet-acme-verify.timer", "homenet-acme-verify.service"):
            self.assertFalse(os.path.exists(self.unit(u)), u)
        calls = self.calls()
        self.assertIn("systemctl stop homenet-acme-verify.timer", calls)
        self.assertIn("systemctl disable homenet-acme-verify.service", calls)
        self.assertIn("systemctl daemon-reload", calls)
        self.assertFalse([c for c in calls if c.startswith("systemctl restart") or c.startswith("systemctl start")])
        self.assertFalse(os.path.isdir(self.ddir("cleanup.lock")))
        arch = glob.glob(os.path.join(self.ddir("archive"), "handover-*", "*"))
        self.assertEqual({os.path.basename(p) for p in arch}, {"deploy-node.sh", "deploy-node.sh.staged"})

    def test_list_is_read_only_and_does_not_handover(self) -> None:
        os.makedirs(self.ddir(), exist_ok=True)
        open(self.ddir("deploy-node.sh"), "w").write("#!/bin/sh\n")
        self.ok("list", "--vps-id", "29")
        self.assertTrue(os.path.exists(self.ddir("deploy-node.sh")))
        self.assertFalse(os.path.isdir(os.path.join(self.ddir(), "archive")))

    def test_handover_busy_is_retryable(self) -> None:
        os.makedirs(self.ddir(), exist_ok=True)
        os.mkdir(self.ddir("cleanup.lock"))
        with open(self.ddir("cleanup.lock", "pid"), "w") as f:
            f.write("%d\n" % os.getpid())
        p = self.add_reality()
        self.assertEqual(p.returncode, 5, p.stderr)
        self.assertIn("homenet-nodes: handover_busy", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/nodes.json")))
        self.assertTrue(os.path.isdir(self.ddir("cleanup.lock")))
        shutil.rmtree(self.ddir("cleanup.lock"))
        self.ok("add", "--vps-id", "29", "--proto", "vless-reality", "--name", "r1", "--region", "US",
                "--sni", "www.example.com", "--dest", "www.example.com:443")

    def test_active_renewal_blocks_writes(self) -> None:
        p = self.nm_env({"HOMENET_NODES_FAKE_ACTIVE": "1"}, "add", "--vps-id", "29", "--proto", "vless-reality",
                        "--name", "r1", "--region", "US", "--sni", "www.example.com", "--dest", "www.example.com:443")
        self.assertEqual(p.returncode, 5, p.stderr)
        self.assertIn("homenet-nodes: handover_busy", p.stderr)
        self.assertFalse(os.path.isdir(self.ddir("cleanup.lock")))

    def test_handover_failure_retries_and_keeps_pending_verify(self) -> None:
        os.makedirs(os.path.dirname(self.unit("x")), exist_ok=True)
        u = self.unit("homenet-acme-verify.timer")
        open(u, "w").write("[Unit]\n")
        args = ("add", "--vps-id", "29", "--proto", "vless-reality", "--name", "r1", "--region", "US",
                "--sni", "www.example.com", "--dest", "www.example.com:443")
        p = self.nm_env({"HOMENET_NODES_FAKE_FAIL": "systemctl stop"}, *args)
        self.assertEqual(p.returncode, 6, p.stderr)
        self.assertIn("homenet-nodes: handover_failed", p.stderr)
        self.assertTrue(os.path.exists(u))
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/nodes.json")))
        self.assertFalse(os.path.isdir(self.ddir("cleanup.lock")))
        self.ok(*args)
        self.assertFalse(os.path.exists(u))

    def test_stale_cleanup_lock_is_recovered(self) -> None:
        os.makedirs(self.ddir(), exist_ok=True)
        os.mkdir(self.ddir("cleanup.lock"))
        with open(self.ddir("cleanup.lock", "pid"), "w") as f:
            f.write("999999\n")
        self.ok("add", "--vps-id", "29", "--proto", "vless-reality", "--name", "r1", "--region", "US",
                "--sni", "www.example.com", "--dest", "www.example.com:443")
        self.assertFalse(os.path.isdir(self.ddir("cleanup.lock")))


if __name__ == "__main__":
    unittest.main()
