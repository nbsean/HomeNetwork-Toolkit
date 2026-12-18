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
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from helpers.route_fixture import route_path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "vps", "node-manager.sh")


@unittest.skipUnless(shutil.which("python3") and shutil.which("ip"), "needs python3 and ip")
class TestNodeManager(unittest.TestCase):
    def setUp(self) -> None:
        self.r = tempfile.mkdtemp()
        self.script = SCRIPT
        self.node_env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1",
                             PATH=route_path(self.r))

    def tearDown(self) -> None:
        shutil.rmtree(self.r, ignore_errors=True)

    def nm(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["sh", self.script, *args], env=self.node_env, capture_output=True, text=True, timeout=60)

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

    def test_simulated_nodes_never_install_host_packages(self) -> None:
        tools = os.path.join(self.r, "bin")
        os.mkdir(tools)
        for name in ("python3", "ip", "openssl", "sed", "id"):
            os.symlink(shutil.which(name), os.path.join(tools, name))
        with open(os.path.join(tools, "apt-get"), "w") as f:
            f.write("#!/bin/sh\necho yes >\"$HOMENET_DEPLOY_ROOT/unexpected\"\n")
        os.chmod(os.path.join(tools, "apt-get"), 0o700)
        env = dict(os.environ, PATH=tools, HOMENET_DEPLOY_ROOT=self.r, HOMENET_NODES_FAKE="1")
        os.unlink(os.path.join(tools, "ip"))
        p = subprocess.run(["/bin/sh", SCRIPT, "list", "--vps-id", "29"], env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 10)
        self.assertIn("missing_dependency ip", p.stderr)
        self.assertNotIn("installing", p.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.r, "unexpected")))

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

    def test_front_survives_independent_ports_and_reloads_changed_routes(self) -> None:
        self.reality()
        start = len(self.calls())
        self.ok("add", "--vps-id", "29", "--proto", "ss2022", "--name", "tmp", "--region", "US", "--port", "28443")
        self.ok("edit", "--vps-id", "29", "--name", "tmp", "--port", "28444")
        self.ok("remove", "--vps-id", "29", "--name", "tmp")
        calls = self.calls()[start:]
        self.assertFalse(any("hn-front" in c and not c.startswith(("docker inspect", "docker ps")) for c in calls))
        self.reality("r2", "second.example.com")
        calls = self.calls()[start:]
        self.assertIn("docker exec hn-front nginx -t -c /etc/nginx/pending.conf", calls)
        self.assertIn("docker exec hn-front nginx -s reload", calls)
        self.assertNotIn("docker rm -f hn-front", calls)

    def test_front_closes_unknown_sni_without_reality(self) -> None:
        self.ok("add", "--vps-id", "29", "--proto", "anytls", "--name", "a1", "--region", "US")
        with open(os.path.join(self.r, "etc/homenet-nodes/front/nginx.conf")) as f:
            conf = f.read()
        self.assertIn("default 127.0.0.1:1;", conf)

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_certificate_status_is_public_metadata_only(self) -> None:
        self.ok("add", "--vps-id", "29", "--proto", "hysteria2", "--name", "h1", "--region", "JP", "--port", "30443")
        crt = os.path.join(self.r, "etc/homenet-nodes/h1/tls.crt")
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                        "-days","17","-nodes","-subj","/CN=qa.example.invalid","-keyout",os.devnull,
                        "-out",crt],check=True,capture_output=True)
        self.ok("list", "--vps-id", "29")
        x = self.jload("etc/homenet-export/status.v1.json")
        self.assertGreater(x["nodes"][0]["cert_expires"], 0)
        self.assertNotIn("qa.example.invalid",json.dumps(x))
        self.assertNotIn(self.r,json.dumps(x))
        os.unlink(crt)
        self.ok("list","--vps-id","29")
        self.assertNotIn("cert_expires",self.jload("etc/homenet-export/status.v1.json")["nodes"][0])

    def test_pending_verification_only_marks_the_managed_host(self):
        args = ("--vps-id", "29")
        self.ok("add", *args, "--proto", "anytls", "--name", "d1", "--region", "JP", "--port", "30443")
        self.ok("add", *args, "--proto", "anytls", "--method", "host", "--name", "h1", "--region", "US", "--port", "30444")
        path = Path(self.r, "etc/homenet-nodes/nodes.json")
        st = json.loads(path.read_bytes())
        host = "edge.example.invalid"
        for n in st["nodes"]:
            n.update(cert="own", cert_host=host)
        path.write_text(json.dumps(st))
        state = Path(self.r, "etc/homenet-xray/acme-state.json")
        state.parent.mkdir(exist_ok=True)
        state.write_text(json.dumps(dict(host=host, last_result="renewed")))
        marker = Path(self.r, "var/lib/homenet-deploy", "verify-" + host)
        marker.write_text("2000000000 " + "a"*64 + " renewed\n")
        for pending in (True, False):
            self.ok("list", *args)
            info = self.jload("etc/homenet-export/status.v1.json")
            self.assertEqual([n["name"] for n in info["nodes"] if n.get("verify_pending")],
                             ["h1"] if pending else [])
            self.assertNotIn("a"*64, json.dumps(info))
            self.assertNotIn(host, json.dumps(info))
            if pending:
                marker.unlink()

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

    def test_old_host_is_refused_before_node_changes(self) -> None:
        self._one_click_ws()
        for action in ("list", "upgrade"):
            result = self.nm(action, "--vps-id", "29")
            self.assertEqual(result.returncode, 4)
            self.assertIn("v3.0.3", result.stderr)
        self.assertEqual(self.calls(), [])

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
            unit = Path(self.r, "etc/systemd/system/homenet-node-%s.service" % name).read_text(encoding="utf-8")
            eng = "sing-box" if proto in ("anytls", "ss2022") else "xray"
            ver = "1.14.5" if eng == "sing-box" else "26.11.9"
            self.assertIn("ExecStart=/usr/local/lib/homenet-nodes/%s-%s/%s run -c /etc/homenet-nodes/%s/config.json" % (eng, ver, eng, name), unit)
            self.assertIn("NoNewPrivileges=true", unit)
            self.assertIn("systemctl restart homenet-node-%s.service" % name, calls)
            cfg = json.loads(Path(self.r, "etc/homenet-nodes/%s/config.json" % name).read_text(encoding="utf-8"))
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
        Path(self.r, "etc/homenet-nodes/nodes.json").write_text(json.dumps(st), encoding="utf-8")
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
        Path(self.r, "etc/homenet-nodes/nodes.json").write_text(json.dumps(st), encoding="utf-8")
        env = dict(self.node_env, HOMENET_NODES_FAKE_UNHEALTHY="u1")
        p = subprocess.run(["sh", SCRIPT, "upgrade", "--vps-id", "29"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("node u1 upgrade_failed_rolled_back", p.stdout)
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["bin_version"], "1.13.0")
        unit = Path(self.r, "etc/systemd/system/homenet-node-u1.service").read_text(encoding="utf-8")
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

    def test_export_limit_uses_eligible_rows_and_actual_takeover_order(self):
        args = ("--vps-id", "29")
        self.reality(port="30501")
        self.ok("add", *args, "--proto", "ss2022", "--name", "s1", "--region", "US", "--port", "30388")
        path = Path(self.r, "etc/homenet-nodes/nodes.json")
        cfg = json.loads(path.read_bytes())
        template = cfg["nodes"][0]
        cfg["nodes"].append(dict(template, name="bad", port=30500, cleanup="failed"))
        cfg["nodes"].extend(dict(template, name=f"r{i}", port=30500+i) for i in range(2, 16))
        path.write_text(json.dumps(cfg))
        self._third_party()
        expected = [f"r{i}" for i in range(1, 16)]
        for n in (15, 17, 16):
            if n == 17:
                self.ok("takeover", *args, "--name", "ex_vr_9443")
                expected.append("ex_vr_9443")
            elif n == 16:
                self.ok("remove", *args, "--name", "r1")
                expected = expected[1:]+["ex_vm_38080"]
            else:
                self.ok("list", *args)
            doc = self.jload("etc/homenet-export/nodes.v1.json")
            self.assertEqual([x["name"] for x in doc["nodes"]], expected)
            raw = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            digest = hashlib.sha256(raw.encode()).hexdigest()
            self.assertEqual(doc["nodes_sha256"], digest)
            status = self.jload("etc/homenet-export/status.v1.json")
            self.assertEqual(status["export_sha256"], digest)
            limited = [(row["name"], row["source"]) for row in status["nodes"] if row.get("export_limited")]
            self.assertEqual(limited, [] if n == 16 else [("ex_vm_38080", "third" if n == 15 else "docker")])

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

    def _interrupt(self, hook, *args, scope="", member=None):
        """Kill only a copy of the simulated worker, with no production fault switches."""
        with open(self.script) as f:
            src = f.read()
        start = src.index("\ndef " + scope + "(") if scope else 0
        end = src.index("\ndef ", start + 1) if scope else len(src)
        body = src[start:end]
        self.assertEqual(body.count("\n" + hook + "\n"), 1, hook)
        fixture = os.path.join(self.r, "interrupt.sh")
        with open(fixture, "w") as f:
            last = hook.splitlines()[-1]
            indent = " " * (len(last) - len(last.lstrip()))
            guard = "if n['name'] == %r: " % member if member else ""
            f.write(src[:start] + body.replace("\n" + hook + "\n", "\n" + hook + "\n" + indent
                                              + guard + "os.kill(os.getpid(), signal.SIGKILL)\n") + src[end:])
        p = subprocess.run(["sh", fixture, *args], env=self.node_env, capture_output=True, text=True, timeout=20)
        self.assertEqual(p.returncode, -9, p.stderr + p.stdout)

    def _fail_sync(self, rel, *args):
        # Inject an I/O failure only into the private simulated worker.
        script = Path(self.r, "fail-sync.sh")
        marker = "def sync_dir(d):"
        src = Path(SCRIPT).read_text()
        self.assertEqual(src.count(marker), 1)
        script.write_text(src.replace(marker, """
real_sync = os.fsync
def fail_sync(fd):
    if os.readlink("/proc/self/fd/" + str(fd)) == ROOT + %r:
        raise OSError("simulated sync failure")
    real_sync(fd)
os.fsync = fail_sync
""" % rel + marker))
        self.script = str(script)
        try:
            p = self.nm(*args)
        finally:
            self.script = SCRIPT
        self.assertEqual(p.returncode, 6)
        self.assertIn("retry list", p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        doc = self.jload("etc/homenet-nodes/nodes.json")
        self.assertEqual((doc["version"], doc["owner_change"]["phase"]),
                         (3 if doc["owner_change"].get("operation") else 2, "publish"))
        return doc

    def test_add_interrupted_before_and_after_start_then_recovery(self):
        path = Path(self.r, "etc/homenet-nodes")
        args = ("--vps-id", "29")
        add = ("add", *args, "--method", "host", "--proto", "ss2022", "--name", "k1",
               "--region", "JP", "--port", "32503")
        for step in ("        write_config(st, n)", "        update_front(st)"):
            self._interrupt(step, *add, scope="act_add")
            state = json.loads((path / "nodes.json").read_bytes())
            self.assertEqual((state["version"], state["nodes"]), (3, []))
            self.assertEqual(state["owner_change"]["phase"], "add")
            self.assertEqual(self.nm("list", "--vps-id", "30").returncode, 4)
            self.assertTrue((path / "k1/config.json").exists())
            if "front" in step:
                self._interrupt("            stop_node(n)", "list", *args, scope="undo_add")
            self.assertIn("recovered interrupted", self.ok("list", *args))
            state = json.loads((path / "nodes.json").read_bytes())
            self.assertEqual((state["version"], state["nodes"]), (1, []))
            self.assertNotIn("journal_hash", state)
            self.assertFalse((path / "k1").exists())
            self.assertFalse(Path(self.r, "etc/systemd/system/homenet-node-k1.service").exists())
        self.ok(*add)

    def test_add_publish_resumes_without_creating_twice(self):
        args = ("--vps-id", "29")
        add = ("add", *args, "--proto", "vmess-ws", "--name", "k1", "--region", "JP", "--port", "32504")
        j = self._fail_sync("/etc/homenet-export/status.v1.json.tmp", *add)
        self.assertEqual(j["owner_change"]["operation"], "add")
        self.assertNotIn("new", j["owner_change"])
        self.assertEqual(self.nm(*add).returncode, 4)
        self.assertEqual(len([c for c in self.calls() if c.startswith("docker run ")]), 1)
        self.assertEqual(self.jload("etc/homenet-export/nodes.v1.json")["nodes"][0]["name"], "k1")
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["version"], 1)

    def test_remove_undo_and_durable_retirement(self):
        args = ("--vps-id", "29")
        rm = ("remove", *args, "--name", "r1")
        self.reality()
        cfg = Path(self.r, "etc/homenet-nodes/r1/config.json")
        initial = cfg.read_bytes()
        self._interrupt("            update_front(st)", *rm, scope="act_remove")
        self.assertEqual(cfg.read_bytes(), initial)
        self.assertNotIn("docker rm -f hn-r1", self.calls()[-1:])
        self._interrupt("            run(cmd, check=True)", "list", *args, scope="restore_managed")
        self.ok("list", *args)
        self.assertEqual(cfg.read_bytes(), initial)
        self.assertIn("docker start hn-r1", self.calls())
        self.assertIn("www.example.com", Path(self.r, "etc/homenet-nodes/front/nginx.conf").read_text())
        self._interrupt('    st["owner_change"].update(phase="publish", ports=sorted(before), retire=list(retire))\n    save_state(st)',
                        *rm, scope="commit_change")
        self.assertTrue(cfg.exists())
        start = len(self.calls())
        self._interrupt("        remove_files(tx)", "list", *args, scope="publish_change")
        self.assertFalse(cfg.exists())
        self.ok("list", *args)
        self.assertNotIn("docker start hn-r1", self.calls()[start:])
        self.assertFalse(Path(self.r, "etc/homenet-export/nodes.v1.json").exists())
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"], [])

    def test_host_remove_interrupted_and_invalid_record_refused(self):
        args = ("--vps-id", "29")
        self.ok("add", *args, "--proto", "ss2022", "--method", "host", "--name", "k1",
                "--region", "JP", "--port", "32504")
        self._interrupt("            stop_node(n, retain=True)", "remove", *args, "--name", "k1", scope="act_remove")
        state = Path(self.r, "etc/homenet-nodes/nodes.json")
        raw = state.read_bytes()
        broken = json.loads(raw)
        broken["owner_change"]["name"] = "other"
        state.write_text(json.dumps(broken))
        self.assertEqual(self.nm("list", *args).returncode, 4)
        state.write_bytes(raw)
        start = len(self.calls())
        self.ok("list", *args)
        self.assertIn("systemctl start homenet-node-k1.service", self.calls()[start:])
        self.assertIn("systemctl enable homenet-node-k1.service", self.calls()[start:])
        self.assertTrue(Path(self.r, "etc/homenet-nodes/k1/config.json").is_file())

    def test_upgrade_interrupted_second_member_does_not_retouch_first(self):
        args = ("--vps-id", "29")
        self.reality(port="30501")
        self.ok("add", *args, "--proto", "anytls", "--method", "host", "--name", "u1",
                "--region", "JP", "--port", "32504")
        path = Path(self.r, "etc/homenet-nodes/nodes.json")
        state = json.loads(path.read_bytes())
        image = state["nodes"][0]["image"]
        state["nodes"][0]["image"] = "ghcr.io/xtls/xray-core@sha256:" + "0" * 64
        path.write_text(json.dumps(state))
        self._old_bin("u1", "sing-box", "1.13.0")
        self._interrupt("            started = upgrade_node(n, want, tx)",
                        "upgrade", *args, scope="act_upgrade", member="u1")
        st = json.loads(path.read_bytes())
        self.assertEqual(st["nodes"][0]["image"], image)
        self.assertEqual(st["owner_change"]["name"], "u1")
        self.assertEqual(st["nodes"][1]["bin_version"], "1.13.0")
        start = len(self.calls())
        p = self._nm_env({"HOMENET_NODES_FAKE_FAIL": "systemctl restart"}, "list", *args)
        self.assertEqual(p.returncode, 6)
        self.assertEqual(json.loads(path.read_bytes()), st)
        self._interrupt("            restore_managed(st, tx)", "list", *args, scope="undo_change")
        self.ok("list", *args)
        self.assertEqual(json.loads(path.read_bytes())["version"], 1)
        self.assertIn("sing-box-1.13.0", Path(self.r, "etc/systemd/system/homenet-node-u1.service").read_text())
        self.assertIn("upgrade_summary upgraded=1", self.ok("upgrade", *args))
        calls = self.calls()[start:]
        self.assertFalse(any(c.startswith(("docker run ", "docker pull ")) for c in calls))
        self.assertEqual(len(self.jload("etc/homenet-export/nodes.v1.json")["nodes"]), 2)

    def test_upgrade_skips_stopped_and_unconfirmed_including_during_download(self):
        args = ("--vps-id", "29")
        self.reality(port="30501")
        self.ok("add", *args, "--proto", "anytls", "--method", "host", "--name", "u1",
                "--region", "JP", "--port", "32504")
        self._old_bin("u1", "sing-box", "1.13.0")
        path = Path(self.r, "etc/homenet-nodes/nodes.json")
        state = json.loads(path.read_bytes())
        state["nodes"][0]["image"] = "ghcr.io/xtls/xray-core@sha256:" + "0" * 64
        path.write_text(json.dumps(state))
        unit = Path(self.r, "etc/systemd/system/homenet-node-u1.service")
        before = unit.read_bytes()
        script = Path(self.r, "states.sh")
        self.script = str(script)
        cases = [
            (["inactive"], ["exited"], "skipped_stopped"),
            (["unknown"], ["missing"], "skipped_unknown"),
            (["activating"], ["restarting"], "skipped_unknown"),
            (["active", "inactive"], ["running", "paused"], "skipped_stopped"),
        ]
        for host, docker, why in cases:
            with self.subTest(host=host, docker=docker):
                src = Path(SCRIPT).read_text()
                for marker, seq in [("def unit_state(unit):", host), ("def docker_state(n):", docker)]:
                    src = src.replace(marker, marker[:-2] + ", seq=%r):\n    return seq.pop(0) if len(seq)>1 else seq[0]" % seq)
                script.write_text(src)
                start = len(self.calls())
                out = self.ok("upgrade", *args)
                for name in ("r1", "u1"):
                    self.assertIn(f"node {name} {why}", out)
                self.assertIn("upgrade_summary upgraded=0 rolled_back=0 failed=0", out)
                calls = self.calls()[start:]
                self.assertFalse(any(x.startswith(("systemctl enable", "systemctl disable", "systemctl start",
                                                    "systemctl restart", "systemctl daemon-reload", "docker run",
                                                    "docker create", "docker start", "docker rm", "docker update"))
                                     for x in calls), calls)
                if host[0] != "active":
                    self.assertFalse(any(x.startswith("docker pull") for x in calls))
                self.assertEqual(unit.read_bytes(), before)
                self.assertEqual(json.loads(path.read_bytes()), state)

        # Stopping only the host must not block the active container.
        script.write_text(Path(SCRIPT).read_text().replace("def unit_state(unit):", 'def unit_state(unit):\n    return "inactive"'))
        start = len(self.calls())
        self.node_env["HOMENET_NODES_FAKE_BOOT"] = "on-failure 4"
        out = self.ok("upgrade", *args)
        self.assertIn("node r1 upgraded", out)
        self.assertIn("node u1 skipped_stopped", out)
        self.assertIn("--restart on-failure:4 ", "\n".join(self.calls()[start:]))
        self.assertEqual(unit.read_bytes(), before)
        self.script = SCRIPT
        self.node_env["HOMENET_NODES_FAKE_BOOT"] = "disabled"
        out = self.ok("upgrade", *args)
        self.assertIn("node u1 upgraded", out)
        self.assertFalse(any(x.startswith(("systemctl enable", "systemctl disable")) for x in self.calls()[start:]))

    def test_upgrade_preserves_docker_policy_on_failure_and_interruption(self):
        args = ("--vps-id", "29")
        self.reality(port="30501")
        path = Path(self.r, "etc/homenet-nodes/nodes.json")
        state = json.loads(path.read_bytes())
        state["nodes"][0]["image"] = "ghcr.io/xtls/xray-core@sha256:" + "0" * 64
        path.write_text(json.dumps(state))
        start = len(self.calls())
        out = self._nm_env({"HOMENET_NODES_FAKE_BOOT": "unavailable"}, "upgrade", *args)
        self.assertIn("node r1 skipped_unknown", out.stdout)
        self.assertFalse(any(x.startswith(("docker run", "docker rm")) for x in self.calls()[start:]))
        self.node_env["HOMENET_NODES_FAKE_BOOT"] = "no 0"
        out = self._nm_env({"HOMENET_NODES_FAKE_FAIL_ONCE": "docker run"}, "upgrade", *args)
        self.assertIn("upgrade_failed_rolled_back", out.stdout)
        self._interrupt("            started = upgrade_node(n, want, tx)", "upgrade", *args, scope="act_upgrade")
        self.node_env["HOMENET_NODES_FAKE_BOOT"] = "always 0"
        self.ok("list", *args)
        calls = [x for x in self.calls()[start:] if x.startswith("docker run")]
        self.assertEqual(len(calls), 4)
        self.assertTrue(all("--restart no " in x for x in calls))
        self.assertEqual(json.loads(path.read_bytes()), state)

    def test_upgrade_restores_stopped_nodes_without_starting_them(self):
        args = ("--vps-id", "29")
        self.ok("add", *args, "--proto", "vmess-ws", "--method", "host", "--name", "u1",
                "--region", "JP", "--port", "32504")
        self._old_bin("u1", "xray", "26.1.0")
        unit = Path(self.r, "etc/systemd/system/homenet-node-u1.service")
        before = unit.read_text().replace("xray-26.11.9", "xray-26.1.0")
        unit.write_text(before)
        fixture = Path(self.r, "offline.sh")
        # v4.11 could leave this journal behind after trying a stopped node.
        fixture.write_text(Path(SCRIPT).read_text().replace(
            "tx.update(name=n[\"name\"], active=True, restart_policy=policy)", """
            tx.update(name=n["name"], active=False)
            if host:
                with open(UNIT_DIR + "/" + unit_name(n)) as f:
                    tx["unit"] = f.read()
                tx["boot"] = {"type": "systemd", "id": unit_name(n)}
                capture_boot(tx["boot"])
            else:
                tx["container"] = True
            """))
        hook = "            started = upgrade_node(n, want, tx)"
        for host in (True, False):
            if not host:
                self.ok("remove", *args, "--name", "u1")
                self.reality(port="31852")
                path = Path(self.r, "etc/homenet-nodes/nodes.json")
                st = json.loads(path.read_text())
                st["nodes"][0]["image"] = "ghcr.io/xtls/xray-core@sha256:" + "0" * 64
                path.write_text(json.dumps(st))
            self.script = str(fixture)
            self._interrupt(hook, "upgrade", *args, scope="act_upgrade")
            self.script = SCRIPT
            start = len(self.calls())
            self.ok("list", *args)
            calls = self.calls()[start:]
            self.assertFalse(any(x.startswith(("systemctl restart", "systemctl start", "docker run", "docker start")) for x in calls))
            if host:
                self.assertEqual(unit.read_text(), before)
            else:
                self.assertTrue(any(x.startswith("docker create --name hn-r1 ") for x in calls))

    def test_edit_export_barriers_preserve_committed_record(self) -> None:
        self.reality(port="30331")
        args = ("list", "--vps-id", "29")
        journal = self._fail_sync("/etc/homenet-export/nodes.v1.json.tmp", "edit", "--vps-id", "29",
                                  "--name", "r1", "--port", "30332")
        self.assertEqual(journal["nodes"][0]["port"], 30332)
        start = len(self.calls())
        for p in ("/etc/homenet-export/status.v1.json.tmp", "/etc/homenet-export", "/etc"):
            self.assertEqual(self._fail_sync(p, *args), journal)
        self.ok(*args)
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["version"], 1)
        self.assertNotIn("owner_change", self.jload("etc/homenet-nodes/nodes.json"))
        export = self.jload("etc/homenet-export/nodes.v1.json")
        self.assertEqual(export["nodes"][0]["port"], "30332")
        self.assertEqual(export["nodes_sha256"], self.jload("etc/homenet-export/status.v1.json")["export_sha256"])
        self.assertFalse(any(x.startswith(("docker rm", "docker start", "docker run")) for x in self.calls()[start:]))

    def _definitions(self) -> dict:
        ns = {}
        source = Path(SCRIPT).read_text().split("<<'PY'\n", 1)[1].rsplit("\nmain()\nPY", 1)[0]
        with patch.dict(os.environ, self.node_env), patch.object(sys, "argv", ["test", self.r]):
            exec(compile(source, SCRIPT, "exec"), ns)
        return ns

    def test_list_shares_checks_only_within_one_status_refresh(self) -> None:
        self._third_party()
        ns = self._definitions()
        ns.update(ARGS=["list", "--vps-id", "29"], say=Mock(), owners=Mock(wraps=ns["owners"]),
                  group_takeover_blocker=Mock(side_effect=["", "multiple_users"]))
        for count, allowed in enumerate((True, False), start=1):
            ns["main"]()
            rows = self.jload("etc/homenet-export/status.v1.json")["nodes"]
            self.assertEqual(len(rows), 2)
            self.assertEqual([("takeover" in row["actions"]) for row in rows], [allowed] * 2)
            self.assertEqual(ns["owners"].call_count, count)
            self.assertEqual(ns["group_takeover_blocker"].call_count, count)
            announced = [call.args[1:] for call in ns["say"].call_args_list if call.args[0] == "node"]
            self.assertEqual(announced, [tuple(row[k] for k in ("name", "protocol", "port", "source", "state"))
                                         for row in rows])
            ns["say"].reset_mock()

    def test_restored_process_identity_is_shared_only_by_its_own_group(self) -> None:
        self._third_party()
        ns = self._definitions()
        nodes, groups = ns["owners"]()
        owner = groups["g0123456789"]
        owner.update(type="process", argv=["xray", "run"], cwd=self.r, id="123")
        lookup = Mock(side_effect=[456, None])
        ns.update(FAKE=False, owners=lambda: (nodes, groups), original_pid=lookup,
                  owner_running=Mock(side_effect=AssertionError("must not use stale PID")))
        st = {"groups": {}, "nodes": []}
        for expected in ("running", "stopped"):
            self.assertEqual([r["state"] for r in ns["status_nodes"](st)], [expected] * 2)
        self.assertEqual(lookup.call_count, 2)
        self.assertEqual(owner["id"], "123")  # display never grants authority to stop a new PID

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("ss"), "needs Linux procfs and ss")
    def test_process_takeover_and_restore_real_loopback_listener(self):
        """Exercise actual process ownership and TCP recovery. Docker and firewall stay simulated."""
        import socket
        import time

        uid = self._third_party(members=("ex_vm_38080",))
        # The first child chooses an ephemeral port. Its replacement must bind
        # the exact same port and serve a response identifying the new PID.
        root = Path(self.r)
        server = root / "listener.py"
        server.write_text("""import os, socket
from pathlib import Path
port = Path('port')
with socket.socket() as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('127.0.0.1', int(port.read_text()) if port.exists() else 0))
    listener.listen()
    if not port.exists():
        Path('ready').write_text(str(listener.getsockname()[1]))
        os.replace('ready', port)
    while True:
        with listener.accept()[0] as client:
            client.sendall(str(os.getpid()).encode())
""")
        argv = [sys.executable, "-I", str(server)]
        children = []

        def launch(cmd, **kwargs):
            self.assertEqual((cmd, kwargs["cwd"]), (argv, self.r))
            child = subprocess.Popen(cmd, **kwargs)
            children.append(child)
            self.addCleanup(child.wait, timeout=5)
            self.addCleanup(child.terminate)
            return child

        first = launch(argv, cwd=self.r)
        deadline = time.monotonic() + 5
        while not (root / "port").exists() and time.monotonic() < deadline and first.poll() is None:
            time.sleep(0.01)
        port = int((root / "port").read_text())

        def reply():
            with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
                with client.makefile("rb") as response:
                    return int(response.read())

        self.assertEqual(reply(), first.pid)
        name = f"ex_vm_{port}"
        for rel in ("etc/homenet-export/discovered.v1.json", "panel/config.json",
                    "var/lib/homenet-deploy/discovered-owners.json"):
            path = root / rel
            path.write_text(path.read_text().replace("38080", str(port)))
        owners = json.loads(path.read_bytes())
        group = owners["groups"]["g0123456789"]
        group.update(type="process", id=str(first.pid), pid=str(first.pid), argv=argv, cwd=self.r)
        path.write_text(json.dumps(owners))
        before = (root / "panel/config.json").read_bytes()

        # Only the process lifecycle and listener checks use the real OS.
        ns, live = self._definitions(), self._definitions()
        live.update(FAKE=False, say=Mock(), subprocess=Mock(wraps=subprocess, DEVNULL=subprocess.DEVNULL, Popen=launch))
        for key in ("stop_owner", "start_owner", "verify_owner", "listening"):
            ns[key] = live[key]
        ns["say"] = Mock()
        with patch.dict(os.environ, self.node_env):
            self.assertEqual(ns["takeover"](ns["load_state"](), 29, name), [name])
            self.assertEqual(first.wait(timeout=2), -15)
            self.assertFalse(live["listening"](port))
            state = ns["load_state"]()
            self.assertEqual(state["nodes"][0]["creds"]["uuid"], uid)
            ns["act_restore"](state, {"name": name}, 29)
        self.assertEqual(len(children), 2)
        self.assertEqual(reply(), children[-1].pid)
        self.assertNotEqual(first.pid, children[-1].pid)
        self.assertEqual(ns["load_state"]()["nodes"], [])
        self.assertEqual((root / "panel/config.json").read_bytes(), before)

    def test_disable_empty_export_retries_directory_sync(self) -> None:
        self._third_party()
        stale = Path(self.r, "etc/homenet-export/nodes.v1.json")
        stale.write_text("{}")
        journal = self._fail_sync("/etc/homenet-export", "remove", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertFalse(stale.exists())
        stale.write_text("{}")  # emulate a deletion lost on power failure
        self.assertEqual(self._fail_sync("/etc/homenet-export", "list", "--vps-id", "29"), journal)
        self.ok("list", "--vps-id", "29")
        self.assertFalse(stale.exists())
        self.assertEqual(self.jload("etc/homenet-export/status.v1.json")["export_sha256"], "empty")
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["version"], 1)
        self.assertEqual(self.calls().count("systemctl stop x-ui.service"), 1)

    def test_taken_over_restore_keeps_managed_until_original_ready(self) -> None:
        uid = self._third_party()
        args = ("--vps-id", "29", "--name", "ex_vr_9443")
        self.ok("takeover", *args)
        path = "etc/homenet-nodes/nodes.json"
        saved = self.jload(path)
        files = [os.path.join(self.r, "etc/homenet-nodes", n["name"], "config.json") for n in saved["nodes"]]
        configs = []
        for file in files:
            with open(file, "rb") as f:
                configs.append(f.read())
        for fail in [{"HOMENET_NODES_FAKE_FAIL": "systemctl start"},
                     {"HOMENET_NODES_FAKE_FAIL": "systemctl enable"},
                     {"HOMENET_NODES_FAKE_FAIL": "docker stop hn-ex-vm"},
                     {"HOMENET_NODES_FAKE_OWNER_DOWN": "1"}]:
            with self.subTest(fail=fail):
                start = len(self.calls())
                p = self._nm_env(fail, "restore", *args)
                self.assertNotEqual(p.returncode, 0)
                self.assertNotIn(uid, p.stdout + p.stderr)
                self.assertNotIn("restored ex_", p.stdout)
                calls = self.calls()[start:]
                self.assertFalse(any(x.startswith("docker rm -f hn-ex-") for x in calls))
                self.assertIn("docker start hn-ex-vr-9443", calls)
                self.assertIn("docker start hn-ex-vm-38080", calls)
                self.assertEqual(saved, self.jload(path))
                for file, old in zip(files, configs):
                    with open(file, "rb") as f:
                        self.assertEqual(f.read(), old)
        start = len(self.calls())
        self.ok("restore", *args)
        calls = self.calls()[start:]
        self.assertLess(calls.index("systemctl start x-ui.service"), calls.index("docker rm -f hn-ex-vr-9443"))
        self.assertFalse(any(os.path.exists(f) for f in files))
        self.assertFalse(self.jload(path)["groups"])

    def test_takeover_interruption_recovers_saved_owner_after_rediscovery(self) -> None:
        self._third_party()
        self.node_env["HOMENET_NODES_FAKE_BOOT"] = "enabled-runtime"
        self._interrupt('        stop_owner(grp)', "takeover", "--vps-id", "29", "--name", "ex_vr_9443", scope="swap_in")
        path = "etc/homenet-nodes/nodes.json"
        saved = self.jload(path)
        self.assertEqual(saved["owner_change"]["owner"]["unit_boot"], "enabled-runtime")
        self.assertFalse(saved["nodes"])
        os.unlink(os.path.join(self.r, "var/lib/homenet-deploy/discovered-owners.json"))
        self._interrupt('            retire_managed(g["members"])', "list", "--vps-id", "29")
        self.assertIn("owner_change", self.jload(path))
        self.ok("list", "--vps-id", "29")
        self.assertNotIn("owner_change", self.jload(path))
        self.assertIn("systemctl enable --runtime x-ui.service", self.calls())
        self.assertIn("systemctl start x-ui.service", self.calls())

    def test_restore_interruption_and_retry_are_safe(self) -> None:
        self._third_party()
        args = ("--vps-id", "29", "--name", "ex_vm_38080")
        self.ok("takeover", *args)
        path = "etc/homenet-nodes/nodes.json"
        saved = self.jload(path)
        self._interrupt("        start_owner(g)", "restore", *args, scope="act_restore")
        self.assertTrue(self.jload(path)["owner_change"]["starting"])
        self._interrupt('            tx["reset_boot"] = True\n            save_state(st)', "list", "--vps-id", "29")
        self.assertIn("owner_change", self.jload(path))
        self.ok("list", "--vps-id", "29")
        self.assertEqual(saved, self.jload(path))
        self.assertIn("docker start hn-ex-vm-38080", self.calls())
        self.ok("restore", *args)

    def test_restore_requires_every_original_listener_and_supports_legacy_records(self) -> None:
        self._third_party()
        args = ("--vps-id", "29", "--name", "ex_vm_38080")
        self.ok("takeover", *args)
        path = "etc/homenet-nodes/nodes.json"
        saved = self.jload(path)
        g = saved["groups"]["g0123456789"]
        g["member_info"].pop("ex_vr_9443")
        os.unlink(os.path.join(self.r, "var/lib/homenet-deploy/discovered-owners.json"))
        for members in ([], ["ex_vm_38080", "ex_vr_9443"], ["ex_vm_38080", "unknown"]):
            g["members"] = members
            if "unknown" in members:
                g.pop("member_info")
            with open(os.path.join(self.r, path), "w") as f:
                json.dump(saved, f)
            start = len(self.calls())
            p = self.nm("restore", *args)
            self.assertEqual(p.returncode, 4)
            self.assertFalse(any(c.startswith(("docker stop", "docker rm", "systemctl start"))
                                 for c in self.calls()[start:]))
            self.assertEqual(self.jload(path), saved)
        g["members"] = ["ex_vm_38080", "ex_vr_9443"]
        with open(os.path.join(self.r, path), "w") as f:
            json.dump(saved, f)
        self.ok("restore", *args)
        self.assertFalse(self.jload(path)["nodes"])

    def test_commit_recovery_keeps_complete_group_and_finishes_cleanup(self) -> None:
        self._third_party()
        args = ("--vps-id", "29", "--name", "ex_vm_38080")
        path = "etc/homenet-nodes/nodes.json"
        self._interrupt('    st["owner_change"].update(phase="publish", ports=sorted(before), retire=list(retire))\n    save_state(st)',
                        "takeover", *args)
        saved = self.jload(path)
        self.assertEqual(saved["owner_change"]["phase"], "publish")
        self.assertEqual(saved["groups"]["g0123456789"]["unit_boot"], "enabled")
        self.assertEqual(len(saved["nodes"]), 2)
        self.ok("list", "--vps-id", "29")
        self.assertNotIn("owner_change", self.jload(path))
        self.assertNotIn("systemctl start x-ui.service", self.calls())
        p = self._nm_env({"HOMENET_NODES_FAKE_FAIL": "docker rm -f hn-ex-vm"}, "restore", *args)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.jload(path)["owner_change"]["phase"], "publish")
        self.ok("list", "--vps-id", "29")
        self.assertFalse(self.jload(path)["nodes"])
        self.assertNotIn("owner_change", self.jload(path))
        self.assertEqual(self.calls().count("systemctl start x-ui.service"), 1)
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/ex_vm_38080")))

    def test_third_party_remove_disables_the_group_and_restore_starts_it(self) -> None:
        self._third_party()
        out = self.ok("remove", "--vps-id", "29", "--name", "ex_vm_38080")
        self.assertIn("removed ex_vr_9443", out)
        self.assertIn("removed ex_vm_38080", out)
        self.assertIn("systemctl stop x-ui.service", self.calls())
        self.assertTrue(os.path.exists(os.path.join(self.r, "panel/config.json")))   # nothing deleted
        st = self.jload("etc/homenet-export/status.v1.json")
        states = {n["name"]: (n["state"], n["actions"]) for n in st["nodes"]}
        self.assertEqual(states["ex_vr_9443"], ("disabled", ["restore", "remove"]))   # v2.5.0: the record can be removed too
        self.ok("restore", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertIn("systemctl enable x-ui.service", self.calls())

    def test_standalone_disable_interrupted_during_stop_and_recovery(self) -> None:
        self._third_party()
        self.reality("other", port="30331")
        self.node_env["HOMENET_NODES_FAKE_BOOT"] = "enabled-runtime"
        path = "etc/homenet-nodes/nodes.json"
        saved = self.jload(path)
        start = len(self.calls())
        self._interrupt("        stop_owner(grp)", "remove", "--vps-id", "29", "--name", "ex_vr_9443", scope="act_remove")
        self.assertEqual(self.jload(path)["version"], 2)
        tx = self.jload(path)["owner_change"]
        self.assertEqual((tx["phase"], tx["owner"]["unit_boot"]), ("disable", "enabled-runtime"))
        self.assertEqual(self.calls()[-1], "systemctl stop x-ui.service")
        # Another VPS or a failed health check cannot clear the recovery record.
        before = len(self.calls())
        self.assertEqual(self.nm("list", "--vps-id", "30").returncode, 4)
        self.assertFalse(any(not c.startswith("docker ps ") for c in self.calls()[before:]))
        self.assertEqual(self._nm_env({"HOMENET_NODES_FAKE_OWNER_DOWN": "1"}, "list", "--vps-id", "29").returncode, 6)
        self.assertEqual(self.jload(path)["owner_change"], tx)
        self._interrupt("        start_owner(g)", "list", "--vps-id", "29", scope="undo_change")
        self.assertEqual(self.calls()[-2:], ["systemctl enable --runtime x-ui.service", "systemctl start x-ui.service"])
        self.ok("list", "--vps-id", "29")
        self.assertEqual(self.jload(path), saved)
        self.assertFalse(any(x.startswith(("docker rm", "docker start", "docker run")) for x in self.calls()[start:]))
        self.assertEqual([n["name"] for n in self.jload("etc/homenet-export/nodes.v1.json")["nodes"]], ["other"])

    def test_standalone_restore_interrupted_before_and_after_commit(self) -> None:
        self._third_party()
        args = ("--vps-id", "29", "--name", "ex_vm_38080")
        path = "etc/homenet-nodes/nodes.json"
        self.ok("remove", *args)
        saved = self.jload(path)
        self._interrupt("        start_owner(g)", "restore", *args, scope="act_restore")
        self.assertTrue(self.jload(path)["owner_change"]["starting"])
        self._interrupt('            tx["reset_boot"] = True\n            save_state(st)', "list", "--vps-id", "29")
        self.assertEqual(self.calls()[-1], "systemctl stop x-ui.service")
        self.ok("list", "--vps-id", "29")
        self.assertEqual(self.jload(path), saved)
        self.assertIn("systemctl disable x-ui.service", self.calls()[-3:])
        self.assertTrue(all(n["state"] == "disabled" for n in self.jload("etc/homenet-export/status.v1.json")["nodes"]))
        # After commit, verification may fail, but recovery must never undo the restore.
        self._interrupt('    st["owner_change"].update(phase="publish", ports=sorted(before), retire=list(retire))\n    save_state(st)',
                        "restore", *args)
        start = len(self.calls())
        self.assertEqual(self._nm_env({"HOMENET_NODES_FAKE_OWNER_DOWN": "1"}, "list", "--vps-id", "29").returncode, 6)
        self.assertEqual(self.jload(path)["owner_change"]["phase"], "publish")
        self.ok("list", "--vps-id", "29")
        self.assertFalse(self.jload(path)["groups"])
        self.assertFalse(any(c.startswith(("systemctl stop", "docker rm", "docker run")) for c in self.calls()[start:]))
        self.assertFalse(any(n["state"] == "disabled" for n in self.jload("etc/homenet-export/status.v1.json")["nodes"]))

    def test_restore_keeps_the_original_boot_setting(self) -> None:
        for mode in ("disabled", "static", "enabled-runtime"):
            with self.subTest(mode=mode):
                self._third_party()
                self.node_env["HOMENET_NODES_FAKE_BOOT"] = mode
                start = len(self.calls())
                self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
                self.ok("restore", "--vps-id", "29", "--name", "ex_vm_38080")
                calls = self.calls()[start:]
                self.assertIn("systemctl stop x-ui.service", calls)
                self.assertIn("systemctl start x-ui.service", calls)
                changes = [s for s in calls if s.startswith(("systemctl enable", "systemctl disable"))]
                self.assertEqual(changes, ["systemctl disable --runtime x-ui.service",
                                           "systemctl enable --runtime x-ui.service"] if mode == "enabled-runtime" else [])

    def test_stop_failure_rolls_back_boot_setting(self) -> None:
        self._third_party()
        self.node_env["HOMENET_NODES_FAKE_FAIL"] = "systemctl stop"
        p = self.nm("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.calls()[-4:], ["systemctl disable x-ui.service", "systemctl stop x-ui.service",
                                             "systemctl enable x-ui.service", "systemctl start x-ui.service"])
        self.assertNotIn("owner_change", self.jload("etc/homenet-nodes/nodes.json"))
        self.assertNotIn("removed ex_vr_9443", p.stdout)

    def test_unknown_boot_setting_does_not_stop_owner(self) -> None:
        self._third_party()
        self.node_env["HOMENET_NODES_FAKE_BOOT"] = "unknown"
        p = self.nm("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(any(s.startswith(("systemctl stop", "systemctl disable")) for s in self.calls()))

    def test_restore_keeps_docker_retry_count_and_can_retry_after_failure(self) -> None:
        self._third_party()
        path = "var/lib/homenet-deploy/discovered-owners.json"
        g = self.jload(path)
        g["groups"]["g0123456789"].update(type="docker", id="guest")
        with open(os.path.join(self.r, path), "w") as f:
            json.dump(g, f)
        self.node_env["HOMENET_NODES_FAKE_BOOT"] = "on-failure 4"
        self.ok("remove", "--vps-id", "29", "--name", "ex_vr_9443")
        self.node_env["HOMENET_NODES_FAKE_FAIL"] = "docker start"
        p = self.nm("restore", "--vps-id", "29", "--name", "ex_vm_38080")
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.calls()[-4:], ["docker update --restart on-failure:4 guest", "docker start guest",
                                             "docker stop guest", "docker update --restart no guest"])
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["groups"]["g0123456789"]["state"], "disabled")
        self.node_env.pop("HOMENET_NODES_FAKE_FAIL")
        self.ok("restore", "--vps-id", "29", "--name", "ex_vm_38080")
        self.assertEqual(self.calls().count("docker update --restart on-failure:4 guest"), 2)
        self.assertFalse(self.jload("etc/homenet-nodes/nodes.json")["groups"])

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
            self.assertEqual((row["state"], row["actions"]), ("disabled", ["restore", "remove"]))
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
        self.assertEqual((row["state"], row["actions"]), ("disabled", ["restore", "remove"]))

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
        self.assertEqual([n["actions"] for n in status["nodes"]], [["restore", "remove"]])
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

    def test_group_with_unsupported_inbounds_can_only_be_disabled(self) -> None:
        self._third_party(others=[{"protocol": "trojan", "port": "2443", "reason": "unsupported_trojan"}])
        self.ok("list", "--vps-id", "29")
        n = next(x for x in self.jload("etc/homenet-export/status.v1.json")["nodes"] if x["name"] == "ex_vr_9443")
        self.assertEqual((n["actions"], n["blocked"]["edit"]), (["remove"], "group_has_unsupported_inbounds"))
        p = self.nm("takeover", "--vps-id", "29", "--name", "ex_vr_9443")
        self.assertEqual(p.returncode, 4)
        self.assertTrue(all(c.startswith("docker ps ") for c in self.calls()))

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
        for method in f["methods"]:
            for proto in method["protocols"]:
                fields = {field["key"]: field for field in proto["fields"]}
                self.assertEqual("path" in fields, proto["id"] in ("vmess-ws", "vless-ws-tls"))
                if "path" in fields:
                    self.assertFalse(fields["path"]["required"])
                self.assertEqual(fields["port"]["required"],
                                 method["id"] == "host" or proto["id"] in ("vmess-ws", "ss2022"))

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
        old = {f: Path(d, f).read_bytes() for f in ("tls.crt", "tls.key", "config.json")}
        pin = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["pin"]
        env = dict(self.node_env, HOMENET_NODES_FAKE_UNHEALTHY="h1")
        p = subprocess.run(["sh", SCRIPT, "edit", "--vps-id", "29", "--name", "h1", "--rotate", "yes"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 6, p.stdout + p.stderr)
        self.assertIn("previous settings are back", p.stderr)
        for f, b in old.items():
            self.assertEqual(Path(d, f).read_bytes(), b, f)
        st = self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]
        self.assertEqual(st["pin"], pin)
        self.assertEqual(self.jload("etc/homenet-export/nodes.v1.json")["nodes"][0]["fingerprint"], pin)

    def test_edit_interrupted_mid_pair_then_again_during_rollback(self) -> None:
        self.ok("add", "--vps-id", "29", "--proto", "hysteria2", "--name", "h1", "--region", "US", "--port", "31440")
        self.reality("other", port="31441")
        d = Path(self.r) / "etc/homenet-nodes/h1"
        state = d.parent / "nodes.json"
        saved = state.read_bytes()
        files = {f: (d / f).read_bytes() for f in ("config.json", "tls.crt", "tls.key")}
        exp = self.jload("etc/homenet-export/nodes.v1.json")
        self._interrupt('            atomic_write(f, tag + "\\n", 0o600)', "edit", "--vps-id", "29", "--name", "h1",
                        "--rotate", "yes", scope="self_signed")
        self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(state.parent.stat().st_mode), 0o700)
        self.assertNotEqual((d / "tls.key").read_bytes(), files["tls.key"])
        self.assertEqual((d / "tls.crt").read_bytes(), files["tls.crt"])
        self.assertEqual(self.jload("etc/homenet-export/nodes.v1.json"), exp)
        recovery = state.read_bytes()
        bad = json.loads(recovery)
        bad["owner_change"]["files"]["tls.key"] = "AA=="
        state.write_text(json.dumps(bad))
        runs = self._runs("h1")
        self.assertIn("incomplete edit recovery data", self.nm("list", "--vps-id", "29").stderr)
        self.assertEqual(self._runs("h1"), runs)
        self.assertEqual(json.loads(state.read_bytes()), bad)
        state.write_bytes(recovery)
        self._interrupt("            atomic_write(path, saved[name], durable=True)", "list", "--vps-id", "29")
        self.assertIn("owner_change", json.loads(state.read_bytes()))
        fail = self._nm_env({"HOMENET_NODES_FAKE_FAIL": "docker run"}, "list", "--vps-id", "29")
        self.assertIn("retry recovery", fail.stderr)
        self.assertIn("owner_change", json.loads(state.read_bytes()))
        out = self.ok("list", "--vps-id", "29")
        self.assertEqual(saved, state.read_bytes())
        for name, content in files.items():
            self.assertEqual((d / name).read_bytes(), content)
        self.assertEqual(self._runs("other"), 1)
        self.assertFalse(any(d.glob("*.tmp")))
        self.assertEqual(self.jload("etc/homenet-export/nodes.v1.json")["nodes_sha256"], exp["nodes_sha256"])
        for data in (out, fail.stdout, fail.stderr, json.dumps(self.jload("etc/homenet-export/status.v1.json"))):
            self.assertNotIn(files["tls.key"].decode().strip(), data)
            self.assertNotIn("owner_change", data)

    def test_edit_host_interrupted_before_and_after_commit(self) -> None:
        # Use real ephemeral keypairs in this fixture. Keep systemd and firewall simulated.
        self.script = Path(self.r) / "real-certs.sh"
        src = Path(SCRIPT).read_text()
        begin = src.index("def self_signed(")
        self.script.write_text(src[:begin] + src[begin:].replace("    if FAKE:", "    if False:", 1))
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "anytls", "--name", "h1",
                "--region", "US", "--port", "31442")
        args = ("--vps-id", "29", "--name", "h1", "--rotate", "yes", "--port", "31443")
        path = "etc/homenet-nodes/nodes.json"
        old = self.jload(path)
        old_exp = self.jload("etc/homenet-export/nodes.v1.json")
        d = Path(self.r) / "etc/homenet-nodes/h1"
        files = {f: (d / f).read_bytes() for f in ("config.json", "tls.crt", "tls.key")}
        self._interrupt('        st["nodes"] = candidate["nodes"]', "edit", *args)
        self.assertTrue(self.jload(path)["owner_change"]["restart"])
        self.assertNotEqual((d / "config.json").read_bytes(), files["config.json"])
        # An unrelated mutation triggers recovery only, never the requested action.
        result = self.nm("remove", "--vps-id", "29", "--name", "h1")
        self.assertEqual(result.returncode, 4)
        self.assertIn("refresh before retrying", result.stderr)
        self.assertEqual(self.jload(path), old)
        for name, content in files.items():
            self.assertEqual((d / name).read_bytes(), content)
        self.assertEqual(self.jload("etc/homenet-export/nodes.v1.json"), old_exp)
        self.assertEqual(sum(c.startswith("systemctl restart ") for c in self.calls()), 3)
        self._interrupt('    st["owner_change"].update(phase="publish", ports=sorted(before), retire=list(retire))\n    save_state(st)',
                        "edit", *args)
        st = self.jload(path)
        self.assertNotIn("files", st["owner_change"])
        self.assertNotEqual(st["nodes"][0]["pin"], old["nodes"][0]["pin"])
        self.assertEqual(st["nodes"][0]["port"], 31443)
        self.ok("list", "--vps-id", "29")
        self.assertNotIn("owner_change", self.jload(path))
        def openssl(*args):
            return subprocess.check_output(["openssl", *args], timeout=10)
        self.assertEqual(openssl("x509", "-in", d / "tls.crt", "-noout", "-pubkey"),
                         openssl("pkey", "-in", d / "tls.key", "-pubout"))
        pin = hashlib.sha256(openssl("x509", "-in", d / "tls.crt", "-outform", "DER")).hexdigest()
        self.assertEqual(pin, st["nodes"][0]["pin"])
        n = self.jload("etc/homenet-export/nodes.v1.json")["nodes"][0]
        self.assertEqual((n["ca_sha256"], n["port"]), (st["nodes"][0]["pin"], "31443"))
        self.assertEqual(sum(c.startswith("systemctl restart ") for c in self.calls()), 4)

    def test_edit_export_failure_touches_nothing(self) -> None:
        self.ok("add", "--vps-id", "29", "--proto", "anytls", "--name", "e2", "--region", "US", "--port", "31004")
        d = os.path.join(self.r, "etc/homenet-nodes/e2")
        old = {f: Path(d, f).read_bytes() for f in ("tls.crt", "tls.key", "config.json")}
        n0 = self._runs("e2")
        env = dict(self.node_env, HOMENET_NODES_FAKE_NOEXPORT="e2")
        p = subprocess.run(["sh", SCRIPT, "edit", "--vps-id", "29", "--name", "e2", "--rotate", "yes"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
        self.assertEqual(self._runs("e2"), n0, "the running container was not touched")
        for f, b in old.items():
            self.assertEqual(Path(d, f).read_bytes(), b, f)

    def test_add_export_failure_leaves_no_directory(self) -> None:
        env = dict(self.node_env, HOMENET_NODES_FAKE_NOEXPORT="x1")
        p = subprocess.run(["sh", SCRIPT, "add", "--vps-id", "29", "--proto", "anytls", "--name", "x1", "--region", "US", "--port", "31005"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.r, "etc/homenet-nodes/x1")))
        self.assertFalse(any(c.startswith("docker run") for c in self.calls()))

    def _nm_env(self, extra: dict, *args: str) -> subprocess.CompletedProcess:
        env = self.node_env.copy()
        env.update(extra)
        return subprocess.run(["sh", SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)

    def _old_bin(self, name: str, eng: str, ver: str) -> None:
        st = self.jload("etc/homenet-nodes/nodes.json")
        for n in st["nodes"]:
            if n["name"] == name:
                n["bin_version"] = ver
        Path(self.r, "etc/homenet-nodes/nodes.json").write_text(json.dumps(st), encoding="utf-8")
        d = os.path.join(self.r, "usr/local/lib/homenet-nodes/%s-%s" % (eng, ver))
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, eng), "w").close()

    def test_host_upgrade_is_not_reported_when_the_new_binary_does_not_run(self) -> None:
        """review 2026-12-08: systemctl failed, the old process still listened, yet 'upgraded' was
        reported and the new version recorded (and the old binary pruned)"""
        self.ok("add", "--vps-id", "29", "--method", "host", "--proto", "hysteria2", "--name", "u2", "--region", "JP", "--port", "31501")
        self._old_bin("u2", "xray", "26.1.0")
        old_bin = "/usr/local/lib/homenet-nodes/xray-26.1.0/xray"
        for fail in ("systemctl daemon-reload", "systemctl restart"):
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
        old = Path(d, "config.json").read_text(encoding="utf-8")
        # only the first docker run (the new settings) fails; the previous container is started again
        open(os.path.join(self.r, "fake-calls.log"), "w").close()
        p = self._nm_env({"HOMENET_NODES_FAKE_FAIL_ONCE": "docker run"}, "edit", "--vps-id", "29", "--name", "e5", "--port", "31802")
        self.assertEqual(p.returncode, 6, p.stdout + p.stderr)
        self.assertIn("previous settings are back", p.stderr)
        self.assertNotIn("but the node is not running", p.stderr)
        self.assertEqual(Path(d, "config.json").read_text(encoding="utf-8"), old)
        self.assertEqual(self.jload("etc/homenet-nodes/nodes.json")["nodes"][0]["port"], 31801)
        runs = [c for c in self.calls() if c.startswith("docker run") and "--name hn-e5 " in c]
        self.assertEqual(len(runs), 2, "the new container failed, the previous one was started again")
        self.assertEqual(json.loads(Path(d, "config.json").read_text(encoding="utf-8"))["inbounds"][0]["listen_port"], 31801)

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
        script = r"""#!/bin/sh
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
        live = lambda: Path(state, "live").read_text(encoding="utf-8").split()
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

    def test_old_lock_directory_is_preserved(self) -> None:
        lock = os.path.join(self.r, "var/lib/homenet-deploy/nodes.lock")
        os.makedirs(lock)
        result = self.nm("list", "--vps-id", "29")
        self.assertEqual(result.returncode, 4)
        self.assertIn("v3.0.3", result.stderr + result.stdout)
        self.assertTrue(os.path.isdir(lock))

    def test_own_certificate_mount_is_private_and_preserves_rendered_paths(self) -> None:
        tls = os.path.join(self.r, "etc/homenet-xray/tls")
        os.makedirs(tls, exist_ok=True)
        host = "one.example.com"
        for name in (host, "two.example.com"):
            for ext in (".key", ".crt"):
                with open(os.path.join(tls, name + ext), "w") as f:
                    f.write(name + ext)
        self.ok("add", "--vps-id", "29", "--proto", "anytls", "--name", "a1",
                "--region", "US", "--sni", host)
        view = tls + "-scoped/" + host
        calls = " ".join(self.calls())
        self.assertIn(view + ":/etc/hn-tls:ro", calls)
        self.assertNotIn(tls + ":/etc/hn-tls", calls)
        for ext in (".key", ".crt"):
            self.assertTrue(os.path.samefile(view + "/" + host + ext, tls + "/" + host + ext))
            self.assertFalse(os.path.lexists(view + "/two.example.com" + ext))
        self.assertFalse(os.stat(view).st_mode & 0o077)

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
        doc = json.loads(Path(cfg).read_text(encoding="utf-8"))
        doc["inbounds"][0]["settings"]["clients"].append({"id": "11111111-2222-4333-" + "8444-666666666666", "flow": "xtls-rprx-vision"})
        Path(cfg).write_text(json.dumps(doc), encoding="utf-8")
        self.ok("list", "--vps-id", "29")
        n = next(x for x in self.jload("etc/homenet-export/status.v1.json")["nodes"] if x["name"] == "ex_vr_9443")
        self.assertEqual((n["actions"], n["blocked"]["takeover"]), (["remove"], "multiple_users"))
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


if __name__ == "__main__":
    unittest.main()
