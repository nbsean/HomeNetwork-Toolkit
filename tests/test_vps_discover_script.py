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

    def run_script(self, sources: str, *args: str, env_extra: dict | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.out, HOMENET_DISCOVER_SOURCES=sources,
                   PATH=self.tmp + "/bin:" + os.environ.get("PATH", ""))
        if env_extra:
            env.update(env_extra)
        return subprocess.run(["sh", SCRIPT] + list(args), env=env, capture_output=True, text=True, timeout=60)

    def write_json(self, path: str, doc: dict) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            json.dump(doc, fh)

    def discovery(self) -> dict:
        with open(os.path.join(self.out, "var/lib/homenet-deploy/discovery.v2.json")) as fh:
            return json.load(fh)

    def owners(self) -> dict:
        with open(os.path.join(self.out, "var/lib/homenet-deploy/discovered-owners.json")) as fh:
            return json.load(fh)

    def export_nodes(self) -> list:
        path = os.path.join(self.out, "etc/homenet-export/discovered.v1.json")
        if not os.path.exists(path):
            return []
        with open(path) as fh:
            return json.load(fh)["nodes"]

    def hy2_config(self, rel: str, port: int) -> str:
        """a config with no TLS material: VMess over ws (parsed without any binary)"""
        path = os.path.join(self.host, rel)
        self.write_json(path, {"inbounds": [{"port": port, "protocol": "vmess",
                                             "settings": {"clients": [{"id": UUID, "alterId": 0}]},
                                             "streamSettings": {"network": "ws", "wsSettings": {"path": "/d"}}}]})
        return path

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

    def test_old_xray_server_gets_mlkem_off(self) -> None:
        env = dict(os.environ, HOMENET_DEPLOY_ROOT=self.out, HOMENET_DISCOVER_SOURCES=self.sources(), FAKE_XRAY_VERSION="1.8.24",
                   PATH=self.tmp + "/bin:" + os.environ.get("PATH", ""))
        r = subprocess.run(["sh", SCRIPT, "--vps-id", "29", "--region", "US"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.out, "etc/homenet-export/discovered.v1.json")) as fh:
            doc = json.load(fh)
        vr = {n["name"]: n for n in doc["nodes"]}["ex_vr_443"]
        self.assertEqual(vr["mlkem"], "off")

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

    # ---- v4.0.0 PR②: systemd / Docker / disk sources and the split model ----
    def test_stopped_systemd_unit_is_discovered_but_not_exported(self) -> None:
        cfg = self.hy2_config("etc/xray/stopped.json", 38443)
        units = "stopped.service|inactive|/|%s/bin/xray run -c %s" % (self.tmp, cfg)
        res = self.run_script("", "--vps-id", "29", "--region", "US", env_extra={"HOMENET_DISCOVER_UNITS": units})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.export_nodes(), [], "a stopped service must never enter the importable export")
        disc = self.discovery()
        self.assertEqual(len(disc["nodes"]), 1)
        row = disc["nodes"][0]
        self.assertEqual((row["state"], row["exportable"]), ("stopped", False))
        self.assertIn(row["name"], disc["stopped"])
        self.assertEqual(row["owner"], {"type": "systemd", "id": "stopped.service"})
        own = self.owners()
        self.assertEqual(own["schema"], "homenet.discovered-owners")
        self.assertEqual(own["nodes"][row["name"]]["state"], "stopped")
        self.assertEqual(own["nodes"][row["name"]]["id"], row["id"])
        self.assertEqual(own["groups"]["g" + hashlib.sha256(b"systemd:stopped.service").hexdigest()[:10]]["stopped"], [row["name"]])
        self.assertNotIn("PRIVATE", res.stdout + res.stderr)

    def test_docker_running_is_mapped_to_host_port_and_stopped_is_a_candidate(self) -> None:
        cfg = os.path.join(self.host, "srv/docker/config.json")
        self.write_json(cfg, {"inbounds": [{"port": 2083, "protocol": "vmess", "settings": {"clients": [{"id": UUID, "alterId": 0}]},
                                            "streamSettings": {"network": "ws", "wsSettings": {"path": "/d"}}}]})
        running, stopped = "a" * 64, "b" * 64
        docs = [
            {"Id": running, "Name": "/other-xray", "State": {"Running": True, "Pid": 0},
             "Config": {"Entrypoint": ["/usr/local/bin/xray", "run", "-c", "/data/config.json"], "Cmd": []},
             "Mounts": [{"Source": os.path.join(self.host, "srv/docker"), "Destination": "/data", "Type": "bind"}],
             "NetworkSettings": {"Ports": {"2083/tcp": [{"HostPort": "12083"}]}},
             "HostConfig": {"PortBindings": {}, "RestartPolicy": {"Name": "always"}}},
            {"Id": stopped, "Name": "/stopped-xray", "State": {"Running": False, "Pid": 0},
             "Config": {"Entrypoint": ["xray", "run", "-c", "/data/config.json"], "Cmd": []},
             "Mounts": [], "NetworkSettings": {"Ports": {}}, "HostConfig": {"RestartPolicy": {"Name": "no"}}},
        ]
        docker_json = os.path.join(self.tmp, "docker.json")
        with open(docker_json, "w") as fh:
            json.dump(docs, fh)
        res = self.run_script("", "--vps-id", "29", "--region", "US", env_extra={"HOMENET_DISCOVER_DOCKER": docker_json})
        self.assertEqual(res.returncode, 0, res.stderr)
        nodes = self.export_nodes()
        self.assertEqual(len(nodes), 1)
        self.assertEqual((nodes[0]["protocol"], nodes[0]["port"]), ("vmess", "12083"))
        disc = self.discovery()
        self.assertEqual(disc["nodes"][0]["owner"], {"type": "docker", "id": running})
        cand = [c for c in disc["candidates"] if c.get("owner", {}).get("id") == stopped]
        self.assertEqual(len(cand), 1)
        self.assertEqual(cand[0]["reason"], "stopped_container")
        self.assertEqual(cand[0]["restart"], "no")

    def test_docker_mount_view_reads_certificates_and_skips_homenet_containers(self) -> None:
        d = os.path.join(self.host, "srv/tls")
        os.makedirs(d, exist_ok=True)
        crt = make_cert(d, "edge.hn-t04.invalid")
        cfg = os.path.join(d, "config.json")
        self.write_json(cfg, {"inbounds": [{"port": 39103, "protocol": "vless", "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                                             "streamSettings": {"network": "ws", "security": "tls",
                                                                "wsSettings": {"path": "/hn-t04", "host": "edge.hn-t04.invalid"},
                                                                "tlsSettings": {"certificates": [{"certificateFile": "/data/c.pem",
                                                                                                  "keyFile": "/data/k.pem"}]}}}]})
        docs = [{"Id": "c" * 64, "Name": "/third-xray", "State": {"Running": True, "Pid": 0},
                 "Config": {"Entrypoint": ["/usr/local/bin/xray", "run", "-c", "/data/config.json"], "Cmd": [], "Labels": {}},
                 "Mounts": [{"Source": d, "Destination": "/data", "Type": "bind"}],
                 "NetworkSettings": {"Ports": {}}, "HostConfig": {"RestartPolicy": {"Name": "no"}}},
                {"Id": "d" * 64, "Name": "/hn-front", "State": {"Running": True, "Pid": 0},
                 "Config": {"Entrypoint": ["nginx"], "Cmd": [], "Labels": {"homenet.front": "1"}},
                 "Mounts": [], "NetworkSettings": {"Ports": {}}, "HostConfig": {"RestartPolicy": {"Name": "no"}}}]
        docker_json = os.path.join(self.tmp, "docker-tls.json")
        with open(docker_json, "w") as fh:
            json.dump(docs, fh)
        res = self.run_script("", "--vps-id", "29", "--region", "US", env_extra={"HOMENET_DISCOVER_DOCKER": docker_json})
        self.assertEqual(res.returncode, 0, res.stderr)
        nodes = self.export_nodes()
        self.assertEqual(len(nodes), 1, res.stdout)
        self.assertEqual(nodes[0]["ca_sha256"], leaf_sha256(crt), "the mounted certificate is read through the mount view")
        self.assertEqual(nodes[0]["protocol"], "vless-ws-tls")
        self.assertNotIn("hn-front", res.stdout)

    def test_shared_config_between_owners_is_a_candidate(self) -> None:
        cfg = self.hy2_config("etc/xray/shared.json", 38444)
        units = "\n".join(["a.service|active|/|%s/bin/xray run -c %s" % (self.tmp, cfg),
                           "b.service|active|/|%s/bin/xray run -c %s" % (self.tmp, cfg)])
        res = self.run_script("", "--vps-id", "29", "--region", "US", env_extra={"HOMENET_DISCOVER_UNITS": units})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.export_nodes(), [])
        disc = self.discovery()
        self.assertEqual(len(disc["nodes"]), 0)
        self.assertTrue(any(x["reason"] == "shared_config" for x in disc["conflicts"]))
        self.assertTrue(any(c["reason"] == "shared_config" for c in disc["candidates"]))

    def test_identity_and_id_survive_an_unchanged_rerun(self) -> None:
        cfg = self.hy2_config("etc/xray/stable.json", 38445)
        units = "stable.service|active|/|%s/bin/xray run -c %s" % (self.tmp, cfg)
        env = {"HOMENET_DISCOVER_UNITS": units}
        self.assertEqual(self.run_script("", "--vps-id", "29", "--region", "US", env_extra=env).returncode, 0)
        first = self.export_nodes()[0]["name"]
        first_id = self.owners()["nodes"][first]["id"]
        self.assertEqual(self.run_script("", "--vps-id", "29", "--region", "US", env_extra=env).returncode, 0)
        self.assertEqual(self.export_nodes()[0]["name"], first, "an unchanged owner+config+inbound keeps its name")
        self.assertEqual(self.owners()["nodes"][first]["id"], first_id)
        self.hy2_config("etc/xray/stable.json", 38446)   # inbound changed: no name/inference reuse
        self.assertEqual(self.run_script("", "--vps-id", "29", "--region", "US", env_extra=env).returncode, 0)
        second = self.export_nodes()[0]["name"]
        self.assertNotEqual(second, first)

    def test_manual_disk_scan_budgets_and_exclusions(self) -> None:
        scan = os.path.join(self.tmp, "scan")
        self.write_json(os.path.join(scan, "a.json"), {"inbounds": [{"port": 12000, "protocol": "vmess", "settings": {}}]})
        self.write_json(os.path.join(scan, "b.json"), {"inbounds": [{"port": 12001, "protocol": "vmess", "settings": {}}]})
        self.write_json(os.path.join(scan, "homenet-nodes", "own.json"), {"inbounds": [{"port": 12002, "protocol": "vmess", "settings": {}}]})
        os.symlink(os.path.join(scan, "a.json"), os.path.join(scan, "link.json"))
        spec = os.path.join(self.tmp, "spec.json")
        self.write_json(spec, {"roots": [scan], "budgets": {"max_files": 1, "max_depth": 3}})
        res = self.run_script("", "--vps-id", "29", "--region", "US", "--scan-json", spec)
        self.assertEqual(res.returncode, 0, res.stderr)
        disc = self.discovery()
        self.assertTrue(disc["scan"]["requested"])
        self.assertTrue(disc["scan"]["partial"])
        self.assertIn("max_files", disc["scan"]["reasons"])
        files = [c.get("file") for c in disc["candidates"] if c.get("source") == "disk"]
        self.assertTrue(files)
        self.assertFalse(any("homenet-nodes" in (f or "") for f in files))
        self.assertFalse(any((f or "").endswith("link.json") for f in files))
        self.assertEqual(self.export_nodes(), [], "disk candidates are never exported")

    def test_disk_scan_is_opt_in_and_refuses_implicit_var_lib(self) -> None:
        self.assertEqual(self.run_script("", "--vps-id", "29", "--region", "US").returncode, 0)
        self.assertFalse(self.discovery()["scan"]["requested"])
        spec = os.path.join(self.tmp, "spec2.json")
        self.write_json(spec, {"roots": ["/root", "/var/lib"]})
        self.assertEqual(self.run_script("", "--vps-id", "29", "--region", "US", "--scan-json", spec).returncode, 0)
        disc = self.discovery()
        self.assertTrue(disc["scan"]["partial"])
        self.assertIn("explicit_subdir_required", disc["scan"]["reasons"])

    def test_same_port_different_owners_get_distinct_stable_names(self) -> None:
        a = self.hy2_config("etc/xray/a.json", 38447)
        b = self.hy2_config("etc/xray/b.json", 38447)
        units = "\n".join(["a.service|active|/|%s/bin/xray run -c %s" % (self.tmp, a),
                           "b.service|active|/|%s/bin/xray run -c %s" % (self.tmp, b)])
        res = self.run_script("", "--vps-id", "29", "--region", "US", env_extra={"HOMENET_DISCOVER_UNITS": units})
        self.assertEqual(res.returncode, 0, res.stderr)
        names = sorted(n["name"] for n in self.export_nodes())
        self.assertEqual(len(names), 2)
        self.assertEqual(len(set(names)), 2)
        ids = {self.owners()["nodes"][n]["id"] for n in names}
        self.assertEqual(len(ids), 2)


if __name__ == "__main__":
    unittest.main()
