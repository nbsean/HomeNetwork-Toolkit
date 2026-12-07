#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# HomeNetwork Toolkit: Docker-managed proxy nodes on a VPS (v2.3.0).
#
# Pushed to the VPS by the router (task_start_vps_nodes, Nezha MCP fs.write)
# as /var/lib/homenet-deploy/node-manager.sh and run by server.exec with one
# fixed command:
#   node-manager.sh <action> --vps-id ID [options]
#
# Actions (every one holds an exclusive lock and is idempotent):
#   list                       print the managed nodes (no secret) and refresh
#                              the status and export files
#   add    --proto P --name N --region R [--port P] [--sni S] [--dest H:P]
#          [--host H --path /P --transport ws|xhttp]
#                              create one node in its own container
#   edit   --name N [--port P] [--sni S] [--dest H:P] [--region R]
#          [--rotate yes]      change a node (rotate: new credentials)
#   remove --name N            stop and delete one node and its container
#   upgrade                    recreate every container on the pinned images
#                              (health check each; failure: previous image)
#   takeover --source ex_<p>_<port> | deploy:<protocol>
#                              rebuild a node found by discover-nodes.sh (or
#                              one of the old one-click deploy) with
#                              its original port and credentials in Docker,
#                              then stop (never delete) the original service
#   front  --port P            the shared TLS front port (default 443), only
#                              while no node shares the current one
#   restore --name N           undo a takeover: remove the managed node, enable
#                              and start the original service again
#   install-docker             install Docker Engine from Docker's signed
#                              Debian / Ubuntu repository (separate action)
#
# Protocols: vless-reality, vless-ws-tls, anytls (TCP, TLS: share the front
# port through the SNI router when their SNI differs), hysteria2 (UDP),
# vmess-ws (plain, own port), ss2022 (own port).
#
# Front port (default 443): TLS nodes listen on 127.0.0.1:<private port>;
# one nginx stream container ("hn-front", ssl_preread, never terminates TLS)
# owns tcp/<front port> and forwards by SNI. A node with --port other than
# the front port listens on that port directly.
#
# Images are pinned by index digest (multi-arch). upgrade moves every
# container to the digests pinned in this file; a container that does not
# pass its health check is recreated on its previous image.
#
# Firewall: only rules this script added, tagged with the comment
# "homenet:<port>/<proto>", are ever added or deleted (ufw, firewalld,
# nftables table inet homenet, or iptables chain HOMENET-IN). A port is
# closed only when no managed node uses it any more. SSH and every rule this
# script did not add are never touched. Cloud security groups are outside
# the VPS: the result says when the port still needs opening there.
#
# Files: /etc/homenet-nodes/ (0700): nodes.json (state, holds credentials,
# never leaves the VPS), <name>/ (container config), front/nginx.conf;
# /etc/homenet-export/nodes.v1.json (0600, client side only, homenet.node-
# export v1, also written by deploy-node.sh: merged) and
# /etc/homenet-export/status.v1.json (0600, no secret: names, protocols,
# ports, image versions, container state, firewall state).
#
# Output: "homenet-nodes: <event> ..." lines without secrets, then
# "homenet-nodes: done". HOMENET_DEPLOY_ROOT prefixes every path, and
# HOMENET_NODES_FAKE=1 replaces docker / firewall calls with a log (tests).

set -eu
umask 077
export LC_ALL=C

R="${HOMENET_DEPLOY_ROOT:-}"

# Dependency check (before any change): python3 >= 3.7 with the standard
# modules used below, plus the commands of the action. Missing ones are
# listed in one line and the script exits 10 without touching anything.
# install-docker needs only what installs Docker (apt-get, dpkg, curl comes
# with it); HOMENET_NODES_FAKE=1 (tests) skips the docker / firewall tools.
# Tools the test mode fakes (docker, systemctl, apt-get) are checked only outside it.
need="python3 ip" fakeable=""
case "${1:-}" in
	install-docker) need="$need dpkg" fakeable="apt-get systemctl" ;;
	takeover|restore) need="$need ss openssl" fakeable="docker systemctl" ;;
	*) need="$need ss openssl" fakeable="docker" ;;
esac
[ "${HOMENET_NODES_FAKE:-}" = 1 ] || need="$need $fakeable"
missing=""
for c in $need; do command -v "$c" >/dev/null 2>&1 || missing="$missing $c"; done
if command -v python3 >/dev/null 2>&1 && ! python3 -c 'import sys, base64, hashlib, json, os, re, secrets, shutil, subprocess, time, uuid; sys.exit(sys.version_info < (3, 7))' 2>/dev/null; then
	missing="$missing python3>=3.7"
fi
if [ -n "$missing" ]; then
	echo "homenet-nodes: missing_dependency$missing" >&2
	exit 10
fi
exec python3 - "$R" "$@" <<'PY'
import hashlib, json, os, re, secrets, shutil, subprocess, sys, time, uuid

ROOT = sys.argv[1]
ARGS = sys.argv[2:]
FAKE = os.environ.get("HOMENET_NODES_FAKE") == "1"

IMAGES = {
    "xray": "ghcr.io/xtls/xray-core@sha256:9812e382e229e9ed63fd179bf1a4e3fe244c12ff3ae4fd8128745d79c87575ab",
    "sing-box": "ghcr.io/sagernet/sing-box@sha256:8bf984a2c4e2ee61b0cb4097560ba72dac3406d2827a3b554b07ab80a3507e63",
    "nginx": "docker.io/library/nginx@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236",
}
VERSIONS = {"xray": "26.11.9", "sing-box": "1.14.5", "nginx": "1.28"}
ENGINE = {"vless-reality": "xray", "vless-ws-tls": "xray", "vmess-ws": "xray", "hysteria2": "xray",
          "anytls": "sing-box", "ss2022": "sing-box"}
TLS_SHARED = {"vless-reality", "vless-ws-tls", "anytls"}   # SNI-routable over the front port
UDP = {"hysteria2"}
REGIONS = {"HK", "TW", "JP", "SG", "US", "KR", "GB", "DE"}
NAME = re.compile(r"^[a-z0-9_]{1,24}$")
# host / SNI names: exactly the router's nezha.hy2Name (= deploy-node.sh hy2_name): lowercase labels
# of 1-63 [a-z0-9-] without a leading or trailing '-', at least two labels, <= 253 bytes, the last
# label not all digits, neutral. Dest hosts: nezha.validHost (case-insensitive, 3-128 bytes).
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
DEST_LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
WSPATH = re.compile(r"^/[A-Za-z0-9._/-]{0,63}$")
BAD = ("acme", "cert", "priv", "key", "fullchain", "begin")
PRIVATE_BASE = 20000          # 127.0.0.1 ports of SNI-routed nodes: 20000 + index
FRONT = "hn-front"

STATE_DIR = ROOT + "/etc/homenet-nodes"
STATE = STATE_DIR + "/nodes.json"
EXPORT_DIR = ROOT + "/etc/homenet-export"
EXPORT = EXPORT_DIR + "/nodes.v1.json"
STATUS = EXPORT_DIR + "/status.v1.json"
LOCK = ROOT + "/var/lib/homenet-deploy/nodes.lock"
TLS_DIR = ROOT + "/etc/homenet-xray/tls"
DISCOVERED = EXPORT_DIR + "/discovered.v1.json"


def say(*a):
    print("homenet-nodes:", *a, flush=True)


def die(msg, code=1):
    print("homenet-nodes: error:", msg, file=sys.stderr, flush=True)
    sys.exit(code)


def neutral(s):
    low = s.lower()
    return not any(w in low for w in BAD)


def host_ok(s):
    if not isinstance(s, str) or len(s) > 253 or "." not in s:
        return False
    labels = s.split(".")
    return all(LABEL.match(x) for x in labels) and not labels[-1].isdigit() and neutral(s)


def dest_ok(v):
    """host:port, the router's validHost plus a port 1-65535 without leading zeros"""
    if not isinstance(v, str):
        return False
    host, _, port = v.rpartition(":")
    return (3 <= len(host) <= 128 and all(DEST_LABEL.match(x) for x in host.split("."))
            and re.match(r"^[1-9][0-9]{0,4}$", port or "") is not None and int(port) <= 65535)


# ------------------------------------------------------------------ process helpers
def run(argv, data=None, check=False, timeout=120):
    if FAKE and argv[0] in ("docker", "ufw", "firewall-cmd", "nft", "iptables", "ip6tables", "systemctl", "apt-get", "curl"):
        with open(ROOT + "/fake-calls.log", "a") as f:
            f.write(" ".join(argv) + "\n")
        return 0, ""
    try:
        r = subprocess.run(argv, input=data, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        if check:
            die("command failed: %s (%s)" % (argv[0], type(e).__name__))
        return 1, ""
    if check and r.returncode != 0:
        die("command failed: %s %s (exit %d)" % (argv[0], argv[1] if len(argv) > 1 else "", r.returncode))
    return r.returncode, r.stdout


def atomic_write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


# ------------------------------------------------------------------ args
def parse(argv):
    if not argv:
        die("missing action")
    act, rest = argv[0], argv[1:]
    opts = {}
    i = 0
    while i < len(rest):
        k = rest[i]
        if not k.startswith("--") or i + 1 >= len(rest) or k[2:] in opts:
            die("bad argument")
        opts[k[2:]] = rest[i + 1]
        i += 2
    allowed = {
        "list": set(), "upgrade": set(), "install-docker": set(), "front": {"port"},
        "add": {"proto", "name", "region", "port", "sni", "dest", "host", "path", "transport"},
        "edit": {"name", "port", "sni", "dest", "region", "rotate"},
        "remove": {"name"},
        "takeover": {"source"},
        "restore": {"name"},
    }
    if act not in allowed:
        die("unknown action")
    if "vps-id" not in opts or not re.match(r"^[1-9][0-9]{0,9}$", opts["vps-id"]):
        die("invalid --vps-id")
    extra = set(opts) - allowed[act] - {"vps-id"}
    if extra:
        die("unknown option for " + act)
    return act, opts


# ------------------------------------------------------------------ state
def load_state():
    try:
        with open(STATE) as f:
            st = json.load(f)
        if st.get("schema") != "homenet.nodes" or st.get("version") != 1:
            die("state file has an unknown format; nothing changed")
        return st
    except FileNotFoundError:
        return {"schema": "homenet.nodes", "version": 1, "front_port": 443, "nodes": []}
    except ValueError:
        die("state file unreadable; nothing changed")


def save_state(st):
    atomic_write(STATE, json.dumps(st, indent=1, sort_keys=True) + "\n")


def find(st, name):
    for n in st["nodes"]:
        if n["name"] == name:
            return n
    return None


# ------------------------------------------------------------------ public address
def public_ipv4():
    rc, out = run(["ip", "-4", "route", "get", "192.0.2.1"])
    m = re.search(r"\bsrc (\d+\.\d+\.\d+\.\d+)", out) if rc == 0 else None
    return m.group(1) if m else ""


# ------------------------------------------------------------------ credentials (created on the VPS, kept)
def x25519():
    """(private, public) from the pinned xray image; never printed"""
    if FAKE:
        return "P" * 43, "Q" * 43
    rc, out = run(["docker", "run", "--rm", "--network", "none", IMAGES["xray"], "x25519"], check=True)
    priv = pub = ""
    for line in out.splitlines():
        k, _, v = line.partition(":")
        k = k.strip().lower().replace(" ", "")
        if k == "privatekey":
            priv = v.strip()
        elif "publickey" in k:
            pub = v.strip()
    if not (len(priv) == 43 and len(pub) == 43):
        die("key generation failed")
    return priv, pub


def self_signed(name, d):
    """a self-signed certificate for a neutral name; returns its leaf sha256"""
    key, crt = d + "/tls.key", d + "/tls.crt"
    if FAKE:
        for f in (key, crt):
            atomic_write(f, "synthetic\n", 0o600)
        return hashlib.sha256(b"synthetic").hexdigest()
    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650",
         "-subj", "/CN=" + name, "-addext", "subjectAltName=DNS:" + name, "-keyout", key, "-out", crt], check=True)
    os.chmod(key, 0o600)
    rc, der = run(["sh", "-c", "openssl x509 -in '%s' -outform DER | sha256sum" % crt], check=True)
    return der.split()[0]


def neutral_host():
    while True:
        h = "h" + secrets.token_hex(5) + ".internal"
        if neutral(h):
            return h


def new_creds(n):
    p = n["proto"]
    c = {}
    if p in ("vless-reality", "vless-ws-tls", "vmess-ws"):
        c["uuid"] = str(uuid.uuid4())
    if p == "vless-reality":
        c["private_key"], c["public_key"] = x25519()
        c["short_id"] = secrets.token_hex(8)
    if p in ("anytls", "hysteria2"):
        c["password"] = secrets.token_urlsafe(24)
    if p == "ss2022":
        c["password"] = __import__("base64").b64encode(secrets.token_bytes(16)).decode()
    return c


# ------------------------------------------------------------------ container configs
def node_dir(n):
    return STATE_DIR + "/" + n["name"]


def listen_of(st, n):
    """(address, port) the node's own process listens on"""
    if n["proto"] in TLS_SHARED and n["port"] == st["front_port"]:
        return "127.0.0.1", n["private_port"]
    return "0.0.0.0", n["port"]


def tls_pair(n, d):
    """(cert, key) paths inside the container: an own-domain pair from TLS_DIR or a self-signed one"""
    host = n.get("host") or n.get("sni") or ""
    if host and os.path.exists(TLS_DIR + "/" + host + ".crt") and os.path.exists(TLS_DIR + "/" + host + ".key"):
        shutil.copyfile(TLS_DIR + "/" + host + ".crt", d + "/tls.crt")
        shutil.copyfile(TLS_DIR + "/" + host + ".key", d + "/tls.key")
        os.chmod(d + "/tls.key", 0o600)
        n["cert"] = "own"
        n.pop("pin", None)
    elif n.get("cert") != "self" or not os.path.exists(d + "/tls.crt"):
        name = n.get("sni") or neutral_host()
        n["sni"] = name
        n["pin"] = self_signed(name, d)
        n["cert"] = "self"
    return "/etc/hn/tls.crt", "/etc/hn/tls.key"


def write_config(st, n):
    d = node_dir(n)
    os.makedirs(d, mode=0o700, exist_ok=True)
    addr, port = listen_of(st, n)
    c, p = n["creds"], n["proto"]
    if ENGINE[p] == "xray":
        ib = {"tag": n["name"], "listen": addr, "port": port}
        if p == "vless-reality":
            ib.update(protocol="vless", settings={"clients": [{"id": c["uuid"], "flow": "xtls-rprx-vision"}], "decryption": "none"},
                      streamSettings={"network": "tcp", "security": "reality", "realitySettings": {
                          "dest": n["dest"], "serverNames": [n["sni"]], "privateKey": c["private_key"], "shortIds": [c["short_id"]]}})
        elif p == "vless-ws-tls":
            crt, key = tls_pair(n, d)
            tr = n["transport"]
            ss = {"network": tr, "security": "tls", "tlsSettings": {"serverName": n["host"], "certificates": [{"certificateFile": crt, "keyFile": key}]}}
            ss["wsSettings" if tr == "ws" else "xhttpSettings"] = {"path": n["path"], "host": n["host"]}
            ib.update(protocol="vless", settings={"clients": [{"id": c["uuid"]}], "decryption": "none"}, streamSettings=ss)
        elif p == "vmess-ws":
            ib.update(protocol="vmess", settings={"clients": [{"id": c["uuid"], "alterId": 0}]},
                      streamSettings={"network": "ws", "wsSettings": {"path": n["path"]}})
        elif p == "hysteria2":
            crt, key = tls_pair(n, d)
            ib.update(protocol="hysteria", settings={"version": 2, "clients": [{"auth": c["password"]}]},
                      streamSettings={"network": "hysteria", "hysteriaSettings": {"version": 2}, "security": "tls",
                                      "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": crt, "keyFile": key}]}})
        cfg = {"log": {"loglevel": "warning"}, "inbounds": [ib], "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
    else:
        ib = {"tag": n["name"], "listen": addr if addr != "0.0.0.0" else "::", "listen_port": port}
        if p == "anytls":
            crt, key = tls_pair(n, d)
            ib.update(type="anytls", users=[{"name": "hn", "password": c["password"]}],
                      tls={"enabled": True, "server_name": n.get("host") or n["sni"], "certificate_path": crt, "key_path": key})
        elif p == "ss2022":
            ib.update(type="shadowsocks", method="2022-blake3-aes-128-gcm", password=c["password"])
        cfg = {"log": {"level": "warn"}, "inbounds": [ib], "outbounds": [{"type": "direct"}]}
    atomic_write(d + "/config.json", json.dumps(cfg, indent=1, sort_keys=True) + "\n")


def container(n):
    return "hn-" + n["name"].replace("_", "-")


def start_node(n, image=None):
    img = image or IMAGES[ENGINE[n["proto"]]]
    name = container(n)
    run(["docker", "rm", "-f", name])
    argv = ["docker", "run", "-d", "--name", name, "--restart", "unless-stopped", "--network", "host",
            "--user", "0", "--label", "homenet.node=" + n["name"], "-v", node_dir(n) + ":/etc/hn:ro", img]
    argv += ["run", "-c", "/etc/hn/config.json"]
    run(argv, check=True)
    n["image"] = img


def healthy(st, n, tries=10):
    if FAKE:
        return True
    addr, port = listen_of(st, n)
    flag = "-Hlun" if n["proto"] in UDP else "-Hltn"
    for _ in range(tries):
        rc, state = run(["docker", "inspect", "-f", "{{.State.Running}}", container(n)])
        rc2, out = run(["ss", flag])
        if state.strip() == "true" and re.search(r"[:\]]%d\s" % port, out + " "):
            return True
        time.sleep(1)
    return False


# ------------------------------------------------------------------ SNI front (nginx stream, ssl_preread, never terminates TLS)
def front_routes(st):
    return {n["sni_route"]: n["private_port"] for n in st["nodes"] if n.get("sni_route") and n["port"] == st["front_port"]}


def write_front(st):
    routes = front_routes(st)
    d = STATE_DIR + "/front"
    os.makedirs(d, mode=0o700, exist_ok=True)
    if not routes:
        run(["docker", "rm", "-f", FRONT])
        try:
            os.unlink(d + "/nginx.conf")
        except OSError:
            pass
        return False
    lines = ["worker_processes 1;", "events { worker_connections 1024; }", "stream {",
             "  map $ssl_preread_server_name $hn_up {"]
    for sni, port in sorted(routes.items()):
        lines.append("    %s 127.0.0.1:%d;" % (sni, port))
    lines.append("    default 127.0.0.1:%d;" % min(routes.values()))
    lines += ["  }", "  server {", "    listen %d reuseport;" % st["front_port"], "    listen [::]:%d reuseport;" % st["front_port"],
              "    ssl_preread on;", "    proxy_connect_timeout 5s;", "    proxy_pass $hn_up;", "  }", "}"]
    atomic_write(d + "/nginx.conf", "\n".join(lines) + "\n", 0o644)
    run(["docker", "rm", "-f", FRONT])
    run(["docker", "run", "-d", "--name", FRONT, "--restart", "unless-stopped", "--network", "host",
         "--label", "homenet.front=1", "-v", d + "/nginx.conf:/etc/nginx/nginx.conf:ro", IMAGES["nginx"]], check=True)
    return True


# ------------------------------------------------------------------ firewall (homenet-tagged rules only)
def fw_kind():
    if FAKE:
        return "ufw"
    rc, out = run(["ufw", "status"])
    if rc == 0 and out.startswith("Status: active"):
        return "ufw"
    rc, out = run(["firewall-cmd", "--state"])
    if rc == 0 and out.strip() == "running":
        return "firewalld"
    if shutil.which("nft"):
        rc, out = run(["nft", "list", "ruleset"])
        if rc == 0 and "hook input" in out and ("policy drop" in out or "drop" in out):
            return "nft"
    rc, out = run(["iptables", "-S", "INPUT"])
    if rc == 0 and ("-P INPUT DROP" in out or "-j DROP" in out or "-j REJECT" in out):
        return "iptables"
    return "none"   # no host firewall filtering input: nothing to open


def fw_tag(port, proto):
    return "homenet:%d/%s" % (port, proto)


def fw_open(port, proto):
    k = fw_kind()
    tag = fw_tag(port, proto)
    if k == "ufw":
        rc, out = run(["ufw", "status"])
        if re.search(r"^%d/%s\s+ALLOW" % (port, proto), out, re.M):
            return k, "already_open"          # any rule already admits it (ufw would rename it): never touched
        run(["ufw", "allow", "%d/%s" % (port, proto), "comment", tag], check=True)
        atomic_write(STATE_DIR + "/fw-%d-%s" % (port, proto), "opened by homenet\n")
    elif k == "firewalld":
        rc, out = run(["firewall-cmd", "--permanent", "--list-ports"])
        if "%d/%s" % (port, proto) in out.split():
            return k, "already_open"
        run(["firewall-cmd", "--permanent", "--add-port=%d/%s" % (port, proto)], check=True)
        run(["firewall-cmd", "--reload"])
        atomic_write(STATE_DIR + "/fw-%d-%s" % (port, proto), "opened by homenet\n")
    elif k == "nft":
        run(["nft", "add", "table", "inet", "homenet"])
        run(["nft", "add", "chain", "inet", "homenet", "input", "{ type filter hook input priority -1; policy accept; }"])
        run(["nft", "add", "rule", "inet", "homenet", "input", proto, "dport", str(port), "accept", "comment", '"%s"' % tag], check=True)
        atomic_write(STATE_DIR + "/fw-%d-%s" % (port, proto), "opened by homenet\n")
    elif k == "iptables":
        for t in ("iptables", "ip6tables"):
            run([t, "-I", "INPUT", "-p", proto, "--dport", str(port), "-m", "comment", "--comment", tag, "-j", "ACCEPT"])
    return k, "opened" if k != "none" else "no_firewall"


def fw_close(port, proto):
    """remove only the rule this script added (tagged); returns (kind, removed)"""
    k = fw_kind()
    tag = fw_tag(port, proto)
    removed = False
    if k == "ufw":
        rc, out = run(["ufw", "status"])
        mine = os.path.exists(STATE_DIR + "/fw-%d-%s" % (port, proto))
        if mine and (FAKE or re.search(r"^%d/%s\s+ALLOW.*# %s\s*$" % (port, proto, re.escape(tag)), out, re.M)):
            run(["ufw", "--force", "delete", "allow", "%d/%s" % (port, proto)])
            removed = True
    elif k == "firewalld":
        rc, out = run(["firewall-cmd", "--permanent", "--list-ports"])
        if "%d/%s" % (port, proto) in out.split() and os.path.exists(STATE_DIR + "/fw-%d-%s" % (port, proto)):
            run(["firewall-cmd", "--permanent", "--remove-port=%d/%s" % (port, proto)])
            run(["firewall-cmd", "--reload"])
            removed = True
    elif k == "nft":
        rc, out = run(["nft", "-a", "list", "chain", "inet", "homenet", "input"])
        for m in re.finditer(r'comment "%s" # handle (\d+)' % re.escape(tag), out):
            run(["nft", "delete", "rule", "inet", "homenet", "input", "handle", m.group(1)])
            removed = True
    elif k == "iptables":
        for t in ("iptables", "ip6tables"):
            rc, _ = run([t, "-D", "INPUT", "-p", proto, "--dport", str(port), "-m", "comment", "--comment", tag, "-j", "ACCEPT"])
            removed = removed or rc == 0
    try:
        os.unlink(STATE_DIR + "/fw-%d-%s" % (port, proto))
    except OSError:
        pass
    return k, removed


def ports_in_use(st):
    used = set()
    for n in st["nodes"]:
        used.add((n["port"], "udp" if n["proto"] in UDP else "tcp"))
    return used


def fw_sync(st, before):
    after = ports_in_use(st)
    res = []
    for port, proto in sorted(after - before):
        k, what = fw_open(port, proto)
        res.append("%s %d/%s %s" % (what, port, proto, k))
    for port, proto in sorted(before - after):
        k, removed = fw_close(port, proto)
        res.append("%s %d/%s %s" % ("closed" if removed else "not_ours_kept", port, proto, k))
    for r in res:
        say("firewall", r)
    return res


# ------------------------------------------------------------------ export (client side) and status (no secret)
def client_node(st, n, server):
    c, p = n["creds"], n["proto"]
    f = {"name": n["name"], "region": n["region"], "port": str(n["port"]), "server": server}
    if p == "vless-reality":
        f.update(protocol="vless-reality", uuid=c["uuid"], public_key=c["public_key"], short_id=c["short_id"], sni=n["sni"],
                 fingerprint="chrome", flow="xtls-rprx-vision")
    elif p == "vless-ws-tls":
        f.update(protocol="vless-ws-tls", uuid=c["uuid"], host=n["host"], path=n["path"], transport=n["transport"], fingerprint="chrome",
                 server=n["host"])
        if n.get("pin"):
            f["ca_sha256"] = n["pin"]
    elif p == "anytls":
        f.update(protocol="anytls", password=c["password"], sni=n.get("host") or n["sni"], fingerprint="chrome")
        if n.get("pin"):
            f["ca_sha256"] = n["pin"]
    elif p == "hysteria2":
        f.update(protocol="hysteria2", password=c["password"], fingerprint=n["pin"], sni=n["sni"])
    elif p == "vmess-ws":
        f.update(protocol="vmess", uuid=c["uuid"], network="ws", path=n["path"])
    else:
        return None   # ss2022: not a router node protocol yet; listed in status only
    return {k: str(v) for k, v in f.items()}


def write_export(st, vps_id):
    server = public_ipv4()
    nodes = []
    # keep only the nodes deploy-node.sh exported (its fragments node.<proto>.json);
    # every other entry is rebuilt from our state, so a removed node disappears
    legacy = set()
    frag_dir = ROOT + "/var/lib/homenet-deploy"
    for f in (os.listdir(frag_dir) if os.path.isdir(frag_dir) else []):
        if f.startswith("node.") and f.endswith(".json"):
            try:
                with open(frag_dir + "/" + f) as fh:
                    legacy.add(json.load(fh).get("name"))
            except (OSError, ValueError):
                pass
    try:
        with open(EXPORT) as f:
            old = json.load(f)
        # a one-click node that was taken over is now exported from our state only
        taken = {n.get("origin", "") for n in st["nodes"]}
        legacy -= {f.get("name") for p, f in legacy_nodes() if "takeover:" + LEGACY_UNITS[p] in taken}
        nodes = [x for x in old.get("nodes", []) if x.get("name") in legacy]
    except (OSError, ValueError):
        pass
    for n in st["nodes"]:
        cn = client_node(st, n, server)
        if cn and cn.get("server"):
            nodes.append(cn)
    nodes = nodes[:16]
    if not nodes:
        try:
            os.unlink(EXPORT)
        except OSError:
            pass
        return 0
    canon = json.dumps(nodes, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    doc = {"schema": "homenet.node-export", "version": 1, "vps_id": int(vps_id),
           "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "nodes": nodes,
           "nodes_sha256": hashlib.sha256(canon.encode()).hexdigest()}
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    low = text.lower()
    if any(m in low for m in ("-----begin", "private", "privkey", "certificate", "fullchain", '"key"')):
        die("export would carry private material; not written")
    atomic_write(EXPORT, text)
    return len(nodes)


def write_status(st, vps_id, fw):
    nodes = []
    for n in st["nodes"]:
        rc, state = run(["docker", "inspect", "-f", "{{.State.Status}}", container(n)])
        nodes.append({"name": n["name"], "protocol": n["proto"], "port": n["port"],
                      "transport": "udp" if n["proto"] in UDP else "tcp", "shared_front": n["port"] == st["front_port"] and n["proto"] in TLS_SHARED,
                      "engine": ENGINE[n["proto"]], "version": VERSIONS[ENGINE[n["proto"]]] if n.get("image") == IMAGES[ENGINE[n["proto"]]] else "outdated",
                      "state": (state.strip() or "unknown") if not FAKE else "running", "cert": n.get("cert", ""),
                      "origin": n.get("origin", "created")})
    taken = {n.get("origin", "") for n in st["nodes"]}
    legacy = [{"protocol": p, "port": int(f.get("port", 0))} for p, f in legacy_nodes() if "takeover:" + LEGACY_UNITS[p] not in taken]
    doc = {"schema": "homenet.node-status", "version": 1, "vps_id": int(vps_id), "legacy": legacy,
           "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "front_port": st["front_port"],
           "firewall": fw_kind(), "images": VERSIONS, "nodes": nodes}
    atomic_write(STATUS, json.dumps(doc, indent=1, sort_keys=True) + "\n")

# ------------------------------------------------------------------ validation and ports
def sni_route(n):
    if n["proto"] == "vless-reality":
        return n["sni"]
    if n["proto"] == "vless-ws-tls":
        return n["host"]
    if n["proto"] == "anytls":
        return n.get("host") or n.get("sni") or ""
    return ""


def listening(port, udp=False):
    """True when something listens on the port (any address)"""
    if FAKE:
        return False
    rc, out = run(["ss", "-Hlun" if udp else "-Hltn"])
    return bool(re.search(r"[:\]]%d\s" % port, out + " "))


def wait_listening(port, udp=False, tries=10):
    for _ in range(tries):
        if FAKE or listening(port, udp):
            return True
        time.sleep(1)
    return False


def our_listener(st, port, udp):
    """the port is held by one of our containers (front or a node)"""
    if not udp and port == st["front_port"] and front_routes(st):
        return True
    return any(n["port"] == port and (n["proto"] in UDP) == udp for n in st["nodes"])


def free_private(st):
    used = {n.get("private_port") for n in st["nodes"]}
    for p in range(PRIVATE_BASE, PRIVATE_BASE + 1000):
        if p not in used and not listening(p):
            return p
    die("no free private port")


def check_node(st, n, editing=None):
    p = n["proto"]
    if p not in ENGINE:
        die("unsupported protocol")
    if not NAME.match(n["name"]) or n["region"] not in REGIONS:
        die("invalid name or region")
    if not (n["port"] == 443 or 1024 <= n["port"] <= 65535):
        die("invalid port")
    if p == "vless-reality":
        if not host_ok(n.get("sni", "")) or not dest_ok(n.get("dest", "")):
            die("reality needs --sni and --dest host:port")
    if p == "vless-ws-tls":
        if not host_ok(n.get("host", "")) or not WSPATH.match(n.get("path", "")) or "//" in n["path"] or ".." in n["path"] or not neutral(n["path"]) \
                or n.get("transport") not in ("ws", "xhttp"):
            die("vless-ws-tls needs --host, --path and --transport ws|xhttp")
    if p == "vmess-ws" and not WSPATH.match(n.get("path", "/")):
        die("invalid path")
    if p in ("vmess-ws", "ss2022") and n["port"] == st["front_port"]:
        die("this protocol has no SNI and cannot share the front port; choose another --port")
    udp = p in UDP
    for o in st["nodes"]:
        if o["name"] == (editing or "") or o["name"] == n["name"] and editing is None and False:
            continue
        if o["name"] == n["name"] and editing is None:
            die("a node with this name exists")
        same = o["port"] == n["port"] and (o["proto"] in UDP) == udp
        if not same:
            continue
        shared = n["port"] == st["front_port"] and p in TLS_SHARED and o["proto"] in TLS_SHARED
        if not shared:
            die("port %d/%s is used by node %s" % (n["port"], "udp" if udp else "tcp", o["name"]))
        if sni_route(o) == sni_route(n):
            die("SNI %s is already routed to node %s on the shared port" % ("<sni>", o["name"]))
    held = listening(n["port"], udp) and not our_listener(st, n["port"], udp)
    if held and not (editing and find(st, editing) and find(st, editing)["port"] == n["port"]):
        die("port %d/%s is held by another program on this VPS (take it over or choose another --port)" % (n["port"], "udp" if udp else "tcp"), 5)


# ------------------------------------------------------------------ apply one change set
def apply_nodes(st, vps_id, changed, before_ports):
    for n in changed:
        write_config(st, n)
        start_node(n)
        if not healthy(st, n):
            run(["docker", "logs", "--tail", "3", container(n)])
            die("node %s did not start (port check failed)" % n["name"], 6)
        say("node", n["name"], n["proto"], n["port"], "running")
    if write_front(st):
        if not wait_listening(st["front_port"]):
            die("the SNI front did not start on tcp/%d" % st["front_port"], 6)
        say("front", "tcp/%d" % st["front_port"], "routes=%d" % len(front_routes(st)))
    save_state(st)
    fw = fw_sync(st, before_ports)
    for port, proto in sorted(ports_in_use(st) - before_ports):
        say("cloud_firewall_hint", "%d/%s" % (port, proto))
    write_status(st, vps_id, fw)
    say("exported", write_export(st, vps_id))


# ------------------------------------------------------------------ actions
def act_add(st, o, vps_id):
    p = o.get("proto", "")
    n = {"name": o.get("name", ""), "proto": p, "region": o.get("region", ""), "origin": "created"}
    default_port = st["front_port"]
    if p in ("vmess-ws", "ss2022") and "port" not in o:
        die("--port is required for " + p)
    try:
        n["port"] = int(o.get("port", default_port))
    except ValueError:
        die("invalid port")
    if p == "vless-reality":
        n["sni"], n["dest"] = o.get("sni", ""), o.get("dest", "")
    elif p == "vless-ws-tls":
        n["host"], n["path"], n["transport"] = o.get("host", ""), o.get("path", ""), o.get("transport", "")
    elif p == "vmess-ws":
        n["path"] = o.get("path", "/" + secrets.token_hex(4))
    elif p in ("anytls", "hysteria2"):
        if o.get("sni"):
            n["sni"] = o["sni"]
        if o.get("host"):
            n["host"] = o["host"]
    check_node(st, n)
    if p in TLS_SHARED and n["port"] == st["front_port"]:
        n["private_port"] = free_private(st)
    n["creds"] = new_creds(n)
    if p in TLS_SHARED or p in UDP:
        os.makedirs(node_dir(n), mode=0o700, exist_ok=True)
    if p == "anytls" and not n.get("sni") and not n.get("host"):
        n["sni"] = neutral_host()
    before = ports_in_use(st)
    st["nodes"].append(n)
    write_config(st, n)          # creates certificates first, so the SNI route is known
    if p in TLS_SHARED and n["port"] == st["front_port"]:
        n["sni_route"] = sni_route(n)
        for o2 in st["nodes"]:
            if o2 is not n and o2.get("sni_route") == n["sni_route"]:
                st["nodes"].remove(n)
                die("SNI already routed on the shared port")
    apply_nodes(st, vps_id, [n], before)


def act_edit(st, o, vps_id):
    n = find(st, o.get("name", ""))
    if not n:
        die("no such node", 3)
    before = ports_in_use(st)
    m = json.loads(json.dumps(n))
    if "port" in o:
        try:
            m["port"] = int(o["port"])
        except ValueError:
            die("invalid port")
    for k in ("sni", "dest", "region"):
        if k in o:
            m[k] = o[k]
    check_node(st, m, editing=n["name"])
    if o.get("rotate") == "yes":
        m["creds"] = new_creds(m)
        m.pop("pin", None)
        if m.get("cert") == "self":
            m["cert"] = ""
    if m["proto"] in TLS_SHARED and m["port"] == st["front_port"]:
        m.setdefault("private_port", free_private(st))
    else:
        m.pop("private_port", None)
        m.pop("sni_route", None)
    st["nodes"][st["nodes"].index(n)] = m
    write_config(st, m)
    if m["proto"] in TLS_SHARED and m["port"] == st["front_port"]:
        m["sni_route"] = sni_route(m)
    apply_nodes(st, vps_id, [m], before)


def act_remove(st, o, vps_id):
    n = find(st, o.get("name", ""))
    if not n:
        die("no such node", 3)
    before = ports_in_use(st)
    run(["docker", "rm", "-f", container(n)])
    st["nodes"].remove(n)
    shutil.rmtree(node_dir(n), ignore_errors=True)
    if n.get("origin", "").startswith("takeover:"):
        say("note", "the original service of this node stays stopped and disabled")
    say("removed", n["name"])
    apply_nodes(st, vps_id, [], before)


def act_upgrade(st, vps_id):
    before = ports_in_use(st)
    for n in st["nodes"]:
        want = IMAGES[ENGINE[n["proto"]]]
        old = n.get("image", "")
        if old == want:
            say("node", n["name"], "current")
            continue
        run(["docker", "pull", want], check=True)
        start_node(n, want)
        if healthy(st, n):
            say("node", n["name"], "upgraded", VERSIONS[ENGINE[n["proto"]]])
        else:
            say("node", n["name"], "upgrade_failed_rolled_back")
            if old:
                start_node(n, old)
    apply_nodes(st, vps_id, [], before)


def act_front(st, o, vps_id):
    """the shared TLS front port (default 443); only while no node shares the current one"""
    try:
        port = int(o.get("port", ""))
    except ValueError:
        die("invalid port")
    if not (port == 443 or 1024 <= port <= 65535):
        die("invalid port")
    if front_routes(st):
        die("nodes share the current front port; move or remove them first", 5)
    if any(n["port"] == port and n["proto"] not in UDP for n in st["nodes"]):
        die("port %d/tcp is used by a managed node" % port, 5)
    # another program on the port is reported here and refused when a node is added to it
    if listening(port) and not FAKE:
        say("note", "tcp/%d is held by another program; adding a shared node will be refused until it is free or taken over" % port)
    st["front_port"] = port
    save_state(st)
    say("front_port", port)
    write_status(st, vps_id, [])


def act_restore(st, o, vps_id):
    """undo a takeover: remove the managed node, then enable and start the original service again"""
    n = find(st, o.get("name", ""))
    if not n or not n.get("origin", "").startswith("takeover:"):
        die("no taken-over node with this name", 3)
    unit = n["origin"].split(":", 1)[1]
    if not re.match(r"^[A-Za-z0-9@._-]+\.service$", unit):
        die("invalid unit", 4)
    before = ports_in_use(st)
    run(["docker", "rm", "-f", container(n)])
    st["nodes"].remove(n)
    shutil.rmtree(node_dir(n), ignore_errors=True)
    write_front(st)
    run(["systemctl", "enable", unit])
    run(["systemctl", "start", unit], check=True)
    say("restored", n["name"], "->", unit)
    apply_nodes(st, vps_id, [], before)


def act_list(st, vps_id):
    for n in st["nodes"]:
        rc, state = run(["docker", "inspect", "-f", "{{.State.Status}}", container(n)])
        say("node", n["name"], n["proto"], n["port"], (state.strip() or "unknown") if not FAKE else "running")
    write_status(st, vps_id, [])
    say("exported", write_export(st, vps_id))

# ------------------------------------------------------------------ takeover (VPS-local: credentials never leave this host)
PANEL_HINTS = ("x-ui", "3x-ui", "marzban", "hiddify", "s-ui", "v2board", "xrayr", "v2bx")


def unit_of_pid(pid):
    try:
        with open("/proc/%s/cgroup" % pid) as f:
            cg = f.read()
    except OSError:
        return ""
    m = re.search(r"/system\.slice/([^/\n]+\.service)", cg)
    return m.group(1) if m else ""


def legacy_source(port, proto_kind):
    """(kind, pid, config path, unit or container) of the process on the port"""
    if FAKE:
        return None
    rc, out = run(["ss", "-Hlnp" + ("u" if proto_kind == "udp" else "t")])
    for line in out.splitlines():
        if re.search(r"[:\]]%d\s" % port, line + " "):
            m = re.search(r'pid=(\d+)', line)
            if m:
                return m.group(1)
    return None


LEGACY_UNITS = {"vless-reality": "homenet-xray-reality.service", "hysteria2": "homenet-xray-hy2.service",
                "vless-ws-tls": "homenet-xray-wstls.service"}
LEGACY_DIR = ROOT + "/var/lib/homenet-deploy"


def legacy_nodes():
    """nodes of the old one-click deploy (deploy-node.sh): (protocol, fragment)"""
    out = []
    for proto in LEGACY_UNITS:
        f = LEGACY_DIR + "/node.%s.json" % proto
        try:
            with open(f) as fh:
                out.append((proto, json.load(fh)))
        except (OSError, ValueError):
            continue
    return out


def takeover_legacy(st, proto, vps_id):
    """move a deploy-node.sh node into Docker: same port, credentials and certificate (all VPS-local)"""
    frag = next((f for p, f in legacy_nodes() if p == proto), None)
    if not frag:
        die("no one-click deployed node of this protocol", 3)
    unit = LEGACY_UNITS[proto]
    try:
        with open(ROOT + "/etc/homenet-xray/%s.json" % proto) as f:
            ib = json.load(f)["inbounds"][0]
    except (OSError, ValueError, KeyError, IndexError):
        die("cannot read the deployed configuration", 4)
    name = "d" + {"vless-reality": "vr", "hysteria2": "hy", "vless-ws-tls": "vw"}[proto] + "_" + str(frag["port"])
    if find(st, name):
        die("already taken over", 3)
    n = {"name": name, "proto": proto, "region": frag["region"], "port": int(frag["port"]), "origin": "takeover:" + unit}
    ss = ib.get("streamSettings", {})
    d = node_dir(n)
    os.makedirs(d, mode=0o700, exist_ok=True)
    if proto == "vless-reality":
        rs = ss["realitySettings"]
        n["sni"], n["dest"] = rs["serverNames"][0], rs.get("dest") or rs.get("target")
        n["creds"] = {"uuid": ib["settings"]["clients"][0]["id"], "private_key": rs["privateKey"],
                      "public_key": frag["public_key"], "short_id": (rs.get("shortIds") or [""])[0]}
    elif proto == "vless-ws-tls":
        n["host"], n["path"], n["transport"] = frag["host"], frag["path"], frag["transport"]
        n["creds"] = {"uuid": ib["settings"]["clients"][0]["id"]}
    elif proto == "hysteria2":
        n["sni"] = frag.get("sni") or neutral_host()
        n["creds"] = {"password": ib["settings"]["clients"][0]["auth"]}
        c = ss["tlsSettings"]["certificates"][0]
        shutil.copyfile(ROOT + c["certificateFile"], d + "/tls.crt")
        shutil.copyfile(ROOT + c["keyFile"], d + "/tls.key")
        os.chmod(d + "/tls.key", 0o600)
        n["cert"], n["pin"] = "self", frag["fingerprint"]
    return n, unit


def check_imported(st, n):
    """values read from an original configuration get the same checks as command-line ones"""
    c, p = n.get("creds", {}), n["proto"]
    if not NAME.match(n["name"]) or n["region"] not in REGIONS or not (n["port"] == 443 or 1024 <= n["port"] <= 65535):
        die("the original node has values this script does not accept (name, region or port)", 4)
    if p == "vless-reality" and not (host_ok(n.get("sni", "")) and dest_ok(n.get("dest") or "")
                                    and len(c.get("private_key", "")) == 43 and len(c.get("public_key", "")) == 43
                                    and re.match(r"^[0-9a-f]{0,16}$", c.get("short_id", ""))):
        die("the original Reality settings are not usable here (SNI, dest or keys)", 4)
    if p in ("anytls", "hysteria2") and not host_ok(n.get("sni", "")):
        die("the original TLS server name is not usable here", 4)
    if p == "vless-ws-tls" and not (host_ok(n.get("host", "")) and WSPATH.match(n.get("path", ""))
                                   and n.get("transport") in ("ws", "xhttp")):
        die("the original host or path is not usable here", 4)
    if "uuid" in c and not re.match(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", c["uuid"]):
        die("the original UUID is not usable here", 4)
    if not all(isinstance(v, str) and v and not re.search(r"[\s'\"`\\$;]", v) for v in c.values()):
        die("the original credentials are not usable here", 4)
    if p in TLS_SHARED and n["port"] == st["front_port"] and any(o.get("sni_route") == sni_route(n) for o in st["nodes"]):
        die("SNI already routed on the shared port", 4)


def takeover_swap(st, n, unit, vps_id, label):
    """stop the original, start ours; on failure start the original again"""
    check_imported(st, n)   # before anything is stopped
    before = ports_in_use(st)
    port, proto = n["port"], n["proto"]
    run(["systemctl", "stop", unit], check=True)
    st["nodes"].append(n)
    if proto in TLS_SHARED and port == st["front_port"]:
        n["private_port"] = free_private(st)
    write_config(st, n)
    if proto in TLS_SHARED and port == st["front_port"]:
        n["sni_route"] = sni_route(n)
    ok = True
    try:
        start_node(n)
        ok = healthy(st, n)
        if ok and proto in TLS_SHARED and port == st["front_port"]:
            write_front(st)
            ok = wait_listening(port)
    except SystemExit:
        ok = False
    if not ok:
        run(["docker", "rm", "-f", container(n)])
        st["nodes"].remove(n)
        shutil.rmtree(node_dir(n), ignore_errors=True)
        write_front(st)
        run(["systemctl", "start", unit])
        die("the managed node did not start; the original service was started again", 6)
    run(["systemctl", "disable", unit])
    say("takeover", label, "->", n["name"], "original stopped and disabled (kept for rollback)")
    apply_nodes(st, vps_id, [], before)


def act_takeover(st, o, vps_id):
    src = o.get("source", "")
    if src.startswith("deploy:"):          # a node of the old one-click deploy (deploy-node.sh)
        proto = src.split(":", 1)[1]
        if proto not in LEGACY_UNITS:
            die("invalid --source")
        n, unit = takeover_legacy(st, proto, vps_id)
        takeover_swap(st, n, unit, vps_id, src)
        return
    m = re.match(r"^(ex|dk)_(vr|vw|vm|hy|at)_(\d{1,5})$", src)
    if not m:
        die("invalid --source")
    try:
        with open(DISCOVERED) as f:
            disc = json.load(f)
    except (OSError, ValueError):
        die("no discovery on this VPS; run the discovery first", 3)
    node = next((x for x in disc.get("nodes", []) if x.get("name") == src), None)
    if not node:
        die("node not in the latest discovery", 3)
    port = int(node["port"])
    udp = node["protocol"] == "hysteria2"
    pid = legacy_source(port, "udp" if udp else "tcp")
    if not pid:
        die("nothing listens on the node's port any more; run the discovery again", 3)
    argv = open("/proc/%s/cmdline" % pid, "rb").read().split(b"\0")
    cmd = " ".join(a.decode("utf-8", "replace") for a in argv if a).lower()
    if any(h in cmd for h in PANEL_HINTS):
        die("this node belongs to a management panel; take it over there (refused)", 4)
    if m.group(1) == "dk":
        die("Docker-run nodes are taken over by recreating them as managed nodes: remove the old container yourself after adding (refused)", 4)
    unit = unit_of_pid(pid)
    if not unit:
        die("the original process is not a systemd service; stop it yourself after adding a managed node (refused)", 4)
    # the original server configuration, read here: the credentials stay on this host
    cfgs = re.findall(r"(?:-c|-config|--config)[ =](\S+)", cmd)
    conf = None
    for c in cfgs:
        try:
            with open("/proc/%s/root%s" % (pid, c)) as f:
                conf = json.load(f)
            break
        except (OSError, ValueError):
            continue
    if conf is None:
        die("cannot read the original configuration", 4)
    ib = next((i for i in conf.get("inbounds", []) if str(i.get("port", i.get("listen_port"))) == str(port)), None)
    if ib is None:
        die("inbound not found in the original configuration", 4)
    proto = {"vless-reality": "vless-reality", "vless-ws-tls": "vless-ws-tls", "anytls": "anytls", "hysteria2": "hysteria2"}.get(node["protocol"])
    if not proto:
        die("this protocol cannot be taken over yet", 4)
    n = {"name": "t" + src[3:], "proto": proto, "region": node["region"], "port": port, "origin": "takeover:" + unit, "creds": {}}
    if proto == "vless-reality":
        rs = ib["streamSettings"]["realitySettings"]
        n["sni"], n["dest"] = rs["serverNames"][0], rs.get("dest") or rs.get("target")
        n["creds"] = {"uuid": ib["settings"]["clients"][0]["id"], "private_key": rs["privateKey"],
                      "public_key": node["public_key"], "short_id": (rs.get("shortIds") or [""])[0]}
    elif proto == "anytls":
        n["creds"] = {"password": ib["users"][0]["password"]}
        n["sni"] = ib.get("tls", {}).get("server_name") or node.get("sni") or neutral_host()
        d = node_dir(n); os.makedirs(d, mode=0o700, exist_ok=True)
        t = ib.get("tls", {})
        root = "/proc/%s/root" % pid
        shutil.copyfile(root + t["certificate_path"], d + "/tls.crt"); shutil.copyfile(root + t["key_path"], d + "/tls.key")
        os.chmod(d + "/tls.key", 0o600)
        n["cert"] = "own" if not node.get("ca_sha256") else "self"
        if node.get("ca_sha256"):
            n["pin"] = node["ca_sha256"]
    else:
        die("this protocol cannot be taken over yet", 4)
    takeover_swap(st, n, unit, vps_id, src)


# ------------------------------------------------------------------ Docker install (separate, explicit action)
def act_install_docker():
    if shutil.which("docker") and not FAKE:
        rc, out = run(["docker", "--version"])
        say("docker", "present", out.split(",")[0].replace("Docker version ", ""))
        return
    osr = {}
    try:
        for line in open("/etc/os-release"):
            k, _, v = line.strip().partition("=")
            osr[k] = v.strip('"')
    except OSError:
        pass
    dist = osr.get("ID", "")
    if dist not in ("debian", "ubuntu"):
        die("automatic Docker install supports Debian / Ubuntu only; install Docker manually", 7)
    code = osr.get("VERSION_CODENAME", "")
    if not re.match(r"^[a-z]+$", code):
        die("unknown release codename", 7)
    run(["apt-get", "update", "-qq"], check=True, timeout=300)
    run(["apt-get", "install", "-y", "-qq", "ca-certificates", "curl"], check=True, timeout=300)
    os.makedirs(ROOT + "/etc/apt/keyrings", mode=0o755, exist_ok=True)
    run(["curl", "-fsSL", "https://download.docker.com/linux/%s/gpg" % dist, "-o", ROOT + "/etc/apt/keyrings/docker.asc"], check=True)
    rc, arch = run(["dpkg", "--print-architecture"])
    atomic_write(ROOT + "/etc/apt/sources.list.d/docker.list",
                 "deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n" % (arch.strip() or "amd64", dist, code), 0o644)
    run(["apt-get", "update", "-qq"], check=True, timeout=300)
    run(["apt-get", "install", "-y", "-qq", "docker-ce", "docker-ce-cli", "containerd.io"], check=True, timeout=600)
    run(["systemctl", "enable", "--now", "docker"])
    say("docker", "installed")


# ------------------------------------------------------------------ main
def main():
    act, o = parse(ARGS)
    vps_id = o["vps-id"]
    os.makedirs(os.path.dirname(LOCK), mode=0o700, exist_ok=True)
    try:
        os.mkdir(LOCK)
    except FileExistsError:
        die("another node operation is running", 9)
    try:
        if act == "install-docker":
            act_install_docker()
        else:
            if not FAKE and not shutil.which("docker"):
                die("Docker is not installed (use install-docker)", 8)  # unreachable after the sh check; kept as a guard
            st = load_state()
            {"list": lambda: act_list(st, vps_id), "add": lambda: act_add(st, o, vps_id), "edit": lambda: act_edit(st, o, vps_id),
             "remove": lambda: act_remove(st, o, vps_id), "upgrade": lambda: act_upgrade(st, vps_id),
             "takeover": lambda: act_takeover(st, o, vps_id), "front": lambda: act_front(st, o, vps_id), "restore": lambda: act_restore(st, o, vps_id)}[act]()
    finally:
        os.rmdir(LOCK)
    say("done")


main()
PY
