#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# HomeNetwork Toolkit: one management entry for every proxy node on a VPS
# (v2.3.0, docs/vps-nodes.md).
#
# Pushed to the VPS by the router (task_start_vps_nodes, Nezha MCP fs.write)
# as /var/lib/homenet-deploy/node-manager.sh and run by server.exec with one
# fixed command:
#   node-manager.sh <action> --vps-id ID [--<option> VALUE ...]
#
# Node sources (one list, status.v1.json):
#   docker  nodes this script runs, one container each (pinned images)
#   host    nodes this script runs as systemd services (v2.4.0, pinned and
#           sha256-checked Xray / sing-box binaries, one port each), and the
#           one-click host nodes are retired; their files are discovered as third-party
#   third   nodes found by discover-nodes.sh (panels, scripts, by hand,
#           other containers), grouped by the service / container /
#           process that runs them
# Actions:
#   list                    refresh status.v1.json and the export
#   add     --method docker|host --proto P --name N --region R [--port P]
#           [--sni S] [--dest H:P] [--host H] [--path /P] [--transport T]
#           (host: every protocol, own port required, no Docker needed)
#   edit    --name N [--port P] [--sni S] [--dest H:P] [--region R]
#           [--rotate yes]   docker / host: in place; one-click host and
#           third: taken over into Docker first (same port, name and
#           credentials), then changed
#   remove  --name N         docker / host: container or service and config
#           deleted; third: its
#           whole group disabled (unit
#           stopped and disabled / container stopped, restart policy no /
#           process stopped), nothing deleted
#   takeover --name N        a host / third node (with its group) into Docker
#   restore --name N         undo a takeover or a disable
#   upgrade                  every container onto the pinned images and every
#                            host node onto the pinned binaries (rollback)
#   front   --port P         the shared TLS port (default 443)
# Missing dependencies (python3, iproute2, openssl; Docker only when a Docker
# node or a takeover needs it) are installed on Debian / Ubuntu; elsewhere
# they are listed, exit 10, nothing changed.
# Firewall: only rules this script added (comment homenet:<port>/<proto>
# plus a marker file) are added or removed; SSH and foreign rules never.
# Output: "homenet-nodes: <event> ..." lines without secrets, then
# "homenet-nodes: done". HOMENET_DEPLOY_ROOT prefixes every path;
# HOMENET_NODES_FAKE=1 replaces docker / firewall / systemd / package calls
# with a log (tests).

set -eu
umask 077
export LC_ALL=C

R="${HOMENET_DEPLOY_ROOT:-}"
FAKE="${HOMENET_NODES_FAKE:-}"

# ---- dependencies: install on Debian / Ubuntu, otherwise list and exit 10
need_cmds="python3 ip ss openssl"
missing=""
for c in $need_cmds; do command -v "$c" >/dev/null 2>&1 || missing="$missing $c"; done
py_ok() { python3 -c 'import sys, base64, fcntl, hashlib, json, os, re, secrets, shutil, signal, subprocess, time, uuid; sys.exit(sys.version_info < (3, 7))' 2>/dev/null; }
if command -v python3 >/dev/null 2>&1 && ! py_ok; then missing="$missing python3>=3.7"; fi
if [ -n "$missing" ]; then
	os_id=$(sed -n 's/^ID="\{0,1\}\([a-z]*\)"\{0,1\}$/\1/p' "${HOMENET_OS_RELEASE:-/etc/os-release}" 2>/dev/null)
	case "$os_id" in
	debian|ubuntu)
		[ "$(id -u)" = 0 ] || { echo "homenet-nodes: missing_dependency$missing" >&2; exit 10; }
		pkgs=""
		for m in $missing; do
			case "$m" in python3|python3\>=3.7) pkgs="$pkgs python3" ;; ip|ss) pkgs="$pkgs iproute2" ;; openssl) pkgs="$pkgs openssl" ;; esac
		done
		echo "homenet-nodes: installing$missing"
		if [ -n "$pkgs" ]; then
			DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
			# shellcheck disable=SC2086
			DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $pkgs >/dev/null 2>&1 \
				|| { echo "homenet-nodes: missing_dependency$missing" >&2; exit 10; }
		fi
		;;
	*)
		echo "homenet-nodes: missing_dependency$missing" >&2
		exit 10
		;;
	esac
fi
# v2.4.0: Docker is installed on demand (Docker nodes, takeovers), never for the host method
INSTALL_DOCKER=""
if [ "$FAKE" != 1 ] && ! command -v docker >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
	case "$(sed -n 's/^ID="\{0,1\}\([a-z]*\)"\{0,1\}$/\1/p' "${HOMENET_OS_RELEASE:-/etc/os-release}" 2>/dev/null)" in
	debian|ubuntu) INSTALL_DOCKER=1 ;;
	esac
fi
export INSTALL_DOCKER
for c in python3 ip ss openssl; do command -v "$c" >/dev/null 2>&1 || { echo "homenet-nodes: missing_dependency $c" >&2; exit 10; }; done
py_ok || { echo "homenet-nodes: missing_dependency python3>=3.7" >&2; exit 10; }

exec python3 - "$R" "$@" <<'PY'
import base64, fcntl, hashlib, json, os, re, secrets, shutil, signal, stat, subprocess, sys, time, uuid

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
# v2.4.0: host runtime binaries (pinned like the images; sha256 of the release asset as GitHub
# publishes it). (url, sha256, member) per engine and machine.
BIN_SRC = {
    "xray": {
        "x86_64": ("https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip",
                   "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82", "xray"),
        "aarch64": ("https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip",
                    "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be", "xray"),
    },
    "sing-box": {
        "x86_64": ("https://github.com/SagerNet/sing-box/releases/download/v1.14.5/sing-box-1.14.5-linux-amd64.tar.gz",
                   "ca57e405be6b7dc79a0efa91823a0cc4d81138cbe4a9aacbfd749c65e6fca3b2", "sing-box-1.14.5-linux-amd64/sing-box"),
        "aarch64": ("https://github.com/SagerNet/sing-box/releases/download/v1.14.5/sing-box-1.14.5-linux-arm64.tar.gz",
                    "1bd0560b1afd4695fb29a28f86131f8426f6cd3ac5f6e844cafae0ab6f493023", "sing-box-1.14.5-linux-arm64/sing-box"),
    },
}
TLS_SHARED = {"vless-reality", "vless-ws-tls", "anytls"}   # SNI-routable over the front port
UDP = {"hysteria2"}
REGIONS = ("HK", "TW", "JP", "SG", "US", "KR", "GB", "DE")
NAME = re.compile(r"^[a-z0-9_]{1,24}$")
# host / SNI names: exactly the router's nezha.hy2Name: lowercase labels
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
ARCHIVE_DIR = STATE_DIR + "/archive"
EXPORT_DIR = ROOT + "/etc/homenet-export"
EXPORT = EXPORT_DIR + "/nodes.v1.json"
STATUS = EXPORT_DIR + "/status.v1.json"
DISCOVERED = EXPORT_DIR + "/discovered.v1.json"
DEPLOY_DIR = ROOT + "/var/lib/homenet-deploy"
DISCOVERY2 = DEPLOY_DIR + "/discovery.v2.json"
OWNERS = DEPLOY_DIR + "/discovered-owners.json"
LOCK = DEPLOY_DIR + "/nodes.lock"
CLEANUP_LOCK = DEPLOY_DIR + "/cleanup.lock"      # acme-renew.sh uses this path and protocol
VERIFY_UNITS = ("homenet-acme-verify.timer", "homenet-acme-verify.service")
LEGACY_SCRIPTS = ("deploy-node.sh", "deploy-vless-reality.sh")
TLS_DIR = ROOT + "/etc/homenet-xray/tls"
BIN_DIR = ROOT + "/usr/local/lib/homenet-nodes"        # v2.4.0: <engine>-<version>/<engine>
UNIT_DIR = ROOT + "/etc/systemd/system"
CLIENT_PROTO = {"vless-reality": "vless-reality", "vless-ws-tls": "vless-ws-tls", "anytls": "anytls",
                "hysteria2": "hysteria2", "vmess-ws": "vmess"}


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


def path_ok(p):
    return isinstance(p, str) and bool(WSPATH.match(p)) and "//" not in p and ".." not in p and neutral(p)


def port_ok(p):
    return isinstance(p, int) and (p == 443 or 1024 <= p <= 65535)


# ------------------------------------------------------------------ process helpers
FAKED = ("docker", "ufw", "firewall-cmd", "nft", "iptables", "ip6tables", "systemctl", "apt-get", "curl", "kill-pid", "spawn")
if os.environ.get("HOMENET_NODES_REAL_FW"):      # tests: that firewall command runs (a model on PATH)
    FAKED = tuple(x for x in FAKED if x != "firewall-cmd")


def run(argv, data=None, check=False, timeout=120):
    if FAKE and argv[0] in FAKED:
        line = " ".join(argv)
        with open(ROOT + "/fake-calls.log", "a") as f:
            f.write(line + "\n")
        # tests: HOMENET_NODES_FAKE_FAIL="<prefix>|<prefix>" makes matching commands fail (exit 1)
        fail = [x for x in os.environ.get("HOMENET_NODES_FAKE_FAIL", "").split("|") if x]
        once = os.environ.get("HOMENET_NODES_FAKE_FAIL_ONCE", "")
        if once and line.startswith(once) and not os.path.exists(ROOT + "/.fake-fail-once-used"):
            open(ROOT + "/.fake-fail-once-used", "w").close()
            fail = [once]
        if any(line.startswith(x) for x in fail):
            if check:
                die("command failed: %s %s (exit 1)" % (argv[0], argv[1] if len(argv) > 1 else ""))
            return 1, ""
        if argv[:2] == ["systemctl", "show"] and "MainPID" in line:
            return 0, "MainPID=4242\n"
        if argv[:2] == ["systemctl", "is-active"] and os.environ.get("HOMENET_NODES_FAKE_ACTIVE"):
            return 0, "active\n"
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


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


# ------------------------------------------------------------------ args
ALLOWED = {
    "list": set(), "upgrade": set(), "front": {"port"},
    "add": {"method", "proto", "name", "region", "port", "sni", "dest", "host", "path", "transport"},
    "edit": {"name", "port", "sni", "dest", "region", "rotate"},
    "remove": {"name"}, "takeover": {"name"}, "restore": {"name"}, "ignore": {"name"},
    "archive": {"name", "confirm"}, "unarchive": {"id"},
}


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
    if act not in ALLOWED:
        die("unknown action")
    if "vps-id" not in opts or not re.match(r"^[1-9][0-9]{0,9}$", opts["vps-id"]):
        die("invalid --vps-id")
    if set(opts) - ALLOWED[act] - {"vps-id"}:
        die("unknown option for " + act)
    return act, opts


# ------------------------------------------------------------------ state
def load_state():
    st = read_json(STATE)
    if st is None:
        if os.path.exists(STATE):
            die("state file unreadable; nothing changed")
        st = {"schema": "homenet.nodes", "version": 1, "front_port": 443, "nodes": []}
    if st.get("schema") != "homenet.nodes" or st.get("version") != 1:
        die("state file has an unknown format; nothing changed")
    st.setdefault("groups", {})     # third-party / host owners taken over or disabled
    return st


def save_state(st):
    atomic_write(STATE, json.dumps(st, indent=1, sort_keys=True) + "\n")


def find(st, name):
    for n in st["nodes"]:
        if n["name"] == name:
            return n
    return None


def public_ipv4():
    rc, out = run(["ip", "-4", "route", "get", "192.0.2.1"])
    m = re.search(r"\bsrc (\d+\.\d+\.\d+\.\d+)", out) if rc == 0 else None
    return m.group(1) if m else ""


# ------------------------------------------------------------------ credentials (created on the VPS, kept)
def x25519(host=False):
    """(private, public) from the pinned xray image (host nodes: the pinned binary); never printed"""
    if FAKE:
        return "P" * 43, "Q" * 43
    if host:
        rc, out = run([install_bin("xray", VERSIONS["xray"]), "x25519"], check=True)
    else:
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
        tag = "synthetic-" + secrets.token_hex(4)       # unique per pair, like a real one
        for f in (key, crt):
            atomic_write(f, tag + "\n", 0o600)
        return hashlib.sha256(tag.encode()).hexdigest()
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
        c["private_key"], c["public_key"] = x25519(is_host(n))
        c["short_id"] = secrets.token_hex(8)
    if p in ("anytls", "hysteria2"):
        c["password"] = secrets.token_urlsafe(24)
    if p == "ss2022":
        c["password"] = __import__("base64").b64encode(secrets.token_bytes(16)).decode()
    return c


# ------------------------------------------------------------------ container configs
def node_dir(n):
    return STATE_DIR + "/" + n["name"]


def is_host(n):
    """v2.4.0: the node runs as a systemd service on the host (no Docker)"""
    return n.get("runtime") == "host"


def cfg_dir(n):
    """the node directory as its process sees it"""
    return node_dir(n) if is_host(n) else "/etc/hn"


def listen_of(st, n):
    """(address, port) the node's own process listens on"""
    if not is_host(n) and n["proto"] in TLS_SHARED and n["port"] == st["front_port"]:
        return "127.0.0.1", n["private_port"]
    return "0.0.0.0", n["port"]


def tls_pair(n, d, own=True):
    """(cert, key) paths inside the container: an own-domain pair from TLS_DIR or a self-signed one.
    own=False (hysteria2): never the own-domain pair; the client pins the self-signed leaf."""
    host = n.get("host") or n.get("sni") or ""
    if own and host and os.path.exists(TLS_DIR + "/" + host + ".crt") and os.path.exists(TLS_DIR + "/" + host + ".key"):
        # own-domain pair: read in place (bind mount of TLS_DIR), so acme-renew.sh
        # renewals reach the node; the container carries homenet.cert=<host>
        n["cert"], n["cert_host"] = "own", host
        n.pop("pin", None)
        for f in ("tls.crt", "tls.key"):
            try:
                os.unlink(d + "/" + f)
            except OSError:
                pass
        if is_host(n):
            return TLS_DIR + "/%s.crt" % host, TLS_DIR + "/%s.key" % host
        return "/etc/hn-tls/%s.crt" % host, "/etc/hn-tls/%s.key" % host
    elif n.get("cert") not in ("self", "own_copy") or not os.path.exists(d + "/tls.crt"):
        name = n.get("sni") or neutral_host()
        n["sni"] = name
        n["pin"] = self_signed(name, d)
        n["cert"] = "self"
        n.pop("cert_host", None)
    return cfg_dir(n) + "/tls.crt", cfg_dir(n) + "/tls.key"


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
            crt, key = tls_pair(n, d, own=False)   # v2.3.2: always self-signed + pin (the router requires the pin)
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
    """start the node; False when the start itself failed (the caller rolls back)"""
    if is_host(n):
        return start_host(n)
    img = image or IMAGES[ENGINE[n["proto"]]]
    name = container(n)
    run(["docker", "rm", "-f", name])
    argv = ["docker", "run", "-d", "--name", name, "--restart", "unless-stopped", "--network", "host",
            "--user", "0", "--label", "homenet.node=" + n["name"], "-v", node_dir(n) + ":/etc/hn:ro"]
    if n.get("cert") == "own" and n.get("cert_host"):
        argv += ["--label", "homenet.cert=" + n["cert_host"], "-v", TLS_DIR + ":/etc/hn-tls:ro"]
    argv.append(img)
    argv += ["run", "-c", "/etc/hn/config.json"]
    rc, _ = run(argv)
    if rc != 0:
        return False      # v2.4.0: no die here, so edit / add / takeover roll back
    n["image"] = img
    return True


def healthy(st, n, tries=10):
    if FAKE:
        bad = os.environ.get("HOMENET_NODES_FAKE_UNHEALTHY", "")
        if bad and bad == n["name"] and not os.path.exists(STATE_DIR + "/.fake-unhealthy-used"):
            atomic_write(STATE_DIR + "/.fake-unhealthy-used", "1\n")   # only the first check fails (tests)
            return False
        # host nodes: the running binary must be the recorded version also in tests
        # (HOMENET_NODES_FAKE_RUNNING_BIN stands for the main process executable)
        return not is_host(n) or host_running_version(n, n.get("bin_version", ""))
    addr, port = listen_of(st, n)
    flag = "-Hlun" if n["proto"] in UDP else "-Hltn"
    for _ in range(tries):
        if is_host(n):
            rc, state = run(["systemctl", "is-active", unit_name(n)])
            up = state.strip() == "active" and host_running_version(n, n.get("bin_version", ""))
        else:
            rc, state = run(["docker", "inspect", "-f", "{{.State.Running}}", container(n)])
            up = state.strip() == "true"
        rc2, out = run(["ss", flag])
        if up and re.search(r"[:\]]%d\s" % port, out + " "):
            return True
        time.sleep(1)
    return False


def stop_node(n):
    """stop and delete the node's container or service (its files stay; the caller removes them).
    v2.4.0: dies (nothing else changed) unless the container is gone / the service is stopped and
    disabled, so a node is never dropped from the list while it may still run."""
    if not is_host(n):
        rc, _ = run(["docker", "rm", "-f", container(n)])
        if rc != 0 and not FAKE:
            rc2, out = run(["docker", "ps", "-a", "-q", "--filter", "name=^/%s$" % container(n)])
            if rc2 != 0 or out.strip():
                die("the container of %s could not be removed; nothing else changed, try again" % n["name"], 6)
        return
    u = unit_name(n)
    if os.path.exists(UNIT_DIR + "/" + u):
        rc1, _ = run(["systemctl", "stop", u])
        rc2, _ = run(["systemctl", "disable", u])
        if rc1 != 0 or rc2 != 0:
            die("the service of %s could not be stopped and disabled; nothing else changed, try again" % n["name"], 6)
        os.unlink(UNIT_DIR + "/" + u)
        run(["systemctl", "daemon-reload"])


# ------------------------------------------------------------------ host runtime (v2.4.0): systemd services, pinned binaries
def unit_name(n):
    return "homenet-node-%s.service" % n["name"]


def host_bin(eng, ver):
    return "%s/%s-%s/%s" % (BIN_DIR, eng, ver, eng)


def install_bin(eng, ver):
    """the pinned binary of eng at ver, downloaded once and sha256-checked (fail closed)"""
    path = host_bin(eng, ver)
    if os.path.exists(path):
        return path
    if ver != VERSIONS[eng]:
        die("%s %s is not installed and is not the pinned version; nothing changed" % (eng, ver), 4)
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o755, exist_ok=True)
    if FAKE:
        with open(ROOT + "/fake-calls.log", "a") as f:
            f.write("install %s %s\n" % (eng, ver))
        atomic_write(path, "#!/bin/sh\nexit 0\n", 0o755)
        return path
    src = BIN_SRC[eng].get(os.uname().machine)
    if not src:
        die("no %s build for this machine (%s)" % (eng, os.uname().machine), 10)
    url, want, member = src
    import urllib.request
    tmp = d + "/.download"
    h = hashlib.sha256()
    try:
        with urllib.request.urlopen(url, timeout=120) as r, open(tmp, "wb") as f:
            total = 0
            while True:
                b = r.read(1 << 16)
                if not b:
                    break
                total += len(b)
                if total > 96 << 20:
                    raise OSError("too large")
                h.update(b)
                f.write(b)
    except (OSError, ValueError) as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        die("%s download failed (%s); nothing changed" % (eng, type(e).__name__), 6)
    if h.hexdigest() != want:
        os.unlink(tmp)
        die("%s sha256 mismatch (fail closed, nothing installed)" % eng, 6)
    data = None
    if url.endswith(".zip"):
        import zipfile
        with zipfile.ZipFile(tmp) as z:
            data = z.read(member)
    else:
        import tarfile
        with tarfile.open(tmp, "r:gz") as t:
            m = t.getmember(member)
            if not m.isfile():
                die("%s archive has no binary" % eng, 6)
            data = t.extractfile(m).read()
    os.unlink(tmp)
    with open(path + ".new", "wb") as f:
        f.write(data)
    os.chmod(path + ".new", 0o755)
    os.replace(path + ".new", path)
    rc, out = run([path, "version"])
    if rc != 0:
        shutil.rmtree(d, ignore_errors=True)
        die("%s %s does not run on this VPS; removed" % (eng, ver), 6)
    say("installed", eng, ver, "sha256 verified")
    return path


def start_host(n, version=None):
    """(re)write the node's unit for its binary version and restart it"""
    eng = ENGINE[n["proto"]]
    ver = version or n.get("bin_version") or VERSIONS[eng]
    binp = install_bin(eng, ver)
    cfg = node_dir(n) + "/config.json"
    unit = "\n".join([
        "[Unit]",
        "Description=HomeNetwork Toolkit node %s (%s)" % (n["name"], n["proto"]),
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "ExecStart=%s run -c %s" % (binp[len(ROOT):] if ROOT else binp, cfg[len(ROOT):] if ROOT else cfg),
        "Restart=on-failure",
        "RestartSec=3",
        "NoNewPrivileges=true",
        "ProtectSystem=full",
        "ProtectHome=true",
        "PrivateTmp=true",
        "LimitNOFILE=65535",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        ""])
    atomic_write(UNIT_DIR + "/" + unit_name(n), unit, 0o644)
    n["unit_version"] = ver      # v2.4.0: the binary this unit references, kept until the unit is gone
    # v2.4.0: every step must work; the caller's health check then also confirms the running binary
    for cmd in (["daemon-reload"], ["enable", unit_name(n)], ["restart", unit_name(n)]):
        rc, _ = run(["systemctl"] + cmd)
        if rc != 0:
            return False
    n["bin_version"] = ver
    return True


def running_bin(n):
    """the executable of the service's main process ("" when it is not running)"""
    rc, out = run(["systemctl", "show", "-p", "MainPID", unit_name(n)])
    pid = out.strip().partition("=")[2] if rc == 0 else ""
    if not pid.isdigit() or pid == "0":
        return ""
    if FAKE:
        return os.environ.get("HOMENET_NODES_FAKE_RUNNING_BIN", "") or host_bin(ENGINE[n["proto"]], n.get("bin_version", ""))
    try:
        return os.readlink("/proc/%s/exe" % pid)
    except OSError:
        return ""


def host_running_version(n, ver):
    """the service runs the binary of ver (its main process executes that file)"""
    want = host_bin(ENGINE[n["proto"]], ver)
    got = running_bin(n)
    return bool(got) and os.path.realpath(got.replace(" (deleted)", "")) == os.path.realpath(want)


def prune_bins(st):
    """remove binary versions no host node uses any more: neither the verified running version nor the
    version a still existing unit references (a node whose cleanup failed keeps its unit and binary)"""
    used = set()
    for n in st["nodes"]:
        if is_host(n):
            eng = ENGINE[n["proto"]]
            for v in (n.get("bin_version", ""), n.get("unit_version", "")):
                if v:
                    used.add("%s-%s" % (eng, v))
    for f in os.listdir(UNIT_DIR) if os.path.isdir(UNIT_DIR) else []:
        if re.match(r"^homenet-node-[a-z0-9_]{1,24}\.service$", f):
            try:
                m = re.search(r"/homenet-nodes/((?:xray|sing-box)-[0-9][0-9.]*)/", open(UNIT_DIR + "/" + f, errors="replace").read())
            except OSError:
                m = None
            if m:
                used.add(m.group(1))
    try:
        names = os.listdir(BIN_DIR)
    except OSError:
        return
    for d in names:
        if re.match(r"^(xray|sing-box)-[0-9][0-9.]*$", d) and d not in used:
            shutil.rmtree(BIN_DIR + "/" + d, ignore_errors=True)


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
    # unregistered or missing SNI: to a Reality node of the shared port when there is one (it
    # forwards such connections to its camouflage target, the intended look), otherwise closed
    # (loopback port 1: nothing listens) instead of reaching a node with a mismatching certificate
    reality = sorted(n["private_port"] for n in st["nodes"]
                     if n.get("sni_route") and n["port"] == st["front_port"] and n["proto"] == "vless-reality")
    lines.append("    default 127.0.0.1:%d;" % (reality[0] if reality else 1))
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
        return os.environ.get("HOMENET_NODES_REAL_FW") or "ufw"     # tests: a modelled firewalld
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
        run(["firewall-cmd", "--reload"], check=True)
        atomic_write(STATE_DIR + "/fw-%d-%s" % (port, proto), "opened by homenet\n")
    elif k == "nft":
        run(["nft", "add", "table", "inet", "homenet"])
        run(["nft", "add", "chain", "inet", "homenet", "input", "{ type filter hook input priority -1; policy accept; }"])
        run(["nft", "add", "rule", "inet", "homenet", "input", proto, "dport", str(port), "accept", "comment", '"%s"' % tag], check=True)
        atomic_write(STATE_DIR + "/fw-%d-%s" % (port, proto), "opened by homenet\n")
    elif k == "iptables":
        run(["iptables", "-I", "INPUT", "-p", proto, "--dport", str(port), "-m", "comment", "--comment", tag, "-j", "ACCEPT"], check=True)
        run(["ip6tables", "-I", "INPUT", "-p", proto, "--dport", str(port), "-m", "comment", "--comment", tag, "-j", "ACCEPT"])  # IPv6 may be off
        atomic_write(STATE_DIR + "/fw-%d-%s" % (port, proto), "opened by homenet\n")
    return k, "opened" if k != "none" else "no_firewall"


def fw_close(port, proto):
    """remove only the rule this script added (tagged); returns (kind, removed)"""
    k = fw_kind()
    tag = fw_tag(port, proto)
    removed = False
    failed = False          # v2.4.0: a command that did not work keeps the marker (retried by the next sync)
    if k == "ufw":
        rc, out = run(["ufw", "status"])
        mine = os.path.exists(STATE_DIR + "/fw-%d-%s" % (port, proto))
        if mine and (FAKE or re.search(r"^%d/%s\s+ALLOW.*# %s\s*$" % (port, proto, re.escape(tag)), out, re.M)):
            rc, _ = run(["ufw", "--force", "delete", "allow", "%d/%s" % (port, proto)])
            removed, failed = rc == 0, rc != 0
    elif k == "firewalld":
        # v2.4.0: the permanent and the runtime rule are checked separately: a removal whose reload
        # failed leaves the runtime rule, which the next try must still see and close
        pp = "%d/%s" % (port, proto)
        if os.path.exists(STATE_DIR + "/fw-%d-%s" % (port, proto)):
            rcp, perm = run(["firewall-cmd", "--permanent", "--list-ports"])
            rcr, live = run(["firewall-cmd", "--list-ports"])
            if rcp != 0 or rcr != 0:
                failed = True
            else:
                if pp in perm.split():
                    rc, _ = run(["firewall-cmd", "--permanent", "--remove-port=" + pp])
                    failed = failed or rc != 0
                if not failed and (pp in live.split() or pp in perm.split()):
                    rc, _ = run(["firewall-cmd", "--reload"])
                    failed = failed or rc != 0
                if not failed:
                    rcr, live = run(["firewall-cmd", "--list-ports"])
                    failed = rcr != 0 or pp in live.split()
                removed = not failed
    elif k == "nft":
        rc, out = run(["nft", "-a", "list", "chain", "inet", "homenet", "input"])
        for m in re.finditer(r'comment "%s" # handle (\d+)' % re.escape(tag), out):
            rc, _ = run(["nft", "delete", "rule", "inet", "homenet", "input", "handle", m.group(1)])
            removed, failed = removed or rc == 0, failed or rc != 0
    elif k == "iptables":
        rc, _ = run(["iptables", "-D", "INPUT", "-p", proto, "--dport", str(port), "-m", "comment", "--comment", tag, "-j", "ACCEPT"])
        removed, failed = rc == 0, rc != 0
        run(["ip6tables", "-D", "INPUT", "-p", proto, "--dport", str(port), "-m", "comment", "--comment", tag, "-j", "ACCEPT"])  # IPv6 may be off
    if failed:
        return k, False
    try:
        os.unlink(STATE_DIR + "/fw-%d-%s" % (port, proto))
    except OSError:
        pass
    return k, removed


def ports_in_use(st):
    """ports of the nodes this script runs (Docker); host / third nodes keep their own rules"""
    used = set()
    for n in st["nodes"]:
        used.add((n["port"], "udp" if n["proto"] in UDP else "tcp"))
    return used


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
    if not port_ok(n["port"]):
        die("invalid port")
    if p == "vless-reality":
        if not host_ok(n.get("sni", "")) or not dest_ok(n.get("dest", "")):
            die("reality needs --sni and --dest host:port")
    if p == "vless-ws-tls":
        if not host_ok(n.get("host", "")) or not path_ok(n.get("path", "")) or n.get("transport") not in ("ws", "xhttp"):
            die("vless-ws-tls needs --host, --path and --transport ws|xhttp")
    if p == "vmess-ws" and not path_ok(n.get("path", "/")):
        die("invalid path")
    if p in ("vmess-ws", "ss2022") and n["port"] == st["front_port"]:
        die("this protocol has no SNI and cannot share the front port; choose another --port")
    if is_host(n) and n["port"] == st["front_port"]:
        die("host nodes use their own port, not the shared port %d; choose another --port" % st["front_port"])
    udp = p in UDP
    for o in st["nodes"]:
        if editing and o["name"] == editing:
            continue
        if o["name"] == n["name"] and editing is None:
            die("a node with this name exists")
        same = o["port"] == n["port"] and (o["proto"] in UDP) == udp
        if not same:
            continue
        shared = (n["port"] == st["front_port"] and p in TLS_SHARED and o["proto"] in TLS_SHARED
                  and not is_host(n) and not is_host(o))
        if not shared:
            die("port %d/%s is used by node %s" % (n["port"], "udp" if udp else "tcp", o["name"]))
        if sni_route(o) == sni_route(n):
            die("SNI %s is already routed to node %s on the shared port" % ("<sni>", o["name"]))
    held = listening(n["port"], udp) and not our_listener(st, n["port"], udp)
    if held and not (editing and find(st, editing) and find(st, editing)["port"] == n["port"]):
        die("port %d/%s is held by another program on this VPS (take it over or choose another --port)" % (n["port"], "udp" if udp else "tcp"), 5)


# ------------------------------------------------------------------ Docker (installed on demand: Debian / Ubuntu)
# Docker's apt signing key (https://download.docker.com/linux/{debian,ubuntu}/gpg, the same key):
# the primary key fingerprint, checked before the key goes into /etc/apt/keyrings
DOCKER_KEY_FPR = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"


def _crc24(data):
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def openpgp_fpr(raw):
    """v4 fingerprint of the one primary key in raw (bytes): an ASCII file holding exactly one
    complete armored public key block (blank lines only around it, checksum verified when
    present) with exactly one primary key packet inside; "" for anything else. apt trusts every
    key in the file, so a second block, a second primary key or anything outside is refused."""
    try:
        text = raw.decode("ascii")
    except (UnicodeDecodeError, AttributeError):
        return ""
    lines = [ln.strip() for ln in text.splitlines()]
    while lines and lines[0] == "":
        lines.pop(0)
    while lines and lines[-1] == "":
        lines.pop()
    if len(lines) < 4 or lines[0] != "-----BEGIN PGP PUBLIC KEY BLOCK-----" or lines[-1] != "-----END PGP PUBLIC KEY BLOCK-----":
        return ""
    inner = lines[1:-1]
    if any(ln.startswith("-----") for ln in inner):
        return ""                                # a second block (or a stray armor line) inside
    i = 0
    while i < len(inner) and inner[i] != "":     # armor headers ("Version: ...") end at a blank line
        if ":" not in inner[i]:
            break
        i += 1
    if i < len(inner) and inner[i] == "":
        i += 1
    elif i != 0:
        return ""
    body, crc = inner[i:], None
    if body and body[-1].startswith("="):
        crc, body = body[-1][1:], body[:-1]
    if not body or any(not ln or ln.startswith("=") for ln in body):
        return ""
    try:
        data = base64.b64decode("".join(body), validate=True)
        if crc is not None and base64.b64decode(crc, validate=True) != _crc24(data).to_bytes(3, "big"):
            return ""
    except ValueError:
        return ""
    primaries, off = [], 0
    while off < len(data):
        b = data[off]
        if b & 0xC0 == 0xC0:                    # new packet format
            tag, o1 = b & 0x3F, data[off + 1] if off + 1 < len(data) else 255
            if o1 < 192:
                ln, hl = o1, 2
            elif o1 < 224 and off + 2 < len(data):
                ln, hl = ((o1 - 192) << 8) + data[off + 2] + 192, 3
            elif o1 == 255 and off + 6 <= len(data):
                ln, hl = int.from_bytes(data[off + 2:off + 6], "big"), 6
            else:
                return ""
        elif b & 0x80:                          # old packet format
            tag, lt = (b >> 2) & 0x0F, b & 0x03
            if lt == 3:
                return ""
            k = (1, 2, 4)[lt]
            ln, hl = int.from_bytes(data[off + 1:off + 1 + k], "big"), 1 + k
        else:
            return ""
        pkt = data[off + hl:off + hl + ln]
        if len(pkt) != ln:
            return ""
        if tag == 6:
            primaries.append(pkt)
        off += hl + ln
    if len(primaries) != 1 or not primaries[0] or primaries[0][0] != 4:
        return ""
    pk = primaries[0]
    return hashlib.sha1(b"\x99" + len(pk).to_bytes(2, "big") + pk).hexdigest().upper()


def key_file_fpr(path):
    """openpgp_fpr of a file; "" when it cannot be read"""
    try:
        with open(path, "rb") as f:
            return openpgp_fpr(f.read(1 << 20))
    except OSError:
        return ""


if os.environ.get("HOMENET_NODES_CHECK_KEY"):
    _fpr = key_file_fpr(os.environ["HOMENET_NODES_CHECK_KEY"])
    print("docker-key " + ("ok" if _fpr == DOCKER_KEY_FPR else "mismatch"))
    sys.exit(0 if _fpr == DOCKER_KEY_FPR else 10)


def ensure_docker():
    if FAKE or shutil.which("docker"):
        return
    if os.environ.get("INSTALL_DOCKER") != "1":
        die("missing_dependency docker", 10)
    osr = {}
    for line in open("/etc/os-release"):
        k, _, v = line.strip().partition("=")
        osr[k] = v.strip('"')
    dist, code = osr.get("ID", ""), osr.get("VERSION_CODENAME", "")
    if dist not in ("debian", "ubuntu") or not re.match(r"^[a-z]+$", code):
        die("missing_dependency docker", 10)
    say("installing", "docker")
    run(["apt-get", "install", "-y", "-qq", "ca-certificates", "curl"], check=True, timeout=300)
    os.makedirs("/etc/apt/keyrings", mode=0o755, exist_ok=True)
    # the key is trusted only with Docker's published fingerprint (one primary key, nothing appended)
    key = "/etc/apt/keyrings/docker.asc"
    rc, _ = run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "60",
                 "https://download.docker.com/linux/%s/gpg" % dist, "-o", key + ".new"])
    if rc != 0 or key_file_fpr(key + ".new") != DOCKER_KEY_FPR:
        try:
            os.unlink(key + ".new")
        except OSError:
            pass
        die("docker_key_mismatch" if rc == 0 else "docker_key_download_failed", 10)
    os.chmod(key + ".new", 0o644)
    os.replace(key + ".new", key)
    rc, arch = run(["dpkg", "--print-architecture"])
    atomic_write("/etc/apt/sources.list.d/docker.list",
                 "deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n" % (arch.strip() or "amd64", dist, code), 0o644)
    run(["apt-get", "update", "-qq"], check=True, timeout=300)
    run(["apt-get", "install", "-y", "-qq", "docker-ce", "docker-ce-cli", "containerd.io"], check=True, timeout=600)
    run(["systemctl", "enable", "--now", "docker"])
    if not shutil.which("docker"):
        die("missing_dependency docker", 10)
    say("docker", "installed")


# ------------------------------------------------------------------ third-party groups
def owners():
    o = read_json(OWNERS, {}) or {}
    return o.get("nodes", {}), o.get("groups", {})


def discovery_doc():
    """discovery.v2 (running + stopped + candidates); the v1 export is the fallback"""
    d = read_json(DISCOVERY2, {}) or {}
    if d.get("schema") == "homenet.discovery" and d.get("version") == 2:
        return d
    legacy = read_json(DISCOVERED, {}) or {}
    out = []
    for n in legacy.get("nodes", []) or []:
        if isinstance(n, dict) and n.get("name"):
            r = dict(n)
            r["state"] = "running"
            out.append(r)
    return {"schema": "homenet.discovery", "version": 2, "nodes": out, "candidates": [],
            "conflicts": [], "scan": {"requested": False}}


def discovered_nodes():
    """every discovered node (running or stopped), by name; stopped ones are not exportable"""
    out = {}
    for rec in discovery_doc().get("nodes", []) or []:
        if not isinstance(rec, dict) or not rec.get("name"):
            continue
        fields = rec.get("fields") if isinstance(rec.get("fields"), dict) else {}
        if not fields:
            fields = {k: v for k, v in rec.items()
                      if k not in ("name", "state", "id", "owner", "cfg", "kind", "source", "exportable")}
        f = dict(fields)
        f.update({"name": rec["name"], "state": rec.get("state", "running"), "id": rec.get("id", ""),
                  "owner": rec.get("owner", {}) if isinstance(rec.get("owner"), dict) else {},
                  "cfg": rec.get("cfg", ""), "kind": rec.get("kind", ""), "source": rec.get("source", ""),
                  "exportable": bool(rec.get("exportable", rec.get("state", "running") == "running"))})
        out[rec["name"]] = f
    return out


def discovery_candidates():
    d = discovery_doc()
    c = d.get("candidates")
    return c if isinstance(c, list) else []


def archive_members(name):
    onodes, ogroups = owners()
    disc = discovered_nodes()
    if name not in disc:
        return None, None, "the node is not in the current discovery result"
    info = onodes.get(name, {})
    gid = info.get("group", "")
    g = ogroups.get(gid, {})
    if not gid or not g:
        return None, None, "the owner of this node is unknown; run the discovery again"
    members = list(g.get("members", [])) + [m for m in g.get("stopped", []) if m not in g.get("members", [])]
    if name not in members:
        members.append(name)
    return gid, sorted(set(members)), ""


def archive_preview(name):
    """what a recoverable archive would move, and its preview id (no change made)"""
    gid, members, why = archive_members(name)
    if why:
        return None, why
    g = owners()[1][gid]
    onodes = owners()[0]
    typ = g.get("type", "")
    warnings = []
    entries = []
    seen = set()
    unit = {}
    if typ == "systemd":
        upath = g.get("unit_path", "")
        rc, en = run(["systemctl", "is-enabled", g.get("id", "")])
        unit = {"name": g.get("id", ""), "path": upath, "enabled": en.strip() == "enabled"}
        if upath and os.path.isfile(upath) and not os.path.islink(upath):
            entries.append(("unit", upath))
        else:
            warnings.append("unit_not_archivable")
    cont = {}
    if typ == "docker":
        cid = g.get("id", "")
        rc, out = run(["docker", "inspect", "-f", "{{.HostConfig.RestartPolicy.Name}}", cid])
        cont = {"id": cid, "restart": out.strip() or g.get("restart", ""),
                "running": discovered_nodes().get(name, {}).get("state") == "running"}
        if not re.match(r"^[0-9a-f]{64}$", cid):
            warnings.append("container_id_incomplete")
    if typ == "process":
        warnings.append("process_manual_start")
    for m in members:
        cfg = (onodes.get(m) or {}).get("cfg", "")
        if cfg and cfg not in seen:
            seen.add(cfg)
            entries.append(("config", cfg))
    files = []
    for role, path in entries:
        if not path.startswith("/") or ".." in path.split("/"):
            warnings.append("unsafe_path")
            continue
        if os.path.islink(path):
            warnings.append("symlink")
            continue
        try:
            stt = os.stat(path)
        except OSError:
            warnings.append("missing:" + os.path.basename(path))
            continue
        with open(path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        files.append({"role": role, "path": path, "mode": stat.S_IMODE(stt.st_mode),
                      "size": stt.st_size, "sha256": digest})
    files.sort(key=lambda f: f["path"])
    core = {"group": gid, "type": typ, "members": members, "files": files, "unit": unit,
            "container": cont, "warnings": sorted(set(warnings))}
    aid = "a" + hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()[:12]
    core.update({"id": aid, "name": name})
    return core, ""


def archive_path(aid):
    return ARCHIVE_DIR + "/" + aid


def read_archive(aid):
    if not re.match(r"^a[0-9a-f]{12}$", aid or ""):
        return None
    m = read_json(archive_path(aid) + "/manifest.json", None)
    return m if isinstance(m, dict) else None


def archives_list():
    out = []
    try:
        names = sorted(os.listdir(ARCHIVE_DIR))
    except OSError:
        return out
    for aid in names:
        m = read_archive(aid)
        if not m or m.get("status") == "restored":
            continue
        out.append({"id": aid, "created_at": m.get("created_at", ""), "status": m.get("status", ""),
                    "type": m.get("type", ""), "members": m.get("members", []),
                    "files": len(m.get("files", [])), "unit": (m.get("unit") or {}).get("path", ""),
                    "container": (m.get("container") or {}).get("id", "")})
    return out


def save_archive(aid, m):
    p = archive_path(aid) + "/manifest.json"
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(m, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(p + ".tmp", p)


def drop_records(names):
    """v2.5.0: forget nodes in the cached discovery export and in the owner map (no credential
    anywhere). The next discovery run rebuilds both from what actually runs, so a program that
    is started again can be imported again."""
    drop = set(names)
    d = read_json(DISCOVERED, {}) or {}
    if isinstance(d.get("nodes"), list):
        keep = [n for n in d["nodes"] if not (isinstance(n, dict) and n.get("name") in drop)]
        if len(keep) != len(d["nodes"]):
            d["nodes"] = keep
            canon = json.dumps(keep, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            d["nodes_sha256"] = hashlib.sha256(canon.encode()).hexdigest()
            atomic_write(DISCOVERED, json.dumps(d, indent=1, sort_keys=True, ensure_ascii=True) + "\n")
    d2 = read_json(DISCOVERY2, {}) or {}
    if isinstance(d2.get("nodes"), list):
        keep2 = [n for n in d2["nodes"] if not (isinstance(n, dict) and n.get("name") in drop)]
        if len(keep2) != len(d2["nodes"]):
            d2["nodes"] = keep2
            d2["stopped"] = [n.get("name") for n in keep2 if isinstance(n, dict) and n.get("state") == "stopped"]
            atomic_write(DISCOVERY2, json.dumps(d2, indent=1, sort_keys=True) + "\n")
    o = read_json(OWNERS, {}) or {}
    onodes, ogroups = o.get("nodes", {}), o.get("groups", {})
    changed = False
    for name in sorted(drop):
        if onodes.pop(name, None) is not None:
            changed = True
    for gid in list(ogroups):
        g = ogroups[gid]
        members = [m for m in g.get("members", []) if m not in drop]
        if members == g.get("members", []):
            continue
        changed = True
        if members:
            g["members"] = members
        else:
            ogroups.pop(gid, None)
    if changed:
        # the mtime of this file means "when a discovery last ran" (reconcile_disabled relies on
        # it), so a record rewrite must not make it look fresh
        try:
            before = os.stat(OWNERS)
            keep_times = (before.st_atime, before.st_mtime)
        except OSError:
            keep_times = None
        atomic_write(OWNERS, json.dumps(o, indent=1, sort_keys=True, ensure_ascii=True) + "\n")
        if keep_times:
            try:
                os.utime(OWNERS, keep_times)
            except OSError:
                pass


def unit_state(unit):
    if FAKE:
        return "active"
    rc, out = run(["systemctl", "is-active", unit])
    return out.strip() or "unknown"


def owner_running(g):
    t = g.get("type")
    if FAKE:
        return True
    if t == "systemd":
        return unit_state(g["id"]) == "active"
    if t == "docker":
        rc, out = run(["docker", "inspect", "-f", "{{.State.Running}}", g["id"]])
        return out.strip() == "true"
    try:
        pid = int(g["id"])
        os.kill(pid, 0)
    except (OSError, ValueError):
        return False
    # a plain process owner is identified by its PID only, and PIDs get reused: require the
    # command line to still name the kind of program (xray / sing-box) before believing it
    kind = (g.get("kind") or "").strip()
    if kind:
        try:
            argv = open("/proc/%d/cmdline" % pid, "rb").read().decode("utf-8", "replace").split("\x00")
        except OSError:
            return True
        if not any(kind in a for a in argv if a):
            return False
    return True


def stop_owner(g):
    """disable what runs a third-party group; nothing is deleted"""
    t, i = g["type"], g["id"]
    if t == "systemd":
        run(["systemctl", "stop", i], check=True)
        run(["systemctl", "disable", i])
    elif t == "docker":
        rc, out = run(["docker", "inspect", "-f", "{{.HostConfig.RestartPolicy.Name}}", i])
        g["restart_policy"] = out.strip() or "no"
        run(["docker", "update", "--restart", "no", i])
        run(["docker", "stop", i], check=True)
    else:
        if FAKE:
            run(["kill-pid", i])
        else:
            try:
                os.kill(int(i), signal.SIGTERM)
            except (OSError, ValueError):
                pass
            for _ in range(10):
                try:
                    os.kill(int(i), 0)
                except OSError:
                    break
                time.sleep(0.5)


def start_owner(g):
    t, i = g["type"], g["id"]
    if t == "systemd":
        run(["systemctl", "enable", i])
        run(["systemctl", "start", i], check=True)
    elif t == "docker":
        run(["docker", "update", "--restart", g.get("restart_policy") or "unless-stopped", i])
        run(["docker", "start", i], check=True)
    else:
        argv, cwd = g.get("argv") or [], g.get("cwd") or "/"
        if not argv:
            die("the original process cannot be started again (command unknown)", 4)
        if FAKE:
            run(["spawn"] + argv)
        else:
            subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        say("note", "the original process was started again in the background; it does not survive a reboot")


# ------------------------------------------------------------------ reading an original inbound (VPS-local; credentials stay here)
def inbound_of(cfg, port, kind):
    doc = read_json(cfg)
    if not isinstance(doc, dict):
        return None
    for ib in doc.get("inbounds") or []:
        p = ib.get("listen_port") if kind == "sing-box" else ib.get("port")
        if str(p) == str(port):
            return ib
    return None


def copy_pair(base, crt, key, d):
    os.makedirs(d, mode=0o700, exist_ok=True)
    shutil.copyfile(base + crt if crt.startswith("/") else crt, d + "/tls.crt")
    shutil.copyfile(base + key if key.startswith("/") else key, d + "/tls.key")
    os.chmod(d + "/tls.key", 0o600)


def owner_path(info, p):
    """map a certificate path seen inside a third-party container back to the host"""
    if not isinstance(p, str) or not p.startswith("/"):
        return p
    base = info.get("base", "")
    if base:
        return base + p
    for m in info.get("mounts_map") or []:
        dst = (m.get("destination") or "").rstrip("/")
        if p == dst:
            return m["source"]
        if dst and p.startswith(dst + "/"):
            return m["source"] + p[len(dst):]
    return p


def managed_from_third(name, disc, info):
    """a managed node with the original port, name and credentials, or (None, reason)"""
    kind, port = info["kind"], int(info["port"])
    ib = inbound_of(info["cfg"], port, kind)
    if not ib:
        return None, "the original inbound was not found"
    proto = disc["protocol"]
    n = {"name": name, "region": disc.get("region", "US"), "port": port, "creds": {}}
    d = STATE_DIR + "/" + name
    base = info.get("base", "")
    if kind == "sing-box":
        tls = ib.get("tls") or {}
        users = ib.get("users") or [{}]
        if proto == "anytls":
            n.update(proto="anytls", sni=tls.get("server_name") or disc.get("sni") or neutral_host())
            n["creds"] = {"password": users[0].get("password", "")}
        elif proto == "hysteria2":
            n.update(proto="hysteria2", sni=disc.get("sni") or tls.get("server_name") or neutral_host())
            n["creds"] = {"password": users[0].get("password", "")}
        elif proto == "vless-reality":
            rs = tls.get("reality") or {}
            hs = rs.get("handshake") or {}
            n.update(proto="vless-reality", sni=tls.get("server_name") or disc.get("sni", ""),
                     dest="%s:%s" % (hs.get("server", ""), hs.get("server_port", 443)))
            n["creds"] = {"uuid": users[0].get("uuid", ""), "private_key": rs.get("private_key", ""),
                          "public_key": disc.get("public_key", ""), "short_id": (rs.get("short_id") or [""])[0]}
        elif proto == "vless-ws-tls":
            tr = ib.get("transport") or {}
            n.update(proto="vless-ws-tls", host=disc["host"], path=disc["path"], transport="ws")
            n["creds"] = {"uuid": users[0].get("uuid", "")}
        else:
            return None, "this variant can only be disabled"
        if proto in ("anytls", "hysteria2", "vless-ws-tls") and tls.get("certificate_path") and tls.get("key_path"):
            copy_pair("", owner_path(info, tls["certificate_path"]), owner_path(info, tls["key_path"]), d)
    else:
        ss = ib.get("streamSettings") or {}
        st_ = ib.get("settings") or {}
        cl = (st_.get("clients") or [{}])[0]
        if proto == "vless-reality":
            rs = ss.get("realitySettings") or {}
            n.update(proto="vless-reality", sni=(rs.get("serverNames") or [""])[0], dest=rs.get("dest") or rs.get("target") or "")
            if isinstance(n["dest"], int) or (isinstance(n["dest"], str) and n["dest"].isdigit()):
                return None, "a Reality target given as a bare port can only be disabled"
            n["creds"] = {"uuid": cl.get("id", ""), "private_key": rs.get("privateKey", ""),
                          "public_key": disc.get("public_key", ""), "short_id": (rs.get("shortIds") or [""])[0]}
            if cl.get("flow") not in (None, "", "xtls-rprx-vision"):
                return None, "this flow can only be disabled"
        elif proto == "vless-ws-tls":
            n.update(proto="vless-ws-tls", host=disc["host"], path=disc["path"], transport=disc.get("transport", "ws"))
            n["creds"] = {"uuid": cl.get("id", "")}
        elif proto == "hysteria2":
            n.update(proto="hysteria2", sni=disc.get("sni") or neutral_host())
            n["creds"] = {"password": cl.get("auth", "")}
        elif proto == "vmess":
            if disc.get("network") != "ws" or disc.get("tls") == "true":
                return None, "this VMess variant (TCP / HTTP / TLS) can only be disabled"
            n.update(proto="vmess-ws", path=disc.get("path", "/"))
            n["creds"] = {"uuid": cl.get("id", "")}
        else:
            return None, "this variant can only be disabled"
        certs = (ss.get("tlsSettings") or {}).get("certificates") or []
        if proto in ("vless-ws-tls", "hysteria2") and certs and certs[0].get("certificateFile") and certs[0].get("keyFile"):
            copy_pair("", owner_path(info, certs[0]["certificateFile"]), owner_path(info, certs[0]["keyFile"]), d)
    if n["proto"] in ("anytls", "hysteria2", "vless-ws-tls"):
        if not os.path.exists(d + "/tls.crt"):
            return None, "the original certificate is not readable"
        if disc.get("ca_sha256") or n["proto"] == "hysteria2":
            n["cert"], n["pin"] = "self", disc.get("ca_sha256") or disc.get("fingerprint")
        else:
            n["cert"] = "kept"
    if n["proto"] == "vless-reality" and n.get("dest"):
        n["dest"] = str(n["dest"])
    return n, ""


def check_imported(st, n):
    """values read from an original configuration get the same checks as command-line ones"""
    c, p = n.get("creds", {}), n["proto"]
    if not NAME.match(n["name"]) or n["region"] not in REGIONS or not port_ok(n["port"]):
        return "the original node has values this script does not accept (name, region or port)"
    if p == "vless-reality" and not (host_ok(n.get("sni", "")) and dest_ok(n.get("dest") or "")
                                    and len(c.get("private_key", "")) == 43 and len(c.get("public_key", "")) == 43
                                    and re.match(r"^[0-9a-f]{0,16}$", c.get("short_id", ""))):
        return "the original Reality settings are not usable here (SNI, target or keys)"
    if p in ("anytls", "hysteria2") and not host_ok(n.get("sni", "")):
        return "the original TLS server name is not usable here"
    if p == "vless-ws-tls" and not (host_ok(n.get("host", "")) and path_ok(n.get("path", "")) and n.get("transport") in ("ws", "xhttp")):
        return "the original host or path is not usable here"
    if p == "vmess-ws" and not path_ok(n.get("path", "")):
        return "the original path is not usable here"
    if "uuid" in c and not re.match(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", c["uuid"]):
        return "the original UUID is not usable here"
    if not all(isinstance(v, str) and v and not re.search(r"[\s'\"`\\$;]", v) for v in c.values()):
        return "the original credentials are not usable here"
    if p in TLS_SHARED and n["port"] == st["front_port"] and any(o.get("sni_route") == sni_route(n) for o in st["nodes"]):
        return "SNI already routed on the shared port"
    return ""


# ------------------------------------------------------------------ firewall over every HomeNet node (docker + host)
def our_ports(st):
    return ports_in_use(st)


# ------------------------------------------------------------------ export (client side)
def client_node(st, n, server):
    c, p = n["creds"], n["proto"]
    f = {"name": n["name"], "region": n["region"], "port": str(n["port"]), "server": server}
    if p == "vless-reality":
        f.update(protocol="vless-reality", uuid=c["uuid"], public_key=c["public_key"], sni=n["sni"], fingerprint="chrome",
                 flow="xtls-rprx-vision")
        if c.get("short_id"):
            f["short_id"] = c["short_id"]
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
    managed = {n["name"] for n in st["nodes"]}
    nodes = []
    for n in st["nodes"]:
        if n.get("cleanup") == "failed":
            continue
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


# ------------------------------------------------------------------ forms (what the router may send; it renders and checks them)
def L(zh, en):
    return {"zh": zh, "en": en}


F_NAME = {"key": "name", "type": "name", "required": True, "label": L("\u8282\u70b9\u540d", "Node name")}
F_REGION = {"key": "region", "type": "region", "required": True, "label": L("\u5730\u533a", "Region")}
F_PORT_SHARED = {"key": "port", "type": "port", "required": False, "label": L("\u7aef\u53e3\uff08\u7559\u7a7a = \u5171\u4eab\u7aef\u53e3\uff09", "Port (empty = shared port)")}
F_PORT = {"key": "port", "type": "port", "required": True, "label": L("\u7aef\u53e3", "Port")}
F_SNI = {"key": "sni", "type": "host", "required": True, "label": L("\u4f2a\u88c5\u57df\u540d\uff08\u9009\u4e00\u4e2a\u4e0d\u8d70 CDN \u7684 HTTPS \u7f51\u7ad9\uff09", "Camouflage domain (an HTTPS site not served by a CDN)")}
F_SNI_OPT = {"key": "sni", "type": "host", "required": False, "label": L("\u8bc1\u4e66\u57df\u540d\uff08\u7559\u7a7a = \u81ea\u52a8\u751f\u6210\uff09", "Certificate name (empty = generated)")}
F_DEST = {"key": "dest", "type": "dest", "required": False, "label": L("\u56de\u843d\u76ee\u6807\uff08\u7559\u7a7a = \u4f2a\u88c5\u57df\u540d:443\uff09", "Fallback target (empty = domain:443)")}
F_HOST = {"key": "host", "type": "host", "required": True, "label": L("\u81ea\u6709\u57df\u540d\uff08\u8bc1\u4e66\u5728 /etc/homenet-xray/tls/\uff09", "Own domain (certificate in /etc/homenet-xray/tls/)")}
F_PATH = {"key": "path", "type": "path", "required": False, "label": L("\u8def\u5f84\uff08\u7559\u7a7a = \u81ea\u52a8\u751f\u6210\uff09", "Path (empty = generated)")}
F_TRANSPORT = {"key": "transport", "type": "enum", "required": True, "options": ["ws", "xhttp"], "label": L("\u4f20\u8f93", "Transport")}
F_ROTATE = {"key": "rotate", "type": "flag", "required": False, "label": L("\u66f4\u6362\u51ed\u636e\uff08\u5ba2\u6237\u7aef\u9700\u91cd\u65b0\u5bfc\u5165\uff09", "Rotate credentials (clients must import again)")}

PROTO_LABEL = {"vless-reality": "VLESS-Reality", "vless-ws-tls": L("VLESS + TLS\uff08WS / XHTTP\uff09", "VLESS + TLS (WS / XHTTP)"),
               "anytls": "AnyTLS", "hysteria2": "Hysteria2", "vmess-ws": L("VMess\uff08WS\uff09", "VMess (WS)"), "ss2022": "Shadowsocks 2022"}


def lab(p):
    v = PROTO_LABEL[p]
    return v if isinstance(v, dict) else L(v, v)


def forms():
    docker_fields = {
        "vless-reality": [F_NAME, F_REGION, F_PORT_SHARED, F_SNI, F_DEST],
        "vless-ws-tls": [F_NAME, F_REGION, F_PORT_SHARED, F_HOST, F_PATH, F_TRANSPORT],
        "anytls": [F_NAME, F_REGION, F_PORT_SHARED, F_SNI_OPT],
        "hysteria2": [F_NAME, F_REGION, F_PORT_SHARED, F_SNI_OPT],
        "vmess-ws": [F_NAME, F_REGION, F_PORT, F_PATH],
        "ss2022": [F_NAME, F_REGION, F_PORT],
    }
    host_fields = {     # v2.4.0: every protocol, each node on its own port (no shared port on the host)
        "vless-reality": [F_NAME, F_REGION, F_PORT, F_SNI, F_DEST],
        "vless-ws-tls": [F_NAME, F_REGION, F_PORT, F_HOST, F_PATH, F_TRANSPORT],
        "anytls": [F_NAME, F_REGION, F_PORT, F_SNI_OPT],
        "hysteria2": [F_NAME, F_REGION, F_PORT, F_SNI_OPT],
        "vmess-ws": [F_NAME, F_REGION, F_PORT, F_PATH],
        "ss2022": [F_NAME, F_REGION, F_PORT],
    }
    edit_fields = {
        "vless-reality": ["port", "sni", "dest", "region", "rotate"], "anytls": ["port", "sni", "region", "rotate"],
        "hysteria2": ["port", "sni", "region", "rotate"], "vless-ws-tls": ["port", "region", "rotate"],
        "vmess-ws": ["port", "region", "rotate"], "ss2022": ["port", "region", "rotate"],
    }
    all_fields = {f["key"]: f for f in (F_NAME, F_REGION, F_PORT_SHARED, F_SNI, F_DEST, F_HOST, F_PATH, F_TRANSPORT, F_ROTATE)}
    return {
        "methods": [
            {"id": "docker", "label": L("Docker\uff08\u63a8\u8350\uff09", "Docker (recommended)"),
             "note": L("\u6bcf\u4e2a\u8282\u70b9\u4e00\u4e2a\u5bb9\u5668\uff1bTLS \u8282\u70b9\u53ef\u5171\u7528\u7aef\u53e3\uff1b\u81ea\u52a8\u653e\u884c\u9632\u706b\u5899\uff1b\u53ef\u4e00\u952e\u5347\u7ea7\u5185\u6838\u3002",
                       "One container per node; TLS nodes can share a port; firewall opened automatically; one-click core upgrade."),
             "protocols": [{"id": p, "label": lab(p), "fields": fs} for p, fs in docker_fields.items()]},
            {"id": "host", "label": L("\u5bbf\u4e3b\u673a", "Host"),
             "note": L("\u76f4\u63a5\u5b89\u88c5\u5728\u7cfb\u7edf\u91cc\uff0c\u4e0d\u9700\u8981 Docker\uff1b\u6bcf\u4e2a\u8282\u70b9\u5355\u72ec\u7aef\u53e3\uff1b\u81ea\u52a8\u653e\u884c\u9632\u706b\u5899\uff1b\u53ef\u4e00\u952e\u5347\u7ea7\u5185\u6838\u3002",
                       "Installed on the system, no Docker needed; one port per node; firewall opened automatically; one-click core upgrade."),
             "protocols": [{"id": p, "label": lab(p), "fields": fs} for p, fs in host_fields.items()]},
        ],
        "edit": {p: [dict(all_fields[k], required=False) if k != "port" else dict(F_PORT, required=False) for k in ks]
                 for p, ks in edit_fields.items()},
    }


# ------------------------------------------------------------------ status (no credential): every node, its source, actions
def docker_state(n):
    if FAKE:
        return "running"
    rc, out = run(["docker", "inspect", "-f", "{{.State.Status}}", container(n)])
    return out.strip() or "missing"


def status_nodes(st):
    """every node of this VPS for the router: managed (docker), host, third-party"""
    out = []
    managed = {n["name"] for n in st["nodes"]}
    for n in st["nodes"]:
        eng = ENGINE[n["proto"]]
        acts = ["edit", "remove"] + (["restore"] if n.get("group") else [])
        if n.get("cleanup") == "failed":     # v2.4.0: a failed first create whose cleanup did not finish
            out.append({"name": n["name"], "protocol": n["proto"], "port": n["port"], "transport": "udp" if n["proto"] in UDP else "tcp",
                        "shared": False, "source": "host" if is_host(n) else "docker", "engine": eng, "version": "",
                        "state": "cleanup_failed", "group": "", "actions": ["remove"], "blocked": {"edit": "cleanup_failed"}})
            continue
        if is_host(n):
            out.append({"name": n["name"], "protocol": n["proto"], "port": n["port"], "transport": "udp" if n["proto"] in UDP else "tcp",
                        "shared": False, "source": "host", "engine": eng,
                        "version": VERSIONS[eng] if n.get("bin_version") == VERSIONS[eng] else "outdated",
                        "state": unit_state(unit_name(n)), "group": "", "actions": ["edit", "remove"], "blocked": {}})
            continue
        out.append({"name": n["name"], "protocol": n["proto"], "port": n["port"], "transport": "udp" if n["proto"] in UDP else "tcp",
                    "shared": n["port"] == st["front_port"] and n["proto"] in TLS_SHARED, "source": "docker",
                    "engine": eng, "version": VERSIONS[eng] if n.get("image") == IMAGES[eng] else "outdated",
                    "state": docker_state(n), "group": n.get("group", ""), "actions": acts, "blocked": {}})
    disc = discovered_nodes()
    onodes, ogroups = owners()
    for name, d in sorted(disc.items()):
        if name in managed:
            continue
        info = onodes.get(name, {})
        gid = info.get("group", "")
        sg = st["groups"].get(gid, {})
        g = ogroups.get(gid, {})
        state = "disabled" if sg.get("state") == "disabled" else ("running" if g and owner_running(g) else "stopped")
        acts, blocked = ["edit", "remove", "takeover"], {}
        if sg.get("state") == "disabled":
            # v2.5.0: nothing is running, so the record can be removed (restore still available)
            acts, blocked = ["restore", "remove"], {"edit": "disabled", "takeover": "disabled"}
        elif d.get("state") == "stopped":
            state = "stopped"        # discovery evidence wins over the fake/unknown runtime probe
            # v4.0.0: a stopped third-party service is visible, can be taken over
            # (a new container starts, the original stays stopped) or ignored
            # until the next discovery; it is never exported or imported.
            acts, blocked = ["takeover", "ignore"], {"edit": "stopped", "remove": "stopped"}
        elif not g:
            acts, blocked = [], {"edit": "rediscover", "remove": "rediscover", "takeover": "rediscover"}
        else:
            reason = group_takeover_blocker(st, gid, g, disc, onodes)
            if reason:
                acts = ["remove"]
                blocked = {"edit": reason, "takeover": reason}
        proto = d.get("protocol", "")
        pv, pwhy = archive_preview(name)
        if pv:
            acts = list(acts) + ["archive"]
        else:
            blocked = dict(blocked, archive=pwhy or "unavailable")
        row = {"name": name, "protocol": "vmess-ws" if proto == "vmess" and d.get("network") == "ws" and d.get("tls") != "true" else proto,
               "port": int(d.get("port", 0)), "transport": "udp" if proto == "hysteria2" else "tcp", "shared": False,
               "source": "third", "engine": info.get("kind", ""), "version": "", "state": state, "group": gid,
               "actions": acts, "blocked": blocked, "id": d.get("id", "")}
        if pv:
            row["archive_preview"] = {"id": pv["id"], "members": pv["members"], "type": pv["type"],
                                      "unit": pv["unit"].get("path", ""), "container": pv["container"].get("id", ""),
                                      "files": [f["path"] for f in pv["files"]], "warnings": pv["warnings"]}
        out.append(row)
    listed = {x["name"] for x in out}
    for gid, sg in sorted(st["groups"].items()):
        if sg.get("state") != "disabled":
            continue
        for m, mi in sorted((sg.get("member_info") or {}).items()):
            if m in listed:
                continue
            proto = mi.get("protocol", "")
            out.append({"name": m, "protocol": proto, "port": int(mi.get("port") or 0), "transport": "udp" if proto == "hysteria2" else "tcp",
                        "shared": False, "source": "third", "engine": mi.get("kind", ""), "version": "", "state": "disabled", "group": gid,
                        "actions": ["restore", "remove"], "blocked": {"edit": "disabled", "takeover": "disabled"}})
    return out


def status_groups(st):
    onodes, ogroups = owners()
    out = []
    for gid, g in sorted(ogroups.items()):
        sg = st["groups"].get(gid, {})
        out.append({"id": gid, "type": g.get("type", ""), "kind": g.get("kind", ""), "members": sorted(g.get("members", [])),
                    "others": [{"protocol": o["protocol"], "port": o["port"]} for o in g.get("others", [])][:16],
                    "state": sg.get("state", "running")})
    for gid, sg in sorted(st["groups"].items()):
        if gid not in ogroups:
            out.append({"id": gid, "type": sg.get("type", ""), "kind": sg.get("kind", ""), "members": sorted(sg.get("members", [])),
                        "others": [], "state": sg.get("state", "")})
    return out


CAND_WHY = {"shared_config": L("\u5171\u4eab\u914d\u7f6e", "shared configuration"),
            "stopped_container": L("\u5bb9\u5668\u5df2\u505c\u6b62", "the container is stopped"),
            "config_not_accessible": L("\u914d\u7f6e\u4e0d\u53ef\u8bfb", "the configuration is not readable"),
            "no_runtime_or_owner_evidence": L("\u65e0\u8fd0\u884c\u8bc1\u636e", "no runtime evidence"),
            "too_many_nodes": L("\u8d85\u51fa\u4e0a\u9650", "over the limit")}


def status_candidates():
    out = []
    for c in discovery_candidates():
        if not isinstance(c, dict):
            continue
        c = dict(c)
        c["reason_text"] = CAND_WHY.get(c.get("reason"), {"zh": str(c.get("reason", "")), "en": str(c.get("reason", ""))})
        out.append(c)
    return out


def status_labels():
    return {"candidates_title": L("\u4ec5\u914d\u7f6e\u5019\u9009\uff08\u4e0d\u53ef\u5bfc\u5165\uff0c\u4e0d\u5360\u5728\u7ebf\u8282\u70b9\u540d\u989d\uff09", "Config-only candidates (not importable)"),
            "archives_title": L("\u53ef\u6062\u590d\u5f52\u6863\uff08\u6587\u4ef6\u5df2\u79fb\u51fa\u539f\u4f4d\uff0c\u53ef\u8fd8\u539f\uff09", "Recoverable archives"),
            "candidate": L("\u5019\u9009", "Candidate"), "archive": L("\u5f52\u6863", "Archive"),
            "restore_archive": L("\u8fd8\u539f\u5f52\u6863", "Restore archive"), "files": L("\u6587\u4ef6", "files"),
            "states": {
        "cleanup_failed": L("\u6e05\u7406\u672a\u5b8c\u6210", "Cleanup incomplete"),
        "running": L("\u8fd0\u884c\u4e2d", "Running"),
        "active": L("\u8fd0\u884c\u4e2d", "Running"),
        "exited": L("\u5df2\u505c\u6b62", "Stopped"),
        "stopped": L("\u5df2\u505c\u6b62", "Stopped"),
        "inactive": L("\u5df2\u505c\u6b62", "Stopped"),
        "disabled": L("\u5df2\u505c\u7528", "Disabled"),
        "restarting": L("\u91cd\u542f\u4e2d", "Restarting"),
        "created": L("\u672a\u542f\u52a8", "Not started"),
        "missing": L("\u7f3a\u5931", "Missing"),
        "failed": L("\u5931\u8d25", "Failed"),
        "unknown": L("\u672a\u77e5", "Unknown"),
        },
            "actions": {
        "edit": L("\u7f16\u8f91", "Edit"),
        "remove": L("\u5220\u9664", "Delete"),
        "takeover": L("\u63a5\u7ba1\u5230 Docker", "Take over in Docker"),
        "restore": L("\u8fd8\u539f", "Restore"),
        "ignore": L("\u5ffd\u7565\u8bb0\u5f55", "Ignore record"),
        "archive": L("\u5f52\u6863", "Archive"),
        "remove_node": L("\u5220\u9664\u8282\u70b9", "Delete node"),
        "remove_record": L("\u79fb\u9664\u8bb0\u5f55", "Remove record"),
        "remove_group": L("\u505c\u7528\u670d\u52a1\uff0f\u6574\u7ec4", "Stop service / whole group"),
        },
            "whys": {
        "cleanup_failed": L("\u9996\u6b21\u542f\u52a8\u5931\u8d25\u4e14\u6ca1\u6709\u6e05\u7406\u5e72\u51c0\uff0c\u5148\u5220\u9664\u5b83", "The first start failed and its cleanup did not finish; delete it first"),
        "multiple_users": L("\u8fd9\u4e2a\u8282\u70b9\u6709\u591a\u4e2a\u7528\u6237\uff0c\u63a5\u7ba1\u540e\u53ea\u80fd\u4fdd\u7559\u4e00\u4e2a\uff0c\u6240\u4ee5\u53ea\u80fd\u505c\u7528", "This node has several users; a takeover could keep only one, so it can only be stopped"),
        "disabled": L("\u5df2\u505c\u7528\uff0c\u5148\u8fd8\u539f", "Disabled; restore it first"),
        "rediscover": L("\u8bf7\u91cd\u65b0\u8bc6\u522b\u5df2\u6709\u8282\u70b9", "Rediscover the existing nodes"),
        "group_has_unsupported_inbounds": L("\u540c\u4e00\u8fdb\u7a0b\u4e2d\u8fd8\u6709\u4e0d\u652f\u6301\u7684\u8282\u70b9\uff0c\u53ea\u80fd\u6574\u4f53\u505c\u7528", "The same process also runs nodes that cannot be taken over, so only the whole group can be stopped"),
        "variant_not_supported": L("\u8fd9\u79cd\u5199\u6cd5\u4e0d\u80fd\u6258\u7ba1\uff0c\u53ea\u80fd\u505c\u7528", "This variant cannot be managed; it can only be stopped"),
        "stopped": L("\u5df2\u505c\u6b62\uff0c\u53ef\u63a5\u7ba1\u6216\u5ffd\u7565\u8bb0\u5f55", "Stopped; take it over or ignore the record"),
        },
            "hints": {
        "edit_third": L("\u7f16\u8f91\u524d\u4f1a\u5148\u628a\u5b83\u63a5\u7ba1\u8fdb Docker\uff08\u6cbf\u7528\u539f\u7aef\u53e3\u3001\u539f\u51ed\u636e\uff09\u518d\u4fee\u6539\u3002", "Editing first takes it over in Docker (same port and credentials) and then changes it."),
        "edit_host": L("\u76f4\u63a5\u4fee\u6539\u5bbf\u4e3b\u673a\u4e0a\u7684\u670d\u52a1\uff1b\u65b0\u8bbe\u7f6e\u8d77\u4e0d\u6765\u65f6\u81ea\u52a8\u6062\u590d\u539f\u8bbe\u7f6e\u3002", "Change the service on the host directly; if the new settings do not start, the old ones are restored."),
        "remove_disabled": L("\u8fd9\u6761\u8bb0\u5f55\u5bf9\u5e94\u7684\u7a0b\u5e8f\u5df2\u7ecf\u505c\u7528\uff08\u4e0d\u4f1a\u542f\u52a8\u5b83\uff0c\u4e5f\u4e0d\u4f1a\u5220\u9664\u4efb\u4f55\u6587\u4ef6\uff09\uff1a\u53ea\u79fb\u9664\u8fd9\u6761\u505c\u7528\u8bb0\u5f55\u3002\u8def\u7531\u5668\u4e0a\u5df2\u5bfc\u5165\u7684\u540c\u540d\u8282\u70b9\u82e5\u4ecd\u88ab\u843d\u5730\u6c60\u5f15\u7528\uff0c\u4f1a\u4fdd\u7559\u5e76\u63d0\u793a\u3002\u79fb\u9664\u8fd9\u4e00\u7ec4\u7684\u6700\u540e\u4e00\u6761\u8bb0\u5f55\u540e\uff0c\u754c\u9762\u4e0a\u4e0d\u518d\u6709\u5b83\uff1b\u9700\u8981\u5b83\u65f6\u5148\u5728\u670d\u52a1\u5668\u4e0a\u542f\u52a8\u539f\u7a0b\u5e8f\uff0c\u518d\u91cd\u65b0\u8bc6\u522b\u5373\u53ef\u3002", "The program behind this record is disabled (it is not started and no file is deleted): only the disabled record is removed. An imported node of the same name on the router is kept, with a warning, while a pool still references it. After the last record of this group is removed the UI no longer lists it; start the original program on the server and rediscover when it is needed again."),
        "remove_third_what": L("\u5220\u9664\u4f1a\u505c\u7528\u8fd0\u884c\u5b83\u7684\u7a0b\u5e8f\uff08\u4e0d\u5220\u9664\u4efb\u4f55\u6587\u4ef6\uff09\u3002", "Deleting stops the program that runs it (no file is deleted)."),
        "remove_host": L("\u505c\u6b62\u5e76\u5220\u9664\u8fd9\u4e2a\u5bbf\u4e3b\u673a\u670d\u52a1\u53ca\u5176\u914d\u7f6e\uff0c\u5e76\u5173\u95ed\u53ea\u4e3a\u5b83\u653e\u884c\u7684\u7aef\u53e3\uff1b\u8def\u7531\u5668\u4e0a\u5bfc\u5165\u7684\u540c\u540d\u8282\u70b9\u4e00\u5e76\u5220\u9664\uff08\u4ecd\u5728\u843d\u5730\u6c60\u4e2d\u7684\u4f1a\u4fdd\u7559\u5e76\u63d0\u793a\uff09\u3002", "Stop and delete this host service and its configuration and close the ports opened only for it; the imported node of the same name on the router is deleted too (kept with a warning while a pool still references it)."),
        "remove_docker": L("\u5220\u9664\u670d\u52a1\u5668\u4e0a\u7684\u5bb9\u5668\u4e0e\u914d\u7f6e\uff0c\u5e76\u5173\u95ed\u53ea\u4e3a\u5b83\u653e\u884c\u7684\u7aef\u53e3\uff1b\u8def\u7531\u5668\u4e0a\u5bfc\u5165\u7684\u540c\u540d\u8282\u70b9\u4e00\u5e76\u5220\u9664\uff08\u4ecd\u5728\u843d\u5730\u6c60\u4e2d\u7684\u4f1a\u4fdd\u7559\u5e76\u63d0\u793a\uff09\u3002", "Delete the container and its configuration on the server and close the ports opened only for it; the imported node of the same name on the router is deleted too (kept with a warning while a pool still references it)."),
        "takeover_third_what": L("\u63a5\u7ba1\u4f1a\u5148\u505c\u6b62\u539f\u7a0b\u5e8f\uff0c\u518d\u7528\u539f\u7aef\u53e3\u3001\u539f\u51ed\u636e\u5728 Docker \u91cc\u91cd\u5efa\uff0c\u671f\u95f4\u8282\u70b9\u4f1a\u77ed\u6682\u4e2d\u65ad\uff1b\u65b0\u5bb9\u5668\u8d77\u4e0d\u6765\u65f6\u4f1a\u81ea\u52a8\u6062\u590d\u539f\u7a0b\u5e8f\u3002", "A takeover first stops the original program and rebuilds it in Docker with the same port and credentials; the node is briefly interrupted, and the original program is restored when the new container does not start."),
        "takeover_host": L("\u5148\u505c\u6b62\u539f\u670d\u52a1\uff0c\u518d\u7528\u539f\u7aef\u53e3\u3001\u539f\u51ed\u636e\u5728 Docker \u91cc\u91cd\u5efa\uff0c\u671f\u95f4\u8282\u70b9\u4f1a\u77ed\u6682\u4e2d\u65ad\uff1b\u65b0\u5bb9\u5668\u8d77\u4e0d\u6765\u65f6\u4f1a\u81ea\u52a8\u6062\u590d\u539f\u670d\u52a1\u3002\u4e4b\u540e\u53ef\u968f\u65f6\u8fd8\u539f\u3002", "The original service is stopped and rebuilt in Docker with the same port and credentials; the node is briefly interrupted, and the original service is restored when the new container does not start. It can be restored at any time afterwards."),
        "restore": L("\u5220\u9664\u6258\u7ba1\u5bb9\u5668\uff08\u5982\u6709\uff09\uff0c\u91cd\u65b0\u542f\u7528\u5e76\u542f\u52a8\u539f\u6765\u7684\u670d\u52a1\u3001\u5bb9\u5668\u6216\u8fdb\u7a0b\u3002", "Delete the managed container (if any) and enable and start the original service, container or process again."),
        "ignore": L("\u53ea\u4ece\u672c\u5217\u8868\u9690\u85cf\u8fd9\u6761\u5df2\u505c\u6b62\u7684\u8bb0\u5f55\uff0c\u4e0d\u542f\u52a8\u3001\u505c\u6b62\u6216\u5220\u9664\u4efb\u4f55\u4e1c\u897f\uff1b\u4e0b\u6b21\u91cd\u65b0\u8bc6\u522b\u65f6\u82e5\u7ec4\u4ef6\u4ecd\u5728\uff0c\u5b83\u4f1a\u518d\u6b21\u51fa\u73b0\u3002", "Only hide this stopped record from this list; nothing is started, stopped or deleted. It appears again after the next discovery when the component still exists."),
        "archive": L("\u505c\u6b62\u5b83\uff0c\u628a\u72ec\u5360\u7684\u914d\u7f6e\u4e0e unit \u6587\u4ef6\u79fb\u5165\u53ef\u6062\u590d\u5f52\u6863\uff1b\u5171\u4eab\u6587\u4ef6\u3001\u8bc1\u4e66\u3001\u955c\u50cf\u3001\u5377\u4e0e\u5bb9\u5668\u672c\u4f53\u4fdd\u7559\uff0c\u53ef\u968f\u65f6\u8fd8\u539f\u3002", "Stop it and move its exclusive configuration and unit files into a recoverable archive; shared files, certificates, images, volumes and the container itself are kept and it can be restored at any time."),
        },
            "texts": {
        "third_prefix": L("\u8fd9\u4e0d\u662f HomeNet \u90e8\u7f72\u7684\u8282\u70b9\uff08\u7b2c\u4e09\u65b9\u9762\u677f\u3001\u811a\u672c\u6216\u624b\u5de5\u90e8\u7f72\uff09\u3002", "This node was not deployed by HomeNet (a third-party panel, script or manual setup)."),
        "same_program": L("\u5b83\u548c\u4ee5\u4e0b\u8282\u70b9\u7531\u540c\u4e00\u4e2a", "It runs in the same"),
        "same_program_tail": L("\u8fd0\u884c\uff0c\u4f1a\u4e00\u8d77\u5904\u7406\uff1a", "and is handled together with:"),
        "service": L("\u670d\u52a1", "service"),
        "container": L("\u5bb9\u5668", "container"),
        "process": L("\u8fdb\u7a0b", "process"),
        "program": L("\u7a0b\u5e8f", "program"),
        "others_prefix": L("\u8be5\u7a0b\u5e8f\u91cc\u8fd8\u6709\u4e0d\u80fd\u6258\u7ba1\u7684\u8282\u70b9\uff08", "The program also runs nodes that cannot be managed ("),
        "others_tail": L("\uff09\uff0c\u4e5f\u4f1a\u4e00\u8d77\u505c\u6b62\u3002", "), which are stopped together."),
        "keep_files": L("\u539f\u6709\u6587\u4ef6\u4e0d\u4f1a\u5220\u9664\uff0c\u53ef\u968f\u65f6\u300c\u8fd8\u539f\u300d\uff1b\u5982\u679c\u662f\u9762\u677f\u7ba1\u7406\u7684\u8282\u70b9\uff0c\u9762\u677f\u53ef\u80fd\u4f1a\u628a\u5b83\u91cd\u65b0\u62c9\u8d77\u3002", "No original file is deleted; it can be restored at any time. A panel-managed node may be started again by its panel."),
        "unit": L("unit", "unit"),
        "container_field": L("container", "container"),
        "disabled_note": L("\u5df2\u505c\u7528\uff08\u539f\u7a0b\u5e8f\u5df2\u505c\u6b62\uff09\uff1a\u53ef\u8fd8\u539f\uff0c\u6216\u79fb\u9664\u8fd9\u6761\u8bb0\u5f55", "Disabled (the original program is stopped): restore it or remove this record"),
        }}


def write_status(st, vps_id):
    doc = {"schema": "homenet.node-status", "version": 2, "vps_id": int(vps_id),
           "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "front_port": st["front_port"],
           "firewall": fw_kind(), "images": VERSIONS, "nodes": status_nodes(st), "groups": status_groups(st),
           "candidates": status_candidates(), "archives": archives_list(), "labels": status_labels(),
           "forms": forms()}
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    low = text.lower()
    for n in st["nodes"]:
        for v in n.get("creds", {}).values():
            if v and v in text:
                die("status would carry a credential; not written")
    if any(m in low for m in ("-----begin", "privkey", "fullchain")):
        die("status would carry private material; not written")
    atomic_write(STATUS, text)


# ------------------------------------------------------------------ Reality target behind a CDN (hint only)
# common CDNs by response header: (cdn, header, substring of its lowercase value or "" = present)
CDN_MARKS = (("cloudflare", "cf-ray", ""), ("cloudflare", "server", "cloudflare"),
             ("cloudfront", "x-amz-cf-id", ""), ("cloudfront", "via", "cloudfront"),
             ("fastly", "x-fastly-request-id", ""), ("fastly", "server", "fastly"),
             ("akamai", "server", "akamai"), ("akamai", "x-akamai-transformed", ""),
             ("gcore", "server", "gcore"), ("bunny", "server", "bunnycdn"))


def cdn_of(dest):
    """the CDN serving a Reality target (one HEAD request from this VPS), "" when none is recognised.
    A target on a CDN can turn this server into a free relay for other sites of that CDN."""
    if FAKE or not dest_ok(dest):
        return ""
    host, _, port = dest.rpartition(":")
    # some servers keep the connection open after a HEAD: what arrived before the timeout is enough
    try:
        r = subprocess.run(["openssl", "s_client", "-quiet", "-connect", "%s:%s" % (host, port), "-servername", host],
                           input="HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host,
                           capture_output=True, text=True, timeout=8)
        out = r.stdout
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
    except OSError:
        return ""
    headers = {}
    for line in out.splitlines()[1:60]:
        line = line.rstrip("\r")
        k, sep, v = line.partition(":")
        if not sep:
            if not line.strip():
                break
            continue
        headers.setdefault(k.strip().lower(), v.strip().lower())
    for name, h, want in CDN_MARKS:
        if h in headers and (not want or want in headers[h]):
            return name
    return ""


# ------------------------------------------------------------------ apply one change set
def export_check(st, n, cleanup=None):
    """v2.3.2: the export of n must be buildable before anything is saved or stopped;
    cleanup() runs first when it is not (e.g. removes a new node's directory)"""
    try:
        if FAKE and os.environ.get("HOMENET_NODES_FAKE_NOEXPORT") == n["name"]:
            raise KeyError("fake")                  # tests only
        client_node(st, n, "192.0.2.1")
    except (KeyError, TypeError) as e:
        if cleanup:
            cleanup()
        die("node %s cannot be exported (missing %s); nothing saved" % (n["name"], e), 4)


def undo_new(st, n):
    """v2.4.0: a first create that did not start leaves nothing: container / service, config, record.
    When the container / service cannot be removed, nothing else is deleted either: the node stays in
    the list as "cleanup_failed" (config, binary and record kept) so "remove" can finish the job."""
    try:
        stop_node(n)
    except SystemExit:
        n["cleanup"] = "failed"
        save_state(st)
        try:     # v2.4.0: published now, so a plain pull shows the node and its "remove"
            write_status(st, VPS_ID[0])
            say("exported", write_export(st, VPS_ID[0]))
        except SystemExit:
            pass
        die("node %s did not start, and its %s could not be removed; it stays in the list as "
            "cleanup_failed, remove it to retry" % (n["name"], "service" if is_host(n) else "container"), 6)
    if n in st["nodes"]:
        st["nodes"].remove(n)
    shutil.rmtree(node_dir(n), ignore_errors=True)
    write_front(st)
    prune_bins(st)


def apply_nodes(st, vps_id, changed, before_ports):
    for n in changed:
        export_check(st, n)
        write_config(st, n)
        if not start_node(n) or not healthy(st, n):
            if not is_host(n):
                run(["docker", "logs", "--tail", "3", container(n)])
            undo_new(st, n)
            die("node %s did not start (port check failed); nothing was kept" % n["name"], 6)
        say("node", n["name"], n["proto"], n["port"], "running")
        if n["proto"] == "vless-reality":
            cdn = cdn_of(n.get("dest", ""))
            if cdn:
                say("hint", "reality_target_cdn", n["name"], cdn)
    if write_front(st):
        if not wait_listening(st["front_port"]):
            die("the SNI front did not start on tcp/%d" % st["front_port"], 6)
        say("front", "tcp/%d" % st["front_port"], "routes=%d" % len(front_routes(st)))
    save_state(st)
    fw_sync(st, before_ports)
    for port, proto in sorted(our_ports(st) - before_ports):
        say("cloud_firewall_hint", "%d/%s" % (port, proto))
    write_status(st, vps_id)
    say("exported", write_export(st, vps_id))


def fw_sync(st, before):
    after = our_ports(st)
    for port, proto in sorted(after - before):
        k, what = fw_open(port, proto)
        say("firewall", "%s %d/%s %s" % (what, port, proto, k))
    for port, proto in sorted(before - after):
        k, removed = fw_close(port, proto)
        mark = os.path.exists(STATE_DIR + "/fw-%d-%s" % (port, proto))
        say("firewall", "%s %d/%s %s" % ("closed" if removed else ("close_failed" if mark else "not_ours_kept"), port, proto, k))
    fw_retry(after | before)


def fw_retry(skip):
    """v2.4.0: a rule whose close failed earlier (marker kept, port no longer used) is closed again"""
    for f in sorted(os.listdir(STATE_DIR)) if os.path.isdir(STATE_DIR) else []:
        m = re.match(r"^fw-(\d+)-(tcp|udp)$", f)
        if m and (int(m.group(1)), m.group(2)) not in skip:
            k, removed = fw_close(int(m.group(1)), m.group(2))
            if removed:
                say("firewall", "closed %s/%s %s" % (m.group(1), m.group(2), k))


# ------------------------------------------------------------------ takeover (a host node, or a whole third-party group)
def group_takeover_blocker(st, gid, g, disc, onodes):
    """"" when every member of the group can be rebuilt in Docker, else why not"""
    if g.get("others"):
        return "group_has_unsupported_inbounds"
    for m in g.get("members", []):
        d, info = disc.get(m), onodes.get(m)
        if not d or not info:
            return "rediscover"
        if d.get("protocol") == "vmess" and (d.get("network") != "ws" or d.get("tls") == "true"):
            return "variant_not_supported"
        # v2.3.2: a managed node carries one user; rebuilding an inbound with several users
        # would silently drop all but the first, so such a group can only be disabled
        ib = inbound_of(info.get("cfg", ""), int(info.get("port") or 0), info.get("kind", ""))
        if ib is not None and inbound_users(ib, info.get("kind", "")) > 1:
            return "multiple_users"
    return ""


def inbound_users(ib, kind):
    """number of users / clients of one original inbound"""
    if kind == "sing-box":
        return len(ib.get("users") or [])
    return len((ib.get("settings") or {}).get("clients") or [])


def swap_in(st, vps_id, nodes, stop, start, label, restore_original=True):
    """stop the originals, start the managed nodes; on any failure undo and start the originals"""
    for n in nodes:
        reason = check_imported(st, n)
        if reason:
            for x in nodes:
                shutil.rmtree(node_dir(x), ignore_errors=True)
            die(reason, 4)
    before = our_ports(st)
    stop()
    added = []
    ok = True
    try:
        for n in nodes:
            st["nodes"].append(n)
            added.append(n)
            if n["proto"] in TLS_SHARED and n["port"] == st["front_port"]:
                n["private_port"] = free_private(st)
            if n.get("cert") == "kept":
                n["cert"] = "own_copy"
            write_config(st, n)
            if n["proto"] in TLS_SHARED and n["port"] == st["front_port"]:
                n["sni_route"] = sni_route(n)
            if not start_node(n) or not healthy(st, n):
                ok = False
                break
        if ok and front_routes(st) and write_front(st):
            ok = wait_listening(st["front_port"])
    except SystemExit:
        ok = False
    if not ok:
        for n in added:
            run(["docker", "rm", "-f", container(n)])
            st["nodes"].remove(n)
            shutil.rmtree(node_dir(n), ignore_errors=True)
        write_front(st)
        if restore_original:
            start()
        die("the managed node did not start; the original state was kept", 6)
    for n in nodes:
        say("takeover", label, "->", n["name"])
    apply_nodes(st, vps_id, [], before)


def takeover(st, vps_id, name):
    """a host node or the whole group of a third-party node into Docker (same names, ports, credentials)"""
    ensure_docker()
    disc = discovered_nodes()
    onodes, ogroups = owners()
    if name not in disc or name not in onodes:
        die("no such node; run the discovery again", 3)
    gid = onodes[name]["group"]
    g = ogroups.get(gid)
    if not g:
        die("the owner of this node is unknown; run the discovery again", 3)
    reason = group_takeover_blocker(st, gid, g, disc, onodes)
    if reason:
        die("this node's group cannot be rebuilt in Docker (%s); it can only be disabled" % reason, 4)
    members = list(g["members"]) + [m for m in g.get("stopped", []) if m not in g["members"]]
    nodes = []
    for m in members:
        n, why = managed_from_third(m, disc[m], onodes[m])
        if not n:
            die("%s: %s" % (m, why), 4)
        n["group"] = gid
        nodes.append(n)
    originals_running = any(disc.get(m, {}).get("state", "running") == "running" for m in members)
    orig = {}
    for m in members:
        mst = disc.get(m, {}).get("state", "running")
        orig[m] = {"running": mst == "running"}
    if g.get("type") == "systemd":
        rc, en = run(["systemctl", "is-enabled", g.get("id", "")])
        orig["_enabled"] = en.strip() == "enabled"
    if g.get("type") == "docker":
        orig["_restart"] = g.get("restart", "")
    grp = dict(g, members=list(members), state="taken_over", orig=orig)
    say("group", gid, g["type"], "members=" + ",".join(members))
    swap_in(st, vps_id, nodes, lambda: stop_owner(grp), lambda: start_owner(grp), "group:" + gid,
            restore_original=originals_running)
    st["groups"][gid] = grp
    save_state(st)
    write_status(st, vps_id)
    return [n["name"] for n in nodes]


# ------------------------------------------------------------------ actions
def act_add(st, o, vps_id):
    method = o.get("method", "docker")
    if method not in ("docker", "host"):
        die("invalid --method")
    host = method == "host"
    if not host:
        ensure_docker()
    p = o.get("proto", "")
    n = {"name": o.get("name", ""), "proto": p, "region": o.get("region", ""), "origin": "created"}
    if host:
        n["runtime"] = "host"      # v2.4.0: a systemd service, every protocol, its own port
        if "port" not in o:
            die("--port is required for the host method")
    if p in ("vmess-ws", "ss2022") and "port" not in o:
        die("--port is required for " + p)
    try:
        n["port"] = int(o.get("port", st["front_port"]))
    except ValueError:
        die("invalid port")
    if n["name"] in discovered_nodes():
        die("a node with this name exists")
    if p == "vless-reality":
        n["sni"] = o.get("sni", "")
        n["dest"] = o.get("dest") or (n["sni"] + ":443")
    elif p == "vless-ws-tls":
        n["host"], n["transport"] = o.get("host", ""), o.get("transport", "")
        n["path"] = o.get("path") or ("/" + secrets.token_hex(4))   # v2.5.0: empty = generated, like vmess-ws
    elif p == "vmess-ws":
        n["path"] = o.get("path") or ("/" + secrets.token_hex(4))
    elif p in ("anytls", "hysteria2"):
        if o.get("sni"):
            n["sni"] = o["sni"]
        if o.get("host"):
            n["host"] = o["host"]
    check_node(st, n)
    if not host and p in TLS_SHARED and n["port"] == st["front_port"]:
        n["private_port"] = free_private(st)
    n["creds"] = new_creds(n)
    if p == "anytls" and not n.get("sni") and not n.get("host"):
        n["sni"] = neutral_host()
    before = our_ports(st)
    st["nodes"].append(n)
    existed = os.path.isdir(node_dir(n))
    drop = (lambda: None) if existed else (lambda: shutil.rmtree(node_dir(n), ignore_errors=True))
    write_config(st, n)          # creates certificates first, so the SNI route is known
    if not host and p in TLS_SHARED and n["port"] == st["front_port"]:
        n["sni_route"] = sni_route(n)
        if any(o2 is not n and o2.get("sni_route") == n["sni_route"] for o2 in st["nodes"]):
            st["nodes"].remove(n)
            drop()
            die("SNI already routed on the shared port")
    export_check(st, n, drop)     # v2.3.2: no empty node directory is left behind
    apply_nodes(st, vps_id, [n], before)


def act_edit(st, o, vps_id):
    name = o.get("name", "")
    n = find(st, name)
    if n and n.get("cleanup") == "failed":
        die("node %s did not start and its cleanup did not finish; remove it first" % name, 4)
    if not n:
        taken = takeover(st, vps_id, name)      # host / third: into Docker first (same port and credentials)
        say("note", "taken over before the edit: " + ",".join(taken))
        n = find(st, name)
        if not n:
            die("no such node", 3)
    before = our_ports(st)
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
        if m.get("cert") in ("self", "own_copy"):
            m.pop("pin", None)
            m["cert"] = ""
    if not is_host(m) and m["proto"] in TLS_SHARED and m["port"] == st["front_port"]:
        m.setdefault("private_port", free_private(st))
    else:
        m.pop("private_port", None)
        m.pop("sni_route", None)
    # v2.3.2: the previous files of the node (config and, for self-signed TLS, the pair the
    # client pins) are kept in memory; a rotate writes a new pair, so a rollback must put the
    # old one back, otherwise the old pin would not match the served certificate
    d = node_dir(n)
    saved = {}
    for f in ("tls.crt", "tls.key"):
        try:
            with open(d + "/" + f, "rb") as fh:
                saved[f] = (fh.read(), os.stat(d + "/" + f).st_mode & 0o777)
        except OSError:
            pass

    def restore_files():
        for f in ("tls.crt", "tls.key"):
            if f in saved:
                with open(d + "/" + f, "wb") as fh:
                    fh.write(saved[f][0])
                os.chmod(d + "/" + f, saved[f][1])
            else:
                try:
                    os.unlink(d + "/" + f)
                except OSError:
                    pass

    st["nodes"][st["nodes"].index(n)] = m
    write_config(st, m)
    if not is_host(m) and m["proto"] in TLS_SHARED and m["port"] == st["front_port"]:
        m["sni_route"] = sni_route(m)

    def back_to_previous():
        st["nodes"][st["nodes"].index(m)] = n
        restore_files()
        write_config(st, n)

    export_check(st, m, back_to_previous)   # before the running container is touched
    # the new settings must start; otherwise the previous node is restored as it was
    if not start_node(m) or not healthy(st, m):
        say("note", "the edited node did not start; previous settings restored")
        back_to_previous()
        ok = start_node(n, n.get("image") if not is_host(n) else None)
        write_front(st)
        die("node %s did not start with the new settings; the previous settings are back%s"
            % (n["name"], "" if ok and healthy(st, n) else " but the node is not running"), 6)
    say("node", m["name"], m["proto"], m["port"], "running")
    if m["proto"] == "vless-reality" and cdn_of(m.get("dest", "")):
        say("hint", "reality_target_cdn", m["name"], cdn_of(m["dest"]))
    apply_nodes(st, vps_id, [], before)        # started once above: only front, state, firewall, export


def act_remove(st, o, vps_id):
    name = o.get("name", "")
    n = find(st, name)
    if n:
        before = our_ports(st)
        stop_node(n)               # dies, keeping the record, when the node may still run
        st["nodes"].remove(n)
        shutil.rmtree(node_dir(n), ignore_errors=True)
        prune_bins(st)
        say("removed", n["name"])
        gid = n.get("group")
        if gid and gid in st["groups"] and not any(x.get("group") == gid for x in st["nodes"]):
            st["groups"][gid]["state"] = "removed"
        apply_nodes(st, vps_id, [], before)
        return
    disc = discovered_nodes()
    onodes, ogroups = owners()
    # v2.5.0: a group that is already stopped and disabled keeps its members only in
    # member_info (a later discovery rebuilds the owner map), so the record is removed
    # from there first. The files and the program stay exactly as they are, and a
    # program started again is found and importable by the next discovery.
    for gid, sg in list(st["groups"].items()):
        if sg.get("state") != "disabled" or name not in (sg.get("member_info") or {}):
            continue
        remove_disabled_member(st, vps_id, gid, name)
        return
    if name not in onodes:
        # a disabled record can outlive the owner map; only remove what we can prove
        die("no such node", 3)
    gid = onodes[name]["group"]
    sg = st["groups"].get(gid) or {}
    if sg.get("state") == "disabled":
        remove_disabled_member(st, vps_id, gid, name)
        return
    g = ogroups.get(gid)
    if not g:
        die("the owner of this node is unknown; run the discovery again", 3)
    grp = dict(g, members=list(g["members"]), state="disabled", disabled_at=time.time(),
               member_info={m: {"protocol": disc.get(m, {}).get("protocol", ""), "port": disc.get(m, {}).get("port", "0"),
                                "kind": onodes.get(m, {}).get("kind", "")} for m in g["members"]})
    say("group", gid, g["type"], "members=" + ",".join(g["members"]))
    stop_owner(grp)
    st["groups"][gid] = grp
    save_state(st)
    for m in g["members"]:
        say("removed", m)
    say("note", "disabled, nothing deleted; restore starts it again")
    write_status(st, vps_id)
    say("exported", write_export(st, vps_id))


def act_archive(st, o, vps_id):
    """v4.0.0: move the exclusive config/unit files of a stopped or running
    third-party group into a manifest-backed archive; images, volumes,
    certificates, containers and shared files are kept. A failed archive is
    resumed from its manifest with the same confirmation id."""
    name, confirm = o.get("name", ""), o.get("confirm", "")
    m = read_archive(confirm) if confirm else None
    resume = bool(m and m.get("status") in ("archiving", "failed") and m.get("name") == name)
    if resume:
        aid = confirm
        m["status"] = "archiving"
        save_archive(aid, m)
        # revalidate every object that has not been moved yet: the archive must
        # still describe the same files (a replaced/removed file is a stale
        # preview and must be re-previewed by the operator).
        for f in m.get("files", []):
            if f.get("moved"):
                continue
            target = archive_path(aid) + "/files" + f["path"]
            if not os.path.exists(f["path"]) and not os.path.exists(target):
                die("the preview is stale; refresh the page and retry", 4)
    else:
        pv, why = archive_preview(name)
        if not pv:
            die(why or "this node cannot be archived", 4)
        if confirm != pv["id"]:
            die("the preview is stale; refresh the page and retry", 4)
        aid = pv["id"]
        m = {"schema": "homenet.archive", "version": 1, "id": aid, "name": name,
             "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "status": "archiving", "type": pv["type"], "group": pv["group"],
             "members": pv["members"], "unit": pv["unit"], "container": pv["container"],
             "files": [dict(f, moved=False) for f in pv["files"]],
             "warnings": pv["warnings"], "steps": []}
        os.makedirs(archive_path(aid) + "/files", mode=0o700, exist_ok=True)
        save_archive(aid, m)

    adir = archive_path(aid)

    def step(label, fn):
        if any(x.get("name") == label and x.get("ok") for x in m["steps"]):
            return
        fn()
        m["steps"].append({"name": label, "ok": True})
        save_archive(aid, m)

    try:
        def do_stop():
            g = dict(owners()[1][m["group"]])
            g["members"] = m["members"]
            stop_owner(g)
            if m["type"] == "docker":
                m["container"]["restart"] = g.get("restart_policy", m["container"].get("restart", ""))
                m["container"]["stopped"] = True
            elif m["type"] == "systemd":
                m["unit"]["active"] = False
                m["unit"]["enabled"] = False
            save_archive(aid, m)
        if m.get("type") != "process":
            step("stop", do_stop)
        for f in m["files"]:
            if f.get("moved"):
                continue
            src, dst = f["path"], adir + "/files" + f["path"]
            if not os.path.exists(src) and os.path.exists(dst):
                f["moved"] = True
                save_archive(aid, m)
                continue
            os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
            shutil.move(src, dst)
            os.chmod(dst, f["mode"])
            f["moved"] = True
            save_archive(aid, m)
        step("drop", lambda: drop_records(m["members"]))
        m["status"] = "archived"
        save_archive(aid, m)
        write_status(st, vps_id)
        say("archived", aid)
    except SystemExit:
        m["status"] = "failed"
        save_archive(aid, m)
        print("homenet-nodes: archive_failed", file=sys.stderr, flush=True)
        die("archive stopped before completion; retry to continue", 7)
    except OSError as e:
        m["status"] = "failed"
        save_archive(aid, m)
        print("homenet-nodes: archive_failed", file=sys.stderr, flush=True)
        die("archive failed (%s); retry to continue" % os.path.basename(getattr(e, "filename", "") or "io"), 7)


def act_unarchive(st, o, vps_id):
    """v4.0.0: move an archive back, restore permissions and the original
    unit enabled/active state or container runtime; stop on any path conflict."""
    aid = o.get("id", "")
    m = read_archive(aid)
    if not m:
        die("no such archive", 3)
    adir = archive_path(aid)
    for f in m.get("files", []):
        if not os.path.exists(adir + "/files" + f["path"]):
            print("homenet-nodes: archive_failed", file=sys.stderr, flush=True)
            die("the archive is incomplete", 7)
        if os.path.exists(f["path"]) or os.path.islink(f["path"]):
            print("homenet-nodes: restore_conflict", file=sys.stderr, flush=True)
            die("the original path is occupied; restore stopped", 8)
    try:
        for f in m.get("files", []):
            src, dst = adir + "/files" + f["path"], f["path"]
            os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
            shutil.move(src, dst)
            os.chmod(dst, f["mode"])
        if m.get("type") == "systemd" and m["unit"].get("path"):
            run(["systemctl", "daemon-reload"])
            if m["unit"].get("enabled"):
                run(["systemctl", "enable", m["unit"]["name"]])
            if m["unit"].get("active"):
                run(["systemctl", "start", m["unit"]["name"]])
        if m.get("type") == "docker" and m["container"].get("id"):
            run(["docker", "update", "--restart", m["container"].get("restart") or "no", m["container"]["id"]])
            if m["container"].get("running"):
                run(["docker", "start", m["container"]["id"]])
        m["status"] = "restored"
        m["restored_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        save_archive(aid, m)
        write_status(st, vps_id)
        say("restored", aid)
    except SystemExit:
        print("homenet-nodes: archive_failed", file=sys.stderr, flush=True)
        die("restore failed; retry to continue", 7)
    except OSError:
        print("homenet-nodes: archive_failed", file=sys.stderr, flush=True)
        die("restore failed; retry to continue", 7)


def act_ignore(st, o, vps_id):
    """v4.0.0: hide one stopped third-party record; files, units and containers
    stay exactly as they are (the next discovery rebuilds the record)."""
    name = o.get("name", "")
    disc = discovered_nodes()
    if name not in disc:
        die("no such node; run the discovery again", 3)
    if disc[name].get("state") != "stopped":
        die("only a stopped node can be ignored", 4)
    drop_records([name])
    write_status(st, vps_id)
    say("ignored", name)


def act_takeover(st, o, vps_id):
    ensure_docker()
    takeover(st, vps_id, o.get("name", ""))


def act_restore(st, o, vps_id):
    """undo a takeover (managed nodes of the group / host node removed, original started) or a disable"""
    name = o.get("name", "")
    n = find(st, name)
    onodes, ogroups = owners()
    gid = n.get("group") if n else onodes.get(name, {}).get("group", "")
    if not gid:
        # v2.5.0: the owner map is rebuilt by every discovery, so a node disabled
        # before the last discovery is only recorded in its group's member list
        for cand, g in st["groups"].items():
            if name in (g.get("member_info") or {}) or name in (g.get("members") or []):
                gid = cand
                break
    g = st["groups"].get(gid)
    if not gid or not g:
        die("nothing to restore for this node", 3)
    before = our_ports(st)
    for m in [x for x in st["nodes"] if x.get("group") == gid]:
        run(["docker", "rm", "-f", container(m)])
        st["nodes"].remove(m)
        shutil.rmtree(node_dir(m), ignore_errors=True)
    write_front(st)
    orig = g.get("orig") or {}
    if not orig:
        start_owner(g)
    elif g.get("type") == "systemd":
        if orig.get("_enabled"):
            run(["systemctl", "enable", g["id"]])
        if any(v.get("running") for k, v in orig.items() if not k.startswith("_")):
            run(["systemctl", "start", g["id"]], check=True)
    elif g.get("type") == "docker":
        run(["docker", "update", "--restart", orig.get("_restart") or "no", g["id"]])
        if any(v.get("running") for k, v in orig.items() if not k.startswith("_")):
            run(["docker", "start", g["id"]], check=True)
    # process owners cannot be restarted safely; the record is kept and reported below
    del st["groups"][gid]
    for m in g.get("members", []):
        say("restored", m)
    apply_nodes(st, vps_id, [], before)


def act_upgrade(st, vps_id):
    if any(not is_host(n) for n in st["nodes"]):
        ensure_docker()
    before = our_ports(st)
    for n in st["nodes"]:
        if n.get("cleanup") == "failed":
            say("node", n["name"], "skipped_cleanup_failed")
            continue
        if is_host(n):
            upgrade_host(st, n)
            continue
        want = IMAGES[ENGINE[n["proto"]]]
        old = n.get("image", "")
        if old == want:
            say("node", n["name"], "current")
            continue
        run(["docker", "pull", want], check=True)
        if start_node(n, want) and healthy(st, n):
            say_upgrade(n["name"], "upgraded", VERSIONS[ENGINE[n["proto"]]])
        elif old:
            ok = start_node(n, old)
            say_upgrade(n["name"], "upgrade_failed_rolled_back" if ok and healthy(st, n) else "upgrade_failed_rollback_failed")
        else:
            say_upgrade(n["name"], "upgrade_failed_no_previous_image")
    prune_bins(st)
    apply_nodes(st, vps_id, [], before)
    # v2.4.0: one machine-read summary; a node whose rollback failed makes the action fail
    # (every node was still handled) so the router and the console do not report success
    up = [e for e in UPGRADE_EVENTS if e[1] == "upgraded"]
    back = [e for e in UPGRADE_EVENTS if e[1] == "upgrade_failed_rolled_back"]
    bad = [e for e in UPGRADE_EVENTS if e[1] in ("upgrade_failed_rollback_failed", "upgrade_failed_no_previous_image")]
    say("upgrade_summary", "upgraded=%d" % len(up), "rolled_back=%d" % len(back), "failed=%d" % len(bad))
    if bad:
        # v2.4.0: one fixed-format last line (stderr, its own tail on the router, under the 256-byte
        # log line cut): upgrade_failed_nodes <name>,<name>... ; more than fit are counted
        names, line = [e[0] for e in bad], ""
        for i, nm in enumerate(names):
            cand = (line + "," if line else "") + nm
            if len(cand) > 160:
                line += ",+%d" % (len(names) - i)
                break
            line = cand
        die("upgrade_failed_nodes " + line, 7)


UPGRADE_EVENTS = []


def say_upgrade(name, what, *rest):
    UPGRADE_EVENTS.append((name, what))
    say("node", name, what, *rest)


def upgrade_host(st, n):
    """v2.4.0: a host node onto the pinned binary; the previous version stays until the new one runs"""
    eng = ENGINE[n["proto"]]
    want, old = VERSIONS[eng], n.get("bin_version", "")
    if old == want:
        say("node", n["name"], "current")
        return
    install_bin(eng, want)
    # v2.4.0: upgraded only when the service really runs the new binary (systemctl steps checked,
    # main process executable compared); otherwise the record keeps the old version and its binary
    started = start_host(n, want)
    if started and healthy(st, n):
        say_upgrade(n["name"], "upgraded", want)
        return
    n["bin_version"] = old
    if old and os.path.exists(host_bin(eng, old)):
        ok = start_host(n, old)
        n["bin_version"] = old
        say_upgrade(n["name"], "upgrade_failed_rolled_back" if ok and healthy(st, n) else "upgrade_failed_rollback_failed")
    else:
        say_upgrade(n["name"], "upgrade_failed_no_previous_image")


def act_front(st, o, vps_id):
    """the shared TLS front port (default 443); only while no node shares the current one"""
    try:
        port = int(o.get("port", ""))
    except ValueError:
        die("invalid port")
    if not port_ok(port):
        die("invalid port")
    if front_routes(st):
        die("nodes share the current front port; move or remove them first", 5)
    if any(n["port"] == port and n["proto"] not in UDP for n in st["nodes"]):
        die("port %d/tcp is used by a managed node" % port, 5)
    if listening(port) and not FAKE:
        say("note", "tcp/%d is held by another program; adding a shared node will be refused until it is free or taken over" % port)
    st["front_port"] = port
    save_state(st)
    say("front_port", port)
    write_status(st, vps_id)


def remove_disabled_member(st, vps_id, gid, name):
    """v2.5.0: drop one record of a stopped, disabled group. member_info and members are
    kept in step; the group entry itself goes only with its last member, so the other
    nodes of the same program keep their rows. Nothing is started and no file is deleted."""
    sg = dict(st["groups"].get(gid) or {})
    before = our_ports(st)
    info = dict(sg.get("member_info") or {})
    info.pop(name, None)
    members = [m for m in (sg.get("members") or []) if m != name]
    if info or members:
        if info:
            sg["member_info"] = info
        else:
            sg.pop("member_info", None)
        if members:
            sg["members"] = members
        else:
            sg.pop("members", None)
        st["groups"][gid] = sg
    else:
        st["groups"].pop(gid, None)
    drop_records([name])
    say("removed", name)
    apply_nodes(st, vps_id, [], before)
    say("exported", write_export(st, vps_id))


def reconcile_disabled(st):
    """v2.5.0: a disabled group record only means "we stopped it". It is dropped only when a
    discovery that ran *after* the disable found the owning program running again (started
    outside HomeNet): the owner map written before the disable still names the group, so its
    mere presence proves nothing and must never clear the record (v2.4.4 review)."""
    if not st.get("groups"):
        return
    _, ogroups = owners()
    try:
        discovered_at = os.path.getmtime(OWNERS)     # the owner map is written by every discovery
    except OSError:
        discovered_at = 0.0
    drop = []
    for gid, g in st["groups"].items():
        if g.get("state") != "disabled" or gid not in ogroups:
            continue
        if discovered_at <= float(g.get("disabled_at") or 0.0):
            continue                                  # the map is older than the disable: stale
        if not owner_running(ogroups[gid]):
            continue                                  # discovered, but not actually running
        drop.append(gid)
    if not drop:
        return
    for gid in drop:
        st["groups"].pop(gid, None)
    save_state(st)
    for gid in drop:
        say("note", "owner is running again, disabled record dropped", gid)


def act_list(st, vps_id):
    reconcile_disabled(st)
    fw_retry(our_ports(st))
    for x in status_nodes(st):
        say("node", x["name"], x["protocol"], x["port"], x["source"], x["state"])
    write_status(st, vps_id)
    say("exported", write_export(st, vps_id))


# ------------------------------------------------------------------ main
VPS_ID = [""]


# ------------------------------------------------------------------ one-time handover (v4.0.0)
def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _cleanup_pid():
    try:
        with open(CLEANUP_LOCK + "/pid") as f:
            return int(f.read().strip() or "0")
    except (OSError, ValueError):
        return 0


def _acquire_cleanup_lock():
    """The acme-renew.sh lock: a 0700 directory holding the pid. A dead pid is
    renamed away first, so exactly one process wins the stale-lock race."""
    os.makedirs(DEPLOY_DIR, mode=0o700, exist_ok=True)
    for _ in range(3):
        try:
            os.mkdir(CLEANUP_LOCK, 0o700)
        except FileExistsError:
            pid = _cleanup_pid()
            if pid and _alive(pid):
                return False
            stale = CLEANUP_LOCK + ".stale.%d" % os.getpid()
            try:
                os.rename(CLEANUP_LOCK, stale)
            except OSError:
                continue
            shutil.rmtree(stale, ignore_errors=True)
            continue
        with open(CLEANUP_LOCK + "/pid", "w") as f:
            f.write("%d\n" % os.getpid())
        return True
    return False


def _release_cleanup_lock():
    if _cleanup_pid() == os.getpid():
        shutil.rmtree(CLEANUP_LOCK, ignore_errors=True)


def _handover_busy():
    print("homenet-nodes: handover_busy", file=sys.stderr, flush=True)
    die("a renewal or another operation is running; retry in a moment", 5)


def _handover_failed(what):
    print("homenet-nodes: handover_failed", file=sys.stderr, flush=True)
    die("could not finish the one-time migration (%s); the next attempt will retry" % what, 6)


def handover():
    """Retire what the previous major left on the VPS before the first write
    action: the old deploy script copy, and the one-shot verify timer whose
    certificate has already been installed. Runs under cleanup.lock (shared
    with acme-renew.sh), so a running renewal is never disturbed; read-only
    list never calls this."""
    if not _acquire_cleanup_lock():
        _handover_busy()
    try:
        rc, out = run(["systemctl", "is-active", "homenet-acme-renew.service"])
        if rc == 0 and out.strip() == "active":
            _handover_busy()
        units = [u for u in VERIFY_UNITS if os.path.exists(UNIT_DIR + "/" + u)]
        for u in units:
            if run(["systemctl", "stop", u])[0] != 0:
                _handover_failed("stop " + u)
            run(["systemctl", "disable", u])
            try:
                os.remove(UNIT_DIR + "/" + u)
            except OSError:
                _handover_failed("remove " + u)
        if units and run(["systemctl", "daemon-reload"])[0] != 0:
            _handover_failed("daemon-reload")
        old = [os.path.join(DEPLOY_DIR, n) for n in LEGACY_SCRIPTS]
        old = [p for p in old if os.path.exists(p)] + [p + ".new" for p in old if os.path.exists(p + ".new")]
        if old:
            arch = os.path.join(DEPLOY_DIR, "archive", "handover-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
            try:
                os.makedirs(arch, 0o700, exist_ok=True)
                for p in old:
                    name = os.path.basename(p)
                    name = name[:-4] + ".staged" if name.endswith(".new") else name
                    shutil.move(p, os.path.join(arch, name))
            except OSError:
                _handover_failed("archive the retired script")
    finally:
        _release_cleanup_lock()


def main():
    act, o = parse(ARGS)
    if act != "list":                 # v4.0.0: migrate before the first write, never on a read
        handover()
    vps_id = o["vps-id"]
    VPS_ID[0] = vps_id
    os.makedirs(os.path.dirname(LOCK), mode=0o700, exist_ok=True)
    if os.path.isdir(LOCK):          # the v2.3.0 / v2.3.1 lock directory (a crash could leave it behind)
        try:
            os.rmdir(LOCK)
        except OSError:
            pass
    lockfd = os.open(LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        die("another node operation is running", 9)
    try:
        st = load_state()
        {"list": lambda: act_list(st, vps_id), "add": lambda: act_add(st, o, vps_id), "edit": lambda: act_edit(st, o, vps_id),
         "remove": lambda: act_remove(st, o, vps_id), "ignore": lambda: act_ignore(st, o, vps_id),
         "archive": lambda: act_archive(st, o, vps_id), "unarchive": lambda: act_unarchive(st, o, vps_id),
         "upgrade": lambda: act_upgrade(st, vps_id),
         "takeover": lambda: act_takeover(st, o, vps_id), "front": lambda: act_front(st, o, vps_id),
         "restore": lambda: act_restore(st, o, vps_id)}[act]()
    finally:
        fcntl.flock(lockfd, fcntl.LOCK_UN)
        os.close(lockfd)
    say("done")


main()
PY
