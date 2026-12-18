#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# HomeNetwork Toolkit VPS node manager. See docs/vps-nodes.md.
# node-manager.sh <action> --vps-id ID [--<option> VALUE ...]
# Managed nodes run pinned Docker images or verified systemd binaries.
# Third-party nodes share their owner's lifecycle: disable, never delete.
# Only HomeNet firewall rules are managed. Never log node secrets.
# Tests use HOMENET_DEPLOY_ROOT and HOMENET_NODES_FAKE=1.

set -eu
umask 077
export LC_ALL=C

R="${HOMENET_DEPLOY_ROOT:-}"
FAKE="${HOMENET_NODES_FAKE:-}"

# ---- dependencies: install on Debian / Ubuntu, otherwise list and exit 10
need_cmds="python3 ip ss openssl"
# A fixture must never install packages on the host. Socket ownership is
# simulated only in the explicitly isolated node-manager test mode.
if [ "$FAKE" = 1 ] && [ -n "$R" ]; then need_cmds="python3 ip openssl"; fi
missing=""
for c in $need_cmds; do command -v "$c" >/dev/null 2>&1 || missing="$missing $c"; done
py_ok() { python3 -c 'import sys, base64, fcntl, hashlib, json, os, re, secrets, shutil, signal, subprocess, time, uuid; sys.exit(sys.version_info < (3, 7))' 2>/dev/null; }
if command -v python3 >/dev/null 2>&1 && ! py_ok; then missing="$missing python3>=3.7"; fi
if [ -n "$missing" ]; then
	[ "$FAKE" != 1 ] || { echo "homenet-nodes: missing_dependency$missing" >&2; exit 10; }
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
# Docker is installed on demand (Docker nodes, takeovers), never for the host method
INSTALL_DOCKER=""
if [ "$FAKE" != 1 ] && ! command -v docker >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
	case "$(sed -n 's/^ID="\{0,1\}\([a-z]*\)"\{0,1\}$/\1/p' "${HOMENET_OS_RELEASE:-/etc/os-release}" 2>/dev/null)" in
	debian|ubuntu) INSTALL_DOCKER=1 ;;
	esac
fi
export INSTALL_DOCKER
for c in $need_cmds; do command -v "$c" >/dev/null 2>&1 || { echo "homenet-nodes: missing_dependency $c" >&2; exit 10; }; done
py_ok || { echo "homenet-nodes: missing_dependency python3>=3.7" >&2; exit 10; }

exec python3 - "$R" "$@" <<'PY'
import base64, fcntl, hashlib, json, os, re, secrets, shutil, signal, stat, subprocess, sys, time, uuid
from contextlib import contextmanager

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
OLD_FRAGMENT_PROTOS = ("vless-reality", "hysteria2", "vless-ws-tls")     # pre-upgrade inventory only
# host runtime binaries (pinned like the images; sha256 of the release asset as GitHub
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
# Keep host and destination validation aligned with the router's hy2Name and validHost.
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
DISCOVERED = EXPORT_DIR + "/discovered.v1.json"
DEPLOY_DIR = ROOT + "/var/lib/homenet-deploy"
OWNERS = DEPLOY_DIR + "/discovered-owners.json"
LOCK = DEPLOY_DIR + "/nodes.lock"
TLS_DIR = ROOT + "/etc/homenet-xray/tls"
BIN_DIR = ROOT + "/usr/local/lib/homenet-nodes"        # <engine>-<version>/<engine>
UNIT_DIR = ROOT + "/etc/systemd/system"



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


# --- process helpers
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
        if argv[:2] == ["systemctl", "is-enabled"]:
            boot = os.environ.get("HOMENET_NODES_FAKE_BOOT", "enabled")
            return (1 if boot == "disabled" else 0), boot
        if argv[:2] == ["docker", "inspect"] and "RestartPolicy" in line:
            return 0, os.environ.get("HOMENET_NODES_FAKE_BOOT", "no 0")
        if argv[:2] == ["systemctl", "show"] and "MainPID" in line:
            return 0, "MainPID=4242\n"
        if argv[:2] == ["docker", "inspect"] and argv[-1] == FRONT and os.path.isfile(STATE_DIR + "/front/nginx.conf"):
            return 0, ("running " if "State.Status" in line else "true ") + IMAGES["nginx"] + "\n"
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


def sync_dir(d):
    parent = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def atomic_write(path, text, mode=0o600, durable=False):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb" if isinstance(text, bytes) else "w") as f:
        os.fchmod(fd, mode)
        f.write(text)
        if path == STATE or durable:
            f.flush()
            os.fsync(f.fileno())
    os.replace(tmp, path)
    if path == STATE:
        sync_dir(STATE_DIR)


def json_text(doc):
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def node_digest(nodes):
    canonical = json.dumps(nodes, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


# --- args
ALLOWED = {
    "list": set(), "upgrade": set(), "front": {"port"},
    "add": {"method", "proto", "name", "region", "port", "sni", "dest", "host", "path", "transport"},
    "edit": {"name", "port", "sni", "dest", "region", "rotate"},
    "remove": {"name"}, "takeover": {"name"}, "restore": {"name"},
}


def parse(argv):
    if not argv:
        die("missing action")
    act, opts = argv[0], {}
    if len(argv) % 2 == 0:
        die("bad argument")
    for i in range(1, len(argv), 2):
        k = argv[i]
        if not k.startswith("--") or k[2:] in opts:
            die("bad argument")
        opts[k[2:]] = argv[i+1]
    if act not in ALLOWED:
        die("unknown action")
    if "vps-id" not in opts or not re.match(r"^[1-9][0-9]{0,9}$", opts["vps-id"]):
        die("invalid --vps-id")
    if set(opts) - ALLOWED[act] - {"vps-id"}:
        die("unknown option for " + act)
    return act, opts


# --- state
def load_state():
    st = read_json(STATE)
    if st is None:
        if os.path.exists(STATE):
            die("state file unreadable; nothing changed")
        st = {"schema": "homenet.nodes", "version": 1, "front_port": 443, "nodes": []}
    # Older managers must stop rather than finish an unfamiliar publish.
    tx = st.get("owner_change")
    if st.get("version") == 3:
        digest = st.pop("journal_hash", None)
        if (not isinstance(tx, dict) or tx.get("operation") not in ("add", "remove", "upgrade")
                or digest != journal_hash(st)):
            die("incomplete node recovery record", 4)
        st["version"] = 1
    elif isinstance(tx, dict) and tx.get("operation"):
        die("invalid recovery version", 4)
    elif st.get("version") == 2 and isinstance(tx, dict) and tx:
        st["version"] = 1
    if st.get("schema") != "homenet.nodes" or st.get("version") != 1:
        die("state file has an unknown format; nothing changed")
    st.setdefault("groups", {})     # third-party / host owners taken over or disabled
    return st


def journal_hash(st):
    return hashlib.sha256(json.dumps(st, sort_keys=True).encode()).hexdigest()


def save_state(st):
    if st.get("owner_change", {}).get("operation"):
        st = dict(st, version=3)
        st["journal_hash"] = journal_hash(st)
    elif st.get("owner_change"):
        st = dict(st, version=2)
    atomic_write(STATE, json_text(st))


def find(st, name):
    return next((n for n in st["nodes"] if n["name"] == name), None)


def public_ipv4():
    rc, out = run(["ip", "-4", "route", "get", "192.0.2.1"])
    m = re.search(r"\bsrc (\d+\.\d+\.\d+\.\d+)", out) if rc == 0 else None
    return m.group(1) if m else ""


# --- credentials (created on the VPS, kept)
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
        c["password"] = base64.b64encode(secrets.token_bytes(16)).decode()
    return c


# --- container configs
def node_dir(n):
    return STATE_DIR + "/" + n["name"]


def is_host(n):
    return n.get("runtime") == "host"


def cfg_dir(n):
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
        # Only Docker needs a per-domain mount for ACME rotation.
        n["cert"], n["cert_host"] = "own", host
        n.pop("pin", None)
        for f in ("tls.crt", "tls.key"):
            try:
                os.unlink(d + "/" + f)
            except OSError:
                pass
        path = (TLS_DIR if is_host(n) else "/etc/hn-tls") + "/" + host
        return path + ".crt", path + ".key"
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
            crt, key = tls_pair(n, d, own=False)   # always self-signed + pin (the router requires the pin)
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
    atomic_write(d + "/config.json", json_text(cfg))


def container(n):
    return "hn-" + n["name"].replace("_", "-")


def tls_scope(host):
    """Only the requested domain is mounted. Keep the directory inode stable
    across renewals. The active relative symlink switches both files together."""
    if not host_ok(host) or os.path.islink(TLS_DIR):
        raise ValueError("invalid certificate scope")
    base = TLS_DIR + "-scoped"
    scope = base + "/" + host
    for directory in (base, scope):
        os.makedirs(directory, mode=0o700, exist_ok=True)
        if os.path.islink(directory) or os.stat(directory).st_mode & 0o077:
            raise ValueError("unsafe certificate directory")
    # Preserve the file names in already rendered configs on container recreation.
    aliases = {host + ext: "current/tls" + ext for ext in (".crt", ".key")}
    if set(os.listdir(scope)) - {"a", "b", "current", ".next"} - set(aliases):
        raise ValueError("unexpected files in certificate scope")
    current = scope + "/current"
    slot = "b" if os.path.islink(current) and os.readlink(current) == "a" else "a"
    for side in ("a", "b"):
        folder = scope + "/" + side
        if os.path.lexists(folder) and (os.path.islink(folder) or set(os.listdir(folder)) - {"tls.crt", "tls.key"}):
            raise ValueError("invalid certificate slot")
    for name, target in aliases.items():
        alias = scope + "/" + name
        if not os.path.lexists(alias):
            os.symlink(target, alias)
        elif not os.path.islink(alias) or os.readlink(alias) != target:
            raise ValueError("invalid certificate alias")
    dest = scope + "/" + slot
    os.makedirs(dest, mode=0o700, exist_ok=True)
    for ext in (".key", ".crt"):
        src, dst = TLS_DIR + "/" + host + ext, dest + "/tls" + ext
        if not os.path.isfile(src) or os.path.islink(src):
            raise ValueError("unsafe certificate")
        if os.path.lexists(dst):
            os.unlink(dst)
        os.link(src, dst)
    switch = scope + "/.next"
    if os.path.lexists(switch):
        os.unlink(switch)
    os.symlink(slot, switch)
    os.replace(switch, current)
    return scope


def start_node(n, image=None, stopped=False, policy="unless-stopped"):
    """start the node; False when the start itself failed (the caller rolls back)"""
    if is_host(n):
        return start_host(n)
    img = image or IMAGES[ENGINE[n["proto"]]]
    name = container(n)
    argv = ["docker", *(["create"] if stopped else ["run", "-d"]), "--name", name, "--restart", policy, "--network", "host",
            "--user", "0", "--label", "homenet.node=" + n["name"], "-v", node_dir(n) + ":/etc/hn:ro"]
    if n.get("cert") == "own" and n.get("cert_host"):
        try:
            scope = tls_scope(n["cert_host"])
        except (OSError, ValueError):
            return False
        argv += ["--label", "homenet.cert=" + n["cert_host"], "-v", scope + ":/etc/hn-tls:ro"]
    run(["docker", "rm", "-f", name])
    argv.append(img)
    argv += ["run", "-c", "/etc/hn/config.json"]
    rc, _ = run(argv)
    if rc != 0:
        return False      # no die here, so edit / add / takeover roll back
    n["image"] = img
    return True


def healthy(st, n, tries=10):
    if FAKE:
        bad = os.environ.get("HOMENET_NODES_FAKE_UNHEALTHY", "")
        if bad and bad == n["name"] and not os.path.exists(STATE_DIR + "/.fake-unhealthy-used"):
            atomic_write(STATE_DIR + "/.fake-unhealthy-used", "1\n")   # only the first check fails (tests)
            return False
        # The fixture must also verify the recorded host engine.
        return not is_host(n) or host_running_version(n, n.get("bin_version", ""))
    addr, port = listen_of(st, n)
    for _ in range(tries):
        if is_host(n):
            up = unit_state(unit_name(n)) == "active" and host_running_version(n, n.get("bin_version", ""))
        else:
            rc, state = run(["docker", "inspect", "-f", "{{.State.Running}}", container(n)])
            up = state.strip() == "true"
        if up and listening(port, n["proto"] in UDP):
            return True
        time.sleep(1)
    return False


def stop_node(n, retain=False):
    """Fail closed if the service can still run. Retain its definition for rollback."""
    if not is_host(n):
        if retain:
            if managed_present(n):
                run(["docker", "stop", container(n)], check=True)
            return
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
        if retain:
            return
        os.unlink(UNIT_DIR + "/" + u)
        sync_dir(UNIT_DIR)
        run(["systemctl", "daemon-reload"])


# --- host runtime (v2.4.0): systemd services, pinned binaries
def unit_name(n):
    return "homenet-node-%s.service" % n["name"]


def host_bin(eng, ver):
    return "%s/%s-%s/%s" % (BIN_DIR, eng, ver, eng)


def host_machine():
    name = os.uname().machine.lower()
    return {"arm64": "aarch64", "amd64": "x86_64"}.get(name, name)


def check_machine(path, machine):
    # Reject wrong-architecture caches before touching a running service.
    # Executing "version" alone is inconclusive on hosts with binfmt emulation.
    if os.path.islink(path) or not os.path.isfile(path) or not os.access(path, os.X_OK):
        die("unusable host binary; nothing changed", 6)
    with open(path, "rb") as f:
        header = f.read(20)
    arch = {"aarch64": 183, "x86_64": 62}.get(machine)
    if (arch is None or len(header) != 20 or header[:6] != b"\x7fELF\x02\x01"
            or int.from_bytes(header[18:20], "little") != arch):
        die("host binary architecture mismatch; nothing changed", 6)


def install_bin(eng, ver):
    """Install a pinned engine only after checking the archive and executable."""
    path = host_bin(eng, ver)
    machine = host_machine()
    if os.path.lexists(path):
        if not FAKE:
            check_machine(path, machine)
        return path
    if ver != VERSIONS[eng]:
        die("%s %s is not installed and is not the pinned version; nothing changed" % (eng, ver), 4)
    src = BIN_SRC[eng].get(machine)
    if not FAKE and not src:
        die("no %s build for this machine (%s)" % (eng, machine), 10)
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o755, exist_ok=True)
    if FAKE:
        with open(ROOT + "/fake-calls.log", "a") as f:
            f.write("install %s %s\n" % (eng, ver))
        atomic_write(path, "#!/bin/sh\nexit 0\n", 0o755)
        return path
    url, want, member = src
    import tarfile
    import tempfile
    import urllib.request
    import zipfile
    with tempfile.TemporaryDirectory(dir=d) as work:
        tmp = work + "/download"
        staged = work + "/" + eng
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
            if h.hexdigest() != want:
                die("%s sha256 mismatch (fail closed, nothing installed)" % eng, 6)
            # Stream only the exact pinned member. No archive path is extracted.
            with open(staged, "wb") as dst:
                if url.endswith(".zip"):
                    with zipfile.ZipFile(tmp) as z, z.open(member) as source:
                        shutil.copyfileobj(source, dst, 1 << 16)
                else:
                    with tarfile.open(tmp, "r:gz") as t:
                        m = t.getmember(member)
                        if not m.isfile():
                            die("%s archive has no binary" % eng, 6)
                        with t.extractfile(m) as source:
                            shutil.copyfileobj(source, dst, 1 << 16)
            os.chmod(staged, 0o755)
            check_machine(staged, machine)
            rc, _ = run([staged, "version"])
            if rc != 0:
                die("%s %s does not run on this VPS; nothing installed" % (eng, ver), 6)
            with open(staged, "rb") as exe:
                os.fsync(exe.fileno())
            os.replace(staged, path)
            sync_dir(d)
            sync_dir(BIN_DIR)
        except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as e:
            die("%s download or installation failed (%s); nothing installed" % (eng, type(e).__name__), 6)
    say("installed", eng, ver, "sha256 verified")
    return path


def start_host(n, version=None, enable=True):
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
    atomic_write(UNIT_DIR + "/" + unit_name(n), unit, 0o644, durable=True)
    sync_dir(UNIT_DIR)
    n["unit_version"] = ver      # the binary this unit references, kept until the unit is gone
    # every step must work; the caller's health check then also confirms the running binary
    steps = [["daemon-reload"]]
    if enable:
        steps.append(["enable", unit_name(n)])
    for cmd in steps + [["restart", unit_name(n)]]:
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
    """Keep both the running engine and the version referenced by any unit."""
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
                with open(UNIT_DIR + "/" + f, errors="replace") as unit:
                    m = re.search(r"/homenet-nodes/((?:xray|sing-box)-[0-9][0-9.]*)/", unit.read())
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


# --- SNI front (nginx stream, ssl_preread, never terminates TLS)
def front_routes(st):
    return {n["sni_route"]: n["private_port"] for n in st["nodes"] if n.get("sni_route") and n["port"] == st["front_port"]}


def require_current_front():
    # An interrupted migration belongs to the transition tool, not this manager.
    if os.path.lexists(DEPLOY_DIR + "/front-migration.id"):
        die("finish the v3.0.3 front migration before managing nodes", 4)
    if FAKE or shutil.which("docker"):
        rc, names = run(["docker", "ps", "-a", "--format", "{{.Names}}", "--filter", "name=^/hn-front(-before-layout-migration)?$"])
        if rc:
            if os.path.exists(STATE_DIR + "/front/nginx.conf"):
                die("cannot verify front layout; check Docker before managing nodes", 4)
        elif "hn-front-before-layout-migration" in names.splitlines():
            die("finish the v3.0.3 front migration before managing nodes", 4)
        elif FRONT in names.splitlines():
            fmt = '{{index .Config.Labels "homenet.front"}} {{index .Config.Labels "homenet.front.mount"}} {{range .Mounts}}{{.Source}}:{{.Destination}}:{{.RW}}{{end}}'
            _, mount = run(["docker", "inspect", "-f", fmt, FRONT])
            if mount.strip() != "1 dir " + STATE_DIR + "/front:/etc/nginx:false":
                die("check the front with v3.0.3 compat-vps.py before managing nodes", 4)


def write_front(st, upgrade=False):
    routes = front_routes(st)
    d = STATE_DIR + "/front"
    os.makedirs(d, mode=0o700, exist_ok=True)
    if not routes:
        if upgrade:
            return False
        run(["docker", "rm", "-f", FRONT])
        for filename in ("nginx.conf", "pending.conf"):
            try:
                os.unlink(d + "/" + filename)
            except FileNotFoundError:
                pass
        return False
    lines = ["worker_processes 1;", "events { worker_connections 1024; }", "stream {",
             "  map $ssl_preread_server_name $hn_up {"]
    for sni, port in sorted(routes.items()):
        lines.append("    %s 127.0.0.1:%d;" % (sni, port))
    # Unknown SNI goes to the Reality camouflage target, or closed loopback port 1.
    reality = sorted(n["private_port"] for n in st["nodes"]
                     if n.get("sni_route") and n["port"] == st["front_port"] and n["proto"] == "vless-reality")
    lines.append("    default 127.0.0.1:%d;" % (reality[0] if reality else 1))
    lines += ["  }", "  server {", "    listen %d reuseport;" % st["front_port"], "    listen [::]:%d reuseport;" % st["front_port"],
              "    ssl_preread on;", "    proxy_connect_timeout 5s;", "    proxy_pass $hn_up;", "  }", "}"]
    config = "\n".join(lines) + "\n"
    path = d + "/nginx.conf"
    pending = d + "/pending.conf"
    fmt = '{{.State.Status}} {{.Config.Image}}' if upgrade else '{{.State.Running}} {{.Config.Image}}'
    rc, info = run(["docker", "inspect", "-f", fmt, FRONT])
    policy = "unless-stopped"
    if upgrade:
        if rc or len(info.split()) != 2 or info.split()[0] != "running":
            say("front", "skipped_inactive_or_unknown")
            return False
        policy = restart_policy(FRONT)
        if not policy:
            say("front", "skipped_unknown")
            return False
    if info.split() == ["running" if upgrade else "true", IMAGES["nginx"]]:
        if os.path.isfile(path):
            with open(path) as f:
                if f.read() == config and not os.path.exists(pending):
                    return True
        atomic_write(pending, config, 0o644)
        run(["docker", "exec", FRONT, "nginx", "-t", "-c", "/etc/nginx/pending.conf"], check=True)
        atomic_write(path, config, 0o644)
        run(["docker", "exec", FRONT, "nginx", "-s", "reload"], check=True)
        os.unlink(pending)
        return True
    atomic_write(path, config, 0o644)
    run(["docker", "rm", "-f", FRONT])
    run(["docker", "run", "-d", "--name", FRONT, "--restart", policy, "--network", "host",
         "--label", "homenet.front=1", "--label", "homenet.front.mount=dir", "-v", d + ":/etc/nginx:ro", IMAGES["nginx"]], check=True)
    if os.path.exists(pending):
        os.unlink(pending)
    return True


# --- firewall (homenet-tagged rules only)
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


def fw_marker(port, proto):
    return STATE_DIR + "/fw-%d-%s" % (port, proto)


def iptables_rule(action, port, proto, tag):
    args = [action, "INPUT", "-p", proto, "--dport", str(port), "-m", "comment", "--comment", tag, "-j", "ACCEPT"]
    rc, _ = run(["iptables"] + args, check=action == "-I")
    run(["ip6tables"] + args)  # IPv6 may be off.
    return rc


def fw_open(port, proto):
    k = fw_kind()
    tag = fw_tag(port, proto)
    if k == "ufw":
        rc, out = run(["ufw", "status"])
        if re.search(r"^%d/%s\s+ALLOW" % (port, proto), out, re.M):
            return k, "already_open"          # any rule already admits it (ufw would rename it): never touched
        run(["ufw", "allow", "%d/%s" % (port, proto), "comment", tag], check=True)
    elif k == "firewalld":
        rc, out = run(["firewall-cmd", "--permanent", "--list-ports"])
        if "%d/%s" % (port, proto) in out.split():
            return k, "already_open"
        run(["firewall-cmd", "--permanent", "--add-port=%d/%s" % (port, proto)], check=True)
        run(["firewall-cmd", "--reload"], check=True)
    elif k == "nft":
        run(["nft", "add", "table", "inet", "homenet"])
        run(["nft", "add", "chain", "inet", "homenet", "input", "{ type filter hook input priority -1; policy accept; }"])
        run(["nft", "add", "rule", "inet", "homenet", "input", proto, "dport", str(port), "accept", "comment", '"%s"' % tag], check=True)
    elif k == "iptables":
        iptables_rule("-I", port, proto, tag)
    else:
        return k, "no_firewall"
    atomic_write(fw_marker(port, proto), "opened by homenet\n")
    return k, "opened"


def fw_close(port, proto):
    """remove only the rule this script added (tagged); returns (kind, removed)"""
    k = fw_kind()
    tag = fw_tag(port, proto)
    removed = False
    failed = False          # a command that did not work keeps the marker (retried by the next sync)
    if k == "ufw":
        rc, out = run(["ufw", "status"])
        mine = os.path.exists(fw_marker(port, proto))
        if mine and (FAKE or re.search(r"^%d/%s\s+ALLOW.*# %s\s*$" % (port, proto, re.escape(tag)), out, re.M)):
            rc, _ = run(["ufw", "--force", "delete", "allow", "%d/%s" % (port, proto)])
            removed, failed = rc == 0, rc != 0
    elif k == "firewalld":
        # A failed reload can leave only the live rule.
        pp = "%d/%s" % (port, proto)
        if os.path.exists(fw_marker(port, proto)):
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
        rc = iptables_rule("-D", port, proto, tag)
        removed, failed = rc == 0, rc != 0
    if failed:
        return k, False
    try:
        os.unlink(fw_marker(port, proto))
    except OSError:
        pass
    return k, removed


def transport(proto):
    return "udp" if proto in UDP else "tcp"


def ports_in_use(st):
    return {(n["port"], transport(n["proto"])) for n in st["nodes"]}


def sni_route(n):
    if n["proto"] == "vless-reality":
        return n["sni"]
    if n["proto"] == "vless-ws-tls":
        return n["host"]
    if n["proto"] == "anytls":
        return n.get("host") or n.get("sni") or ""
    return ""


def listening(port, udp=False):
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


# --- Docker (installed on demand: Debian / Ubuntu)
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


# --- third-party groups
def owners():
    o = read_json(OWNERS, {}) or {}
    return o.get("nodes", {}), o.get("groups", {})


def discovered_nodes():
    d = read_json(DISCOVERED, {}) or {}
    return {n["name"]: n for n in d.get("nodes", []) if isinstance(n, dict) and n.get("name")}


def drop_records(names):
    """Forget discovery rows only. A restarted owner can be discovered again."""
    drop = set(names)
    d = read_json(DISCOVERED, {}) or {}
    if isinstance(d.get("nodes"), list):
        keep = [n for n in d["nodes"] if not (isinstance(n, dict) and n.get("name") in drop)]
        if len(keep) != len(d["nodes"]):
            d["nodes"] = keep
            d["nodes_sha256"] = node_digest(keep)
            atomic_write(DISCOVERED, json_text(d))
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
        # Keep the last discovery time for reconcile_disabled().
        try:
            before = os.stat(OWNERS)
            keep_times = (before.st_atime, before.st_mtime)
        except OSError:
            keep_times = None
        atomic_write(OWNERS, json_text(o))
        if keep_times:
            try:
                os.utime(OWNERS, keep_times)
            except OSError:
                pass


def unit_state(unit):
    if FAKE:
        return "active"
    rc, out = run(["systemctl", "is-active", unit])
    return out.strip() if rc == 0 or (rc == 3 and out.strip() in ("inactive", "failed")) else "unknown"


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
    # A reused PID must still identify the expected engine.
    kind = (g.get("kind") or "").strip()
    if kind:
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                argv = f.read().decode("utf-8", "replace").split("\x00")
        except OSError:
            return True
        if not any(kind in a for a in argv if a):
            return False
    return True


def owner_boot(g, restore):
    """Apply only the boot setting we changed. Old records lack systemd state."""
    t, i = g["type"], g["id"]
    if t == "systemd":
        boot = g.get("unit_boot", "enabled")
        if boot in ("enabled", "enabled-runtime"):
            flags = ["--runtime"] if boot == "enabled-runtime" else []
            run(["systemctl", "enable" if restore else "disable"] + flags + [i], check=True)
    elif t == "docker":
        policy = g.get("restart_policy") or "unless-stopped"
        if policy != "no":
            run(["docker", "update", "--restart", policy if restore else "no", i], check=True)


def restart_policy(name):
    fmt = "{{.HostConfig.RestartPolicy.Name}} {{.HostConfig.RestartPolicy.MaximumRetryCount}}"
    rc, out = run(["docker", "inspect", "-f", fmt, name])
    policy, _, retries = out.strip().partition(" ")
    if rc or policy not in ("no", "always", "unless-stopped", "on-failure") or not retries.isdigit():
        return ""
    return policy + (":" + retries if policy == "on-failure" and retries != "0" else "")


def capture_boot(g):
    """Read the original setting before persisting a handover or stopping anything."""
    t, i = g["type"], g["id"]
    if t == "systemd":
        rc, out = run(["systemctl", "is-enabled", i])
        status = out.strip()
        if (status not in ("enabled", "enabled-runtime", "disabled", "static", "indirect")
                or rc not in (0, 1) or (rc != 0 and status != "disabled")):
            die("cannot confirm service boot setting; nothing changed", 4)
        g["unit_boot"] = status
    elif t == "docker":
        policy = restart_policy(i)
        if not policy:
            die("cannot confirm container restart policy; nothing changed", 4)
        g["restart_policy"] = policy
    elif not g.get("argv"):
        die("cannot restart a process without its command", 4)


def original_pid(g):
    # Never act on a stale PID after a restart.
    matches = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            if os.readlink("/proc/" + pid + "/cwd") != (g.get("cwd") or "/"):
                continue
            with open("/proc/" + pid + "/cmdline", "rb") as f:
                args = f.read().decode("utf-8", "replace").split("\0")
            if [a for a in args if a] == g.get("argv"):
                matches.append(int(pid))
        except OSError:
            pass
    if len(matches) > 1:
        die("ambiguous original process identity", 4)
    return matches[0] if matches else None


def owner_alive(g):
    return original_pid(g) if g["type"] == "process" else owner_running(g)


def stop_owner(g, rollback=False):
    """Stop without replacing the boot setting captured before a takeover."""
    t, i = g["type"], g["id"]
    if t in ("systemd", "docker"):
        if not rollback:
            owner_boot(g, False)
        # The transaction owns rollback, including a failed stop command.
        run(["systemctl" if t == "systemd" else "docker", "stop", i], check=True)
    else:
        if FAKE:
            run(["kill-pid", i])
        else:
            pid = original_pid(g)
            if not pid and rollback:
                return
            if not pid or (not rollback and str(pid) != i):
                die("the original process changed; run discovery again", 4)
            os.kill(pid, signal.SIGTERM)
            for _ in range(10):
                if not original_pid(g):
                    return
                time.sleep(0.5)
            die("original process did not stop", 6)


def start_owner(g):
    t, i = g["type"], g["id"]
    if t in ("systemd", "docker"):
        owner_boot(g, True)
        run(["systemctl" if t == "systemd" else "docker", "start", i], check=True)
    else:
        argv, cwd = g.get("argv") or [], g.get("cwd") or "/"
        if not argv:
            die("the original process cannot be started again (command unknown)", 4)
        if FAKE:
            run(["spawn"] + argv)
        elif not original_pid(g):
            subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        say("note", "the original process was started again in the background; it does not survive a reboot")


# --- reading an original inbound (VPS-local; credentials stay here)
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
        if proto in ("anytls", "hysteria2"):
            a, b = tls.get("server_name"), disc.get("sni")
            sni = (a or b) if proto == "anytls" else (b or a)
            n.update(proto=proto, sni=sni or neutral_host())
            n["creds"] = {"password": users[0].get("password", "")}
        elif proto == "vless-reality":
            rs = tls.get("reality") or {}
            hs = rs.get("handshake") or {}
            n.update(proto="vless-reality", sni=tls.get("server_name") or disc.get("sni", ""),
                     dest="%s:%s" % (hs.get("server", ""), hs.get("server_port", 443)))
            n["creds"] = {"uuid": users[0].get("uuid", ""), "private_key": rs.get("private_key", ""),
                          "public_key": disc.get("public_key", ""), "short_id": (rs.get("short_id") or [""])[0]}
        elif proto == "vless-ws-tls":
            n.update(proto="vless-ws-tls", host=disc["host"], path=disc["path"], transport="ws")
            n["creds"] = {"uuid": users[0].get("uuid", "")}
        else:
            return None, "this variant can only be disabled"
        if proto in ("anytls", "hysteria2", "vless-ws-tls") and tls.get("certificate_path") and tls.get("key_path"):
            copy_pair(base, tls["certificate_path"], tls["key_path"], d)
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
            copy_pair(base, certs[0]["certificateFile"], certs[0]["keyFile"], d)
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


# --- export (client side)
EXPORT_LIMIT = 16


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
    elif p == "anytls":
        f.update(protocol="anytls", password=c["password"], sni=n.get("host") or n["sni"], fingerprint="chrome")
    elif p == "hysteria2":
        f.update(protocol="hysteria2", password=c["password"], fingerprint=n["pin"], sni=n["sni"])
    elif p == "vmess-ws":
        f.update(protocol="vmess", uuid=c["uuid"], network="ws", path=n["path"])
    else:
        return None   # ss2022: not a router node protocol yet; listed in status only
    if p in ("vless-ws-tls", "anytls") and n.get("pin"):
        f["ca_sha256"] = n["pin"]
    return {k: str(v) for k, v in f.items()}


def write_export(st, vps_id, durable=False, announce=False):
    server = public_ipv4()
    nodes, limited = [], set()
    for n in st["nodes"]:
        if n.get("cleanup") == "failed":
            continue
        cn = client_node(st, n, server)
        if cn and cn.get("server"):
            if len(nodes) < EXPORT_LIMIT:
                nodes.append(cn)
            else:
                limited.add(n["name"])
    if not nodes:
        try:
            os.unlink(EXPORT)
        except FileNotFoundError:
            pass
        write_status(st, vps_id, "empty", durable, announce)
        return 0
    doc = {"schema": "homenet.node-export", "version": 1, "vps_id": int(vps_id),
           "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "nodes": nodes,
           "nodes_sha256": node_digest(nodes)}
    text = json_text(doc)
    low = text.lower()
    if any(m in low for m in ("-----begin", "private", "privkey", "certificate", "fullchain", '"key"')):
        die("export would carry private material; not written")
    atomic_write(EXPORT, text, durable=durable)
    write_status(st, vps_id, doc["nodes_sha256"], durable, announce, limited, EXPORT_LIMIT - len(nodes))
    return len(nodes)


# --- forms (what the router may send; it renders and checks them)
def L(zh, en):
    return {"zh": zh, "en": en}


def field(key, label, required=False, kind=None, **extra):
    return dict(key=key, label=label, required=required, type=kind or key, **extra)


F_NAME = field("name", L("\u8282\u70b9\u540d", "Node name"), required=True)
F_REGION = field("region", L("\u5730\u533a", "Region"), required=True)
F_PORT_SHARED = field("port", L("\u7aef\u53e3\uff08\u7559\u7a7a = \u5171\u4eab\u7aef\u53e3\uff09", "Port (empty = shared port)"))
F_PORT = field("port", L("\u7aef\u53e3", "Port"), required=True)
F_SNI = field("sni", L("\u4f2a\u88c5\u57df\u540d\uff08\u9009\u4e00\u4e2a\u4e0d\u8d70 CDN \u7684 HTTPS \u7f51\u7ad9\uff09", "Camouflage domain (an HTTPS site not served by a CDN)"), required=True, kind="host")
F_SNI_OPT = field("sni", L("\u8bc1\u4e66\u57df\u540d\uff08\u7559\u7a7a = \u81ea\u52a8\u751f\u6210\uff09", "Certificate name (empty = generated)"), kind="host")
F_DEST = field("dest", L("\u56de\u843d\u76ee\u6807\uff08\u7559\u7a7a = \u4f2a\u88c5\u57df\u540d:443\uff09", "Fallback target (empty = domain:443)"))
F_HOST = field("host", L("\u81ea\u6709\u57df\u540d\uff08\u8bc1\u4e66\u5728 /etc/homenet-xray/tls/\uff09", "Own domain (certificate in /etc/homenet-xray/tls/)"), required=True)
F_PATH = field("path", L("\u8def\u5f84\uff08\u7559\u7a7a = \u81ea\u52a8\u751f\u6210\uff09", "Path (empty = generated)"))
F_TRANSPORT = field("transport", L("\u4f20\u8f93", "Transport"), required=True, options=["ws", "xhttp"], kind="enum")
F_ROTATE = field("rotate", L("\u66f4\u6362\u51ed\u636e\uff08\u5ba2\u6237\u7aef\u9700\u91cd\u65b0\u5bfc\u5165\uff09", "Rotate credentials (clients must import again)"), kind="flag")

PROTO_LABEL = {"vless-reality": "VLESS-Reality", "vless-ws-tls": L("VLESS + TLS\uff08WS / XHTTP\uff09", "VLESS + TLS (WS / XHTTP)"),
               "anytls": "AnyTLS", "hysteria2": "Hysteria2", "vmess-ws": L("VMess\uff08WS\uff09", "VMess (WS)"), "ss2022": "Shadowsocks 2022"}


def lab(p):
    v = PROTO_LABEL[p]
    return v if isinstance(v, dict) else L(v, v)


def forms():
    # Host nodes always require their own port. Edits expose only mutable fields.
    extra = {
        "vless-reality": [F_SNI, F_DEST],
        "vless-ws-tls": [F_HOST, F_PATH, F_TRANSPORT],
        "anytls": [F_SNI_OPT], "hysteria2": [F_SNI_OPT], "vmess-ws": [F_PATH], "ss2022": [],
    }

    def protocols(shared):
        rows = []
        for proto, fields in extra.items():
            port = F_PORT_SHARED if shared and proto in TLS_SHARED | UDP else F_PORT
            rows.append(dict(id=proto, label=lab(proto), fields=[F_NAME, F_REGION, port] + fields))
        return rows

    def editable(proto):
        fields = [F_PORT]
        if proto == "vless-reality":
            fields.extend([F_SNI, F_DEST])
        elif proto in ("anytls", "hysteria2"):
            fields.append(F_SNI)
        return [dict(f, required=False) for f in fields + [F_REGION, F_ROTATE]]

    return {
        "methods": [
            {"id": "docker", "label": L("Docker\uff08\u63a8\u8350\uff09", "Docker (recommended)"),
             "note": L("\u6bcf\u4e2a\u8282\u70b9\u4e00\u4e2a\u5bb9\u5668\uff1bTLS \u8282\u70b9\u53ef\u5171\u7528\u7aef\u53e3\uff1b\u81ea\u52a8\u653e\u884c\u9632\u706b\u5899\uff1b\u53ef\u4e00\u952e\u5347\u7ea7\u5185\u6838\u3002",
                       "One container per node; TLS nodes can share a port; firewall opened automatically; one-click core upgrade."),
             "protocols": protocols(True)},
            {"id": "host", "label": L("\u5bbf\u4e3b\u673a", "Host"),
             "note": L("\u76f4\u63a5\u5b89\u88c5\u5728\u7cfb\u7edf\u91cc\uff0c\u4e0d\u9700\u8981 Docker\uff1b\u6bcf\u4e2a\u8282\u70b9\u5355\u72ec\u7aef\u53e3\uff1b\u81ea\u52a8\u653e\u884c\u9632\u706b\u5899\uff1b\u53ef\u4e00\u952e\u5347\u7ea7\u5185\u6838\u3002",
                       "Installed on the system, no Docker needed; one port per node; firewall opened automatically; one-click core upgrade."),
             "protocols": protocols(False)},
        ],
        "edit": {p: editable(p) for p in extra},
    }


# --- status (no credential): every node, its source, actions
def docker_state(n):
    if FAKE:
        return "running"
    rc, out = run(["docker", "inspect", "-f", "{{.State.Status}}", container(n)])
    return out.strip() if rc == 0 and out.strip() else "missing"


def cert_summary(n, cache):
    """Public metadata only, once per path per listing."""
    if n.get("cert") not in ("own", "self", "own_copy"):
        return {}
    host = n.get("cert_host", "") if n["cert"] == "own" else ""
    if host and not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host):
        return {}
    if not NAME.fullmatch(n["name"]):
        return {}
    path = TLS_DIR + "/" + host + ".crt" if host else node_dir(n) + "/tls.crt"
    if path in cache:
        return cache[path]
    info = cache[path] = {}
    try:
        import ssl
        if os.path.isfile(path) and not os.path.islink(path):
            rc, raw = run(["openssl", "x509", "-in", path, "-noout", "-enddate"], timeout=3)
            if rc == 0 and raw.startswith("notAfter="):
                info["cert_expires"] = int(ssl.cert_time_to_seconds(raw.strip().split("=", 1)[1]))
        if host:
            with open(ROOT + "/etc/homenet-xray/acme-state.json") as f:
                state = json.loads(f.read(16384))
            if isinstance(state, dict) and state.get("host") == host and state.get("last_result") in (
                    "issued", "renewed", "unchanged", "client_failed", "rolled_back"):
                info["renew_result"] = state["last_result"]
                if os.path.isfile(DEPLOY_DIR + "/verify-" + host):
                    info["verify_pending"] = True
    except (ImportError, ValueError, OverflowError, OSError):
        pass
    return info


def status_row(name, proto, port, source, engine, group=""):
    # Never copy arbitrary fields from the private inventory into a public row.
    return dict(name=name, protocol=proto, port=port, transport=transport(proto), shared=False,
                source=source, engine=engine, version="", group=group, blocked={})


def disabled_row(row):
    row.update(state="disabled", actions=["restore", "remove"], blocked={"edit": "disabled", "takeover": "disabled"})


def status_nodes(st, ownership=None):
    cache, out = {}, []
    managed = {n["name"] for n in st["nodes"]}
    for n in st["nodes"]:
        p, host = n["proto"], is_host(n)
        eng = ENGINE[p]
        row = status_row(n["name"], p, n["port"], "host" if host else "docker", eng)
        out.append(row)
        if n.get("cleanup") == "failed":
            row.update(state="cleanup_failed", actions=["remove"], blocked={"edit": "cleanup_failed"})
            continue
        version = VERSIONS[eng]
        current = n.get("bin_version") == version if host else n.get("image") == IMAGES[eng]
        row.update(version=version if current else "outdated", actions=["edit", "remove"], **cert_summary(n, cache))
        if host:
            row["state"] = unit_state(unit_name(n))
        else:
            row.pop("verify_pending", None)  # Docker reloads without a managed handshake.
            row.update(state=docker_state(n), shared=n["port"] == st["front_port"] and p in TLS_SHARED,
                       group=n.get("group", ""))
            if row["group"]:
                row["actions"].append("restore")

    disc = discovered_nodes()
    onodes, ogroups = ownership if ownership is not None else owners()
    checks = {}
    for name, d in sorted(disc.items()):
        if name in managed:
            continue
        info = onodes.get(name, {})
        gid = info.get("group", "")
        sg = st["groups"].get(gid, {})
        g = ogroups.get(gid, {})
        proto = d.get("protocol", "")
        if proto == "vmess" and d.get("network") == "ws" and d.get("tls") != "true":
            proto = "vmess-ws"
        row = status_row(name, proto, int(d.get("port", 0)), "third", info.get("kind", ""), gid)
        out.append(row)
        if sg.get("state") == "disabled":
            disabled_row(row)
        elif not g:
            row.update(state="stopped", actions=[], blocked=dict.fromkeys(("edit", "remove", "takeover"), "rediscover"))
        else:
            # Display only. Mutations always recheck current ownership and all members.
            if gid not in checks:
                process = g.get("type") == "process" and g.get("argv") and not FAKE
                running = original_pid(g) if process else owner_running(g)
                checks[gid] = running, group_takeover_blocker(g, disc, onodes)
            running, reason = checks[gid]
            row["state"] = "running" if running else "stopped"
            if reason:
                row.update(actions=["remove"], blocked={"edit": reason, "takeover": reason})
            else:
                row["actions"] = ["edit", "remove", "takeover"]
    listed = {x["name"] for x in out}
    for gid, sg in sorted(st["groups"].items()):
        if sg.get("state") != "disabled":
            continue
        for m, mi in sorted((sg.get("member_info") or {}).items()):
            if m in listed:
                continue
            row = status_row(m, mi.get("protocol", ""), int(mi.get("port") or 0), "third", mi.get("kind", ""), gid)
            disabled_row(row)
            out.append(row)
    return out


def status_groups(st, groups):
    def summary(gid, g, state, others=()):
        return dict(id=gid, type=g.get("type", ""), kind=g.get("kind", ""), members=sorted(g.get("members", [])),
                    others=[dict(protocol=o["protocol"], port=o["port"]) for o in others][:16], state=state)

    out = [summary(gid, g, st["groups"].get(gid, {}).get("state", "running"), g.get("others", []))
           for gid, g in sorted(groups.items())]
    out.extend(summary(gid, g, g.get("state", "")) for gid, g in sorted(st["groups"].items()) if gid not in groups)
    return out


def write_status(st, vps_id, digest=None, durable=False, announce=False, limited=(), slots=None):
    ownership = owners()
    rows = status_nodes(st, ownership)
    # The public group list is sorted, but takeover appends members in
    # owner order. Preview each group independently in that actual order.
    for row in rows:
        if row["source"] != "third":
            if row["name"] in limited:
                row["export_limited"] = True
        elif slots is not None and "takeover" in row["actions"]:
            group = ownership[1].get(row["group"], {})
            if row["name"] in group.get("members", [])[slots:]:
                row["export_limited"] = True
    doc = {"schema": "homenet.node-status", "version": 2, "vps_id": int(vps_id),
           "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "front_port": st["front_port"],
           "firewall": fw_kind(), "images": VERSIONS, "nodes": rows, "groups": status_groups(st, ownership[1]), "forms": forms()}
    if digest:
        doc["export_sha256"] = digest
    text = json_text(doc)
    low = text.lower()
    for n in st["nodes"]:
        for v in n.get("creds", {}).values():
            if v and v in text:
                die("status would carry a credential; not written")
    if any(m in low for m in ("-----begin", "privkey", "fullchain")):
        die("status would carry private material; not written")
    atomic_write(STATUS, text, durable=durable)
    if durable:
        # Persist both renames (or deletion of the empty export) and
        # the directory itself before forgetting the pending operation.
        sync_dir(EXPORT_DIR)
        sync_dir(os.path.dirname(EXPORT_DIR))
    if announce:
        for x in rows:
            say("node", x["name"], x["protocol"], x["port"], x["source"], x["state"])


# --- Reality target behind a CDN (hint only)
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


# --- apply one change set
def export_check(st, n):
    """Validate client fields before the mutation commits."""
    try:
        if FAKE and os.environ.get("HOMENET_NODES_FAKE_NOEXPORT") == n["name"]:
            raise KeyError("fake")                  # tests only
        client_node(st, n, "192.0.2.1")
    except (KeyError, TypeError) as e:
        die("node %s cannot be exported (missing %s); nothing saved" % (n["name"], e), 4)


def check_managed(n, new=False):
    name = n["name"]
    if not NAME.fullmatch(name) or name == "front" or os.path.islink(node_dir(n)):
        die("invalid managed node target", 4)
    if is_host(n):
        unit = UNIT_DIR + "/" + unit_name(n)
        if os.path.lexists(unit):
            if new or not stat.S_ISREG(os.lstat(unit).st_mode):
                die("service name in use", 4)
            with open(unit) as f:
                cmd = [s.strip() for s in f if s.startswith("ExecStart=")]
            if (len(cmd) != 1 or not cmd[0].startswith("ExecStart=/usr/local/lib/homenet-nodes/")
                    or not cmd[0].endswith(" run -c /etc/homenet-nodes/" + name + "/config.json")):
                die("managed service identity changed", 4)
    elif not FAKE and managed_present(n) and new:
        die("container name in use", 4)


def remove_files(tx):
    # Never follow a replacement directory after a crash.
    name = tx["name"]
    if not NAME.fullmatch(name) or name == "front":
        die("invalid cleanup target", 4)
    path = STATE_DIR + "/" + name
    if os.path.lexists(path):
        info = os.lstat(path)
        if not stat.S_ISDIR(info.st_mode) or info.st_ino != tx["ino"]:
            die("node directory changed", 4)
        shutil.rmtree(path)
    sync_dir(STATE_DIR)


def undo_add(st, tx, interrupted):
    if find(st, tx["name"]):
        die("node name in use", 4)
    n = tx.get("new")
    if n:
        check_managed(n)
        try:
            stop_node(n)
        except SystemExit:
            if interrupted:
                raise
            # As before, a failed first start with a failed cleanup must
            # remain removable in the console, but never be exported.
            n["cleanup"] = "failed"
            st["nodes"].append(n)
            tx["standalone"] = True
            commit_change(st, tx["vps"], ())
            die("node %s stays in the list as cleanup_failed; remove it to retry" % n["name"], 6)
        if tx["front"]:
            front_ready(st)
    if tx.get("ino"):
        remove_files(tx)
    elif interrupted:
        # Only mkdir may have run before the inode checkpoint.
        try:
            os.rmdir(STATE_DIR + "/" + tx["name"])
        except FileNotFoundError:
            pass
    prune_bins(st)


def restore_managed(st, tx):
    n = find(st, tx["name"])
    check_managed(n)
    if tx["operation"] == "remove":
        if tx.get("boot"):
            owner_boot(tx["boot"], True)
        if tx["active"]:
            cmd = ["systemctl", "start", unit_name(n)] if is_host(n) else ["docker", "start", container(n)]
            run(cmd, check=True)
            if not healthy(st, n):
                die("cannot verify previous service; retry recovery", 6)
    elif tx["active"]:
        if not n.get("bin_version" if is_host(n) else "image"):
            die("previous engine version unknown", 4)
        if not upgrade_node(n, n.get("bin_version" if is_host(n) else "image"), tx) or not healthy(st, n):
            die("cannot verify previous service; retry recovery", 6)
    elif tx.get("unit"):
        # Restore a stopped unit without turning it into a running service.
        stop_node(n, retain=True)
        atomic_write(UNIT_DIR + "/" + unit_name(n), tx["unit"], 0o644, durable=True)
        sync_dir(UNIT_DIR)
        run(["systemctl", "daemon-reload"], check=True)
        owner_boot(tx["boot"], True)
    elif tx.get("container"):
        if not n.get("image") or not start_node(n, n["image"], stopped=True):
            die("cannot restore stopped container", 6)
    else:
        stop_node(n)
    if tx.get("front"):
        front_ready(st)


def was_running(n):
    return unit_state(unit_name(n)) == "active" if is_host(n) else docker_state(n) == "running"


def update_front(st, upgrade=False):
    if write_front(st, upgrade):
        if not wait_listening(st["front_port"]):
            die("the SNI front did not start on tcp/%d" % st["front_port"], 6)
        say("front", "tcp/%d" % st["front_port"], "routes=%d" % len(front_routes(st)))


def fw_sync(st, before):
    after = ports_in_use(st)
    for port, proto in sorted(after - before):
        k, what = fw_open(port, proto)
        say("firewall", "%s %d/%s %s" % (what, port, proto, k))
    for port, proto in sorted(before - after):
        k, removed = fw_close(port, proto)
        mark = os.path.exists(fw_marker(port, proto))
        say("firewall", "%s %d/%s %s" % ("closed" if removed else ("close_failed" if mark else "not_ours_kept"), port, proto, k))
    fw_retry(after | before)


def fw_retry(skip):
    """Retry marked, unused ports."""
    for f in sorted(os.listdir(STATE_DIR)) if os.path.isdir(STATE_DIR) else []:
        m = re.match(r"^fw-(\d+)-(tcp|udp)$", f)
        if m and (int(m.group(1)), m.group(2)) not in skip:
            k, removed = fw_close(int(m.group(1)), m.group(2))
            if removed:
                say("firewall", "closed %s/%s %s" % (m.group(1), m.group(2), k))


# --- takeover (a host node, or a whole third-party group)
def group_takeover_blocker(g, disc, onodes):
    if g.get("others"):
        return "group_has_unsupported_inbounds"
    for m in g.get("members", []):
        d, info = disc.get(m), onodes.get(m)
        if not d or not info:
            return "rediscover"
        if d.get("protocol") == "vmess" and (d.get("network") != "ws" or d.get("tls") == "true"):
            return "variant_not_supported"
        # Refuse takeover rather than drop all but the first user.
        ib = inbound_of(info.get("cfg", ""), int(info.get("port") or 0), info.get("kind", ""))
        if ib is not None and inbound_users(ib, info.get("kind", "")) > 1:
            return "multiple_users"
    return ""


def inbound_users(ib, kind):
    if kind == "sing-box":
        return len(ib.get("users") or [])
    return len((ib.get("settings") or {}).get("clients") or [])


def original_ports(g, gid):
    # Imported nodes may have been edited after takeover. Never check the
    # edited port as proof that the ORIGINAL program is listening.
    info = g.get("member_info")
    if info is None:  # records predating the stored original endpoints
        onodes, _ = owners()
        info = {m: v for m, v in onodes.items() if v.get("group") == gid}
    ports = set()
    for m in g.get("members", []):
        row = info.get(m, {})
        if not row and g.get("member_info") is None:
            # Legacy discovery encoded the original protocol and port in
            # names. Only the exact historical spellings are trustworthy.
            match = re.fullmatch(r"(?:ex|dk)_(vr|vw|vm|hy|at)_([1-9][0-9]{0,4})", m)
            if match:
                row = {"port": match[2], "protocol": "hysteria2" if match[1] == "hy" else "vmess"}
        if (not re.fullmatch(r"[1-9][0-9]{0,4}", str(row.get("port"))) or int(row["port"]) > 65535
                or row.get("protocol") not in (*ENGINE, "vmess")):
            die("cannot verify every original listener; retain managed configuration", 4)
        ports.add((int(row["port"]), row["protocol"] in UDP))
    if not ports:
        die("missing original listeners; retain managed configuration", 4)
    return ports


def verify_owner(g, gid):
    ports = original_ports(g, gid)
    for _ in range(1 if FAKE else 10):
        if FAKE:
            up = os.environ.get("HOMENET_NODES_FAKE_OWNER_DOWN") != "1"
        else:
            up = owner_alive(g)
        if up and all(wait_listening(p, udp, tries=1) for p, udp in ports):
            return
        if not FAKE and not up:
            time.sleep(1)
    die("original service or listener unavailable", 6)


def managed_present(n):
    # Retrying cleanup must never displace an unrelated container.
    if FAKE:
        return True
    name = container(n)
    _, out = run(["docker", "ps", "-a", "-q", "--filter", "name=^/%s$" % name], check=True)
    if not out.strip():
        return False
    _, out = run(["docker", "inspect", "-f", '{{index .Config.Labels "homenet.node"}}', name], check=True)
    if out.strip() != n["name"]:
        die("managed container identity changed", 4)
    return True


def front_ready(st):
    if write_front(st) and not wait_listening(st["front_port"]):
        die("the SNI front did not start", 6)


def retire_managed(names):
    for name in names:
        if not NAME.fullmatch(name) or name == "front":
            die("unexpected member in owner transaction", 4)
        n = {"name": name}
        if managed_present(n):
            run(["docker", "rm", "-f", container(n)], check=True)
        d = node_dir(n)
        if os.path.lexists(d):
            shutil.rmtree(d)


EDIT_FILES = ("config.json", "tls.crt", "tls.key")


def edit_target(st, name):
    n = find(st, name)
    if not n or not NAME.fullmatch(name) or name == "front" or os.path.islink(node_dir(n)):
        die("cannot verify edit target", 4)
    if not is_host(n):
        managed_present(n)  # refuse another owner's container, even during recovery
    return n


def edit_files(n, snapshot=False):
    # Only fixed node-local paths. Never copy or overwrite shared ACME files.
    d = node_dir(n)
    files = {}
    for name in EDIT_FILES:
        path = d + "/" + name
        if not os.path.lexists(path) and name != "config.json" and n.get("cert") not in ("self", "own_copy"):
            continue
        s = os.lstat(path)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or not 0 < s.st_size <= 131072:
            die("cannot safely save node files", 4)
        with open(path, "rb") as f:
            if snapshot:
                files[name] = base64.b64encode(f.read()).decode()
            else:
                os.fsync(f.fileno())
    if not snapshot:
        sync_dir(d)
    return files


def edit_digest(name, files):
    return hashlib.sha256(json.dumps([name, files], sort_keys=True).encode()).hexdigest()


def undo_edit(st, tx, interrupted):
    n = edit_target(st, tx["edit"])
    files = tx.get("files", {})
    if (edit_digest(n["name"], files) != tx.get("digest") or "config.json" not in files or set(files).difference(EDIT_FILES)
            or (n.get("cert") in ("self", "own_copy") and len(files) != 3)):
        die("incomplete edit recovery data; nothing changed", 4)
    saved = {k: base64.b64decode(v, validate=True) for k, v in files.items()}
    d = node_dir(n)
    for name in reversed(EDIT_FILES):
        path = d + "/" + name
        if name in saved:
            atomic_write(path, saved[name], durable=True)
        elif os.path.lexists(path):
            os.unlink(path)
    sync_dir(d)
    # A reboot may have loaded the candidate even before our explicit restart.
    if interrupted or tx.get("restart"):
        if not start_node(n, n.get("image")) or not healthy(st, n):
            die("cannot verify previous settings; retry recovery", 6)
        if tx["front"]:
            front_ready(st)


def ensure_running(st, n, context):
    if not healthy(st, n) and (not start_node(n, n.get("image")) or not healthy(st, n)):
        die("cannot verify %s; retry recovery" % context, 6)


def publish_change(st, vps_id, resume=False):
    # The new inventory and the remaining work were committed in ONE rename.
    # An interruption here must finish cleanup, never roll back half a group.
    tx = st["owner_change"]
    op = tx.get("operation")
    if op == "remove":
        n = {"name": tx["name"], "runtime": tx["runtime"]}
        check_managed(n)
        if find(st, tx["name"]):
            die("unexpected retained member", 4)
        stop_node(n)
        remove_files(tx)
    if op in ("remove", "upgrade"):
        prune_bins(st)
    if resume:
        if op == "add" and not tx.get("standalone"):
            n = find(st, tx["name"])
            check_managed(n)
            ensure_running(st, n, "committed add")
        if op and tx.get("front"):
            front_ready(st)
    if tx.get("retire") or (tx.get("standalone") and tx.get("starting") and resume):
        g = tx["owner"]
        if resume and not FAKE:
            running = owner_alive(g)
            if not running:  # e.g. host rebooted with a manual or static unit
                start_owner(g)
        verify_owner(g, tx["gid"])
        retire_managed(tx["retire"])
    if resume and tx.get("edit"):
        ensure_running(st, edit_target(st, tx["edit"]), "committed edit")
        if tx["front"]:
            front_ready(st)
    if not tx.get("standalone") and not tx.get("ports_done"):
        before = {tuple(x) for x in tx["ports"]}
        fw_sync(st, before)
        for port, proto in sorted(ports_in_use(st) - before):
            say("cloud_firewall_hint", "%d/%s" % (port, proto))
        if op == "add":
            tx["ports_done"] = True
            save_state(st)
    try:
        say("exported", write_export(st, vps_id, durable=True))
    except OSError:
        die("cannot persist node export; retry list on this VPS before downgrading", 6)
    del st["owner_change"]
    save_state(st)


def commit_change(st, vps_id, before, retire=()):
    # Discard the private snapshot in the very rename committing the new node.
    for key in ("files", "digest", "new"):
        st["owner_change"].pop(key, None)
    st["owner_change"].update(phase="publish", ports=sorted(before), retire=list(retire))
    save_state(st)
    publish_change(st, vps_id)


def undo_change(st, interrupted=False):
    # Until commit, nodes and groups on disk still describe the previous
    # working configuration. The intent to undo survives another interruption.
    tx = st["owner_change"]
    g, gid = tx.get("owner"), tx.get("gid")
    if tx["phase"] == "add":
        undo_add(st, tx, interrupted)
    elif tx["phase"] == "remove":
        restore_managed(st, tx)
    elif tx["phase"] == "upgrade":
        if tx.get("name"):
            restore_managed(st, tx)
        # Earlier members were committed before the next one started.
        commit_change(st, tx["vps"], ports_in_use(st))
        return
    elif tx["phase"] == "edit":
        undo_edit(st, tx, interrupted)
    elif tx["phase"] in ("takeover", "disable"):
        if tx["phase"] == "takeover":
            retire_managed(g["members"])
            front_ready(st)
        start_owner(g)
        verify_owner(g, gid)
    elif tx["phase"] == "restore":
        # A reboot between stop and resetting the boot policy can bring the
        # original back. Recheck on every retry before resuming managed nodes.
        if tx.get("starting") or tx.get("reset_boot"):
            stop_owner(g, rollback=True)
            tx["starting"] = False
            tx["reset_boot"] = True
            save_state(st)
        members = [n for n in st["nodes"] if n.get("group") == gid]
        failed = False
        for n in members:
            if not managed_present(n) or run(["docker", "start", container(n)])[0]:
                failed = True
        if members:
            front_ready(st)
        # A failing boot-policy command must not prevent restarting the
        # managed side. Keep the journal until that setting is verified too.
        if tx.get("reset_boot"):
            owner_boot(g, False)
        if failed or not all(healthy(st, n) for n in members):
            die("could not verify managed rollback; retry recovery", 6)
    else:
        die("unknown owner transaction; nothing changed", 4)
    del st["owner_change"]
    save_state(st)


def rollback_change():
    saved = load_state()
    tx = saved.get("owner_change")
    if tx and tx["phase"] != "publish":
        undo_change(saved)
        if tx["phase"] == "edit":
            print("homenet-nodes: previous settings are back", file=sys.stderr)
        elif tx["phase"] == "add":
            print("homenet-nodes: nothing was kept", file=sys.stderr)
        else:
            say("note", "previous service restored")


@contextmanager
def changing(st, vps_id, phase, **fields):
    st["owner_change"] = dict(fields, phase=phase, vps=vps_id)
    created = not os.path.isdir(STATE_DIR)
    save_state(st)
    if created:
        sync_dir(os.path.dirname(STATE_DIR))
    try:
        yield
    except (SystemExit, Exception):
        rollback_change()
        raise


def swap_in(st, vps_id, nodes, gid, grp):
    """Stage and validate the complete group before stopping its original."""
    before = ports_in_use(st)
    plan = dict(st, nodes=list(st["nodes"]))
    for n in nodes:
        reason = check_imported(plan, n)
        if reason:
            die(reason, 4)
        if not FAKE and managed_present(n):
            die("managed container name is in use", 4)
        if n["proto"] in TLS_SHARED and n["port"] == st["front_port"]:
            n["private_port"] = free_private(plan)
            n["sni_route"] = sni_route(n)
        if n.get("cert") == "kept":
            n["cert"] = "own_copy"
        plan["nodes"].append(n)
        write_config(plan, n)
        export_check(plan, n)
    capture_boot(grp)
    with changing(st, vps_id, "takeover", gid=gid, owner=grp):
        stop_owner(grp)
        for n in nodes:
            if not start_node(n) or not healthy(plan, n):
                die("managed node did not start", 6)
        front_ready(plan)
        st["nodes"] = plan["nodes"]
        st["groups"][gid] = grp
        commit_change(st, vps_id, before)
    for n in nodes:
        say("takeover", "group:" + gid, "->", n["name"])


def takeover(st, vps_id, name):
    """Take over the whole owner group, keeping names, ports and credentials."""
    ensure_docker()
    disc = discovered_nodes()
    onodes, ogroups = owners()
    if name not in disc or name not in onodes:
        die("no such node; run the discovery again", 3)
    gid = onodes[name]["group"]
    g = ogroups.get(gid)
    if not g:
        die("the owner of this node is unknown; run the discovery again", 3)
    reason = group_takeover_blocker(g, disc, onodes)
    if reason:
        die("this node's group cannot be rebuilt in Docker (%s); it can only be disabled" % reason, 4)
    if (gid in st["groups"] or name not in g["members"] or len(set(g["members"])) != len(g["members"])
            or any(not NAME.fullmatch(m) or m == "front" or find(st, m) or onodes[m].get("group") != gid
                   for m in g["members"])):
        die("conflicting group or member; run discovery again", 4)
    nodes = []
    for m in g["members"]:
        n, why = managed_from_third(m, disc[m], onodes[m])
        if not n:
            die("%s: %s" % (m, why), 4)
        n["group"] = gid
        nodes.append(n)
    grp = dict(g, members=list(g["members"]), state="taken_over",
               member_info={n["name"]: {"port": n["port"], "protocol": n["proto"]} for n in nodes})
    say("group", gid, g["type"], "members=" + ",".join(g["members"]))
    swap_in(st, vps_id, nodes, gid, grp)
    return [n["name"] for n in nodes]


# --- actions
def port_number(value):
    try:
        return int(value)
    except ValueError:
        die("invalid port")


def node_started(n):
    say("node", n["name"], n["proto"], n["port"], "running")
    if n["proto"] == "vless-reality":
        cdn = cdn_of(n.get("dest", ""))
        if cdn:
            say("hint", "reality_target_cdn", n["name"], cdn)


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
        n["runtime"] = "host"
        if "port" not in o:
            die("--port is required for the host method")
    if p in ("vmess-ws", "ss2022") and "port" not in o:
        die("--port is required for " + p)
    n["port"] = port_number(o.get("port", st["front_port"]))
    if n["name"] in discovered_nodes():
        die("a node with this name exists")
    if p == "vless-reality":
        n["sni"] = o.get("sni", "")
        n["dest"] = o.get("dest") or (n["sni"] + ":443")
    elif p in ("vless-ws-tls", "vmess-ws"):
        if p == "vless-ws-tls":
            n["host"], n["transport"] = o.get("host", ""), o.get("transport", "")
        n["path"] = o.get("path") or ("/" + secrets.token_hex(4))
    elif p in ("anytls", "hysteria2"):
        n.update({k: o[k] for k in ("sni", "host") if o.get(k)})
    check_node(st, n)
    if not host and p in TLS_SHARED and n["port"] == st["front_port"]:
        n["private_port"] = free_private(st)
    n["creds"] = new_creds(n)
    if p == "anytls" and not n.get("sni") and not n.get("host"):
        n["sni"] = neutral_host()
    before = ports_in_use(st)
    check_managed(n, new=True)
    if os.path.lexists(node_dir(n)):
        die("node directory already exists; inspect it first", 4)
    front = "private_port" in n
    with changing(st, vps_id, "add", operation="add", name=n["name"], front=front):
        tx = st["owner_change"]
        os.mkdir(node_dir(n), 0o700)
        tx["ino"] = os.lstat(node_dir(n)).st_ino
        save_state(st)
        write_config(st, n)
        if front:
            n["sni_route"] = sni_route(n)
            if n["sni_route"] in front_routes(st):
                die("SNI already routed on the shared port")
        export_check(st, n)
        edit_files(n)
        if host:
            n["unit_version"] = VERSIONS[ENGINE[p]]
        tx["new"] = n
        save_state(st)
        st["nodes"].append(n)
        if not start_node(n) or not healthy(st, n):
            if not host:
                run(["docker", "logs", "--tail", "3", container(n)])
            die("node %s did not start (port check failed)" % n["name"], 6)
        update_front(st)
        commit_change(st, vps_id, before)
    node_started(n)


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
    before = ports_in_use(st)
    m = json.loads(json.dumps(n))
    if "port" in o:
        m["port"] = port_number(o["port"])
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
    files = edit_files(edit_target(st, name), snapshot=True)
    front = bool(n.get("sni_route") or m.get("private_port"))
    with changing(st, vps_id, "edit", edit=name, front=front, files=files, digest=edit_digest(name, files)):
        candidate = dict(st, nodes=[m if x is n else x for x in st["nodes"]])
        write_config(candidate, m)
        if m.get("private_port"):
            m["sni_route"] = sni_route(m)
        export_check(candidate, m)  # before the running service is touched
        edit_files(m)
        st["owner_change"]["restart"] = True
        save_state(st)  # still describes the original node
        if not start_node(m) or not healthy(candidate, m):
            die("node %s did not start with the new settings" % name, 6)
        if front:
            front_ready(candidate)
        st["nodes"] = candidate["nodes"]
        commit_change(st, vps_id, before)
    node_started(m)


def act_remove(st, o, vps_id):
    name = o.get("name", "")
    n = find(st, name)
    if n:
        before = ports_in_use(st)
        check_managed(n)
        boot = None
        if is_host(n) and os.path.isfile(UNIT_DIR + "/" + unit_name(n)):
            boot = {"type": "systemd", "id": unit_name(n)}
            capture_boot(boot)
        ino = os.lstat(node_dir(n)).st_ino if os.path.isdir(node_dir(n)) else None
        with changing(st, vps_id, "remove", operation="remove", name=name, runtime=n.get("runtime"),
                      active=n.get("cleanup") != "failed" and was_running(n), boot=boot,
                      ino=ino, front=bool(n.get("sni_route"))):
            stop_node(n, retain=True)
            st["nodes"].remove(n)
            gid = n.get("group")
            if gid and gid in st["groups"] and not any(x.get("group") == gid for x in st["nodes"]):
                st["groups"][gid]["state"] = "removed"
            update_front(st)
            commit_change(st, vps_id, before)
        say("removed", n["name"])
        return
    disc = discovered_nodes()
    onodes, ogroups = owners()
    # A new discovery may have dropped the owner map but kept disabled rows.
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
    capture_boot(grp)
    original_ports(grp, gid)
    if not FAKE and not owner_running(grp):
        die("original service is no longer running; refresh discovery", 4)
    with changing(st, vps_id, "disable", gid=gid, owner=grp, standalone=True):
        stop_owner(grp)
        st["groups"][gid] = grp
        commit_change(st, vps_id, ())
    for m in g["members"]:
        say("removed", m)
    say("note", "disabled, nothing deleted; restore starts it again")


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
        # Disabled records can outlive the owner map.
        for cand, g in st["groups"].items():
            if name in (g.get("member_info") or {}) or name in (g.get("members") or []):
                gid = cand
                break
    g = st["groups"].get(gid)
    if not gid or not g:
        die("nothing to restore for this node", 3)
    before = ports_in_use(st)
    members = [x for x in st["nodes"] if x.get("group") == gid]
    plan = dict(st, nodes=[x for x in st["nodes"] if x.get("group") != gid])
    ports = original_ports(g, gid)
    if any(our_listener(plan, port, udp) for port, udp in ports):
        die("an original port is still in use by another managed node", 4)
    if any(is_host(x) or x["name"] not in g["members"] or not managed_present(x) for x in members):
        die("cannot verify managed group; nothing changed", 4)
    if not members and not FAKE and owner_alive(g):
        die("original service already running; refresh discovery", 4)
    with changing(st, vps_id, "restore", gid=gid, owner=g, standalone=not members):
        for m in members:
            run(["docker", "stop", container(m)], check=True)
        if members:
            front_ready(plan)
        if any(listening(port, udp) for port, udp in ports):
            die("an original port is still occupied", 6)
        st["owner_change"]["starting"] = True
        save_state(st)
        start_owner(g)
        verify_owner(g, gid)
        st["nodes"] = plan["nodes"]
        del st["groups"][gid]
        commit_change(st, vps_id, before, [m["name"] for m in members])
    for m in g.get("members", []):
        say("restored", m)


def upgrade_ready(n):
    host = is_host(n)
    state = unit_state(unit_name(n)) if host else docker_state(n)
    if state == ("active" if host else "running"):
        return True
    stopped = state in ("inactive", "failed") if host else state in ("created", "exited", "dead", "paused")
    say("node", n["name"], "skipped_stopped" if stopped else "skipped_unknown")
    return False


def upgrade_node(n, version, tx):
    # Replacing a unit does not change its enablement. A recreated container
    # needs an explicit policy, including when recovering after interruption.
    if is_host(n):
        return start_host(n, version, enable=False)
    return start_node(n, version, policy=tx.get("restart_policy", "unless-stopped"))


def act_upgrade(st, o, vps_id):
    before = ports_in_use(st)
    with changing(st, vps_id, "upgrade", operation="upgrade"):
        tx = st["owner_change"]
        for n in st["nodes"]:
            if n.get("cleanup") == "failed":
                say("node", n["name"], "skipped_cleanup_failed")
                continue
            eng, host = ENGINE[n["proto"]], is_host(n)
            want = VERSIONS[eng] if host else IMAGES[eng]
            old = n.get("bin_version" if host else "image", "")
            if old == want:
                say("node", n["name"], "current")
                continue
            if not upgrade_ready(n):
                continue
            check_managed(n)
            if host:
                install_bin(eng, want)
            else:
                run(["docker", "pull", want], check=True)
            # Pull/install can be slow. Recheck ownership, the current Docker
            # policy and finally the live state before recording a restart.
            check_managed(n)
            policy = None if host else restart_policy(container(n))
            if policy == "":
                say("node", n["name"], "skipped_unknown")
                continue
            if not upgrade_ready(n):
                continue
            tx.update(name=n["name"], active=True, restart_policy=policy)
            save_state(st)
            started = upgrade_node(n, want, tx)
            if started and healthy(st, n):
                say_upgrade(n["name"], "upgraded", VERSIONS[eng])
            else:
                n["bin_version" if host else "image"] = old
                if old and (not host or os.path.exists(host_bin(eng, old))):
                    ok = upgrade_node(n, old, tx)
                    say_upgrade(n["name"], "upgrade_failed_rolled_back" if ok and healthy(st, n) else "upgrade_failed_rollback_failed")
                else:
                    say_upgrade(n["name"], "upgrade_failed_no_previous_image")
            for key in ("name", "active", "restart_policy"):
                tx.pop(key, None)
            save_state(st)
        update_front(st, upgrade=True)
        commit_change(st, vps_id, before)
    # Report a failed rollback even when other nodes succeeded.
    up = [e for e in UPGRADE_EVENTS if e[1] == "upgraded"]
    back = [e for e in UPGRADE_EVENTS if e[1] == "upgrade_failed_rolled_back"]
    bad = [e for e in UPGRADE_EVENTS if e[1] in ("upgrade_failed_rollback_failed", "upgrade_failed_no_previous_image")]
    say("upgrade_summary", "upgraded=%d" % len(up), "rolled_back=%d" % len(back), "failed=%d" % len(bad))
    if bad:
        # Stay within the router's 256-byte error tail.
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


def act_front(st, o, vps_id):
    port = port_number(o.get("port", ""))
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
    """Forget one disabled member without touching the original service."""
    sg = dict(st["groups"].get(gid) or {})
    before = ports_in_use(st)
    info = dict(sg.get("member_info") or {})
    info.pop(name, None)
    members = [m for m in (sg.get("members") or []) if m != name]
    if info or members:
        for key, value in (("member_info", info), ("members", members)):
            if value:
                sg[key] = value
            else:
                sg.pop(key, None)
        st["groups"][gid] = sg
    else:
        st["groups"].pop(gid, None)
    drop_records([name])
    say("removed", name)
    update_front(st)
    save_state(st)
    fw_sync(st, before)
    say("exported", write_export(st, vps_id))


def reconcile_disabled(st):
    """Clear a disable only on fresh discovery and confirmed owner liveness."""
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
            continue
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


def act_list(st, o, vps_id, recovered=False):
    reconcile_disabled(st)
    fw_retry(ports_in_use(st))
    # A recovery refresh must not replace the synced pair with buffered files.
    say("exported", write_export(st, vps_id, durable=recovered, announce=True))


# --- main
def main():
    act, o = parse(ARGS)
    vps_id = o["vps-id"]
    os.makedirs(os.path.dirname(LOCK), mode=0o700, exist_ok=True)
    if os.path.isdir(LOCK):
        die("old node lock directory; finish migration with v3.0.3 before managing nodes", 4)
    lockfd = os.open(LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        die("another node operation is running", 9)
    try:
        st = load_state()
        # Under the lock only a killed writer can leave an uncommitted temp
        # snapshot. A partial write must never be replayed as an operation.
        if os.path.lexists(STATE + ".tmp"):
            os.unlink(STATE + ".tmp")
        if (any(os.path.lexists(DEPLOY_DIR + "/node.%s.json" % p) for p in OLD_FRAGMENT_PROTOS)
                or any(n.get("origin", "").startswith("host:") for n in st["nodes"])):
            die("old one-click host state; migrate or remove with v3.0.3 before managing nodes", 4)
        require_current_front()
        tx = st.get("owner_change")
        if tx:
            if tx["vps"] != vps_id:
                die("owner recovery belongs to another VPS", 4)
            try:
                if tx["phase"] == "publish":
                    publish_change(st, vps_id, resume=True)
                else:
                    undo_change(st, interrupted=True)
            except (SystemExit, Exception):
                die("node recovery unfinished; retry list on this VPS", 6)
            say("note", "recovered interrupted node operation")
            if act != "list":
                die("node state changed during recovery; refresh before retrying", 4)
        if act == "list":
            act_list(st, o, vps_id, bool(tx))
        else:
            actions = {"add": act_add, "edit": act_edit, "remove": act_remove, "upgrade": act_upgrade,
                       "takeover": act_takeover, "front": act_front, "restore": act_restore}
            actions[act](st, o, vps_id)
    finally:
        fcntl.flock(lockfd, fcntl.LOCK_UN)
        os.close(lockfd)
    say("done")


main()
PY
