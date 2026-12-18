# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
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
