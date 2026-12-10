#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# HomeNetwork Toolkit: discover existing proxy nodes on this VPS (v2.2.0).
#
# Pushed to the VPS by the router (task_start_vps_discover, Nezha MCP
# fs.write) as /var/lib/homenet-deploy/discover-nodes.sh and run by
# server.exec with a fixed command:
#   discover-nodes.sh --vps-id ID --region R
#
# It finds proxy servers that are already running here, whoever installed
# them (a third-party script, by hand, or in a Docker container), reads their
# server configuration and writes the CLIENT side of every node it can use to
#   /etc/homenet-export/discovered.v1.json   (0600, atomic)
# and, VPS-local only, which service / container / process owns each node
#   /var/lib/homenet-deploy/discovered-owners.json   (0600; no credential,
#   read by node-manager.sh for takeover / disable; v2.3.0)
# in the homenet.node-export v1 format (docs/nezha-export.md; the router
# validates it exactly like nodes.v1.json). It never writes anything else
# no service, no unit, no firewall, no container is created, changed,
# restarted or removed, and the configurations are only read.
#
# What leaves this host: protocol, port, the address to dial, and the
# client credential of each inbound (UUID / password, the Reality PUBLIC key
# derived here from the server's private key, short id, SNI, transport,
# path, Host header, the sha256 pin of a self-signed certificate). Never a
# private key, a certificate or key file, an ACME account or a panel login.
#
# Sources (read-only):
#   - running xray / v2ray / sing-box processes: the -c / -config / -confdir
#     argument (JSON, a directory of *.json, or "run -c"), host processes
#     and processes inside containers alike (through /proc/<pid>/root);
#   - Docker containers (docker ps): the container's own config path,
#     reached through /proc/<pid>/root of its process;
#   - node-manager host-node files are skipped (config
#     /etc/homenet-nodes/<name>/config.json) and so are HomeNet's own Docker
#     nodes (config /etc/hn/config.json). The retired one-click files under
#     /etc/homenet-xray/ are discovered like any other third-party service.
# Supported inbounds (anything else is listed as skipped with a reason):
#   xray / v2ray: vless + reality (tcp, vision or none), vless + tls over
#     ws / xhttp, vmess (tcp / ws / http, tls or none), hysteria2;
#   sing-box: anytls, hysteria2, vless + reality (tcp), vless + tls over ws.
# A Reality public key is derived with the xray / sing-box binary that runs
# the node (`xray x25519 -i`, `sing-box generate reality-keypair` cannot
# derive, so xray is required for sing-box Reality: otherwise skipped).
# Reality nodes of Xray 1.x / v2ray servers get mlkem off (they refuse the
# X25519MLKEM768 key share the router sends by default).
# A TLS certificate that is not publicly trusted is pinned: for hysteria2
# the leaf sha256 is the required pin; for anytls / vless-ws-tls the leaf
# sha256 goes to ca_sha256 only when the certificate is self-signed.
#
# Output (stdout, no secret): one "homenet-discover: node <name> <protocol>
# <port> <source>" line per exported node, one "homenet-discover: skip
# <protocol> <port> <reason>" line per unusable inbound, then
# "homenet-discover: exported N" and "homenet-discover: done".
# HOMENET_DEPLOY_ROOT prefixes the output path and HOMENET_DISCOVER_ROOT the
# host configuration paths read (tests only; both empty in production).

set -eu
umask 077
export LC_ALL=C

R="${HOMENET_DEPLOY_ROOT:-}"
OUT_DIR="$R/etc/homenet-export"
OUT="$OUT_DIR/discovered.v1.json"
MAX_NODES=16

die() { echo "homenet-discover: error: $*" >&2; exit 1; }

VPS_ID="" REGION="" SCAN_DISK=0 SCAN_JSON=""
while [ $# -gt 0 ]; do
	case "$1" in
	--vps-id) [ $# -ge 2 ] || die "--vps-id needs a value"; VPS_ID=$2; shift 2 ;;
	--region) [ $# -ge 2 ] || die "--region needs a value"; REGION=$2; shift 2 ;;
	--scan-disk) SCAN_DISK=1; shift ;;
	--scan-json) [ $# -ge 2 ] || die "--scan-json needs a value"; SCAN_JSON=$2; shift 2 ;;
	*) die "unknown argument" ;;
	esac
done
case "$VPS_ID" in ''|*[!0-9]*|0*) die "invalid --vps-id" ;; esac
case "$REGION" in HK|TW|JP|SG|US|KR|GB|DE) ;; *) die "invalid --region" ;; esac
# Dependency check (before anything is written): python3 >= 3.7 with the
# standard modules used below, ip, ss and openssl. Missing ones are listed in
# one line; exit 10.
missing=""
for c in python3 ip ss openssl; do command -v "$c" >/dev/null 2>&1 || missing="$missing $c"; done
if command -v python3 >/dev/null 2>&1 && ! python3 -c 'import sys, base64, hashlib, json, os, re, shutil, subprocess, time; sys.exit(sys.version_info < (3, 7))' 2>/dev/null; then
	missing="$missing python3>=3.7"
fi
if [ -n "$missing" ]; then
	echo "homenet-discover: missing_dependency$missing" >&2
	exit 10
fi
# Public IPv4 the clients dial (same rule as deploy-node.sh): the source
# address of the route to a documentation address. Empty: no node exported.
SERVER=$(ip -4 route get 192.0.2.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}' || true)

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
TMP="$OUT.tmp"

# v4.0.0: the disk scan is manual (--scan-disk = default roots, --scan-json = a
# user-supplied JSON spec). Without a switch no disk is walked at all.
DISK_SPEC=""
if [ -n "$SCAN_JSON" ]; then
	[ -r "$SCAN_JSON" ] || die "cannot read --scan-json file"
	DISK_SPEC=$(cat "$SCAN_JSON")
elif [ "$SCAN_DISK" = 1 ]; then
	DISK_SPEC='{"roots":["/etc","/opt","/usr/local/etc","/srv"]}'
fi
rc=0
HOMENET_SERVER="$SERVER" HOMENET_VPS_ID="$VPS_ID" HOMENET_REGION="$REGION" HOMENET_ROOT="${HOMENET_DISCOVER_ROOT:-}" \
HOMENET_MAX="$MAX_NODES" HOMENET_OWNERS="$R/var/lib/homenet-deploy/discovered-owners.json" \
HOMENET_DISCOVERY="$R/var/lib/homenet-deploy/discovery.v2.json" HOMENET_OLD_DISCOVERED="$OUT" \
HOMENET_DISK_SPEC="$DISK_SPEC" python3 - "$TMP" <<'PY' || rc=$?
import hashlib, json, os, re, shlex, shutil, subprocess, sys, tempfile, time

root = os.environ.get("HOMENET_ROOT", "")
server = os.environ.get("HOMENET_SERVER", "")
vps_id = int(os.environ["HOMENET_VPS_ID"])
region = os.environ["HOMENET_REGION"]
max_nodes = int(os.environ["HOMENET_MAX"])
out_path = sys.argv[1]

def say(*a):
    print("homenet-discover:", *a, flush=True)

RE_UUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
RE_PUB = re.compile(r"^[A-Za-z0-9_-]{43}$")
RE_SID = re.compile(r"^([0-9a-fA-F]{2}){0,8}$")
RE_DOMAIN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
RE_PATH = re.compile(r"^/[A-Za-z0-9._/-]{0,63}$")  # mirror of vault.ValidWSPath (plus the // and .. checks in ws_path())
BAD_WORDS = ("acme", "cert", "priv", "key", "fullchain", "begin")

def ws_path(s):
    return isinstance(s, str) and bool(RE_PATH.match(s)) and "//" not in s and ".." not in s

def neutral(s):
    low = s.lower()
    return not any(w in low for w in BAD_WORDS)

def domain(s):
    return isinstance(s, str) and bool(RE_DOMAIN.match(s)) and not re.match(r"^[0-9.]+$", s)

def port_of(v):
    try:
        p = int(v)
    except (TypeError, ValueError):
        return None
    return p if 1 <= p <= 65535 else None

# ---------------------------------------------------------------- sources
def proc_cmdline(pid):
    try:
        with open("/proc/%s/cmdline" % pid, "rb") as f:
            return [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
    except OSError:
        return []

def proc_exe(pid):
    try:
        return os.readlink("/proc/%s/exe" % pid)
    except OSError:
        return ""

def container_of(pid):
    try:
        with open("/proc/%s/cgroup" % pid) as f:
            cg = f.read()
    except OSError:
        return ""
    m = re.search(r"(?:docker[-/]|/docker/)([0-9a-f]{64})", cg)
    return m.group(1)[:12] if m else ""

def config_args(argv):
    """the config files / directories named on a server command line"""
    out, i = [], 0
    while i < len(argv):
        a = argv[i]
        # xray / v2ray: -c / -config / -confdir; sing-box: -c / --config, -C / --config-directory (-D is the working directory)
        for flag in ("-c", "-config", "--config", "-confdir", "--confdir", "-C", "--config-directory"):
            if a == flag and i + 1 < len(argv):
                out.append(argv[i + 1]); i += 1; break
            if a.startswith(flag + "="):
                out.append(a.split("=", 1)[1]); break
        i += 1
    return out

def kind_of(argv, exe):
    names = " ".join([os.path.basename(exe)] + [os.path.basename(argv[0])] if argv else [os.path.basename(exe)]).lower()
    if "sing-box" in names or "singbox" in names:
        return "sing-box"
    if "xray" in names:
        return "xray"
    if "v2ray" in names:
        return "v2ray"
    return ""

def load_json_files(base, paths):
    """parsed JSON documents (dict) from files or *.json directories below base"""
    docs = []
    for p in paths:
        full = base + p if p.startswith("/") else p
        try:
            if os.path.isdir(full):
                files = sorted(os.path.join(full, n) for n in os.listdir(full) if n.endswith(".json"))
            else:
                files = [full]
            for fp in files[:32]:
                if os.path.getsize(fp) > 1 << 20:
                    continue
                with open(fp) as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    docs.append((p if not os.path.isdir(full) else os.path.join(p, os.path.basename(fp)), d))
        except (OSError, ValueError):
            continue
    return docs

HOMENET_CONF = ("/etc/homenet-nodes/",)   # node-manager host nodes; /etc/homenet-xray is retired and discovered

def unit_of(pid):
    """the systemd service owning pid ("" when none)"""
    try:
        with open("/proc/%s/cgroup" % pid) as f:
            cg = f.read()
    except OSError:
        return ""
    m = re.search(r"/system\.slice/([A-Za-z0-9@._-]+\.service)", cg)
    return m.group(1) if m else ""

def owner_of(pid, cont, argv):
    """(type, id, restore info) of what keeps the node running"""
    if cont:
        return "docker", cont, {}
    u = unit_of(pid)
    if u:
        return "systemd", u, {}
    try:
        cwd = os.readlink("/proc/%s/cwd" % pid)
    except OSError:
        cwd = "/"
    return "process", str(pid), {"argv": argv, "cwd": cwd}

def sources():
    # test seam: HOMENET_DISCOVER_SOURCES = lines "kind|container|base|cfg[,cfg]|binary[|owner_type:owner_id]"
    fixed = os.environ.get("HOMENET_DISCOVER_SOURCES", "")
    if fixed:
        for line in fixed.splitlines():
            k, c, b, cf, bi, ow = (line.split("|") + ["", "", "", "", "", ""])[:6]
            ot, _, oi = ow.partition(":")
            if not ot:
                ot, oi = ("docker", c) if c else ("process", "1")
            yield k, c, b, [x for x in cf.split(",") if x], bi, "0", (ot, oi, {})
        return
    seen = set()
    for pid in sorted((p for p in os.listdir("/proc") if p.isdigit()), key=int):
        argv = proc_cmdline(pid)
        exe = proc_exe(pid)
        kind = kind_of(argv, exe)
        if not kind:
            continue
        cfgs = config_args(argv)
        if not cfgs and kind == "sing-box":
            continue
        if not cfgs:
            cfgs = ["/usr/local/etc/xray/config.json", "/etc/xray/config.json"]
        cont = container_of(pid)
        base = "/proc/%s/root" % pid if cont else root
        try:
            cwd = os.readlink("/proc/%s/cwd" % pid)
        except OSError:
            cwd = "/"
        cfgs = [c if c.startswith("/") else os.path.normpath(os.path.join(cwd, c)) for c in cfgs]
        key = (cont, tuple(cfgs))
        if key in seen:
            continue
        seen.add(key)
        if not cont and any(c.startswith(HOMENET_CONF) for c in cfgs):
            continue
        # v2.3.0: HomeNet's own Docker nodes (node-manager.sh: /etc/hn/config.json)
        if cont and any(c.startswith("/etc/hn/") for c in cfgs):
            continue
        binary = ("/proc/%s/root" % pid + exe) if cont else exe
        yield kind, cont, base, cfgs, binary, pid, owner_of(pid, cont, argv)

# ---------------------------------------------------------------- helpers
def run(argv, data=None):
    try:
        r = subprocess.run(argv, input=data, capture_output=True, timeout=10)
        return r.returncode, r.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""

XRAY_HOST = shutil.which("xray") or ""

def xray_major(binary):
    """major version of an xray / v2ray binary (0 when unknown)"""
    if not binary or not os.path.exists(binary):
        return 0
    rc, out = run([binary, "version"])
    m = re.search(r"(?:Xray|V2Ray) (\d+)\.", out) if rc == 0 else None
    return int(m.group(1)) if m else 0


def reality_public(priv, binary, kind):
    """derive the public key from the private key on this host (never output)"""
    for b in ([binary] if kind != "sing-box" else []) + ([XRAY_HOST] if XRAY_HOST else []):
        if not b or not os.path.exists(b):
            continue
        rc, out = run([b, "x25519", "-i", priv])
        if rc == 0:
            for line in out.splitlines():
                k, _, v = line.partition(":")
                k = k.strip().lower()
                # xray < 25: "Public key"; xray >= 25: "Password (PublicKey)" (never PrivateKey / Hash32)
                if k in ("public key", "password", "public", "password (publickey)") or "publickey" in k.replace(" ", ""):
                    v = v.strip()
                    if RE_PUB.match(v):
                        return v
    return ""

def cert_info(base, path):
    """(leaf sha256 hex, self_signed) of a PEM certificate, or (None, None)"""
    full = base + path if path and path.startswith("/") else path
    try:
        with open(full) as f:
            pem = f.read(200000)
    except (OSError, TypeError):
        return None, None
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
    if not m:
        return None, None
    import base64
    der = base64.b64decode("".join(m.group(1).split()))
    fp = hashlib.sha256(der).hexdigest()
    rc, out = run(["openssl", "x509", "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"], data=pem.encode())
    self_signed = None
    if rc == 0:
        subj = iss = None
        for line in out.splitlines():
            if line.startswith("subject="):
                subj = line[8:].strip()
            elif line.startswith("issuer="):
                iss = line[7:].strip()
        self_signed = subj is not None and subj == iss
    return fp, self_signed

def cert_names(base, path):
    """DNS names of a PEM certificate (SAN, else CN)"""
    full = base + path if path and path.startswith("/") else path
    try:
        with open(full, "rb") as f:
            pem = f.read(200000)
    except (OSError, TypeError):
        return []
    rc, out = run(["openssl", "x509", "-noout", "-ext", "subjectAltName", "-subject", "-nameopt", "RFC2253"], data=pem)
    names = re.findall(r"DNS:([A-Za-z0-9.*-]+)", out) if rc == 0 else []
    if not names:
        m = re.search(r"CN=([A-Za-z0-9.-]+)", out)
        names = [m.group(1)] if m else []
    return [n for n in names if domain(n)]

# ---------------------------------------------------------------- xray / v2ray
def xray_inbounds(doc, base, binary, kind):
    for ib in doc.get("inbounds") or []:
        if not isinstance(ib, dict):
            continue
        proto = ib.get("protocol", "")
        port = port_of(ib.get("port"))
        ss = ib.get("streamSettings") or {}
        net = ss.get("network") or "tcp"
        sec = ss.get("security") or "none"
        st = ib.get("settings") or {}
        clients = [c for c in (st.get("clients") or []) if isinstance(c, dict)]
        label = "%s:%s" % (proto or "?", ib.get("port"))
        if port is None:
            yield None, (proto or "?", "?", "port_not_fixed"); continue
        if proto == "vless" and sec == "reality" and net in ("tcp", "raw"):
            rs = ss.get("realitySettings") or {}
            priv = rs.get("privateKey", "")
            sni = next((s for s in rs.get("serverNames") or [] if domain(s)), "")
            sid = next((s for s in rs.get("shortIds") or [] if isinstance(s, str) and RE_SID.match(s)), "")
            c = next((c for c in clients if RE_UUID.match(str(c.get("id", "")))), None)
            if not c:
                yield None, ("vless-reality", port, "no_client"); continue
            pub = reality_public(priv, binary, kind) if priv else ""
            if not pub:
                yield None, ("vless-reality", port, "public_key_not_derivable"); continue
            f = {"protocol": "vless-reality", "port": str(port), "uuid": c["id"].lower(), "public_key": pub, "fingerprint": "chrome"}
            if sni: f["sni"] = sni
            if sid: f["short_id"] = sid.lower()
            if c.get("flow") == "xtls-rprx-vision": f["flow"] = "xtls-rprx-vision"
            elif c.get("flow"): yield None, ("vless-reality", port, "unsupported_flow"); continue
            # Xray 1.x (and v2ray) servers refuse the X25519MLKEM768 key share
            # the router sends by default (vault field mlkem, absent = on)
            if kind == "v2ray" or 0 < xray_major(binary) < 25:
                f["mlkem"] = "off"
            yield f, None
        elif proto == "vless" and sec == "tls" and net in ("ws", "xhttp", "splithttp"):
            tr = "xhttp" if net in ("xhttp", "splithttp") else "ws"
            opt = ss.get("wsSettings" if tr == "ws" else ("xhttpSettings" if "xhttpSettings" in ss else "splithttpSettings")) or {}
            path = opt.get("path") or "/"
            host = opt.get("host") or (opt.get("headers") or {}).get("Host") or ""
            tls = ss.get("tlsSettings") or {}
            certs = tls.get("certificates") or []
            names = cert_names(base, certs[0].get("certificateFile")) if certs and isinstance(certs[0], dict) else []
            host = host or tls.get("serverName") or (names[0] if names else "")
            c = next((c for c in clients if RE_UUID.match(str(c.get("id", "")))), None)
            if not c:
                yield None, ("vless-ws-tls", port, "no_client"); continue
            if not domain(host) or "*" in host:
                yield None, ("vless-ws-tls", port, "no_host_name"); continue
            if not ws_path(path) or not neutral(path):
                yield None, ("vless-ws-tls", port, "unsupported_path"); continue
            f = {"protocol": "vless-ws-tls", "port": str(port), "uuid": c["id"].lower(), "host": host, "path": path,
                 "transport": tr, "fingerprint": "chrome", "server": host}
            if certs and isinstance(certs[0], dict):
                fp, self_signed = cert_info(base, certs[0].get("certificateFile"))
                if self_signed:
                    f["ca_sha256"] = fp
            yield f, None
        elif proto == "vmess":
            c = next((c for c in clients if RE_UUID.match(str(c.get("id", ""))) and int(c.get("alterId", 0) or 0) == 0), None)
            if not c:
                yield None, ("vmess", port, "no_aead_client"); continue
            # xray "http" is HTTP/2 (not supported by the router's vmess); the
            # router's "http" is HTTP/1.1 obfuscation = xray tcp + header type http
            if net not in ("tcp", "raw", "ws"):
                yield None, ("vmess", port, "unsupported_network"); continue
            hdr = (ss.get("tcpSettings") or {}).get("header") or {}
            nw = "ws" if net == "ws" else ("http" if hdr.get("type") == "http" else "tcp")
            f = {"protocol": "vmess", "port": str(port), "uuid": c["id"].lower(), "network": nw}
            if sec == "tls":
                f["tls"] = "true"
                sn = (ss.get("tlsSettings") or {}).get("serverName", "")
                if domain(sn): f["sni"] = sn
            elif sec not in ("none", ""):
                yield None, ("vmess", port, "unsupported_security"); continue
            if nw in ("ws", "http"):
                o = (ss.get("wsSettings") or {}) if nw == "ws" else (hdr.get("request") or {})
                p = o.get("path") or "/"
                if isinstance(p, list): p = p[0] if p else "/"
                if not ws_path(p):
                    yield None, ("vmess", port, "unsupported_path"); continue
                f["path"] = p
                h = o.get("host") or (o.get("headers") or {}).get("Host") or ""
                if isinstance(h, list): h = h[0] if h else ""
                if domain(h): f["host"] = h
            yield f, None
        elif proto == "hysteria" and (st.get("version") == 2 or (ss.get("hysteriaSettings") or {}).get("version") == 2):
            auth = next((c.get("auth") for c in (st.get("clients") or []) if isinstance(c, dict) and c.get("auth")), "")
            certs = (ss.get("tlsSettings") or {}).get("certificates") or []
            fp, _ = cert_info(base, certs[0].get("certificateFile")) if certs and isinstance(certs[0], dict) else (None, None)
            if not auth:
                yield None, ("hysteria2", port, "no_client"); continue
            if not fp:
                yield None, ("hysteria2", port, "certificate_unreadable"); continue
            names = cert_names(base, certs[0].get("certificateFile"))
            f = {"protocol": "hysteria2", "port": str(port), "password": auth, "fingerprint": fp}
            if names: f["sni"] = names[0]
            yield f, None
        elif proto in ("dokodemo-door", "socks", "http", "mixed", "tunnel", "api"):
            continue
        else:
            yield None, (proto or "?", port, "unsupported_%s_%s_%s" % (proto or "unknown", net, sec))

# ---------------------------------------------------------------- sing-box
def singbox_inbounds(doc, base, binary):
    for ib in doc.get("inbounds") or []:
        if not isinstance(ib, dict):
            continue
        t = ib.get("type", "")
        port = port_of(ib.get("listen_port"))
        users = [u for u in (ib.get("users") or []) if isinstance(u, dict)]
        tls = ib.get("tls") or {}
        if t in ("direct", "mixed", "socks", "http", "tun", "redirect", "tproxy"):
            continue
        if port is None:
            yield None, (t or "?", "?", "port_not_fixed"); continue
        cert_path = tls.get("certificate_path") or ""
        if t == "anytls":
            pw = next((u.get("password") for u in users if u.get("password")), "")
            if not pw:
                yield None, ("anytls", port, "no_client"); continue
            if not tls.get("enabled"):
                yield None, ("anytls", port, "tls_disabled"); continue
            f = {"protocol": "anytls", "port": str(port), "password": pw, "fingerprint": "chrome"}
            sn = tls.get("server_name") or ""
            names = cert_names(base, cert_path) if cert_path else []
            sn = sn if domain(sn) else (names[0] if names else "")
            if sn: f["sni"] = sn
            if cert_path:
                fp, self_signed = cert_info(base, cert_path)
                if self_signed:
                    f["ca_sha256"] = fp
            yield f, None
        elif t == "hysteria2":
            pw = next((u.get("password") for u in users if u.get("password")), "")
            fp, _ = cert_info(base, cert_path) if cert_path else (None, None)
            if not pw:
                yield None, ("hysteria2", port, "no_client"); continue
            if not fp:
                yield None, ("hysteria2", port, "certificate_unreadable"); continue
            if ib.get("obfs"):
                yield None, ("hysteria2", port, "obfs_not_supported"); continue
            f = {"protocol": "hysteria2", "port": str(port), "password": pw, "fingerprint": fp}
            names = cert_names(base, cert_path)
            sn = tls.get("server_name") or (names[0] if names else "")
            if domain(sn): f["sni"] = sn
            yield f, None
        elif t == "vless":
            u = next((u for u in users if RE_UUID.match(str(u.get("uuid", "")))), None)
            tr = (ib.get("transport") or {}).get("type", "")
            re_ = tls.get("reality") or {}
            if not u:
                yield None, ("vless", port, "no_client"); continue
            if re_.get("enabled") and not tr:
                priv = re_.get("private_key", "")
                pub = reality_public(priv, binary, "sing-box") if priv else ""
                if not pub:
                    yield None, ("vless-reality", port, "public_key_not_derivable"); continue
                f = {"protocol": "vless-reality", "port": str(port), "uuid": u["uuid"].lower(), "public_key": pub, "fingerprint": "chrome"}
                sn = tls.get("server_name") or ""
                if domain(sn): f["sni"] = sn
                sid = next((s for s in re_.get("short_id") or [] if isinstance(s, str) and RE_SID.match(s)), "")
                if sid: f["short_id"] = sid.lower()
                if u.get("flow") == "xtls-rprx-vision": f["flow"] = "xtls-rprx-vision"
                yield f, None
            elif tls.get("enabled") and tr == "ws":
                o = ib.get("transport") or {}
                path = o.get("path") or "/"
                host = (o.get("headers") or {}).get("Host") or tls.get("server_name") or ""
                if not domain(host) or not ws_path(path) or not neutral(path):
                    yield None, ("vless-ws-tls", port, "no_host_name_or_path"); continue
                f = {"protocol": "vless-ws-tls", "port": str(port), "uuid": u["uuid"].lower(), "host": host, "path": path,
                     "transport": "ws", "fingerprint": "chrome", "server": host}
                if cert_path:
                    fp, self_signed = cert_info(base, cert_path)
                    if self_signed:
                        f["ca_sha256"] = fp
                yield f, None
            else:
                yield None, ("vless", port, "unsupported_transport")
        else:
            yield None, (t or "?", port, "unsupported_" + (t or "unknown"))

# ---------------------------------------------------------------- systemd / docker / disk sources
def parse_execstart(value):
    m = re.search(r"argv\[\]=(.*?)(?:\s*;\s*|$)", value)
    if not m:
        return []
    try:
        return shlex.split(m.group(1))
    except ValueError:
        return []


def norm_cfg(cfg, cwd):
    if not cfg.startswith("/"):
        cfg = os.path.normpath(os.path.join(cwd or "/", cfg))
    return cfg


def systemd_obs():
    """every service unit with its effective start command (running or not)"""
    fixed = os.environ.get("HOMENET_DISCOVER_UNITS", "")
    if fixed:
        for line in fixed.splitlines():
            parts = line.split("|")
            if len(parts) < 4:
                continue
            unit, state, cwd, argv = parts[0], parts[1], parts[2], parts[3]
            unit_path = parts[4] if len(parts) > 4 else ""
            try:
                av = shlex.split(argv)
            except ValueError:
                av = argv.split()
            yield {"source": "systemd", "unit": unit, "state": state, "cwd": cwd, "argv": av,
                   "unit_path": unit_path, "kind": kind_of(av, av[0] if av else "")}
        return
    rc, out = run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"])
    if rc != 0 or not out.strip():
        return
    for line in out.splitlines():
        name = (line.split() or [""])[0]
        if not name.endswith(".service") or name.startswith(("homenet-node-", "homenet-acme-")):
            continue
        rc, show = run(["systemctl", "show", name, "-p", "ActiveState", "-p", "WorkingDirectory", "-p", "ExecStart", "-p", "FragmentPath"])
        if rc != 0:
            continue
        vals = {}
        for l in show.splitlines():
            k, sep, v = l.partition("=")
            if sep:
                vals.setdefault(k, v)
        av = parse_execstart(vals.get("ExecStart", ""))
        if not av:
            continue
        yield {"source": "systemd", "unit": name,
               "state": "running" if vals.get("ActiveState") == "active" else "stopped",
               "cwd": vals.get("WorkingDirectory", ""), "argv": av, "kind": kind_of(av, av[0]),
               "unit_path": vals.get("FragmentPath", "")}


def docker_obs(alias):
    """all containers (running and stopped): identity, entrypoint, mounts, ports"""
    fixed = os.environ.get("HOMENET_DISCOVER_DOCKER", "")
    docs = []
    if fixed:
        try:
            with open(fixed) as fh:
                docs = json.load(fh)
        except (OSError, ValueError):
            docs = []
        if isinstance(docs, dict):
            docs = [docs]
    else:
        rc, out = run(["docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}"])
        if rc != 0:
            return []
        for cid in out.split():
            rc, js = run(["docker", "inspect", cid])
            if rc != 0:
                continue
            try:
                d = json.loads(js)
            except ValueError:
                continue
            docs.extend(d if isinstance(d, list) else [d])
    out = []
    for d in docs:
        cid = str(d.get("Id") or "")
        if not cid:
            continue
        alias[cid[:12]] = cid
        name = str(d.get("Name") or "").lstrip("/")
        state = d.get("State") or {}
        running = bool(state.get("Running"))
        pid = state.get("Pid") or 0
        cfg = d.get("Config") or {}
        argv = []
        for part in (cfg.get("Entrypoint"), cfg.get("Cmd")):
            if isinstance(part, str):
                argv.append(part)
            elif isinstance(part, list):
                argv.extend(str(x) for x in part)
        labels = ((d.get("Config") or {}).get("Labels") or {})
        if any(str(k).startswith("homenet.") for k in labels):
            continue                      # homeNet's own containers (node / front)
        mounts = d.get("Mounts") or []
        if any((m.get("Destination") or "") == "/etc/hn" or (m.get("Destination") or "").startswith("/etc/hn/")
               for m in mounts):
            continue                      # homeNet's own Docker node (state dir mounted at /etc/hn)
        base = ("/proc/%s/root" % pid) if running and pid else ""
        mounts_map = [{"destination": (m.get("Destination") or ""), "source": (m.get("Source") or "")}
                      for m in mounts if m.get("Destination") and m.get("Source")]
        view = ""
        try:
            view = tempfile.mkdtemp(prefix="hn-docker-view-")
            for m in mounts_map:
                dst = m["destination"].rstrip("/")
                if not dst:
                    continue
                target = view + dst
                try:
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    os.symlink(m["source"], target)
                except OSError:
                    pass
        except OSError:
            view = ""
        raw = config_args(argv) or ["/usr/local/etc/xray/config.json", "/etc/xray/config.json"]
        mapped = []
        for c in raw:
            if not c.startswith("/"):
                c = "/" + c
            host = ""
            for m in mounts:
                dst = (m.get("Destination") or "").rstrip("/")
                src = m.get("Source") or ""
                if not dst:
                    continue
                if c == dst:
                    host = src
                    break
                if c.startswith(dst + "/"):
                    host = src + c[len(dst):]
                    break
            if not host and base and os.path.exists(base + c):
                host = base + c
            if host:
                mapped.append(host)
        binary = ""
        if base and argv and argv[0].startswith("/") and os.path.exists(base + argv[0]):
            binary = base + argv[0]
        ports = {}
        for spec, lst in ((d.get("NetworkSettings") or {}).get("Ports") or {}).items():
            if isinstance(lst, list) and lst and isinstance(lst[0], dict):
                ports[spec] = str(lst[0].get("HostPort") or "")
        for spec, lst in ((d.get("HostConfig") or {}).get("PortBindings") or {}).items():
            if isinstance(lst, list) and lst and isinstance(lst[0], dict) and spec not in ports:
                ports[spec] = str(lst[0].get("HostPort") or "")
        out.append({"source": "docker", "container": cid, "name": name,
                    "state": "running" if running else "stopped", "kind": kind_of(argv, argv[0] if argv else ""),
                    "base": base, "cfgs": mapped, "cfg_raw": raw, "cfg_container": raw, "binary": binary, "ports": ports,
                    "pid": pid, "mounts": len(mounts), "mounts_map": mounts_map, "view": view,
                    "restart": str(((d.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") or "")})
    return out


EXCLUDE_DIRS = {"homenet-nodes", "homenet-export", "homenet-deploy", "archive", "archives", "backups",
                "backup", "cache", "docker", "containers", "node_modules", ".git"}


def disk_scan():
    """manual JSON/disk candidate scan with hard budgets; None when not requested"""
    raw = os.environ.get("HOMENET_DISK_SPEC", "")
    if not raw:
        return None
    try:
        spec = json.loads(raw)
    except ValueError:
        return {"requested": True, "partial": True, "reasons": ["bad_spec"], "roots": [], "budgets": {},
                "files": 0, "bytes": 0, "candidates": []}
    roots = [str(x) for x in (spec.get("roots") or [])]
    b = spec.get("budgets") or {}
    max_depth = int(b.get("max_depth", 4))
    max_files = int(b.get("max_files", 2000))
    max_bytes = int(b.get("max_bytes", 8 << 20))
    max_file = int(b.get("max_file_bytes", 1 << 20))
    max_sec = float(b.get("max_seconds", 20))
    started = time.monotonic()
    files = read = 0
    partial = False
    reasons = []
    cands = []
    for root in roots:
        if root in ("/root", "/var/lib"):
            partial = True
            reasons.append("explicit_subdir_required")
            continue
        if not os.path.isdir(root):
            continue
        base_depth = root.rstrip("/").count("/")
        stop = False
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            if files >= max_files or time.monotonic() - started > max_sec or read >= max_bytes:
                partial = True
                reasons.append("budget")
                stop = True
                break
            dirnames[:] = [d for d in sorted(dirnames)
                           if d not in EXCLUDE_DIRS and not os.path.islink(os.path.join(dirpath, d))]
            if dirpath.rstrip("/").count("/") - base_depth >= max_depth:
                dirnames[:] = []
            for fn in sorted(filenames):
                if files >= max_files:
                    partial = True
                    reasons.append("max_files")
                    stop = True
                    break
                if not fn.endswith(".json"):
                    continue
                fp = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(fp):
                        continue
                    sz = os.path.getsize(fp)
                except OSError:
                    continue
                if sz > max_file:
                    continue
                if read + sz > max_bytes:
                    partial = True
                    reasons.append("max_bytes")
                    stop = True
                    break
                try:
                    with open(fp, encoding="utf-8", errors="replace") as fh:
                        text = fh.read(max_file)
                except OSError:
                    continue
                read += len(text)
                files += 1
                try:
                    doc = json.loads(text)
                except ValueError:
                    continue
                if not isinstance(doc, dict) or not isinstance(doc.get("inbounds"), list):
                    continue
                for ib in doc["inbounds"][:16]:
                    if not isinstance(ib, dict):
                        continue
                    proto = str(ib.get("protocol") or ib.get("type") or "")
                    try:
                        port = int(ib.get("port") or ib.get("listen_port") or ib.get("listen") or 0)
                    except (TypeError, ValueError):
                        port = 0
                    if proto not in ("vless", "vmess", "hysteria2", "anytls", "trojan"):
                        continue
                    cands.append({"source": "disk", "file": fp, "protocol": proto, "port": port,
                                  "reason": "no_runtime_or_owner_evidence"})
        if stop:
            break
    return {"requested": True, "roots": roots,
            "budgets": {"max_depth": max_depth, "max_files": max_files, "max_bytes": max_bytes,
                        "max_file_bytes": max_file, "max_seconds": max_sec},
            "partial": partial, "reasons": sorted(set(reasons)), "files": files, "bytes": read,
            "candidates": cands}


def read_json(path, default):
    try:
        with open(path) as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else default
    except (OSError, ValueError):
        return default


def write_json(path, obj, mode=0o600):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as fh:
        json.dump(obj, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(path + ".tmp", path)


def rec_id(owner, cfg, ident):
    return hashlib.sha256(("%s|%s|%s|%s" % (owner[0], owner[1], cfg, ident)).encode()).hexdigest()[:16]


# ---------------------------------------------------------------- main
SHORT = {"vless-reality": "vr", "vless-ws-tls": "vw", "vmess": "vm", "vmess-ws": "vm", "hysteria2": "hy",
         "anytls": "at"}
nodes = []
candidates = []
conflicts = []
owners = {"schema": "homenet.discovered-owners", "version": 2, "nodes": {}, "groups": {},
          "candidates": [], "conflicts": []}
records = []
skipped = 0
node_seen = set()
alias = {}

# old evidence is read BEFORE anything is rewritten: it lets an unchanged
# owner+config+inbound keep its previous name (and never guesses by port).
old_export = read_json(os.environ.get("HOMENET_OLD_DISCOVERED", ""), {})
old_owners = read_json(os.environ.get("HOMENET_OWNERS", ""), {})
old_groups = old_owners.get("groups", {}) if isinstance(old_owners.get("groups"), dict) else {}
old_nodes = old_owners.get("nodes", {}) if isinstance(old_owners.get("nodes"), dict) else {}
old_export_nodes = {n.get("name"): n for n in (old_export.get("nodes") or []) if isinstance(n, dict)}
old_index = {}
for name, info in old_nodes.items():
    if not isinstance(info, dict):
        continue
    g = old_groups.get(info.get("group"), {}) if isinstance(old_groups.get(info.get("group")), dict) else {}
    en = old_export_nodes.get(name) or {}
    ident = ""
    if en:
        ffd = {k: v for k, v in en.items() if k not in ("name", "region")}
        ident = hashlib.sha256(json.dumps(ffd, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
    old_index.setdefault((g.get("type", ""), g.get("id", ""), info.get("cfg", ""), ident), []).append(name)

dobs = docker_obs(alias)
sobs = list(systemd_obs())
obs = []
for kind, cont, base, cfgs, binary, pid, owner in sources():
    ot, oi, oinfo = owner
    if cont and len(oi) == 12:
        oi = alias.get(oi, oi)
    obs.append({"source": "proc", "kind": kind, "base": base, "cfgs": cfgs, "binary": binary, "pid": pid,
                "owner": (ot, oi), "state": "running", "info": oinfo})
for o in sobs:
    kind = o["kind"]
    if not kind:
        continue
    cfgs = [norm_cfg(c, o["cwd"]) for c in (config_args(o["argv"]) or [])]
    if not cfgs:
        if kind == "sing-box":
            continue
        cfgs = ["/usr/local/etc/xray/config.json", "/etc/xray/config.json"]
    obs.append({"source": "systemd", "kind": kind, "base": "", "cfgs": cfgs, "binary": o["argv"][0], "pid": "",
                "owner": ("systemd", o["unit"]), "state": "running" if o["state"] == "active" else "stopped",
                "info": {"unit": o["unit"], "cwd": o["cwd"], "unit_path": o.get("unit_path", "")}})
for o in dobs:
    if not o["cfgs"]:
        candidates.append({"source": "docker", "owner": {"type": "docker", "id": o["container"]},
                           "name": o["name"], "protocol": "", "port": 0,
                           "reason": "config_not_accessible" if o["state"] == "running" else "stopped_container",
                           "restart": o["restart"], "mounts": o["mounts"]})
        continue
    obs.append({"source": "docker", "kind": o["kind"] or "xray", "base": o["view"] or "", "cfgs": o["cfg_container"],
                "host_cfgs": o["cfgs"], "mounts_map": o["mounts_map"], "binary": o["binary"], "pid": o["pid"],
                "owner": ("docker", o["container"]), "state": o["state"],
                "info": {"name": o["name"], "ports": o["ports"], "mounts": o["mounts"],
                         "mounts_map": o["mounts_map"], "restart": o.get("restart", "")}})

# a container is seen twice (its /proc process and docker inspect): handle the
# docker observation first, so the owner record keeps the host-readable config
# path and the mount map instead of a /proc/<pid>/root path.
obs.sort(key=lambda o: 0 if o["source"] == "docker" else 1)
seen_obs = set()
for o in obs:
    ok = (o["owner"][0], o["owner"][1], tuple(o["cfgs"]), o["state"])
    if ok in seen_obs:
        continue
    seen_obs.add(ok)
    others = []
    parse_base, parse_cfgs = o.get("base", ""), o.get("cfgs", [])
    for path, doc in load_json_files(parse_base, parse_cfgs):
        gen = singbox_inbounds(doc, o["base"], o["binary"]) if o["kind"] == "sing-box" else xray_inbounds(doc, o["base"], o["binary"], o["kind"])
        for f, skip in gen:
            if skip:
                skipped += 1
                say("skip", skip[0], skip[1], skip[2], o["source"])
                others.append({"protocol": str(skip[0]), "port": str(skip[1]), "reason": str(skip[2])})
                continue
            if "server" not in f:
                if server:
                    f["server"] = server
                elif o["state"] == "running":
                    say("skip", f["protocol"], f["port"], "no_public_ipv4", o["source"])
                    skipped += 1
                    continue
            if o["source"] == "docker":
                proto = "udp" if f["protocol"] in ("hysteria2",) else "tcp"
                hp = (o["info"].get("ports") or {}).get("%s/%s" % (f["port"], proto), "")
                if hp.isdigit():
                    f["port"] = int(hp)
            ffd = {k: v for k, v in f.items() if k not in ("name", "region")}
            ident = hashlib.sha256(json.dumps(ffd, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            if o["source"] == "docker" and o.get("mounts_map"):
                full = ""
                for m in o["mounts_map"]:
                    d_ = m["destination"].rstrip("/")
                    if path == d_:
                        full = m["source"]
                        break
                    if d_ and path.startswith(d_ + "/"):
                        full = m["source"] + path[len(d_):]
                        break
                full = full or path
                base = ""
            else:
                full = path if not o["base"] else (o["base"] + path if path.startswith("/") else path)
                base = o["base"]
            records.append({"f": f, "owner": o["owner"], "cfg": full, "identity": ident, "state": o["state"],
                            "source": o["source"], "kind": o["kind"], "info": o["info"], "others": others,
                            "base": base, "mounts_map": o.get("mounts_map") or []})
            if others:
                pass

# the same owner+config+inbound seen through /proc and Docker (short id vs full
# id) is one node: prefer the host-readable configuration of the Docker record.
best = {}
for r in records:
    k = (r["owner"][0], r["owner"][1], r["identity"])
    cur = best.get(k)
    if cur is None or (cur.get("base") and not r.get("base")):
        best[k] = r
records = list(best.values())

# one owner may not claim a config file another owner also claims: both become
# candidates (never silently imported) and the conflict stays visible.
cfg_owners = {}
for r in records:
    cfg_owners.setdefault(r["cfg"], set()).add(r["owner"][1])
shared = {c for c, o in cfg_owners.items() if len(o) > 1}
uniq = []
for r in records:
    if r["cfg"] in shared:
        conflicts.append({"reason": "shared_config", "cfg": r["cfg"], "owner": {"type": r["owner"][0], "id": r["owner"][1]},
                          "protocol": r["f"]["protocol"], "port": str(r["f"].get("port", ""))})
        try:
            cport = int(r["f"].get("port", 0))
        except (TypeError, ValueError):
            cport = 0
        candidates.append({"source": r["source"], "owner": {"type": r["owner"][0], "id": r["owner"][1]},
                           "protocol": r["f"]["protocol"], "port": cport, "reason": "shared_config",
                           "file": r["cfg"]})
        continue
    uniq.append(r)
records = uniq

names = set()
for r in records:
    ot, oi = r["owner"]
    key = (ot, oi, r["cfg"], r["identity"])
    old = old_index.get(key, [])
    if len(old) > 1:
        conflicts.append({"reason": "ambiguous_identity", "cfg": r["cfg"], "owner": {"type": ot, "id": oi},
                          "protocol": r["f"]["protocol"], "port": str(r["f"].get("port", ""))})
        old = []
    r["id"] = (old_nodes.get(old[0], {}).get("id") if old else "") or rec_id(r["owner"], r["cfg"], r["identity"])
    if old and old[0] not in names:
        r["name"] = old[0]
    else:
        proto = r["f"]["protocol"]
        base = "%s_%s_%s" % ("dk" if ot == "docker" else "ex", SHORT.get(proto, proto[:2]), r["f"].get("port", 0))
        name, i = base, 1
        while name in names:
            i += 1
            name = base + "_%d" % i
        r["name"] = name
    names.add(r["name"])

for r in records:
    ot, oi = r["owner"]
    gid = "g" + hashlib.sha256(("%s:%s" % (ot, oi)).encode()).hexdigest()[:10]
    grp = owners["groups"].setdefault(gid, {"type": ot, "id": oi, "kind": r["kind"], "members": [], "stopped": [],
                                            "others": [], "state": "stopped"})
    info = r.get("info") or {}
    for k in ("unit_path", "name", "restart"):
        if info.get(k) and not grp.get(k):
            grp[k] = info[k]
    grp["others"] = grp["others"] or r["others"]
    if r["state"] == "running":
        grp["members"].append(r["name"])
        grp["state"] = "running"
    else:
        grp["stopped"].append(r["name"])
    f = {k: str(v) for k, v in r["f"].items()}
    owners["nodes"][r["name"]] = {"group": gid, "kind": r["kind"], "cfg": r["cfg"], "base": r.get("base", ""),
                                  "mounts_map": r.get("mounts_map") or [],
                                  "port": f.get("port", ""), "protocol": f.get("protocol", ""), "id": r["id"],
                                  "state": r["state"], "owner": {"type": ot, "id": oi}}
    r["fields"] = f
    r["gid"] = gid

running = [r for r in records if r["state"] == "running"]
stopped = [r for r in records if r["state"] == "stopped"]
exportable = []
for r in running:
    if len(exportable) >= max_nodes:
        candidates.append({"source": r["source"], "owner": {"type": r["owner"][0], "id": r["owner"][1]},
                           "protocol": r["f"]["protocol"], "port": r["f"].get("port", 0), "reason": "too_many_nodes"})
        say("skip", r["f"]["protocol"], r["f"].get("port", ""), "too_many_nodes", r["source"])
        skipped += 1
        continue
    exportable.append(r)
for r in exportable:
    node = dict(r["fields"])
    node["name"], node["region"] = r["name"], region
    nodes.append(node)
    say("node", r["name"], r["f"]["protocol"], r["f"].get("port", 0), r["source"])

def file_id(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


scan = disk_scan()
if scan:
    owned = set()
    for r in records:
        if r.get("cfg"):
            owned.add(file_id(r["cfg"]))
    for v in owners["nodes"].values():
        if v.get("cfg"):
            owned.add(file_id(v["cfg"]))
    owned.discard(None)
    for c in candidates:                   # conflict/candidate records already name these files
        if c.get("file"):
            owned.add(file_id(c["file"]))
    owned.discard(None)
    for c in scan.pop("candidates", []):
        if c.get("file") and file_id(c["file"]) in owned:
            continue                       # this file already has a runtime/owner record (bind mounts share the inode)
        candidates.append(c)
    say("scan", "partial" if scan.get("partial") else "complete", "files=%d" % scan.get("files", 0))
owners["candidates"] = candidates
owners["conflicts"] = conflicts
owners_path = os.environ.get("HOMENET_OWNERS", "")
if owners_path:
    owners["groups"] = {k: v for k, v in owners["groups"].items() if v["members"] or v["stopped"] or v["others"]}
    write_json(owners_path, owners)
disc = {"schema": "homenet.discovery", "version": 2, "vps_id": vps_id, "region": region,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "nodes": [{"name": r["name"], "id": r["id"], "state": r["state"], "source": r["source"],
                   "owner": {"type": r["owner"][0], "id": r["owner"][1]}, "cfg": r["cfg"], "kind": r["kind"],
                   "fields": r["fields"], "exportable": r in exportable} for r in running + stopped],
        "stopped": [r["name"] for r in stopped], "candidates": candidates, "conflicts": conflicts,
        "scan": scan or {"requested": False}}
for o in dobs:
    if o.get("view"):
        shutil.rmtree(o["view"], ignore_errors=True)
disc_path = os.environ.get("HOMENET_DISCOVERY", "")
if disc_path:
    write_json(disc_path, disc)
if not nodes:
    say("exported 0")
    try:
        os.unlink(out_path[:-4])
    except OSError:
        pass
    sys.exit(0)
canon = json.dumps(nodes, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
doc = {"schema": "homenet.node-export", "version": 1, "vps_id": vps_id,
       "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "nodes": nodes,
       "nodes_sha256": hashlib.sha256(canon.encode("utf-8")).hexdigest()}
text = json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
low = text.lower()
for marker in ("-----begin", "private", "privkey", "acme", "certificate", "fullchain", '"cert', '"key"'):
    if marker in low:
        say("skip all private_material_in_output")
        sys.exit(3)
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(text)
say("exported %d" % len(nodes))
PY
[ $rc -eq 0 ] || { rm -f "$TMP"; die "discovery failed ($rc)"; }
if [ -f "$TMP" ]; then
	chmod 600 "$TMP"
	mv -f "$TMP" "$OUT"
fi
echo "homenet-discover: done"
