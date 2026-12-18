# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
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
