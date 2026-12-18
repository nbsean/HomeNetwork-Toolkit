# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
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
