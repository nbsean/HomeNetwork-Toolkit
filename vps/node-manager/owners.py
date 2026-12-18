# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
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
