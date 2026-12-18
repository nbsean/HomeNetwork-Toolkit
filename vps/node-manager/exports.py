# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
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
