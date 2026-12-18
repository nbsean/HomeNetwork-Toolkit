# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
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
