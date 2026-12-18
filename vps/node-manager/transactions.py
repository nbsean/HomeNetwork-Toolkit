# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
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
