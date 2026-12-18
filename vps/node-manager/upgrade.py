# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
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
