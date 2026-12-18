# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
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
