# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
# --- Reality target behind a CDN (hint only)
# common CDNs by response header: (cdn, header, substring of its lowercase value or "" = present)
CDN_MARKS = (("cloudflare", "cf-ray", ""), ("cloudflare", "server", "cloudflare"),
             ("cloudfront", "x-amz-cf-id", ""), ("cloudfront", "via", "cloudfront"),
             ("fastly", "x-fastly-request-id", ""), ("fastly", "server", "fastly"),
             ("akamai", "server", "akamai"), ("akamai", "x-akamai-transformed", ""),
             ("gcore", "server", "gcore"), ("bunny", "server", "bunnycdn"))


def cdn_of(dest):
    """the CDN serving a Reality target (one HEAD request from this VPS), "" when none is recognised.
    A target on a CDN can turn this server into a free relay for other sites of that CDN."""
    if FAKE or not dest_ok(dest):
        return ""
    host, _, port = dest.rpartition(":")
    # some servers keep the connection open after a HEAD: what arrived before the timeout is enough
    try:
        r = subprocess.run(["openssl", "s_client", "-quiet", "-connect", "%s:%s" % (host, port), "-servername", host],
                           input="HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host,
                           capture_output=True, text=True, timeout=8)
        out = r.stdout
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
    except OSError:
        return ""
    headers = {}
    for line in out.splitlines()[1:60]:
        line = line.rstrip("\r")
        k, sep, v = line.partition(":")
        if not sep:
            if not line.strip():
                break
            continue
        headers.setdefault(k.strip().lower(), v.strip().lower())
    for name, h, want in CDN_MARKS:
        if h in headers and (not want or want in headers[h]):
            return name
    return ""


# --- apply one change set
def export_check(st, n):
    """Validate client fields before the mutation commits."""
    try:
        if FAKE and os.environ.get("HOMENET_NODES_FAKE_NOEXPORT") == n["name"]:
            raise KeyError("fake")                  # tests only
        client_node(st, n, "192.0.2.1")
    except (KeyError, TypeError) as e:
        die("node %s cannot be exported (missing %s); nothing saved" % (n["name"], e), 4)


def check_managed(n, new=False):
    name = n["name"]
    if not NAME.fullmatch(name) or name == "front" or os.path.islink(node_dir(n)):
        die("invalid managed node target", 4)
    if is_host(n):
        unit = UNIT_DIR + "/" + unit_name(n)
        if os.path.lexists(unit):
            if new or not stat.S_ISREG(os.lstat(unit).st_mode):
                die("service name in use", 4)
            with open(unit) as f:
                cmd = [s.strip() for s in f if s.startswith("ExecStart=")]
            if (len(cmd) != 1 or not cmd[0].startswith("ExecStart=/usr/local/lib/homenet-nodes/")
                    or not cmd[0].endswith(" run -c /etc/homenet-nodes/" + name + "/config.json")):
                die("managed service identity changed", 4)
    elif not FAKE and managed_present(n) and new:
        die("container name in use", 4)


def remove_files(tx):
    # Never follow a replacement directory after a crash.
    name = tx["name"]
    if not NAME.fullmatch(name) or name == "front":
        die("invalid cleanup target", 4)
    path = STATE_DIR + "/" + name
    if os.path.lexists(path):
        info = os.lstat(path)
        if not stat.S_ISDIR(info.st_mode) or info.st_ino != tx["ino"]:
            die("node directory changed", 4)
        shutil.rmtree(path)
    sync_dir(STATE_DIR)


def undo_add(st, tx, interrupted):
    if find(st, tx["name"]):
        die("node name in use", 4)
    n = tx.get("new")
    if n:
        check_managed(n)
        try:
            stop_node(n)
        except SystemExit:
            if interrupted:
                raise
            # As before, a failed first start with a failed cleanup must
            # remain removable in the console, but never be exported.
            n["cleanup"] = "failed"
            st["nodes"].append(n)
            tx["standalone"] = True
            commit_change(st, tx["vps"], ())
            die("node %s stays in the list as cleanup_failed; remove it to retry" % n["name"], 6)
        if tx["front"]:
            front_ready(st)
    if tx.get("ino"):
        remove_files(tx)
    elif interrupted:
        # Only mkdir may have run before the inode checkpoint.
        try:
            os.rmdir(STATE_DIR + "/" + tx["name"])
        except FileNotFoundError:
            pass
    prune_bins(st)


def restore_managed(st, tx):
    n = find(st, tx["name"])
    check_managed(n)
    if tx["operation"] == "remove":
        if tx.get("boot"):
            owner_boot(tx["boot"], True)
        if tx["active"]:
            cmd = ["systemctl", "start", unit_name(n)] if is_host(n) else ["docker", "start", container(n)]
            run(cmd, check=True)
            if not healthy(st, n):
                die("cannot verify previous service; retry recovery", 6)
    elif tx["active"]:
        if not n.get("bin_version" if is_host(n) else "image"):
            die("previous engine version unknown", 4)
        if not upgrade_node(n, n.get("bin_version" if is_host(n) else "image"), tx) or not healthy(st, n):
            die("cannot verify previous service; retry recovery", 6)
    elif tx.get("unit"):
        # Restore a stopped unit without turning it into a running service.
        stop_node(n, retain=True)
        atomic_write(UNIT_DIR + "/" + unit_name(n), tx["unit"], 0o644, durable=True)
        sync_dir(UNIT_DIR)
        run(["systemctl", "daemon-reload"], check=True)
        owner_boot(tx["boot"], True)
    elif tx.get("container"):
        if not n.get("image") or not start_node(n, n["image"], stopped=True):
            die("cannot restore stopped container", 6)
    else:
        stop_node(n)
    if tx.get("front"):
        front_ready(st)


def was_running(n):
    return unit_state(unit_name(n)) == "active" if is_host(n) else docker_state(n) == "running"


def update_front(st, upgrade=False):
    if write_front(st, upgrade):
        if not wait_listening(st["front_port"]):
            die("the SNI front did not start on tcp/%d" % st["front_port"], 6)
        say("front", "tcp/%d" % st["front_port"], "routes=%d" % len(front_routes(st)))


def fw_sync(st, before):
    after = ports_in_use(st)
    for port, proto in sorted(after - before):
        k, what = fw_open(port, proto)
        say("firewall", "%s %d/%s %s" % (what, port, proto, k))
    for port, proto in sorted(before - after):
        k, removed = fw_close(port, proto)
        mark = os.path.exists(fw_marker(port, proto))
        say("firewall", "%s %d/%s %s" % ("closed" if removed else ("close_failed" if mark else "not_ours_kept"), port, proto, k))
    fw_retry(after | before)


def fw_retry(skip):
    """Retry marked, unused ports."""
    for f in sorted(os.listdir(STATE_DIR)) if os.path.isdir(STATE_DIR) else []:
        m = re.match(r"^fw-(\d+)-(tcp|udp)$", f)
        if m and (int(m.group(1)), m.group(2)) not in skip:
            k, removed = fw_close(int(m.group(1)), m.group(2))
            if removed:
                say("firewall", "closed %s/%s %s" % (m.group(1), m.group(2), k))


# --- takeover (a host node, or a whole third-party group)
def group_takeover_blocker(g, disc, onodes):
    if g.get("others"):
        return "group_has_unsupported_inbounds"
    for m in g.get("members", []):
        d, info = disc.get(m), onodes.get(m)
        if not d or not info:
            return "rediscover"
        if d.get("protocol") == "vmess" and (d.get("network") != "ws" or d.get("tls") == "true"):
            return "variant_not_supported"
        # Refuse takeover rather than drop all but the first user.
        ib = inbound_of(info.get("cfg", ""), int(info.get("port") or 0), info.get("kind", ""))
        if ib is not None and inbound_users(ib, info.get("kind", "")) > 1:
            return "multiple_users"
    return ""


def inbound_users(ib, kind):
    if kind == "sing-box":
        return len(ib.get("users") or [])
    return len((ib.get("settings") or {}).get("clients") or [])


def original_ports(g, gid):
    # Imported nodes may have been edited after takeover. Never check the
    # edited port as proof that the ORIGINAL program is listening.
    info = g.get("member_info")
    if info is None:  # records predating the stored original endpoints
        onodes, _ = owners()
        info = {m: v for m, v in onodes.items() if v.get("group") == gid}
    ports = set()
    for m in g.get("members", []):
        row = info.get(m, {})
        if not row and g.get("member_info") is None:
            # Legacy discovery encoded the original protocol and port in
            # names. Only the exact historical spellings are trustworthy.
            match = re.fullmatch(r"(?:ex|dk)_(vr|vw|vm|hy|at)_([1-9][0-9]{0,4})", m)
            if match:
                row = {"port": match[2], "protocol": "hysteria2" if match[1] == "hy" else "vmess"}
        if (not re.fullmatch(r"[1-9][0-9]{0,4}", str(row.get("port"))) or int(row["port"]) > 65535
                or row.get("protocol") not in (*ENGINE, "vmess")):
            die("cannot verify every original listener; retain managed configuration", 4)
        ports.add((int(row["port"]), row["protocol"] in UDP))
    if not ports:
        die("missing original listeners; retain managed configuration", 4)
    return ports


def verify_owner(g, gid):
    ports = original_ports(g, gid)
    for _ in range(1 if FAKE else 10):
        if FAKE:
            up = os.environ.get("HOMENET_NODES_FAKE_OWNER_DOWN") != "1"
        else:
            up = owner_alive(g)
        if up and all(wait_listening(p, udp, tries=1) for p, udp in ports):
            return
        if not FAKE and not up:
            time.sleep(1)
    die("original service or listener unavailable", 6)


def managed_present(n):
    # Retrying cleanup must never displace an unrelated container.
    if FAKE:
        return True
    name = container(n)
    _, out = run(["docker", "ps", "-a", "-q", "--filter", "name=^/%s$" % name], check=True)
    if not out.strip():
        return False
    _, out = run(["docker", "inspect", "-f", '{{index .Config.Labels "homenet.node"}}', name], check=True)
    if out.strip() != n["name"]:
        die("managed container identity changed", 4)
    return True


def front_ready(st):
    if write_front(st) and not wait_listening(st["front_port"]):
        die("the SNI front did not start", 6)


def retire_managed(names):
    for name in names:
        if not NAME.fullmatch(name) or name == "front":
            die("unexpected member in owner transaction", 4)
        n = {"name": name}
        if managed_present(n):
            run(["docker", "rm", "-f", container(n)], check=True)
        d = node_dir(n)
        if os.path.lexists(d):
            shutil.rmtree(d)


EDIT_FILES = ("config.json", "tls.crt", "tls.key")


def edit_target(st, name):
    n = find(st, name)
    if not n or not NAME.fullmatch(name) or name == "front" or os.path.islink(node_dir(n)):
        die("cannot verify edit target", 4)
    if not is_host(n):
        managed_present(n)  # refuse another owner's container, even during recovery
    return n
