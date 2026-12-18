# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
# --- firewall (homenet-tagged rules only)
def fw_kind():
    if FAKE:
        return os.environ.get("HOMENET_NODES_REAL_FW") or "ufw"     # tests: a modelled firewalld
    rc, out = run(["ufw", "status"])
    if rc == 0 and out.startswith("Status: active"):
        return "ufw"
    rc, out = run(["firewall-cmd", "--state"])
    if rc == 0 and out.strip() == "running":
        return "firewalld"
    if shutil.which("nft"):
        rc, out = run(["nft", "list", "ruleset"])
        if rc == 0 and "hook input" in out and ("policy drop" in out or "drop" in out):
            return "nft"
    rc, out = run(["iptables", "-S", "INPUT"])
    if rc == 0 and ("-P INPUT DROP" in out or "-j DROP" in out or "-j REJECT" in out):
        return "iptables"
    return "none"   # no host firewall filtering input: nothing to open


def fw_tag(port, proto):
    return "homenet:%d/%s" % (port, proto)


def fw_marker(port, proto):
    return STATE_DIR + "/fw-%d-%s" % (port, proto)


def iptables_rule(action, port, proto, tag):
    args = [action, "INPUT", "-p", proto, "--dport", str(port), "-m", "comment", "--comment", tag, "-j", "ACCEPT"]
    rc, _ = run(["iptables"] + args, check=action == "-I")
    run(["ip6tables"] + args)  # IPv6 may be off.
    return rc


def fw_open(port, proto):
    k = fw_kind()
    tag = fw_tag(port, proto)
    if k == "ufw":
        rc, out = run(["ufw", "status"])
        if re.search(r"^%d/%s\s+ALLOW" % (port, proto), out, re.M):
            return k, "already_open"          # any rule already admits it (ufw would rename it): never touched
        run(["ufw", "allow", "%d/%s" % (port, proto), "comment", tag], check=True)
    elif k == "firewalld":
        rc, out = run(["firewall-cmd", "--permanent", "--list-ports"])
        if "%d/%s" % (port, proto) in out.split():
            return k, "already_open"
        run(["firewall-cmd", "--permanent", "--add-port=%d/%s" % (port, proto)], check=True)
        run(["firewall-cmd", "--reload"], check=True)
    elif k == "nft":
        run(["nft", "add", "table", "inet", "homenet"])
        run(["nft", "add", "chain", "inet", "homenet", "input", "{ type filter hook input priority -1; policy accept; }"])
        run(["nft", "add", "rule", "inet", "homenet", "input", proto, "dport", str(port), "accept", "comment", '"%s"' % tag], check=True)
    elif k == "iptables":
        iptables_rule("-I", port, proto, tag)
    else:
        return k, "no_firewall"
    atomic_write(fw_marker(port, proto), "opened by homenet\n")
    return k, "opened"


def fw_close(port, proto):
    """remove only the rule this script added (tagged); returns (kind, removed)"""
    k = fw_kind()
    tag = fw_tag(port, proto)
    removed = False
    failed = False          # a command that did not work keeps the marker (retried by the next sync)
    if k == "ufw":
        rc, out = run(["ufw", "status"])
        mine = os.path.exists(fw_marker(port, proto))
        if mine and (FAKE or re.search(r"^%d/%s\s+ALLOW.*# %s\s*$" % (port, proto, re.escape(tag)), out, re.M)):
            rc, _ = run(["ufw", "--force", "delete", "allow", "%d/%s" % (port, proto)])
            removed, failed = rc == 0, rc != 0
    elif k == "firewalld":
        # A failed reload can leave only the live rule.
        pp = "%d/%s" % (port, proto)
        if os.path.exists(fw_marker(port, proto)):
            rcp, perm = run(["firewall-cmd", "--permanent", "--list-ports"])
            rcr, live = run(["firewall-cmd", "--list-ports"])
            if rcp != 0 or rcr != 0:
                failed = True
            else:
                if pp in perm.split():
                    rc, _ = run(["firewall-cmd", "--permanent", "--remove-port=" + pp])
                    failed = failed or rc != 0
                if not failed and (pp in live.split() or pp in perm.split()):
                    rc, _ = run(["firewall-cmd", "--reload"])
                    failed = failed or rc != 0
                if not failed:
                    rcr, live = run(["firewall-cmd", "--list-ports"])
                    failed = rcr != 0 or pp in live.split()
                removed = not failed
    elif k == "nft":
        rc, out = run(["nft", "-a", "list", "chain", "inet", "homenet", "input"])
        for m in re.finditer(r'comment "%s" # handle (\d+)' % re.escape(tag), out):
            rc, _ = run(["nft", "delete", "rule", "inet", "homenet", "input", "handle", m.group(1)])
            removed, failed = removed or rc == 0, failed or rc != 0
    elif k == "iptables":
        rc = iptables_rule("-D", port, proto, tag)
        removed, failed = rc == 0, rc != 0
    if failed:
        return k, False
    try:
        os.unlink(fw_marker(port, proto))
    except OSError:
        pass
    return k, removed


def transport(proto):
    return "udp" if proto in UDP else "tcp"


def ports_in_use(st):
    return {(n["port"], transport(n["proto"])) for n in st["nodes"]}


def sni_route(n):
    if n["proto"] == "vless-reality":
        return n["sni"]
    if n["proto"] == "vless-ws-tls":
        return n["host"]
    if n["proto"] == "anytls":
        return n.get("host") or n.get("sni") or ""
    return ""


def listening(port, udp=False):
    if FAKE:
        return False
    rc, out = run(["ss", "-Hlun" if udp else "-Hltn"])
    return bool(re.search(r"[:\]]%d\s" % port, out + " "))


def wait_listening(port, udp=False, tries=10):
    for _ in range(tries):
        if FAKE or listening(port, udp):
            return True
        time.sleep(1)
    return False


def our_listener(st, port, udp):
    if not udp and port == st["front_port"] and front_routes(st):
        return True
    return any(n["port"] == port and (n["proto"] in UDP) == udp for n in st["nodes"])


def free_private(st):
    used = {n.get("private_port") for n in st["nodes"]}
    for p in range(PRIVATE_BASE, PRIVATE_BASE + 1000):
        if p not in used and not listening(p):
            return p
    die("no free private port")


def check_node(st, n, editing=None):
    p = n["proto"]
    if p not in ENGINE:
        die("unsupported protocol")
    if not NAME.match(n["name"]) or n["region"] not in REGIONS:
        die("invalid name or region")
    if not port_ok(n["port"]):
        die("invalid port")
    if p == "vless-reality":
        if not host_ok(n.get("sni", "")) or not dest_ok(n.get("dest", "")):
            die("reality needs --sni and --dest host:port")
    if p == "vless-ws-tls":
        if not host_ok(n.get("host", "")) or not path_ok(n.get("path", "")) or n.get("transport") not in ("ws", "xhttp"):
            die("vless-ws-tls needs --host, --path and --transport ws|xhttp")
    if p == "vmess-ws" and not path_ok(n.get("path", "/")):
        die("invalid path")
    if p in ("vmess-ws", "ss2022") and n["port"] == st["front_port"]:
        die("this protocol has no SNI and cannot share the front port; choose another --port")
    if is_host(n) and n["port"] == st["front_port"]:
        die("host nodes use their own port, not the shared port %d; choose another --port" % st["front_port"])
    udp = p in UDP
    for o in st["nodes"]:
        if editing and o["name"] == editing:
            continue
        if o["name"] == n["name"] and editing is None:
            die("a node with this name exists")
        same = o["port"] == n["port"] and (o["proto"] in UDP) == udp
        if not same:
            continue
        shared = (n["port"] == st["front_port"] and p in TLS_SHARED and o["proto"] in TLS_SHARED
                  and not is_host(n) and not is_host(o))
        if not shared:
            die("port %d/%s is used by node %s" % (n["port"], "udp" if udp else "tcp", o["name"]))
        if sni_route(o) == sni_route(n):
            die("SNI %s is already routed to node %s on the shared port" % ("<sni>", o["name"]))
    held = listening(n["port"], udp) and not our_listener(st, n["port"], udp)
    if held and not (editing and find(st, editing) and find(st, editing)["port"] == n["port"]):
        die("port %d/%s is held by another program on this VPS (take it over or choose another --port)" % (n["port"], "udp" if udp else "tcp"), 5)
