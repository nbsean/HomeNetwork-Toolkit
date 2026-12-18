# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
# --- SNI front (nginx stream, ssl_preread, never terminates TLS)
def front_routes(st):
    return {n["sni_route"]: n["private_port"] for n in st["nodes"] if n.get("sni_route") and n["port"] == st["front_port"]}


def require_current_front():
    # An interrupted migration belongs to the transition tool, not this manager.
    if os.path.lexists(DEPLOY_DIR + "/front-migration.id"):
        die("finish the v3.0.3 front migration before managing nodes", 4)
    if FAKE or shutil.which("docker"):
        rc, names = run(["docker", "ps", "-a", "--format", "{{.Names}}", "--filter", "name=^/hn-front(-before-layout-migration)?$"])
        if rc:
            if os.path.exists(STATE_DIR + "/front/nginx.conf"):
                die("cannot verify front layout; check Docker before managing nodes", 4)
        elif "hn-front-before-layout-migration" in names.splitlines():
            die("finish the v3.0.3 front migration before managing nodes", 4)
        elif FRONT in names.splitlines():
            fmt = '{{index .Config.Labels "homenet.front"}} {{index .Config.Labels "homenet.front.mount"}} {{range .Mounts}}{{.Source}}:{{.Destination}}:{{.RW}}{{end}}'
            _, mount = run(["docker", "inspect", "-f", fmt, FRONT])
            if mount.strip() != "1 dir " + STATE_DIR + "/front:/etc/nginx:false":
                die("check the front with v3.0.3 compat-vps.py before managing nodes", 4)


def write_front(st, upgrade=False):
    routes = front_routes(st)
    d = STATE_DIR + "/front"
    os.makedirs(d, mode=0o700, exist_ok=True)
    if not routes:
        if upgrade:
            return False
        run(["docker", "rm", "-f", FRONT])
        for filename in ("nginx.conf", "pending.conf"):
            try:
                os.unlink(d + "/" + filename)
            except FileNotFoundError:
                pass
        return False
    lines = ["worker_processes 1;", "events { worker_connections 1024; }", "stream {",
             "  map $ssl_preread_server_name $hn_up {"]
    for sni, port in sorted(routes.items()):
        lines.append("    %s 127.0.0.1:%d;" % (sni, port))
    # Unknown SNI goes to the Reality camouflage target, or closed loopback port 1.
    reality = sorted(n["private_port"] for n in st["nodes"]
                     if n.get("sni_route") and n["port"] == st["front_port"] and n["proto"] == "vless-reality")
    lines.append("    default 127.0.0.1:%d;" % (reality[0] if reality else 1))
    lines += ["  }", "  server {", "    listen %d reuseport;" % st["front_port"], "    listen [::]:%d reuseport;" % st["front_port"],
              "    ssl_preread on;", "    proxy_connect_timeout 5s;", "    proxy_pass $hn_up;", "  }", "}"]
    config = "\n".join(lines) + "\n"
    path = d + "/nginx.conf"
    pending = d + "/pending.conf"
    fmt = '{{.State.Status}} {{.Config.Image}}' if upgrade else '{{.State.Running}} {{.Config.Image}}'
    rc, info = run(["docker", "inspect", "-f", fmt, FRONT])
    policy = "unless-stopped"
    if upgrade:
        if rc or len(info.split()) != 2 or info.split()[0] != "running":
            say("front", "skipped_inactive_or_unknown")
            return False
        policy = restart_policy(FRONT)
        if not policy:
            say("front", "skipped_unknown")
            return False
    if info.split() == ["running" if upgrade else "true", IMAGES["nginx"]]:
        if os.path.isfile(path):
            with open(path) as f:
                if f.read() == config and not os.path.exists(pending):
                    return True
        atomic_write(pending, config, 0o644)
        run(["docker", "exec", FRONT, "nginx", "-t", "-c", "/etc/nginx/pending.conf"], check=True)
        atomic_write(path, config, 0o644)
        run(["docker", "exec", FRONT, "nginx", "-s", "reload"], check=True)
        os.unlink(pending)
        return True
    atomic_write(path, config, 0o644)
    run(["docker", "rm", "-f", FRONT])
    run(["docker", "run", "-d", "--name", FRONT, "--restart", policy, "--network", "host",
         "--label", "homenet.front=1", "--label", "homenet.front.mount=dir", "-v", d + ":/etc/nginx:ro", IMAGES["nginx"]], check=True)
    if os.path.exists(pending):
        os.unlink(pending)
    return True
