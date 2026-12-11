#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect HomeNet VPS artifacts, or explicitly migrate the managed SNI front."""
from __future__ import annotations

import argparse
import fcntl
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

FRONT = "hn-front"
BACKUP = "hn-front-before-layout-migration"
DIRECTORY = Path("/etc/homenet-nodes/front")
DEPLOY = Path("/var/lib/homenet-deploy")
PREVIOUS = "homenet.front.previous"


def docker(*args):
    p = subprocess.run(["docker", *args], capture_output=True)
    if p.returncode:
        raise RuntimeError("docker %s failed (exit %d)" % (args[0], p.returncode))
    return p.stdout


def inspect(name):
    ids = docker("container", "ls", "-aq", "--no-trunc", "--filter", "name=^/%s$" % name).split()
    if not ids:
        return None
    return json.loads(docker("inspect", ids[0]))[0]


def layout(c):
    if c is None:
        return "absent"
    cfg = c["Config"]
    if (cfg.get("Labels") or {}).get("homenet.front") != "1":
        return "unrecognized"
    mounts = c["Mounts"]
    if len(mounts) == 1 and mounts[0]["Type"] == "bind" and not mounts[0]["RW"]:
        mount = mounts[0]
        if (mount["Source"], mount["Destination"]) == (str(DIRECTORY / "nginx.conf"), "/etc/nginx/nginx.conf"):
            return "file"
        if (mount["Source"], mount["Destination"]) == (str(DIRECTORY), "/etc/nginx") and cfg["Labels"].get("homenet.front.mount") == "dir":
            return "directory"
    return "unrecognized"


def inventory():
    blocked = (DEPLOY / "nodes.lock").is_dir()
    if blocked:
        print("old lock directory; review with v3.0.3")
    registry = DIRECTORY.parent / "nodes.json"
    if registry.exists():
        nodes = json.loads(registry.read_bytes())["nodes"]
        count = sum(n.get("origin", "").startswith("host:") for n in nodes)
        if count:
            print("old one-click nodes:", count)
            blocked = True
    if any(Path("/etc/homenet-xray/tls").glob(".*.prev")):
        print("previous certificate material present; finish pending verification")
        blocked = True
    for unit in ("homenet-xray-wstls", "homenet-xray-reality", "homenet-xray-hy2"):
        if (Path("/etc/systemd/system") / (unit + ".service")).exists():
            print("old service present:", unit)
            blocked = True
    for proto in ("vless-reality", "hysteria2", "vless-ws-tls"):
        fragment = DEPLOY / ("node.%s.json" % proto)
        if fragment.exists():
            blocked = True
            print("one_click_fragment", fragment.name, "review with node-manager before retiring deploy-node.sh")
    if not shutil.which("docker"):
        print("front unchecked (Docker CLI unavailable)")
        return 2
    current, previous = inspect(FRONT), inspect(BACKUP)
    state = layout(current)
    print("front", state, "running=" + str(bool(current and current["State"]["Running"])))
    if previous or (DEPLOY / "front-migration.id").exists():
        print("migration incomplete; inspect or rerun migrate-front")
        return 2
    return 2 if blocked or state in ("unrecognized", "file") or (current and not current["State"]["Running"]) else 0


def ready(cid):
    for _ in range(30):
        if b"nginx: worker process" in docker("top", cid, "-eo", "pid,args"):
            docker("exec", cid, "nginx", "-t")
            return
        time.sleep(0.2)
    raise RuntimeError("Nginx has no serving worker")


def equivalent_runtime(old, new):
    # A custom deployment can use the same name and bind mount. Compare Docker's
    # effective settings before starting the replacement; never drop those options.
    for key in ("HostConfig", "Config"):
        before, after = dict(old[key]), dict(new[key])
        if key == "HostConfig":
            before.pop("Binds", None)
            after.pop("Binds", None)
            for config in (before, after):
                config["OomKillDisable"] = bool(config.get("OomKillDisable"))
        else:
            for config in (before, after):
                # docker run -d and docker create use different client attachment defaults.
                config.pop("AttachStdout", None)
                config.pop("AttachStderr", None)
                labels = dict(config.get("Labels") or {})
                labels.pop("homenet.front.mount", None)
                labels.pop(PREVIOUS, None)
                config["Labels"] = labels
        if before != after:
            return False
    return old["Image"] == new["Image"]


def migrate():
    current, previous = inspect(FRONT), inspect(BACKUP)
    journal = DEPLOY / "front-migration.id"
    recorded = journal.read_text().strip() if journal.exists() else None
    if previous and previous["Id"] != recorded:
        raise RuntimeError("reserved backup name in use; nothing changed")
    if previous is None and layout(current) == "directory":
        if recorded and current["Config"]["Labels"].get(PREVIOUS) != recorded:
            raise RuntimeError("migration journal does not identify this front")
        ready(current["Id"])
        if recorded:
            journal.unlink()
        print("already migrated")
        return
    old = previous or current
    if layout(old) != "file":
        raise RuntimeError("expected a HomeNet read-only single-file mount")
    cfg, host = old["Config"], old["HostConfig"]
    image = cfg["Image"]
    if (not re.fullmatch(r"(?:docker.io/)?(?:library/)?nginx@sha256:[0-9a-f]{64}", image)
            or host["NetworkMode"] != "host" or host["RestartPolicy"]["Name"] != "unless-stopped"
            or cfg["Cmd"] != ["nginx", "-g", "daemon off;"] or cfg["Entrypoint"] != ["/docker-entrypoint.sh"]):
        raise RuntimeError("nonstandard front; inspect manually")
    old_id = old["Id"]
    if recorded is not None and recorded != old_id:
        raise RuntimeError("migration journal does not identify the old front")
    if recorded and not previous and not old["State"]["Running"]:
        docker("start", old_id)
        ready(old_id)
        journal.unlink()
        raise RuntimeError("restored original front; rerun migration")
    if previous and current and (layout(current) != "directory" or current["Config"]["Labels"].get(PREVIOUS) != old_id):
        raise RuntimeError("container name conflict; inspect manually")
    if previous and not old["State"]["Running"]:
        if current:
            try:
                ready(current["Id"])
            except (RuntimeError, OSError):
                docker("rm", "-f", current["Id"])
            else:
                docker("rm", old_id)
                journal.unlink()
                print("finished previous migration")
                return
        docker("rename", old_id, FRONT)
        docker("start", old_id)
        ready(old_id)
        journal.unlink()
        raise RuntimeError("restored previous front; rerun migration")
    ready(old_id)
    conf = DIRECTORY / "nginx.conf"
    if DIRECTORY.is_symlink() or set(DIRECTORY.iterdir()) != {conf}:
        raise RuntimeError("unexpected files in front directory; inspect manually")
    if conf.is_symlink() or conf.read_bytes() != docker("exec", old_id, "cat", "/etc/nginx/nginx.conf"):
        raise RuntimeError("mounted and on-disk configurations differ")
    if not previous:
        if not recorded:
            pending = journal.with_suffix(".tmp")
            pending.write_text(old_id + "\n")
            pending.replace(journal)
        docker("rename", old_id, BACKUP)
        current = None
    try:
        if current is None:
            docker("create", "--name", FRONT, "--network", "host", "--restart", "unless-stopped",
                   "--label", "homenet.front=1", "--label", "homenet.front.mount=dir",
                   "--label", PREVIOUS + "=" + old_id, "-v", str(DIRECTORY) + ":/etc/nginx:ro", image)
            current = inspect(FRONT)
        if not equivalent_runtime(old, current):
            raise RuntimeError("runtime settings differ; original front retained")
        if not current["State"]["Running"]:
            docker("start", current["Id"])
        ready(current["Id"])
    except Exception:
        candidate = inspect(FRONT)
        if candidate and (candidate["Config"].get("Labels") or {}).get(PREVIOUS) == old_id:
            docker("rm", "-f", candidate["Id"])
        docker("rename", old_id, FRONT)
        journal.unlink()
        raise
    # Both generations listen with reuseport before the old master begins draining.
    docker("stop", "-t", "30", old_id)
    try:
        ready(current["Id"])
    except Exception:
        docker("rm", "-f", current["Id"])
        docker("rename", old_id, FRONT)
        docker("start", old_id)
        ready(old_id)
        journal.unlink()
        raise
    docker("rm", old_id)
    journal.unlink()
    print("migrated to directory mount")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "migrate-front"))
    if parser.parse_args().action == "check":
        return inventory()
    # Share the existing node-manager lock. A missing deployment is not initialized here.
    with (DEPLOY / "nodes.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        migrate()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        sys.exit("compat-vps: " + str(exc))