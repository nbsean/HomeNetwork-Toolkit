#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect HomeNet VPS artifacts before upgrading."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

FRONT = "hn-front"
BACKUP = "hn-front-before-layout-migration"
DIRECTORY = Path("/etc/homenet-nodes/front")
DEPLOY = Path("/var/lib/homenet-deploy")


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
        print("migration incomplete; finish migration with the v3.0.3 tool")
        return 2
    return 2 if blocked or state in ("unrecognized", "file") or (current and not current["State"]["Running"]) else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check",))
    parser.parse_args()
    return inventory()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        sys.exit("compat-vps: " + str(exc))