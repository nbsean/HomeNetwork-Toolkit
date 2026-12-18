#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Assemble the single offline VPS script. Only --write changes the tree."""
from __future__ import annotations
import argparse
from pathlib import Path
import re
import sys


SOURCE = Path(__file__).resolve().parent
TARGET = SOURCE.parent / "node-manager.sh"
PARTS = (
    "base", "state", "containers", "host", "front", "firewall", "docker_install",
    "owners", "exports", "changes", "transactions", "actions", "upgrade", "main",
)
# Strip the per-module preamble before joining sections. Future imports
# cannot occur in the middle of the deployed, annotation-free script.
HEADER = "# SPDX-License-Identifier: GPL-3.0-or-later\nfrom __future__ import annotations\n"
MARKER = "#@NODE_MANAGER_BODY@\n"


def assemble():
    # Do not silently omit a new source file or let filesystem order affect
    # the upload. All sections execute in the same Python namespace.
    names = {p.stem for p in SOURCE.glob("*.py") if p.name != "build.py"}
    if names != set(PARTS) or len(names) != len(PARTS):
        raise SystemExit("Update PARTS to list each node-manager module exactly once")
    wrapper = (SOURCE / "wrapper.sh.in").read_text(encoding="ascii")
    if wrapper.count(MARKER) != 1 or not wrapper.endswith("<<'PY'\n" + MARKER + "PY\n"):
        raise SystemExit("Invalid node-manager wrapper")
    sections = []
    for name in PARTS:
        path = SOURCE / (name + ".py")
        text = path.read_text(encoding="ascii")
        if not text.startswith(HEADER) or not text.endswith("\n"):
            raise SystemExit(f"Missing module header or final newline in {path.name}")
        sections.append(text[len(HEADER):])
    body = "\n\n".join(sections)
    if "PY" in body.splitlines():
        raise SystemExit("Unexpected end of Python block")
    compile(body, str(TARGET), "exec")  # never run the node manager during a build
    data = wrapper.replace(MARKER, body).encode("ascii")
    # Keep the same upload bounds as internal/nezha.scriptOK.
    if len(data) > 128 << 10 or re.search(rb"[^\t\n -~]", data):
        raise SystemExit("Invalid node-manager upload size or character")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="only update a changed script")
    mode.add_argument("--stdout", action="store_true", help="return bytes to the release checks")
    args = parser.parse_args()
    data = assemble()
    if args.stdout:
        sys.stdout.buffer.write(data)
    elif not TARGET.exists() or TARGET.read_bytes() != data:
        if not args.write:
            raise SystemExit("Stale node-manager.sh. Run python3 vps/node-manager/build.py --write")
        TARGET.write_bytes(data)
        print("Updated vps/node-manager.sh")


if __name__ == "__main__":
    main()
