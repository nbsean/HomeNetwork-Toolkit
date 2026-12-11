#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Edit VERSION and run with --write to refresh standalone packages and examples."""
from __future__ import annotations

import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NUMBER = r"\d+\.\d+\.\d+"
PACKAGES = ("packaging/homenet", "homenet-web", "luci-app-homenet")


def targets():
    for package in PACKAGES:
        yield f"{package}/Makefile", rf"(?m)(?<=^PKG_VERSION:=){NUMBER}"
        yield f"{package}/build-ipk.sh", rf"(?m)(?<=^PKG_VERSION=){NUMBER}"
    for name in (
        "README.md", "README.en.md", "docs/getting-started.md",
        ".github/workflows/validate-g3-rootfs-ipk.yml",
        ".github/workflows/validate-homenet-web.yml", "scripts/g3-final-gates.sh",
        "tests/test_luci_app_homenet.py", "homenet-web/tests/test_homenet_web_pkg.py",
    ):
        yield name, rf"(?:(?<=homenet_)|(?<=homenet-web_)|(?<=--version v)|(?<=Version: )|(?<=PKG_VERSION:=)){NUMBER}"
    yield ".github/ISSUE_TEMPLATE/bug_report.yml", rf"(?<=homenet ){NUMBER}|(?<=homenet-web ){NUMBER}"
    yield "scripts/install-openwrt.sh", rf"(?<=latest\|v){NUMBER}|(?<=latest or v){NUMBER}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = (ROOT / "VERSION").read_text().strip()
    if not re.fullmatch(NUMBER, version):
        parser.error("expected X.Y.Z in VERSION")
    stale = []
    for name, pattern in targets():
        path = ROOT / name
        source = path.read_text(encoding="utf-8")
        updated, count = re.subn(pattern, version, source)
        if not count:
            raise SystemExit(f"missing version reference in {name}")
        if updated != source:
            stale.append(name)
            if args.write:
                path.write_bytes(updated.encode())
    if stale and not args.write:
        raise SystemExit("run python3 scripts/release-version.py --write for " + ", ".join(stale))


if __name__ == "__main__":
    main()
