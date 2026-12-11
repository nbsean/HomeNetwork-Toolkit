#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Edit VERSION and run with --write to refresh packages, examples and documentation screenshots (Docker)."""
from __future__ import annotations

import argparse
import re
import subprocess
import tempfile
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


def screenshots():
    """Return a complete set before modifying the checkout. Pin fonts, browser and architecture."""
    image = subprocess.check_output([
        "docker", "build", "--platform", "linux/amd64", "--quiet", "-f",
        str(ROOT / "scripts/doc-screenshots.Dockerfile"), str(ROOT / "homenet-web/tests/ui"),
    ], text=True).strip()
    with tempfile.TemporaryDirectory() as out:
        command = ["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64"]
        for item in ("VERSION", "contracts/README.md", "homenet-web/www", "homenet-web/tests/paths.js",
                     "homenet-web/tests/ui/stub", "scripts/capture-doc-screenshots.js"):
            command.extend(["--mount", f"type=bind,source={ROOT / item},target=/repo/{item},readonly"])
        subprocess.run(command + [
            "--mount", f"type=bind,source={out},target=/output", image,
            "node", "/repo/scripts/capture-doc-screenshots.js",
        ], check=True)
        names = ("overview", "overview-dark", "routes", "inbound", "maintenance")
        return {f"docs/assets/console-{name}.png": (Path(out) / f"console-{name}.png").read_bytes()
                for name in names}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="update version references and screenshots")
    mode.add_argument("--check-screenshots", action="store_true", help="also reproduce and verify screenshots")
    args = parser.parse_args()
    version = (ROOT / "VERSION").read_text().strip()
    if not re.fullmatch(NUMBER, version):
        parser.error("expected X.Y.Z in VERSION")
    changes = {}
    for name, pattern in targets():
        path = ROOT / name
        source = path.read_text(encoding="utf-8")
        updated, count = re.subn(pattern, version, source)
        if not count:
            raise SystemExit(f"missing version reference in {name}")
        if updated != source:
            changes[name] = updated.encode()
    if args.write or args.check_screenshots:
        for name, data in screenshots().items():
            target = ROOT / name
            if not target.exists() or target.read_bytes() != data:
                changes[name] = data
    if changes and not args.write:
        raise SystemExit("run python3 scripts/release-version.py --write for " + ", ".join(changes))
    for name, data in changes.items():
        (ROOT / name).write_bytes(data)
        print(f"Updated {name}")


if __name__ == "__main__":
    main()
