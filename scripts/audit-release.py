#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit the attachments of one published stable release."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


def output(*args):
    return subprocess.check_output(args)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def member(archive, name):
    return archive.extractfile("./" + name).read()


def verify(repo, tag, folder):
    release = json.loads(output("gh", "release", "view", tag, "-R", repo,
                                "--json", "tagName,isDraft,isPrerelease,assets"))
    require(release["tagName"] == tag and not release["isDraft"] and not release["isPrerelease"],
            "Expected a published stable release")
    subprocess.run(["gh", "release", "download", tag, "-R", repo, "-D", str(folder)], check=True)
    return verify_files(folder, tag, release["assets"])


def verify_files(folder, tag, published=None):
    local = published is None
    version = tag[1:] + "-1"
    arches = ["aarch64_cortex-a53", "aarch64_cortex-a53_neon-vfpv4", "aarch64_generic", "x86_64"]
    core = [f"homenet_{version}_{a}.ipk" for a in arches]
    # The optional component was introduced after the v4.1.0 release.
    access = ([f"homenet-access_{version}_{a}.ipk" for a in arches]
              if local or tuple(map(int, tag[1:].split("."))) > (4, 1, 0) else [])
    packages = core + access + [f"{p}_{version}_all.ipk" for p in ("homenet-web", "luci-app-homenet")]
    licenses = ["LICENSE", "THIRD_PARTY_NOTICES.md"]
    expected = set(packages + licenses + ["homenet-serve_linux_arm64", "homenet-serve_linux_amd64"])
    if local:
        assets = {p.name: None for p in folder.iterdir() if p.suffix != ".txt"}
    else:
        assets = {a["name"]: a for a in published}
        require(len(assets) == len(published), "Duplicate attachment")
    require(set(assets) == expected | {"sha256sums"}, "Unexpected attachment inventory")
    manifest = {}
    for line in (folder / "sha256sums").read_text().splitlines():
        digest, name = line.split("  ")
        require(name not in manifest, "Duplicate checksum entry")
        manifest[name] = digest
    require(set(manifest) == expected, "Incomplete checksum manifest")
    for name, asset in assets.items():
        data = (folder / name).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if not local:
            require(len(data) == asset["size"] and "sha256:" + digest == asset["digest"], name)
        if name in expected:
            require(digest == manifest[name], name)
    for name in licenses:
        original = ((Path(__file__).resolve().parents[1] / name).read_bytes() if local else
                    output("git", "show", f"refs/tags/{tag}:{name}"))
        require((folder / name).read_bytes() == original, name)
    for package in packages:
        pkg, arch = package.removesuffix(".ipk").split(f"_{version}_")
        with tarfile.open(folder / package) as outer:
            with tarfile.open(fileobj=io.BytesIO(member(outer, "control.tar.gz"))) as ctl:
                fields = member(ctl, "control").decode().splitlines()
                require(f"Version: {version}" in fields and "License: GPL-3.0-or-later" in fields, package)
                require(f"Package: {pkg}" in fields and f"Architecture: {arch}" in fields, package)
            if package in core or package in access:
                with tarfile.open(fileobj=io.BytesIO(member(outer, "data.tar.gz"))) as payload:
                    if package in access:
                        for path in ("usr/bin/homenet-access", "etc/init.d/homenet-access",
                                     "usr/libexec/homenet-access-watch"):
                            entry = payload.getmember("./" + path)
                            require(entry.isfile() and entry.size and entry.mode == 0o755, path)
                    for name in licenses:
                        require(member(payload, f"usr/share/doc/{pkg}/" + name) ==
                                (folder / name).read_bytes(), f"{package}/{name}")
    return len(assets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", nargs="?")
    parser.add_argument("tag", nargs="?")
    parser.add_argument("--local", type=Path, help="Audit an offline release build against VERSION")
    args = parser.parse_args()
    if args.local:
        tag = "v" + (Path(__file__).resolve().parents[1] / "VERSION").read_text().strip()
        count = verify_files(args.local, tag)
        print(f"Local {tag}: {count} attachments verified")
        return
    if not args.repo or not args.tag:
        parser.error("expected REPO TAG or --local DIRECTORY")
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag), "Expected a stable version tag")
    with tempfile.TemporaryDirectory() as work:
        count = verify(args.repo, args.tag, Path(work))
    print(f"{args.tag}: {count} attachments verified, including checksums and licenses.")


if __name__ == "__main__":
    main()
