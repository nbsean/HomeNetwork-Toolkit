#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Snapshot public attachments before publishing, or audit a published release."""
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


def inventory(repo, tag):
    pages = json.loads(output("gh", "api", "--paginate", "--slurp",
                              f"repos/{repo}/releases?per_page=100"))
    return {r["tag_name"]: sorted([[a[k] for k in ("id", "name", "size", "digest")]
                                   for a in r["assets"]])
            for page in pages for r in page if not r["draft"] and r["tag_name"] != tag}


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
    version = tag[1:] + "-1"
    arches = ["aarch64_cortex-a53", "aarch64_cortex-a53_neon-vfpv4", "aarch64_generic", "x86_64"]
    core = [f"homenet_{version}_{a}.ipk" for a in arches]
    packages = core + [f"{p}_{version}_all.ipk" for p in ("homenet-web", "luci-app-homenet")]
    licenses = ["LICENSE", "THIRD_PARTY_NOTICES.md"]
    expected = set(packages + licenses + ["homenet-serve_linux_arm64", "homenet-serve_linux_amd64"])
    assets = {a["name"]: a for a in release["assets"]}
    require(set(assets) == expected | {"sha256sums"}, "Unexpected attachment inventory")
    subprocess.run(["gh", "release", "download", tag, "-R", repo, "-D", str(folder)], check=True)
    manifest = {}
    for line in (folder / "sha256sums").read_text().splitlines():
        digest, name = line.split("  ")
        require(name not in manifest, "Duplicate checksum entry")
        manifest[name] = digest
    require(set(manifest) == expected, "Incomplete checksum manifest")
    for name, asset in assets.items():
        data = (folder / name).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        require(len(data) == asset["size"] and "sha256:" + digest == asset["digest"], name)
        if name in expected:
            require(digest == manifest[name], name)
    for name in licenses:
        require((folder / name).read_bytes() == output("git", "show", f"refs/tags/{tag}:{name}"), name)
    for package in packages:
        with tarfile.open(folder / package) as outer:
            with tarfile.open(fileobj=io.BytesIO(member(outer, "control.tar.gz"))) as ctl:
                fields = member(ctl, "control").decode().splitlines()
                require(f"Version: {version}" in fields and "License: GPL-3.0-or-later" in fields, package)
            if package in core:
                with tarfile.open(fileobj=io.BytesIO(member(outer, "data.tar.gz"))) as payload:
                    for name in licenses:
                        require(member(payload, "usr/share/doc/homenet/" + name) ==
                                (folder / name).read_bytes(), f"{package}/{name}")
    return len(assets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["snapshot", "verify"])
    parser.add_argument("repo")
    parser.add_argument("tag")
    parser.add_argument("baseline", type=Path)
    args = parser.parse_args()
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag), "Expected a stable version tag")
    observed = inventory(args.repo, args.tag)
    if args.action == "snapshot":
        args.baseline.write_text(json.dumps({"repo": args.repo, "tag": args.tag, "prior": observed}))
        return
    base = json.loads(args.baseline.read_text())
    require(base["repo"] == args.repo and base["tag"] == args.tag, "Wrong inventory baseline")
    for old_tag, assets in base["prior"].items():
        require(observed.get(old_tag) == assets, f"Historical attachment inventory changed: {old_tag}")
    with tempfile.TemporaryDirectory() as work:
        count = verify(args.repo, args.tag, Path(work))
    print(f"{args.tag}: {count} attachments verified, including checksums and licenses.")
    print(f"Verified {sum(map(len, base['prior'].values()))} prior attachment records.")


if __name__ == "__main__":
    main()
