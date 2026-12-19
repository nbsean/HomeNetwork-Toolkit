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


# Reject secrets without ever printing the matched bytes.
PRIVATE = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{24,}|nzp_[a-zA-Z0-9_-]{16,}|github_pat_[a-zA-Z0-9_]{42,})")
LINKS = {"usr/libexec/rpcd/homenet": "/usr/bin/homenet",
         "www/luci-static/resources/homenet-web": "/usr/share/homenet/www"}
EVIDENCE = {"stdlib-arm64.txt","stdlib-amd64.txt","router-binaries.txt",
            "go-version.txt","mod-verify.txt","changes.txt"}


def safe_archive(archive, package, evidence=None):
    seen = set()
    files, times = [], []
    for entry in archive:
        name = entry.name.removeprefix("./")
        if name in ("", ".") and entry.isdir():
            continue
        require(name not in seen and not name.startswith("/") and
                not any(p in ("", "..", ".") for p in name.split("/")), "Invalid archive path: " + package)
        require(".codex-attachments" not in name.casefold().split("/"), "Local attachment in " + package)
        seen.add(name)
        if evidence is not None:
            # Hash the installed names, ownership, permissions and links. Never
            # expose individual file names, content or timestamps in a report.
            files.append([name, entry.type.hex(), entry.mode, entry.uid, entry.gid, entry.linkname])
            times.append((name, entry.mtime))
        if entry.isdir():
            continue
        if entry.issym():
            require(package.startswith("luci-app-homenet_") and
                    LINKS.get(name) == entry.linkname, "Unexpected link: " + package)
            continue
        require(entry.isfile() and not entry.mode & 0o6000 and entry.size <= 16 << 20, package)
        require(not re.search(r"(?i)(?:^|/)(?:secrets?\.ya?ml|intent\.json|access\.json|\.env(?:\..*)?|id_rsa|id_ed25519)$|\.(?:pem|key|p12|pfx|log|bak)$",name),
                "Private file in " + package)
        data = archive.extractfile(entry).read()
        require(not PRIVATE.search(data), "Credential marker in " + package)
        if evidence is not None:
            files[-1].append(hashlib.sha256(data).hexdigest())
    if evidence is not None:
        for field, rows in (("files", files), ("times", times)):
            evidence[field] = hashlib.sha256(json.dumps(sorted(rows)).encode()).hexdigest()


def package_difference(before, after):
    if before["data"]["files"] != after["data"]["files"]:
        return "installed files, links or permissions changed"
    if before["control"]["files"] != after["control"]["files"]:
        return "package control or installation hooks changed"
    if any(before[k]["times"] != after[k]["times"] for k in ("data", "control")):
        return "installed files and hooks match; archive timestamps differ"
    return "installed files and hooks match; outer packaging or compression differs"


def explain_build(proof, saved, current):
    # Supporting details are diagnostic only. A byte mismatch always fails.
    if not saved.is_file() or not current:
        return
    try:
        old = json.loads(saved.read_bytes())
        if old["manifest"] != proof.splitlines()[2].split()[0].decode("ascii"):
            return
        for package, after in sorted(current.items()):
            before = old["packages"].get(package)
            if before and before["sha256"] != after["sha256"]:
                print(f"{package}: {package_difference(before, after)}")
    except (ValueError, IndexError, KeyError, TypeError, AttributeError, OSError):
        print("Build details unavailable")


def verify_proof(folder, tag, commit, proof):
    """The authenticated manifest binds every payload, including both licenses."""
    manifest = (folder / "sha256sums").read_bytes()
    digest = hashlib.sha256(manifest).hexdigest()
    expected = f"{tag}\n{commit}\n{digest}  sha256sums\n".encode("ascii") + manifest
    require(proof == expected, "Tag, commit or attachments differ from the verified build")


def match_build(repo, tag, commit, folder, details=None):
    require(re.fullmatch("[0-9a-f]{40}", commit), "Invalid commit")
    require(output("git", "rev-parse", f"refs/tags/{tag}^{{commit}}").decode().strip() == commit,
            "Published tag moved")
    runs = json.loads(output("gh", "run", "list", "-R", repo, "--workflow", "release.yml",
                             "--event", "push", "--commit", commit, "--limit", "50",
                             "--json", "databaseId,headSha,headBranch,conclusion,event"))
    ids = [r["databaseId"] for r in runs if r["headSha"] == commit and r["headBranch"] == tag
           and r["event"] == "push" and r["conclusion"] == "success"]
    require(len(ids) == 1 and type(ids[0]) is int, "Expected one successful build of the exact tag")
    with tempfile.TemporaryDirectory() as dest:
        subprocess.run(["gh", "run", "download", str(ids[0]), "-R", repo,
                        "-n", "build-proof-" + tag, "-D", dest], check=True)
        proof = (Path(dest) / "build-proof.txt").read_bytes()
        try:
            verify_proof(folder, tag, commit, proof)
        except ValueError:
            explain_build(proof, Path(dest) / "package-details.json", details)
            raise


def verify(repo, tag, folder, commit=None):
    release = json.loads(output("gh", "release", "view", tag, "-R", repo,
                                "--json", "tagName,isDraft,isPrerelease,assets"))
    require(release["tagName"] == tag and not release["isDraft"] and not release["isPrerelease"],
            "Expected a published stable release")
    subprocess.run(["gh", "release", "download", tag, "-R", repo, "-D", str(folder)], check=True)
    details = {} if commit else None
    count = verify_files(folder, tag, release["assets"], details)
    if commit:
        match_build(repo, tag, commit, folder, details)
        print(f"{tag}: all {count} attachments match the offline builds at {commit}.")
    return count


def access_control(ctl, fields, package):
    deps = [line for line in fields if line.startswith("Depends:")]
    require(deps == ["Depends: tailscale"], "Unexpected dependency: " + package)
    for hook in ("prerm", "postinst"):
        path = "./" + hook
        require(path in ctl.getnames(), "Missing " + hook)
        item = ctl.getmember(path)
        require(item.isfile() and item.size and item.mode == 0o755 and
                member(ctl, hook).startswith(b"#!/bin/sh\n"), "Invalid " + hook)


def verify_files(folder, tag, published=None, details=None):
    local = published is None
    tailscale = local or tuple(map(int, tag[1:].split("."))) >= (4, 13, 0)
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
        assets = {p.name: None for p in folder.iterdir() if p.name not in EVIDENCE}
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
        if name.startswith("homenet-serve_linux_"):
            require(not PRIVATE.search(data), "Credential marker in " + name)
        if not local:
            require(len(data) == asset["size"] and "sha256:" + digest == asset["digest"], name)
        if name in expected:
            require(digest == manifest[name], name)
    for name in licenses:
        original = ((Path(__file__).resolve().parents[1] / name).read_bytes() if local else
                    output("git", "show", f"refs/tags/{tag}:{name}"))
        require((folder / name).read_bytes() == original, name)
    sizes = {}
    # Reconstruct the exact linker input independently from the artifacts.
    # Releases up to 4.13.1 did not ship the web installer.
    pinned = tuple(map(int, tag[1:].split("."))) >= (4, 14, 0)
    pins = {}
    for package in access + [p for p in packages if p not in access]:
        pkg, arch = package.removesuffix(".ipk").split(f"_{version}_")
        record = {}
        if details is not None:
            record = {"data": {}, "control": {}, "sha256": manifest[package]}
            details[package] = record
        with tarfile.open(folder / package) as outer:
            safe_archive(outer, package)
            with tarfile.open(fileobj=io.BytesIO(member(outer, "control.tar.gz"))) as ctl:
                safe_archive(ctl, package, record.get("control"))
                fields = member(ctl, "control").decode().splitlines()
                require(f"Version: {version}" in fields and "License: GPL-3.0-or-later" in fields, package)
                require(f"Package: {pkg}" in fields and f"Architecture: {arch}" in fields, package)
                if package in access and tailscale:
                    access_control(ctl, fields, package)
                    if pinned:
                        installed = [s[16:] for s in fields if s.startswith("Installed-Size: ")]
                        require(len(installed) == 1 and installed[0].isdigit() and
                                0 < int(installed[0]) <= 32 << 20, package)
                        size = (folder / package).stat().st_size
                        require(0 < size <= 8 << 20, package)
                        pins[arch] = f"{version},{arch},{size},{installed[0]},{manifest[package]}"
            with tarfile.open(fileobj=io.BytesIO(member(outer, "data.tar.gz"))) as payload:
                safe_archive(payload, package, record.get("data"))
                if local:
                    if package in core:
                        sizes[arch] = payload.getmember("./usr/bin/homenet").size
                    if pkg == "homenet-web":
                        sizes["www"] = sum(e.size for e in payload if e.isfile() and
                                           e.name.startswith("./usr/share/homenet/www/"))
                if pkg == "homenet-web" and (local or tuple(map(int, tag[1:].split("."))) >= (4,3,0)):
                    notice = "homenet-web/assets/NOTICE.md"
                    original = ((Path(__file__).resolve().parents[1] / notice).read_bytes() if local else
                                output("git","show",f"refs/tags/{tag}:{notice}"))
                    require(member(payload,"usr/share/doc/homenet-web/NOTICE.md")==original,"Web notice mismatch")
                if package in core or package in access:
                    if package in access:
                        programs = ["usr/bin/homenet-access", "etc/init.d/homenet-access"]
                        if not tailscale:
                            programs.append("usr/libexec/homenet-access-watch")
                        if pinned:
                            for path in programs:
                                pins[arch] += "," + hashlib.sha256(member(payload, path)).hexdigest()
                        for path in programs:
                            entry = payload.getmember("./" + path)
                            require(entry.isfile() and entry.size and entry.mode == 0o755, path)
                    elif pinned:
                        expected_pins = "".join(pins[a] + ";" for a in
                            ("aarch64_cortex-a53", "aarch64_generic", "aarch64_cortex-a53_neon-vfpv4", "x86_64"))
                        binary = member(payload, "usr/bin/homenet")
                        require(binary.count(expected_pins.encode() + b"\x00") == 1,
                                "Companion pins mismatch: " + package)
                    for name in licenses:
                        require(member(payload, f"usr/share/doc/{pkg}/" + name) ==
                                (folder / name).read_bytes(), f"{package}/{name}")
    if local:
        # The release comparison runs separately after reproducibility checks.
        limits = (Path(__file__).resolve().parents[1] / "scripts/size-limits.conf").read_text()
        caps = {k: int(v) for k, v in re.findall(r"^([A-Z0-9_]+)=(\d+)$", limits, re.M)}
        for pkg in core:
            require((folder/pkg).stat().st_size <= caps["HOMENET_IPK_MAX"], pkg)
        for name, value in sizes.items():
            limit = caps["WWW_SHIPPED_CAP" if name == "www" else "GO_BIN_HARD"]
            require(0 < value <= limit, "Size limit: " + name)
            print(f"SIZE {name}: {value} bytes ({limit-value} bytes free)")
            if name in ("www", "x86_64") and limit - value < caps["WARN_FREE_BYTES"]:
                print(f"::warning::{name} has only {limit-value} bytes of size headroom")
    return len(assets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", nargs="?")
    parser.add_argument("tag", nargs="?")
    parser.add_argument("--local", type=Path, help="Audit an offline release build against VERSION")
    parser.add_argument("--match-build", help="Also require the tag build proof for this commit")
    parser.add_argument("--package-details", type=Path, help="Save diagnostic hashes beside the CI build proof")
    args = parser.parse_args()
    if args.package_details and not args.local:
        parser.error("--package-details requires --local")
    if args.local:
        tag = "v" + (Path(__file__).resolve().parents[1] / "VERSION").read_text().strip()
        details = {} if args.package_details else None
        count = verify_files(args.local, tag, details=details)
        if args.package_details:
            manifest = hashlib.sha256((args.local / "sha256sums").read_bytes()).hexdigest()
            with args.package_details.open("x", encoding="utf-8") as dst:
                json.dump({"manifest": manifest, "packages": details}, dst, sort_keys=True)
        print(f"Local {tag}: {count} attachments verified")
        return
    if not args.repo or not args.tag:
        parser.error("expected REPO TAG or --local DIRECTORY")
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag), "Expected a stable version tag")
    with tempfile.TemporaryDirectory() as work:
        count = verify(args.repo, args.tag, Path(work), args.match_build)
    print(f"{args.tag}: {count} attachments verified, including checksums and licenses.")


if __name__ == "__main__":
    main()
