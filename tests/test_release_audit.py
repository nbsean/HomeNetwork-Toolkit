# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit a simulated stable release without contacting the release service."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import runpy
import sys
import tempfile
import tarfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/audit-release.py"
TAG = "v9.8.7"
REPO = "example/test"


def archive(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo("./" + name)
            entry.mode = 0o755 if name.startswith(("usr/bin/", "etc/init.d/", "usr/libexec/")) or name in ("prerm", "postinst") else 0o644
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return buf.getvalue()


class TestPublishedAudit(unittest.TestCase):
    def setUp(self):
        self.licenses = {"LICENSE": b"test license", "THIRD_PARTY_NOTICES.md": b"test notices"}
        pins = b""
        def package(name, arch):
            control = {"control": (f"Package: {name}\nArchitecture: {arch}\n"
                                   "Version: 9.8.7-1\nLicense: GPL-3.0-or-later\n").encode()}
            if name == "homenet-access":
                control["control"] += b"Depends: tailscale\nInstalled-Size: 256\n"
                control.update(prerm=b"#!/bin/sh\nexit 0", postinst=b"#!/bin/sh\nexit 0")
            ctl = archive(control)
            payload = {f"usr/share/doc/{name}/" + k: v for k, v in self.licenses.items()}
            if name == "homenet-web":
                payload["usr/share/doc/homenet-web/NOTICE.md"]=b"web notice"
            if name == "homenet-access":
                payload["usr/bin/homenet-access"] = b"binary"
                payload["etc/init.d/homenet-access"] = b"boot protection"
            if name == "homenet":
                payload["usr/bin/homenet"] = pins+b"\x00"
            data = archive(payload)
            return archive({"control.tar.gz": ctl, "data.tar.gz": data})
        files = dict(self.licenses)
        arches = ["aarch64_cortex-a53", "aarch64_generic", "aarch64_cortex-a53_neon-vfpv4", "x86_64"]
        for arch in arches:
            data = package("homenet-access", arch)
            files[f"homenet-access_9.8.7-1_{arch}.ipk"] = data
            sums = ",".join(hashlib.sha256(b).hexdigest() for b in (data, b"binary", b"boot protection"))
            pins += f"9.8.7-1,{arch},{len(data)},256,{sums};".encode()
        for arch in arches:
            files[f"homenet_9.8.7-1_{arch}.ipk"] = package("homenet", arch)
        for name in ["homenet-web", "luci-app-homenet"]:
            files[name + "_9.8.7-1_all.ipk"] = package(name, "all")
        for arch in ["amd64", "arm64"]:
            files["homenet-serve_linux_" + arch] = b"binary"
        files["sha256sums"] = "".join(hashlib.sha256(v).hexdigest() + "  " + k + "\n"
                                     for k, v in files.items()).encode()
        self.files = files
        self.download = dict(files)

    def output(self, args):
        if args == ("git", "show", f"refs/tags/{TAG}:homenet-web/assets/NOTICE.md"):
            return b"web notice"
        if args[0] == "git":
            for name, content in self.licenses.items():
                if args == ("git", "show", f"refs/tags/{TAG}:{name}"):
                    return content
        self.assertEqual(args, ("gh", "release", "view", TAG, "-R", REPO, "--json",
                                "tagName,isDraft,isPrerelease,assets"))
        return json.dumps(dict(tagName=TAG, isDraft=False, isPrerelease=False, assets=[
            dict(name=k, size=len(v), digest="sha256:" + hashlib.sha256(v).hexdigest())
            for k, v in self.files.items()])).encode()

    def fetch(self, args, check):
        self.assertEqual(args[:-1], ["gh", "release", "download", TAG, "-R", REPO, "-D"])
        for k, v in self.download.items():
            (Path(args[-1]) / k).write_bytes(v)

    def audit(self):
        with patch.object(sys, "argv", [str(SCRIPT), REPO, TAG]), \
             patch("subprocess.check_output", self.output), patch("subprocess.run", self.fetch):
            runpy.run_path(str(SCRIPT), run_name="__main__")

    def test_package_evidence_is_diagnostic_only(self):
        audit = runpy.run_path(str(SCRIPT))
        def evidence(data=b"same", stamp=1, mode=0o644):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w") as tar:
                entry = tarfile.TarInfo("./usr/share/fixture")
                entry.mtime, entry.mode, entry.size = stamp, mode, len(data)
                tar.addfile(entry, io.BytesIO(data))
            summary = {}
            with tarfile.open(fileobj=io.BytesIO(stream.getvalue())) as tar:
                audit["safe_archive"](tar, "fixture", summary)
            self.assertNotIn("fixture", json.dumps(summary))
            return summary
        original = {"data": evidence(), "control": evidence(), "sha256": "before"}
        copy = dict(original, sha256="after")
        diff = audit["package_difference"]
        self.assertIn("compression", diff(original, copy))
        self.assertIn("timestamps", diff(original, dict(copy, data=evidence(stamp=2))))
        self.assertIn("permissions changed", diff(original, dict(copy, data=evidence(mode=0o755))))
        self.assertIn("installed files,", diff(original, dict(copy, data=evidence(data=b"changed"))))
        self.assertIn("hooks changed", diff(original, dict(copy, control=evidence(data=b"changed"))))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            manifest = b"manifest"
            (path / "sha256sums").write_bytes(manifest)
            proof = f"{TAG}\n{'c'*40}\n{'e'*64}  sha256sums\n".encode()
            detail = path / "package-details.json"
            detail.write_text(json.dumps({"manifest":"e"*64,"packages":{"test.ipk":original}}))
            with patch("builtins.print") as log:
                audit["explain_build"](proof, detail, {"test.ipk":dict(copy, data=evidence(stamp=2))})
                self.assertIn("timestamps", log.call_args.args[0])
            with self.assertRaises(ValueError):
                audit["verify_proof"](path, TAG, "c"*40, proof)

    def test_only_current_tag_is_accessed(self):
        self.audit()

    def test_proof_binds_tag_commit_and_every_asset(self):
        commit = "c" * 40
        manifest = self.files["sha256sums"]
        proof = f"{TAG}\n{commit}\n{hashlib.sha256(manifest).hexdigest()}  sha256sums\n".encode() + manifest
        code = runpy.run_path(str(SCRIPT))
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            (folder / "sha256sums").write_bytes(manifest)
            for invalid in (proof.replace(b"v9.", b"v8."), proof.replace(commit.encode(), b"d"*40),
                            proof[:-1], b""):
                with self.assertRaises(ValueError):
                    code["verify_proof"](folder, TAG, commit, invalid)
            def fetch(args, check):
                self.assertEqual(args[1:4], ["run", "download", "101"])
                self.assertIn("build-proof-" + TAG, args)
                (Path(args[-1]) / "build-proof.txt").write_bytes(proof)
            event = dict(headSha=commit, headBranch=TAG, event="push", conclusion="success", databaseId=101)
            for runs in [[event], [], [event, event], [dict(event, headBranch="main")],
                         [dict(event, conclusion="failure")], [dict(event, event="pull_request")]]:
                with patch("subprocess.check_output", side_effect=[commit.encode(), json.dumps(runs).encode()]), \
                     patch("subprocess.run", fetch):
                    if runs == [event]:
                        code["match_build"](REPO, TAG, commit, folder)
                    else:
                        with self.assertRaises(ValueError):
                            code["match_build"](REPO, TAG, commit, folder)
            (folder / "sha256sums").write_bytes(manifest + b"\n")
            with self.assertRaises(ValueError):
                code["verify_proof"](folder, TAG, commit, proof)

    def test_missing_license(self):
        del self.files["LICENSE"]
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.audit()

    def test_access_dependencies_and_hooks(self):
        verify = runpy.run_path(str(SCRIPT))["access_control"]
        hooks = dict(prerm=b"#!/bin/sh\nexit 0", postinst=b"#!/bin/sh\nexit 0")
        for bad in ("prerm", "postinst", "permission", "dependency", "empty"):
            values = dict(hooks)
            if bad in values:
                del values[bad]
            if bad == "empty":
                values["prerm"] = b""
            with tarfile.open(fileobj=io.BytesIO(archive(values))) as ctl:
                if bad == "permission":
                    ctl.getmember("./postinst").mode = 0o644
                dep = "wireguard-tools" if bad == "dependency" else "tailscale"
                with self.subTest(case=bad), self.assertRaises(ValueError):
                    verify(ctl, ["Depends: " + dep], "test")

    def test_repacked_companion_with_updated_manifest_fails_pin_check(self):
        name = "homenet-access_9.8.7-1_x86_64.ipk"
        original = self.files[name]
        # Different gzip timestamp, identical contents and size.
        self.files[name] = original[:4] + bytes([original[4] ^ 1]) + original[5:]
        self.files["sha256sums"] = self.files["sha256sums"].replace(
            hashlib.sha256(original).hexdigest().encode(), hashlib.sha256(self.files[name]).hexdigest().encode())
        self.download = dict(self.files)
        with self.assertRaisesRegex(ValueError, "Companion pins mismatch"):
            self.audit()

    def test_missing_access_architecture(self):
        del self.files["homenet-access_9.8.7-1_x86_64.ipk"]
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.audit()

    def test_wrong_access_architecture_even_with_matching_checksums(self):
        self.files["homenet-access_9.8.7-1_x86_64.ipk"] = self.files["homenet-access_9.8.7-1_aarch64_generic.ipk"]
        self.files["sha256sums"] = "".join(hashlib.sha256(v).hexdigest() + "  " + k + "\n"
                                           for k, v in self.files.items() if k != "sha256sums").encode()
        self.download = dict(self.files)
        with self.assertRaisesRegex(ValueError, "x86_64"):
            self.audit()

    def test_damaged_download(self):
        self.download["homenet-serve_linux_arm64"] += b"!"
        with self.assertRaisesRegex(ValueError, "homenet-serve_linux_arm64"):
            self.audit()

    def test_secret_path_and_marker_fail_closed(self):
        check = runpy.run_path(str(SCRIPT))["safe_archive"]
        for path, content in [
            ("etc/homenet/intent.json", b"{}"),
            ("usr/bin/x", b"ghp_" + b"x"*32),
            ("usr/share/.codex-attachments/upload.txt", b"fixture"),
            ("../x", b"x"),
        ]:
            with tarfile.open(fileobj=io.BytesIO(archive({path:content}))) as payload:
                with self.assertRaises(ValueError):
                    check(payload,"fixture")

    def test_wrong_web_notice_with_valid_checksum(self):
        original=self.output
        with patch.object(self,"output",lambda args: b"wrong" if args[-1].endswith("NOTICE.md") else original(args)):
            with self.assertRaisesRegex(ValueError,"notice mismatch"):
                self.audit()
