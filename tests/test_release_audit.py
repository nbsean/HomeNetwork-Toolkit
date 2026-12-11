# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit a simulated stable release without contacting the release service."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import runpy
import sys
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
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return buf.getvalue()


class TestPublishedAudit(unittest.TestCase):
    def setUp(self):
        self.licenses = {"LICENSE": b"test license", "THIRD_PARTY_NOTICES.md": b"test notices"}
        ctl = archive({"control": b"Version: 9.8.7-1\nLicense: GPL-3.0-or-later\n"})
        data = archive({"usr/share/doc/homenet/" + k: v for k, v in self.licenses.items()})
        pkg = archive({"control.tar.gz": ctl, "data.tar.gz": data})
        files = dict(self.licenses)
        for arch in ["aarch64_cortex-a53", "aarch64_cortex-a53_neon-vfpv4", "aarch64_generic", "x86_64"]:
            files["homenet_9.8.7-1_" + arch + ".ipk"] = pkg
        for name in ["homenet-web", "luci-app-homenet"]:
            files[name + "_9.8.7-1_all.ipk"] = pkg
        for arch in ["amd64", "arm64"]:
            files["homenet-serve_linux_" + arch] = b"binary"
        files["sha256sums"] = "".join(hashlib.sha256(v).hexdigest() + "  " + k + "\n"
                                     for k, v in files.items()).encode()
        self.files = files
        self.download = dict(files)

    def output(self, args):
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

    def test_only_current_tag_is_accessed(self):
        self.audit()

    def test_missing_license(self):
        del self.files["LICENSE"]
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.audit()

    def test_damaged_download(self):
        self.download["homenet-serve_linux_arm64"] += b"!"
        with self.assertRaisesRegex(ValueError, "homenet-serve_linux_arm64"):
            self.audit()
