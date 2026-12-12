# SPDX-License-Identifier: GPL-3.0-or-later
"""The release workflow builds offline in the pinned image, twice, requires A == B,
only ever creates a DRAFT release, and uses the same build script as local releases."""
from __future__ import annotations

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(ROOT, ".github", "workflows", "release.yml")
SH = os.path.join(ROOT, "scripts", "release-build.sh")


class TestReleaseWorkflow(unittest.TestCase):
    def setUp(self) -> None:
        with open(WF, encoding="utf-8") as fh:
            self.wf = fh.read()
        with open(SH, encoding="utf-8") as fh:
            self.sh = fh.read()

    def test_pinned_image_and_offline_build(self) -> None:
        self.assertRegex(self.wf, r"IMAGE: golang@sha256:[0-9a-f]{64}")
        self.assertIn("--network none", self.wf)
        self.assertIn("GOPROXY=off", self.sh)
        self.assertIn("GOTOOLCHAIN=local", self.sh)
        self.assertIn("go mod verify", self.sh)

    def test_two_builds_must_match(self) -> None:
        self.assertRegex(self.wf, r"for n in A B")
        self.assertIn('cmp "A/out/$f" "B/out/$f"', self.wf)
        self.assertIn('cmp "pub/$f" "A/out/$f"', self.wf)

    def test_never_publishes(self) -> None:
        creates = re.findall(r"gh release create[^\n]*", self.wf)
        self.assertEqual(len(creates), 1)
        self.assertIn("--draft", creates[0])
        self.assertNotIn("gh release edit", self.wf)
        self.assertNotIn("--draft=false", self.wf)
        self.assertRegex(self.wf, r"permissions:\n  contents: read")

    def test_all_router_packages_built(self) -> None:
        for arch in ("aarch64_cortex-a53", "aarch64_generic", "aarch64_cortex-a53_neon-vfpv4", "x86_64"):
            self.assertIn("build-ipk.sh " + arch, self.sh)
        self.assertIn("homenet-web && sh build-ipk.sh", self.sh)
        self.assertIn("luci-app-homenet && sh build-ipk.sh", self.sh)
        self.assertIn('sh packaging/homenet-access/build-ipk.sh "$arch"', self.sh)
        self.assertIn("audit-release.py --local A/out", self.wf)


if __name__ == "__main__":
    unittest.main()
