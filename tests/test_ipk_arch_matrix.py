# SPDX-License-Identifier: GPL-3.0-or-later
"""v1.4.1: the homenet IPK architecture matrix is the same everywhere it is built or documented.

GL.iNet BE3600-class routers (IPQ5332, OpenWrt 23.05) only accept
aarch64_cortex-a53_neon-vfpv4 (plus all / noarch); the arm64 binary is the
same file, only the IPK Architecture field differs. A router whose opkg
architecture list lacks the IPK's arch refuses the install, so every arch we
claim must be built by CI, by the G3 gate, and listed in both READMEs.
"""
from __future__ import annotations

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WANT = ["aarch64_cortex-a53", "aarch64_cortex-a53_neon-vfpv4", "aarch64_generic", "x86_64"]


def read(p):
    with open(os.path.join(ROOT, p), encoding="utf-8") as f:
        return f.read()


class TestIpkArchMatrix(unittest.TestCase):
    def test_ci_build_and_repro_loops(self):
        wf = read(".github/workflows/validate-go.yml")
        loops = re.findall(r"for pair in ([^;]+); do", wf)
        self.assertEqual(len(loops), 2, loops)
        for loop in loops:
            self.assertEqual(sorted(p.split(":")[1] for p in loop.split()), WANT, loop)

    def test_g3_gate(self):
        g3 = read("scripts/g3-final-gates.sh")
        self.assertEqual(sorted(re.findall(r"^build_and_check (\S+) ", g3, re.M)), WANT)

    def test_readmes(self):
        for f in ("README.md", "README.en.md"):
            line = [l for l in read(f).splitlines() if l.startswith("| 架构") or l.startswith("| Architectures")][0]
            self.assertEqual(sorted(set(re.findall(r"`(aarch64[\w-]*|x86_64)`", line))), WANT, f)

    def test_planted_missing_arch_is_detected(self):
        loop = "arm64:aarch64_cortex-a53 arm64:aarch64_generic amd64:x86_64"
        self.assertNotEqual(sorted(p.split(":")[1] for p in loop.split()), WANT)


if __name__ == "__main__":
    unittest.main()