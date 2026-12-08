# SPDX-License-Identifier: GPL-3.0-or-later
"""scripts/size-limits.conf is the one place for size limits; the copies that
cannot read it (homenet-web may not reference scripts/) must match it, and no
gate script or workflow may hard-code a limit again."""

from __future__ import annotations

import os
import re
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def limits() -> dict[str, int]:
    out = {}
    with open(os.path.join(REPO, "scripts", "size-limits.conf")) as f:
        for line in f:
            k, _, v = line.strip().partition("=")
            if v.isdigit():
                out[k] = int(v)
    return out


def read(rel: str) -> str:
    with open(os.path.join(REPO, rel)) as f:
        return f.read()


class TestSizeLimits(unittest.TestCase):
    def test_web_copies_match(self) -> None:
        cap = limits()["WWW_SHIPPED_CAP"]
        self.assertIn('[ "$www_bytes" -le %d ]' % cap, read("homenet-web/build-ipk.sh"))
        self.assertRegex(read("homenet-web/tests/test_strip_www.py"), r"(?m)^SHIPPED_CAP = %d\b" % cap)

    def test_no_hard_coded_go_limits(self) -> None:
        lim = limits()
        for rel in ("scripts/g2-final-gates.sh", "scripts/g3-final-gates.sh", "scripts/size-gate.sh",
                    ".github/workflows/validate-go.yml", "tests/test_go_budget.py"):
            text = read(rel)
            for key in ("GO_BIN_HARD", "GO_BIN_WARN_ARM64", "HOMENET_IPK_MAX"):
                self.assertNotRegex(text, r"\b%d\b" % lim[key], "%s hard-codes %s" % (rel, key))

    def test_both_gates_share_gate_one(self) -> None:
        for rel in ("scripts/g2-final-gates.sh", "scripts/g3-final-gates.sh"):
            self.assertIn('scripts/size-gate.sh"', read(rel), rel)


if __name__ == "__main__":
    unittest.main()