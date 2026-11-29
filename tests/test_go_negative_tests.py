"""Self-test for tests/helpers/go_negative_tests.py (PR-G4.1)."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import go_negative_tests as gnt  # noqa: E402

FILE_A = """package a

import "testing"

func TestMain(m *testing.M) {}

func TestHelperChild(t *testing.T) {}

func TestRejectsBadInput(t *testing.T) {}

func TestRenderOutput(t *testing.T) {
	t.Run("FailSub", func(t *testing.T) {})
}

func TestLedgerMapped(t *testing.T) {}

func BenchmarkFail(b *testing.B) {}

func helperFail(t *testing.T) {}
"""

FILE_B = """package b

import "testing"

func TestEscapingSymlinkRefused(t *testing.T) {}

func TestHappyPath(tt *testing.T) {}
"""

FILE_TESTDATA = """package x

import "testing"

func TestInvalidIgnored(t *testing.T) {}
"""

LEDGER = (
    "# TestHappyPath is_negative=true (comment rows are ignored)\n"
    "x.py::case\tinternal/a/a_test.go::TestLedgerMapped\tis_negative=true\tT-B\n"
    "y.py::case\tTestRenderOutput\tis_negative=false\tT-B\n"
)


def _write(root: str, rel: str, text: str) -> None:
    path = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _tree(root: str) -> None:
    _write(root, "internal/a/a_test.go", FILE_A)
    _write(root, "internal/b/b_test.go", FILE_B)
    _write(root, "internal/b/testdata/c_test.go", FILE_TESTDATA)
    _write(root, "tests/go_port_map.tsv", LEDGER)


class GoNegativeTestsTest(unittest.TestCase):
    def test_worktree_counts(self):
        with tempfile.TemporaryDirectory() as root:
            _tree(root)
            res = gnt.classify(gnt.Source(root, None))
            self.assertEqual(res["files"], 2)
            self.assertEqual(res["tests"], 5)
            self.assertEqual(res["negative"], 3)
            self.assertEqual((res["by_name"], res["tsv_only"]), (2, 1))
            names = {n: why for _, n, why in res["negatives"]}
            self.assertEqual(
                names,
                {
                    "TestRejectsBadInput": "keyword:Reject",
                    "TestLedgerMapped": "tsv:is_negative=true",
                    "TestEscapingSymlinkRefused": "keyword:Refuse",
                },
            )

    def test_cli_list_and_exit_code(self):
        with tempfile.TemporaryDirectory() as root:
            _tree(root)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gnt.main(["--root", root, "--list"])
            self.assertEqual(rc, 0)
            lines = buf.getvalue().splitlines()
            self.assertEqual(lines[0], "rev=worktree go_test_files=2 tests=5 negative=3 (keyword=2 tsv_only=1)")
            self.assertEqual(len(lines), 4)
            self.assertIn("internal/a/a_test.go::TestRejectsBadInput\tkeyword:Reject", lines)

    def test_ledger_names_follow_nearest_later_marker(self):
        row = (
            "x.py::case\tgo: internal/c/c_test.go::TestAlphaMapped is_negative=true (note)\t"
            "go: internal/c/c_test.go::TestBetaPlain,TestGammaPlain is_negative=false; TestDeltaTrailing\tT-C\n"
        )
        self.assertEqual(gnt.ledger_negative_names(row), {"TestAlphaMapped"})
        for name in ("TestBetaPlain", "TestGammaPlain", "TestDeltaTrailing"):
            self.assertIsNone(gnt.keyword_hit(name))
        src = "package c\n\nimport \"testing\"\n\n" + "".join(
            "func %s(t *testing.T) {}\n\n" % n for n in ("TestAlphaMapped", "TestBetaPlain", "TestGammaPlain", "TestDeltaTrailing")
        )
        with tempfile.TemporaryDirectory() as root:
            _write(root, "internal/c/c_test.go", src)
            _write(root, "tests/go_port_map.tsv", row)
            res = gnt.classify(gnt.Source(root, None))
            self.assertEqual((res["tests"], res["negative"], res["tsv_only"]), (4, 1, 1))
            self.assertEqual([n for _, n, _ in res["negatives"]], ["TestAlphaMapped"])

    @unittest.skipUnless(shutil.which("git"), "git not available")
    def test_rev_reads_committed_tree(self):
        with tempfile.TemporaryDirectory() as root:
            _tree(root)
            git = ["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"]
            subprocess.run(git + ["init", "-q"], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "one"], check=True)
            _write(root, "internal/b/b_test.go", FILE_B + "\nfunc TestUnknownMethod(t *testing.T) {}\n")
            head = gnt.classify(gnt.Source(root, "HEAD"))
            work = gnt.classify(gnt.Source(root, None))
            self.assertEqual((head["tests"], head["negative"]), (5, 3))
            self.assertEqual((work["tests"], work["negative"]), (6, 4))
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                self.assertEqual(gnt.main(["--root", root, "--rev", "no-such-rev"]), 2)
            self.assertIn("go_negative_tests: git ls-tree", err.getvalue())


if __name__ == "__main__":
    unittest.main()
