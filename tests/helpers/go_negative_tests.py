"""Count Go tests and classify the negative ones (PR-G4.1; test-side tool, never in an IPK).

Scan: every ``*_test.go`` (``git ls-tree -r`` + ``git show <rev>:<path>`` with
``--rev``, else ``os.walk`` of ``--root``), skipping paths with a ``testdata/``
or ``.git/`` component. A test is a line-start ``func TestXxx(<ident>
*testing.T)``; ``TestMain`` and ``TestHelper*`` are excluded; methods,
``*testing.M``/``*testing.B`` and ``t.Run`` subtests are not counted. Each
(file, name) pair counts once.

Negative = rule 1 OR rule 2:
  1. the name contains, case-insensitively (substring), one of the fixed
     NEGATIVE_KEYWORDS below (``Escap`` matches Escape/Escaping);
  2. the tsv maps the name to ``is_negative=true``: each non-comment row of
     ``tests/go_port_map.tsv`` (same revision; missing file -> none) is scanned
     left to right; every ``Test[A-Za-z0-9_]+`` token belongs to the nearest
     ``is_negative=<value>`` marker AFTER it and only ``true`` counts; tokens
     with no later marker are ignored; ``true`` in any row is enough.

Output ``rev= go_test_files= tests= negative= (keyword= tsv_only=)``; ``--list``
adds ``path::Name<TAB>keyword:<kw>|tsv:is_negative=true``. Exit 0 (2: git error).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

NEGATIVE_KEYWORDS = (
    "Reject",
    "Refuse",
    "Fail",
    "Invalid",
    "Missing",
    "Denied",
    "Busy",
    "NonZero",
    "Unknown",
    "Malformed",
    "Escap",
    "Conflict",
    "Rollback",
    "Abort",
    "Tamper",
    "Limit",
    "Exceed",
)

LEDGER_PATH = "tests/go_port_map.tsv"
NEGATIVE_MARK = "is_negative=true"

_TEST_FUNC_RE = re.compile(r"^func\s+(Test[A-Za-z0-9_]*)\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s+\*testing\.T\s*\)", re.M)
_LEDGER_TOKEN_RE = re.compile(r"\b(?:is_negative=([A-Za-z]+)|(Test[A-Za-z0-9_]+))")
_KEYWORDS_LOWER = tuple(k.lower() for k in NEGATIVE_KEYWORDS)

DEFAULT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _skip_path(rel: str) -> bool:
    parts = rel.replace("\\", "/").split("/")
    return "testdata" in parts[:-1] or ".git" in parts[:-1]


def test_names(source: str) -> list[str]:
    """Top-level ``func TestXxx(t *testing.T)`` names, minus TestMain/TestHelper*."""
    out = []
    for name in _TEST_FUNC_RE.findall(source):
        if name == "TestMain" or name.startswith("TestHelper"):
            continue
        out.append(name)
    return out


def keyword_hit(name: str) -> str | None:
    low = name.lower()
    for kw, kw_low in zip(NEGATIVE_KEYWORDS, _KEYWORDS_LOWER):
        if kw_low in low:
            return kw
    return None


def ledger_negative_names(tsv_text: str) -> set[str]:
    """Names mapped to is_negative=true (each name -> nearest later marker in its row)."""
    names: set[str] = set()
    for line in tsv_text.splitlines():
        if not line or line.startswith("#"):
            continue
        pending: list[str] = []
        for value, name in _LEDGER_TOKEN_RE.findall(line):
            if name:
                pending.append(name)
                continue
            if value == "true":
                names.update(pending)
            pending = []
    return names


class Source:
    """Reads files either from a working tree or from ``git show <rev>:path``."""

    def __init__(self, root: str, rev: str | None) -> None:
        self.root = root
        self.rev = rev

    def _git(self, *args: str) -> str:
        res = subprocess.run(
            ["git", "-C", self.root, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if res.returncode != 0:
            raise RuntimeError("git %s failed: %s" % (" ".join(args), res.stderr.decode("utf-8", "replace").strip()))
        return res.stdout.decode("utf-8")

    def go_test_files(self) -> list[str]:
        if self.rev is not None:
            listed = self._git("ls-tree", "-r", "--name-only", self.rev).splitlines()
        else:
            listed = []
            for dirpath, dirnames, filenames in os.walk(self.root):
                dirnames[:] = [d for d in dirnames if d not in (".git", "testdata")]
                for fn in filenames:
                    listed.append(os.path.relpath(os.path.join(dirpath, fn), self.root).replace(os.sep, "/"))
        return sorted(p for p in listed if p.endswith("_test.go") and not _skip_path(p))

    def read(self, rel: str) -> str | None:
        if self.rev is not None:
            try:
                return self._git("show", "%s:%s" % (self.rev, rel))
            except RuntimeError:
                return None
        path = os.path.join(self.root, rel)
        if not os.path.isfile(path):
            return None
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()


def classify(src: Source) -> dict:
    ledger = ledger_negative_names(src.read(LEDGER_PATH) or "")
    files = src.go_test_files()
    tests: list[tuple[str, str]] = []
    negatives: list[tuple[str, str, str]] = []
    by_name = 0
    for rel in files:
        text = src.read(rel) or ""
        for name in test_names(text):
            tests.append((rel, name))
            kw = keyword_hit(name)
            if kw is not None:
                by_name += 1
                negatives.append((rel, name, "keyword:" + kw))
            elif name in ledger:
                negatives.append((rel, name, "tsv:" + NEGATIVE_MARK))
    return {
        "files": len(files),
        "tests": len(tests),
        "negative": len(negatives),
        "by_name": by_name,
        "tsv_only": len(negatives) - by_name,
        "negatives": negatives,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Count Go tests and name/ledger-classified negative tests.")
    ap.add_argument("--rev", help="git revision to read via git show <rev>:<path> (default: working tree)")
    ap.add_argument("--root", default=DEFAULT_ROOT, help="repository root (default: this checkout)")
    ap.add_argument("--list", action="store_true", help="print every negative test as path::Name<TAB>reason")
    args = ap.parse_args(argv)
    try:
        result = classify(Source(args.root, args.rev))
    except (RuntimeError, OSError) as exc:
        print("go_negative_tests: %s" % exc, file=sys.stderr)
        return 2
    print(
        "rev=%s go_test_files=%d tests=%d negative=%d (keyword=%d tsv_only=%d)"
        % (args.rev or "worktree", result["files"], result["tests"], result["negative"], result["by_name"], result["tsv_only"])
    )
    if args.list:
        for rel, name, reason in result["negatives"]:
            print("%s::%s\t%s" % (rel, name, reason))
    return 0


if __name__ == "__main__":
    sys.exit(main())
