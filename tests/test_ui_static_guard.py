#!/usr/bin/env python3
"""Static guard for the HomeNet console UI (luci-app-homenet).

Scans the shipped UI sources and fails on persistent browser storage,
console output, dynamic code evaluation, external resources, innerHTML,
forbidden wording, oversized shells or QR component, and any reference to the
development mock from release paths. It also runs the Node unit tests under
tests/js when a Node binary is available (CI sets REQUIRE_NODE=1, so a
missing Node is a failure there; locally the case skips). Set HOMENET_NODE
to point at a Node binary that is not on PATH.

Note: hiding the inbound tab for accounts without admin access is a UI
convenience only; rpcd's ACL check on each call is the security boundary.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(REPO_ROOT, "luci-app-homenet")
CORE_DIR = os.path.join(APP_DIR, "htdocs", "luci-static", "resources", "homenet")
LUCI2_SHELL = os.path.join(APP_DIR, "htdocs", "luci-static", "resources", "view", "homenet", "console.js")
QWRT_SHELL = os.path.join(APP_DIR, "root", "usr", "lib", "lua", "luci", "view", "homenet", "console.htm")
QR_JS = os.path.join(CORE_DIR, "hn-qr.js")
CORE_JS = os.path.join(CORE_DIR, "hn-core.js")
MOCK_DIR = os.path.join(APP_DIR, "dev", "mock")
MAKEFILE = os.path.join(APP_DIR, "Makefile")
BUILD_SCRIPT = os.path.join(APP_DIR, "build-ipk.sh")
JS_TEST_DIR = os.path.join(REPO_ROOT, "tests", "js")

REQUIRE_NODE = os.environ.get("REQUIRE_NODE") == "1"

# Only namespace URI allowed; it is an identifier, never fetched.
SVG_NS = "http://www.w3.org/2000/svg"

FORBIDDEN = [
    ("localStorage", re.compile(r"localStorage")),
    ("sessionStorage", re.compile(r"sessionStorage")),
    ("indexedDB", re.compile(r"indexedDB", re.I)),
    ("document.cookie", re.compile(r"document\s*\.\s*cookie")),
    ("cookie", re.compile(r"cookie", re.I)),
    ("console.", re.compile(r"\bconsole\s*(?:\.\s*[a-z]+\s*\(|\[)")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("new Function", re.compile(r"\bnew\s+Function\b")),
    ("Function(", re.compile(r"(?<![\w.])Function\s*\(")),
    ("string timer", re.compile(r"set(?:Timeout|Interval)\s*\(\s*['\"`]")),
    ("innerHTML", re.compile(r"\b(?:inner|outer)HTML\b|insertAdjacentHTML|document\.write")),
    ("external URL", re.compile(r"(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("import()", re.compile(r"\bimport\s*\(")),
    ("io.popen", re.compile(r"io\.popen|luci\.sys|util\.ubus|os\.execute")),
    ("forbidden wording", re.compile("\u673a\u573a|airport", re.I)),
    ("dev mock reference", re.compile(r"hn-mock|dev/mock")),
]


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def _shipped() -> list[str]:
    files = [os.path.join(CORE_DIR, f) for f in sorted(os.listdir(CORE_DIR))]
    return files + [LUCI2_SHELL, QWRT_SHELL]


def _find_node() -> str | None:
    env = os.environ.get("HOMENET_NODE")
    if env and os.path.isfile(env):
        return env
    return shutil.which("node")


class TestUiStaticGuard(unittest.TestCase):
    def test_shipped_sources_have_no_forbidden_constructs(self) -> None:
        for path in _shipped():
            text = _read(path).replace(SVG_NS, "")
            for label, pattern in FORBIDDEN:
                with self.subTest(file=os.path.basename(path), rule=label):
                    match = pattern.search(text)
                    self.assertIsNone(match, f"{label}: {match.group(0) if match else ''}")

    def test_guard_rules_catch_known_bad_snippets(self) -> None:
        # Negative controls: each rule must fire on a representative snippet.
        samples = {
            "localStorage": "window.localStorage.setItem('k', sid)",
            "sessionStorage": "sessionStorage.x = 1",
            "indexedDB": "indexedDB.open('x')",
            "document.cookie": "document.cookie = 's=' + sid",
            "console.": "console.log(sid)",
            "eval": "eval(code)",
            "new Function": "new Function('return 1')",
            "string timer": "setTimeout('run()', 10)",
            "innerHTML": "node.innerHTML = s",
            "external URL": "<script src=\"https://cdn.example.com/x.js\">",
            "io.popen": "io.popen('ubus call')",
            "forbidden wording": "\u673a\u573a",
            "dev mock reference": "<script src=\"/luci-static/resources/homenet/hn-mock.js\">",
        }
        rules = dict(FORBIDDEN)
        for label, snippet in samples.items():
            with self.subTest(rule=label):
                self.assertIsNotNone(rules[label].search(snippet))

    def test_thin_shells_are_at_most_20_lines(self) -> None:
        for path in (LUCI2_SHELL, QWRT_SHELL):
            with self.subTest(file=os.path.basename(path)):
                lines = _read(path).count("\n")
                self.assertLessEqual(lines, 20, f"{path} has {lines} lines")
        luci2 = _read(LUCI2_SHELL)
        self.assertIn("view.extend(", luci2)
        qwrt = _read(QWRT_SHELL)
        # Static shell: only the header/footer includes, no server-side code.
        self.assertEqual(re.findall(r"<%.*?%>", qwrt, re.S), ["<%+header%>", "<%+footer%>"])
        self.assertIn("kind: 'qwrt'", qwrt)

    def test_qr_component_size_and_colours(self) -> None:
        size = os.path.getsize(QR_JS)
        self.assertLessEqual(size, 5 * 1024, f"hn-qr.js is {size} B")
        qr = _read(QR_JS)
        self.assertIn("BG: '#ffffff'", qr)
        self.assertIn("FG: '#000000'", qr)
        self.assertIn("QUIET: 4", qr)
        self.assertIn("x + 4", qr)

    def test_session_id_never_persisted(self) -> None:
        core = _read(CORE_JS)
        # The session id is assigned only to the closure variable `sid`.
        assigns = re.findall(r"(\w[\w.\[\]'\"]*)\s*=\s*r\.ubus_rpc_session", core)
        self.assertEqual(assigns, ["sid"])
        self.assertNotRegex(core, r"(location|history|setAttribute|dataset)[^;\n]*sid")

    def test_single_switch_point_and_release_paths_exclude_mock(self) -> None:
        for path in _shipped():
            text = _read(path)
            count = text.count("HN_DEV_TRANSPORT")
            with self.subTest(file=os.path.basename(path)):
                self.assertEqual(count, 1 if path == CORE_JS else 0)
        for path in (MAKEFILE, BUILD_SCRIPT):
            text = _read(path)
            self.assertNotIn("mock", text.lower())
            self.assertNotIn("/dev/mock", text)
            self.assertNotIn("$script_dir/dev", text)
            self.assertNotIn("./dev/", text)
        # build-ipk.sh only stages from htdocs/ and root/.
        self.assertIn('src="$script_dir/htdocs/${rel#www/}"', _read(BUILD_SCRIPT))
        self.assertIn('src="$script_dir/root/$rel"', _read(BUILD_SCRIPT))

    def test_mock_files_are_marked_and_isolated(self) -> None:
        mocks = sorted(os.listdir(MOCK_DIR))
        self.assertTrue(mocks)
        for name in mocks:
            with self.subTest(file=name):
                first = _read(os.path.join(MOCK_DIR, name)).splitlines()[0]
                self.assertEqual(first, "// MOCK\uff1a\u540e\u7aef\u5c1a\u672a\u5b9e\u73b0")
                self.assertIn("dev: true", _read(os.path.join(MOCK_DIR, name)))
        for root, _dirs, files in os.walk(os.path.join(APP_DIR, "htdocs")):
            for f in files:
                self.assertNotIn("mock", f.lower())
        for root, _dirs, files in os.walk(os.path.join(APP_DIR, "root")):
            for f in files:
                self.assertNotIn("mock", f.lower())

    def test_ui_sources_are_utf8_lf_without_bom(self) -> None:
        paths = _shipped() + [os.path.join(MOCK_DIR, f) for f in os.listdir(MOCK_DIR)]
        paths += [os.path.join(JS_TEST_DIR, f) for f in os.listdir(JS_TEST_DIR)]
        for path in paths:
            with open(path, "rb") as handle:
                data = handle.read()
            with self.subTest(file=os.path.basename(path)):
                self.assertNotIn(b"\r", data)
                self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
                data.decode("utf-8")

    def test_node_unit_tests(self) -> None:
        node = _find_node()
        if node is None:
            if REQUIRE_NODE:
                self.fail("REQUIRE_NODE=1 but no node binary was found")
            self.skipTest("node is not installed")
        files = sorted(os.path.join(JS_TEST_DIR, f) for f in os.listdir(JS_TEST_DIR) if f.endswith(".test.js"))
        self.assertTrue(files)
        proc = subprocess.run([node, "--test", *files], capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=300, cwd=REPO_ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout[-4000:] + proc.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
