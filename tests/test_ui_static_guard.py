#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Static guard for the luci-app-homenet LuCI 2 views.

v1.5.0 PR L: the HomeNet console is the homenet-web package (its own guard
lives in homenet-web/tests/test_homenet_web_pkg.py). luci-app-homenet ships
one LuCI 2 view (view/homenet/console.js) that frames the same-origin
homenet-web files, and the LuCI 1 card (overview.htm). This guard
scans those shipped sources and fails on persistent browser storage, console
output, dynamic code evaluation, external resources, innerHTML, forbidden
wording, any development mock, and on a release path that stages anything
outside htdocs/ and root/. It also runs the Node unit tests under tests/js
when a Node binary is available (CI sets REQUIRE_NODE=1, so a missing Node
is a failure there; locally the case skips). Set HOMENET_NODE to point at a
Node binary that is not on PATH.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(REPO_ROOT, "luci-app-homenet")
VIEW_DIR = os.path.join(APP_DIR, "htdocs", "luci-static", "resources", "view", "homenet")
CONSOLE_JS = os.path.join(VIEW_DIR, "console.js")
OVERVIEW_HTM = os.path.join(APP_DIR, "root", "usr", "lib", "lua", "luci", "view", "homenet", "overview.htm")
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
    # Service-provider wording (the generic Chinese/English terms for an
    # upstream subscription service). Concrete provider names are matched by
    # PROVIDER_SHA256 below so they never appear in the public tree.
    ("provider wording", re.compile("\u673a\u573a|\u8ba2\u9605\u5546|\u670d\u52a1\u5546|airport|\bproxy[ _-]?provider\b", re.I)),
    # Policy constants belong to the backend; the UI must not hard-code them.
    ("group-name emoji", re.compile("[\U0001F300-\U0001FAFF\u2600-\u27BF\U0001F1E6-\U0001F1FF]")),
    ("Self- node naming", re.compile(r"\bSelf-[A-Za-z]")),
    ("region regex", re.compile(r"(?:\b[A-Z]{2}\b\s*\|\s*){2,}\b[A-Z]{2}\b|\[A-Z\]\{2\}-|(?:\u9999\u6e2f|\u65b0\u52a0\u5761|\u65e5\u672c|\u7f8e\u56fd|\u53f0\u6e7e)\s*\|")),
    ("region code set", re.compile(r"\b(?:HK|TW|JP|SG|US|KR|GB|DE)\b(?:[\s,'\"]+\b(?:HK|TW|JP|SG|US|KR|GB|DE)\b){2,}")),
    ("bare domain", re.compile(r"\b[a-z0-9-]+\.(?:com|net|org|io|cc|me|xyz|top|club|cloud)\b(?![.(])", re.I)),
]

# SHA-256 of lower-cased provider names that must never appear in shipped UI
# sources. Only digests are stored; add one with
#   python -c "import hashlib,sys;print(hashlib.sha256(sys.argv[1].lower().encode()).hexdigest())" NAME
# The first entry is the digest of the control token "hn-guard-canary-provider"
# used by the negative-control test.
PROVIDER_SHA256 = {
    "346d97a244fb0bfe0ebaad393e7cb28227c51a1f1158c01d16f9e9f2bd0ff27c",
}

# T-C v1.3 S2-C: the two hn-core.js wording exemptions (intent.json
# data-layer keys) left with the console; the slim views have none, so the
# wording rules apply to every shipped line without exception.
WORDING_RULES = ("forbidden wording", "provider wording")


def wording_hits(text: str) -> list[str]:
    rules = dict(FORBIDDEN)
    return [label for label in WORDING_RULES if rules[label].search(text)]


TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{2,40}|[\u4e00-\u9fff]{2,12}")


def provider_hits(text: str) -> list[str]:
    hits = []
    for tok in TOKEN.findall(text):
        cands = {tok}
        if re.fullmatch(r"[\u4e00-\u9fff]+", tok):
            cands |= {tok[i:j] for i in range(len(tok)) for j in range(i + 2, len(tok) + 1)}
        else:
            cands |= set(re.split(r"[_-]", tok))
        for c in cands:
            if c and hashlib.sha256(c.lower().encode("utf-8")).hexdigest() in PROVIDER_SHA256:
                hits.append(tok)
    return hits


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def _shipped() -> list[str]:
    return [os.path.join(VIEW_DIR, f) for f in sorted(os.listdir(VIEW_DIR))]


def _find_node() -> str | None:
    env = os.environ.get("HOMENET_NODE")
    if env and os.path.isfile(env):
        return env
    return shutil.which("node")


class TestUiStaticGuard(unittest.TestCase):
    def test_shipped_views_are_exactly_console(self) -> None:
        # v1.5.0 PR L: one LuCI 2 view (the embedded homenet-web console);
        # nothing else may come back without a ruling.
        self.assertEqual([os.path.basename(p) for p in _shipped()], ["console.js"])
        res = os.path.join(APP_DIR, "htdocs", "luci-static", "resources")
        self.assertEqual(sorted(os.listdir(res)), ["view"])
        self.assertFalse(os.path.exists(os.path.join(APP_DIR, "dev")))

    def test_shipped_sources_have_no_forbidden_constructs(self) -> None:
        for path in _shipped() + [OVERVIEW_HTM]:
            text = _read(path)
            name = os.path.basename(path)
            for label, pattern in FORBIDDEN:
                if path == OVERVIEW_HTM and label == "io.popen":
                    continue  # the LuCI 1 template calls util.ubus by design (tests/test_luci1_views_lua.py)
                with self.subTest(file=name, rule=label):
                    match = pattern.search(text)
                    self.assertIsNone(match, f"{label}: {match.group(0) if match else ''}")

    def test_guard_rules_catch_known_bad_snippets(self) -> None:
        # Negative controls: each rule must fire on a representative snippet.
        samples = {
            "localStorage": "window.localStorage.setItem('k', sid)",
            "sessionStorage": "sessionStorage.x = 1",
            "indexedDB": "indexedDB.open('x')",
            "document.cookie": "document.cookie = 's=' + sid",
            "cookie": "var c = getCookie()",
            "console.": "console.log(sid)",
            "eval": "eval(code)",
            "new Function": "new Function('return 1')",
            "Function(": "var f = Function('x')",
            "string timer": "setTimeout('run()', 10)",
            "innerHTML": "node.innerHTML = s",
            "external URL": "<script src=\"https://cdn.example.com/x.js\">",
            "import()": "import('x')",
            "io.popen": "io.popen('ubus call')",
            "forbidden wording": "\u673a\u573a",
            "dev mock reference": "<script src=\"/luci-static/resources/homenet/hn-mock.js\">",
            "provider wording": "var name = 'Airport A';",
            "group-name emoji": "var g = '\U0001F680 relay';",
            "Self- node naming": "filter: '^Self-Direct-'",
            "region regex": "new RegExp('HK|SG|JP')",
            "region code set": "['HK', 'TW', 'JP']",
            "bare domain": "var u = 'sub.example.com';",
        }
        rules = dict(FORBIDDEN)
        self.assertEqual(set(samples), set(rules))
        for label, snippet in samples.items():
            with self.subTest(rule=label):
                self.assertIsNotNone(rules[label].search(snippet))

    def test_no_provider_names_in_shipped_sources(self) -> None:
        canary = "hn-guard-canary-provider"
        self.assertIn(hashlib.sha256(canary.encode()).hexdigest(), PROVIDER_SHA256)
        self.assertTrue(provider_hits("var x = 'HN-Guard-Canary-Provider';"))
        self.assertEqual(provider_hits("var x = 'ordinary text';"), [])
        for path in _shipped() + [OVERVIEW_HTM]:
            with self.subTest(file=os.path.basename(path)):
                self.assertEqual(provider_hits(_read(path)), [])
                self.assertEqual(wording_hits(_read(path)), [])

    def test_policy_rules_do_not_fire_on_neutral_text(self) -> None:
        rules = dict(FORBIDDEN)
        neutral = {
            "group-name emoji": "'\u2014 \u9009\u62e9\u5feb\u7167 \u2014'",
            "Self- node naming": "self.render(); selfTest()",
            "region regex": "a || b; 'UI_DENIED'",
            "region code set": "HN.TASK_POLL_MS = 2000; ok",
            "bare domain": "L.resource('homenet-web/index.html'); 'http://' + h + ':' + port + '/'",
            "external URL": "'http://' + h + ':' + port + '/'",
        }
        for label, text in neutral.items():
            with self.subTest(rule=label):
                self.assertIsNone(rules[label].search(text))

    def test_launcher_is_lan_only_and_spdx(self) -> None:
        # LuCI 2 frames the same-origin homenet-web files (no host, no port);
        # the LuCI 1 launcher host is the page's own hostname and the port
        # comes from homenet web_config; no hard-coded address or https link.
        js, htm = _read(CONSOLE_JS), _read(OVERVIEW_HTM)
        self.assertIn("L.resource('homenet-web/index.html')", js)
        self.assertNotIn("window.location", js)
        self.assertIn("window.location.hostname", htm)
        self.assertIn('homenet_call("web_config")', htm)
        for text in (js, htm):
            self.assertNotRegex(text, r"https:|\b(?:\d{1,3}\.){3}\d{1,3}\b")
            self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", text)

    def test_release_paths_stage_only_htdocs_and_root(self) -> None:
        for path in (MAKEFILE, BUILD_SCRIPT):
            text = _read(path)
            self.assertNotIn("mock", text.lower())
            self.assertNotIn("$script_dir/dev", text)
            self.assertNotIn("./dev/", text)
            self.assertNotIn("resources/homenet/", text)
            self.assertNotRegex(text, r"\bconsole\.(?!js\b)")  # v1.5.0: view/homenet/console.js is the LuCI 2 view
        self.assertIn('src="$script_dir/htdocs/${rel#www/}"', _read(BUILD_SCRIPT))
        self.assertIn('src="$script_dir/root/$rel"', _read(BUILD_SCRIPT))
        for sub in ("htdocs", "root"):
            for _root, _dirs, files in os.walk(os.path.join(APP_DIR, sub)):
                for f in files:
                    self.assertNotIn("mock", f.lower())

    def test_ui_sources_are_utf8_lf_without_bom(self) -> None:
        paths = _shipped() + [OVERVIEW_HTM]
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