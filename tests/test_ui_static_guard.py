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

import hashlib
import os
import re
import shutil
import subprocess
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(REPO_ROOT, "luci-app-homenet")
CORE_DIR = os.path.join(APP_DIR, "htdocs", "luci-static", "resources", "homenet")
LUCI2_SHELL = os.path.join(APP_DIR, "htdocs", "luci-static", "resources", "view", "homenet", "console.js")
LUCI1_SHELL = os.path.join(APP_DIR, "root", "usr", "lib", "lua", "luci", "view", "homenet", "console.htm")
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

# T-C UI-2: the only two exemptions from the wording rules, as a closed
# list of (file, exact full line). They define the intent.json data-layer
# key names kept by the v2.1 schema (subscription list and via binding);
# every page module reaches them through these constants and never renders
# them. Anything else (another file, a second occurrence in hn-core.js, any
# other form, UI text, comments) still matches. Adding a third entry needs a
# new ruling.
WORDING_EXEMPT = (
    ("hn-core.js", "\tvar SUB_KEY = 'airports'; // intent.json data-layer key (v2.1 schema), never rendered"),
    ("hn-core.js", "\tvar VIA_SUB_KEY = 'airport'; // intent.json data-layer key (v2.1 schema), never rendered"),
)
WORDING_RULES = ("forbidden wording", "provider wording")


def apply_exemptions(name: str, text: str) -> str:
    """Blank out each exempt line once (exact full-line match only)."""
    lines = text.split("\n")
    for fname, line in WORDING_EXEMPT:
        if fname != name:
            continue
        for i, cur in enumerate(lines):
            if cur == line:
                lines[i] = ""
                break
    return "\n".join(lines)


def wording_hits(name: str, text: str) -> list[str]:
    rules = dict(FORBIDDEN)
    cleaned = apply_exemptions(name, text)
    return [label for label in WORDING_RULES if rules[label].search(cleaned)]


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
    files = [os.path.join(CORE_DIR, f) for f in sorted(os.listdir(CORE_DIR))]
    return files + [LUCI2_SHELL, LUCI1_SHELL]


def _find_node() -> str | None:
    env = os.environ.get("HOMENET_NODE")
    if env and os.path.isfile(env):
        return env
    return shutil.which("node")


class TestUiStaticGuard(unittest.TestCase):
    def test_shipped_sources_have_no_forbidden_constructs(self) -> None:
        for path in _shipped():
            text = _read(path).replace(SVG_NS, "")
            name = os.path.basename(path)
            for label, pattern in FORBIDDEN:
                with self.subTest(file=name, rule=label):
                    subject = apply_exemptions(name, text) if label in WORDING_RULES else text  # T-C UI-2
                    match = pattern.search(subject)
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
            "provider wording": "var name = 'Airport A';",
            "group-name emoji": "var g = '\U0001F680 relay';",
            "Self- node naming": "filter: '^Self-Direct-'",
            "region regex": "new RegExp('HK|SG|JP')",
            "region code set": "['HK', 'TW', 'JP']",
            "bare domain": "var u = 'sub.example.com';",
        }
        rules = dict(FORBIDDEN)
        for label, snippet in samples.items():
            with self.subTest(rule=label):
                self.assertIsNotNone(rules[label].search(snippet))

    def test_no_provider_names_in_shipped_sources(self) -> None:
        canary = "hn-guard-canary-provider"
        self.assertIn(hashlib.sha256(canary.encode()).hexdigest(), PROVIDER_SHA256)
        self.assertTrue(provider_hits("var x = 'HN-Guard-Canary-Provider';"))
        self.assertEqual(provider_hits("var x = 'ordinary text';"), [])
        for path in _shipped():
            with self.subTest(file=os.path.basename(path)):
                self.assertEqual(provider_hits(_read(path)), [])

    def test_wording_exemptions_are_exact_and_closed(self) -> None:
        # T-C UI-2: exactly two exempt lines, both in hn-core.js, each present
        # exactly once there.
        self.assertEqual(len(WORDING_EXEMPT), 2)
        self.assertEqual({f for f, _ in WORDING_EXEMPT}, {"hn-core.js"})
        core = _read(CORE_JS)
        for _f, line in WORDING_EXEMPT:
            with self.subTest(line=line):
                self.assertEqual(core.split("\n").count(line), 1)
        sub, via = WORDING_EXEMPT[0][1], WORDING_EXEMPT[1][1]
        # The exempt lines themselves do not match.
        self.assertEqual(wording_hits("hn-core.js", sub + "\n" + via + "\n"), [])
        # Same lines in another file still match.
        self.assertTrue(wording_hits("hn-app.js", sub + "\n"))
        self.assertTrue(wording_hits("hn-orchestrate.js", via + "\n"))
        # A second occurrence in hn-core.js still matches.
        self.assertTrue(wording_hits("hn-core.js", sub + "\n" + via + "\n" + sub + "\n"))
        self.assertTrue(wording_hits("hn-core.js", sub + "\n" + via + "\n" + via + "\n"))
        self.assertTrue(wording_hits("hn-core.js", sub + "\n" + via + "\n\tvar k = 'airport';\n"))
        # Other forms and UI wording still match, also inside hn-core.js.
        for snippet in ("d.airports.length", "x = `airports`", "// airports list", "text: 'Airport'",
                        "\tvar SUB_KEY = 'airports';", "  var SUB_KEY = 'airports'; // intent.json data-layer key (v2.1 schema), never rendered",
                        "text: '\u673a\u573a'"):
            with self.subTest(snippet=snippet):
                self.assertTrue(wording_hits("hn-core.js", sub + "\n" + via + "\n" + snippet + "\n"))
        # Page modules reach the keys only through the constants.
        for path in _shipped():
            if os.path.basename(path) != "hn-core.js":
                with self.subTest(file=os.path.basename(path)):
                    self.assertNotRegex(_read(path), re.compile("airport", re.I))

    def test_policy_rules_do_not_fire_on_neutral_text(self) -> None:
        rules = dict(FORBIDDEN)
        neutral = {
            "group-name emoji": "'\u2014 \u9009\u62e9\u5feb\u7167 \u2014'",
            "Self- node naming": "self.render(); selfTest()",
            "region regex": "a || b; 'UI_DENIED'",
            "region code set": "HN.TASK_POLL_MS = 2000; ok",
            "bare domain": "L.resource('homenet/hn.css'); hn-core.js",
        }
        for label, text in neutral.items():
            with self.subTest(rule=label):
                self.assertIsNone(rules[label].search(text))

    def test_thin_shells_are_at_most_20_lines(self) -> None:
        for path in (LUCI2_SHELL, LUCI1_SHELL):
            with self.subTest(file=os.path.basename(path)):
                lines = _read(path).count("\n")
                self.assertLessEqual(lines, 20, f"{path} has {lines} lines")
        luci2 = _read(LUCI2_SHELL)
        self.assertIn("view.extend(", luci2)
        qwrt = _read(LUCI1_SHELL)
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
