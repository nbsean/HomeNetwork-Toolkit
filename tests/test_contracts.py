#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""v1.4 S1 P2: repository-level guards around contracts/.

- luci-app-homenet ACL parity: the luci ACL file matches
  contracts/acl-groups.json. homenet-web checks its own ACL in
  homenet-web/tests.
- Shared config contract: the luci launcher (overview.js and the LuCI 1
  overview.htm) uses the default port, range and reserved ports of
  contracts/uci-homenet_web.json. The luci files are only read here.
- No-version-equality guard: shipped JS never compares `contract` or
  `contract_max` with == / === / != / !== against a number, in either
  order. Clients gate on `contract_max >=` and on capabilities.
- One-way dependency guard: the source and tests under homenet-web/ and
  luci-app-homenet/ never reference internal/, cmd/ or the other client
  package, and no relative ../ path leaves the package. The only allowed
  exception is contracts/.
- Every contracts/ file carries SPDX and x-contract-version ==
  contract_max (contractMax in internal/surface/rpcd_ro_contract.go).
"""

from __future__ import annotations

import glob
import json
import os
import re
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRACTS = os.path.join(REPO, "contracts")
LUCI = os.path.join(REPO, "luci-app-homenet")
WEB = os.path.join(REPO, "homenet-web")
LUCI_ACL = os.path.join(LUCI, "root", "usr", "share", "rpcd", "acl.d", "luci-app-homenet.json")
LUCI_JS = os.path.join(LUCI, "htdocs", "luci-static", "resources", "view", "homenet", "overview.js")
LUCI_HTM = os.path.join(LUCI, "root", "usr", "lib", "lua", "luci", "view", "homenet", "overview.htm")
PACKAGES = {"homenet-web": WEB, "luci-app-homenet": LUCI}
SPDX = "SPDX-License-Identifier: GPL-3.0-or-later"


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return fh.read()


def _contract(name: str) -> dict:
    return json.loads(_read(os.path.join(CONTRACTS, name)))


# ---------------------------------------------------------------- guards (pure functions, self-tested)
VERSION_EQ = [
    re.compile(r"\bcontract(?:_max)?\b['\"]?\]?\s*[!=]==?\s*\d"),
    re.compile(r"\d\s*[!=]==?\s*[\w$.\[\]'\"]*\bcontract(?:_max)?\b"),
]


def version_equality(text: str) -> list[str]:
    return [m.group(0) for rx in VERSION_EQ for m in rx.finditer(text)]


FORBIDDEN_REF = {
    "homenet-web": [re.compile(r"(?<![\w.-])(?:internal|cmd)/[a-z]"), re.compile(r"luci-app-homenet/|luci-static/")],
    "luci-app-homenet": [re.compile(r"(?<![\w.-])(?:internal|cmd)/[a-z]"), re.compile(r"homenet-web/(?:www|root|tests|build-ipk|Makefile)")],
}
# relative parent steps: '../' sequences and '..' path arguments ('..', "..")
UP_LITERAL = re.compile(r"((?:\.\./)+)")
UP_ARGS = re.compile(r"((?:['\"]\.\.['\"]\s*,\s*)+)")


def escapes(pkg_root: str, rel_file: str, text: str) -> list[str]:
    """Relative parent paths in text that resolve outside pkg_root (from the
    file's own directory). contracts/ is the one allowed target."""
    here = os.path.dirname(os.path.join(pkg_root, rel_file))
    out = []
    for rx in (UP_LITERAL, UP_ARGS):
        for m in rx.finditer(text):
            ups = m.group(1).count("..")
            target = os.path.normpath(os.path.join(here, *[".."] * ups))
            if os.path.commonpath([os.path.abspath(target), os.path.abspath(pkg_root)]) == os.path.abspath(pkg_root):
                continue
            tail = text[m.end():m.end() + 40]
            if re.match(r"['\"]?\s*,?\s*['\"]?contracts\b", tail) or tail.startswith("contracts/"):
                continue
            out.append(m.group(0))
    return out


# ---------------------------------------------------------------- E_* code guard
# Every ubus error code the backend can answer is a string literal "E_..." in
# internal/ or cmd/. contracts/error.schema.json is the closed set clients
# switch on, so the two must match exactly: a new code without a schema update
# fails here (and a schema code the backend never emits fails too). _test.go
# files are excluded: they may hold canaries that are never emitted.
GO_CODE_ROOTS = ("internal", "cmd")
# test-only canaries, excluded explicitly so a copy in a helper is still safe
E_CANARY = {"E_NEW_UNLISTED", "E_X"}
E_CODE = re.compile(r"^E_[A-Z0-9_]+$")


def go_literals(text: str) -> list[str]:
    """The decoded contents of the interpreted and raw string literals in
    text, skipping line and block comments (a quoted code in a comment is
    prose, not an emitted value)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            i = text.find("\n", i)
            i = n if i < 0 else i + 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c in ('"', "`"):
            j, buf = i + 1, []
            while j < n and text[j] != c:
                if c == '"' and text[j] == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            out.append("".join(buf))
            i = j + 1
        elif c == "'":  # rune literal, never a code
            j = i + 1
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            i = j + 1
        else:
            i += 1
    return out


def extract_error_codes(sources: dict[str, str]) -> set[str]:
    """E_* string literals in {relative path: Go source}."""
    out = set()
    for text in sources.values():
        for lit in go_literals(text):
            if E_CODE.match(lit) and lit not in E_CANARY:
                out.add(lit)
    return out


def error_code_guard(sources: dict[str, str], enum: set[str]) -> str:
    """"" when the emitted set and the schema enum are equal, else the reason."""
    got = extract_error_codes(sources)
    extra = sorted(got - enum)
    missing = sorted(enum - got)
    if extra:
        return "E_* codes missing from contracts/error.schema.json: " + ", ".join(extra)
    if missing:
        return "contracts/error.schema.json lists codes the backend never emits: " + ", ".join(missing)
    return ""


def go_sources(*roots: str) -> dict[str, str]:
    """Every non-test .go file under roots (relative path -> text)."""
    out = {}
    base = REPO
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(os.path.join(base, root)):
            dirnames[:] = [d for d in dirnames if d != "testdata"]
            for name in filenames:
                if not name.endswith(".go") or name.endswith("_test.go"):
                    continue
                path = os.path.join(dirpath, name)
                out[os.path.relpath(path, base).replace(os.sep, "/")] = _read(path)
    return out


def package_files(root: str) -> list[str]:
    """Source and test files of a client package (docs and lockfiles excluded)."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("node_modules", "test-results")]
        for name in filenames:
            if name.endswith(".md") or name in ("package-lock.json", ".gitattributes"):
                continue
            out.append(os.path.relpath(os.path.join(dirpath, name), root))
    return sorted(out)


class TestContractFiles(unittest.TestCase):
    def test_spdx_and_version(self) -> None:
        go = _read(os.path.join(REPO, "internal", "surface", "rpcd_ro_contract.go"))
        cmax = int(re.search(r"contractMax\s*=\s*(\d+)", go).group(1))
        files = sorted(os.listdir(CONTRACTS))
        self.assertIn("README.md", files)
        for name in files:
            text = _read(os.path.join(CONTRACTS, name))
            self.assertIn(SPDX, text[:300], name)
            self.assertFalse(text.startswith("\ufeff") or "\r" in text, name)
            if name.endswith(".json"):
                self.assertEqual(json.loads(text)["x-contract-version"], cmax, name)


class TestErrorCodeEnum(unittest.TestCase):
    """§20 machine codes: the emitted E_* set and the schema enum are equal."""

    def _enum(self) -> set[str]:
        return set(_contract("error.schema.json")["$defs"]["code"]["enum"])

    def test_every_emitted_error_code_is_in_the_schema_and_vice_versa(self) -> None:
        src = go_sources(*GO_CODE_ROOTS)
        self.assertGreater(len(src), 150, "Go source discovery broke")
        msg = error_code_guard(src, self._enum())
        self.assertEqual(msg, "", msg)
        got = extract_error_codes(src)
        self.assertEqual(len(got), 15, sorted(got))
        self.assertIn("E_VALIDATION", got)
        self.assertIn("E_BUSY", got)

    def test_guard_detects_a_new_code_without_a_schema_update(self) -> None:
        enum = self._enum()
        # a synthetic new code (not emitted by the current tree) must fail
        self.assertEqual(error_code_guard({"x.go": 'return emit("E_SYNTHETIC_UNLISTED")'}, enum),
                         "E_* codes missing from contracts/error.schema.json: E_SYNTHETIC_UNLISTED")
        # a schema code that no longer exists in the tree must fail too
        self.assertTrue(error_code_guard({"x.go": '"E_BUSY"'}, enum))
        # the real tree passes, and adding one code to it fails
        src = go_sources(*GO_CODE_ROOTS)
        self.assertEqual(error_code_guard(src, enum), "")
        src = dict(src, **{"internal/zz_extra.go": 'var extraCode = "E_ZZ_EXTRA"'})
        self.assertIn("E_ZZ_EXTRA", error_code_guard(src, enum))

    def test_extractor_ignores_comments_canaries_and_test_files(self) -> None:
        src = {"a.go": 'x := "E_BUSY"\n// "E_COMMENTED" is prose\n/* "E_BLOCK" */\ny := "not_a_code"\nz := "E_NEW_UNLISTED"',
               "b.go": 'q := `E_RAW`'}
        self.assertEqual(sorted(extract_error_codes(src)), ["E_BUSY", "E_RAW"])
        src = go_sources(*GO_CODE_ROOTS)
        self.assertEqual([p for p in src if p.endswith("_test.go")], [])
        self.assertTrue(all(p.endswith(".go") for p in src))


class TestLuciAgainstContract(unittest.TestCase):
    def test_luci_acl_matches_contract_groups(self) -> None:
        acl = json.loads(_read(LUCI_ACL))
        spec = _contract("acl-groups.json")
        names = spec["packages"]["luci-app-homenet"]["group_names"]
        extras = spec["package_extras"]["luci-app-homenet"]
        self.assertEqual(spec["packages"]["luci-app-homenet"]["acl_file"], os.path.relpath(LUCI_ACL, REPO).replace(os.sep, "/"))
        self.assertEqual(set(acl), set(names.values()))
        for group, rule in spec["groups"].items():
            entry = acl[names[group]]
            mode = rule["acl_mode"]
            self.assertEqual(set(entry), {"description", mode}, group)
            ubus = entry[mode]["ubus"]
            self.assertEqual(ubus[spec["object"]], rule["methods"], group)
            extra = extras.get(group, {})
            self.assertEqual(set(ubus), {spec["object"]} | set(extra.get("ubus", {})), group)
            for obj, methods in extra.get("ubus", {}).items():
                self.assertEqual(ubus[obj], methods, f"{group}.{obj}")
            for key, val in extra.items():
                if key != "ubus":
                    self.assertEqual(entry[mode][key], val, f"{group}.{key}")
            self.assertEqual(set(entry[mode]), {"ubus"} | set(extra), group)

    def test_luci_launcher_matches_config_contract(self) -> None:
        port = _contract("uci-homenet_web.json")["homenet_web"]["main"]["port"]
        js = _read(LUCI_JS)
        self.assertRegex(js, r"var DEFAULT_PORT = %d;" % port["default"])
        m = re.search(r"var RESERVED_PORTS = \[([^\]]*)\];", js)
        self.assertTrue(m, "RESERVED_PORTS missing")
        self.assertEqual([int(x) for x in m.group(1).split(",")], port["reserved"])
        self.assertIn("port < %d || port > %d || RESERVED_PORTS.indexOf(port) >= 0" % (port["min"], port["max"]), js)
        self.assertIn("values.enabled === '0'", js)
        htm = _read(LUCI_HTM)
        self.assertIn('raw = "%d"' % port["default"], htm)
        reserved = " or ".join("port == %d" % p for p in port["reserved"])
        self.assertIn("port < %d or port > %d or %s" % (port["min"], port["max"], reserved), htm)
        self.assertIn('vals.enabled == "0"', htm)


class TestNoVersionEquality(unittest.TestCase):
    def _js(self) -> list[str]:
        files = glob.glob(os.path.join(WEB, "www", "*.js"))
        files += glob.glob(os.path.join(LUCI, "htdocs", "**", "*.js"), recursive=True)
        self.assertGreaterEqual(len(files), 5)
        return files

    def test_shipped_js_never_compares_contract_for_equality(self) -> None:
        for path in self._js():
            self.assertEqual(version_equality(_read(path)), [], os.path.relpath(path, REPO))

    def test_guard_catches_known_bad_and_allows_gating(self) -> None:
        for bad in ("if (st.contract === 3)", "s.contract == 2", "r.contract_max !== 3", "3 === st.contract",
                    "2 == status.contract", "r['contract'] === 2", "if (x.contract_max==3)"):
            self.assertTrue(version_equality(bad), bad)
        for ok in ("S.status.contract_max >= 3", "typeof st.contract_max === 'number'", "contract: r.contract",
                   "caps.vps_cleanup === true", "st.contract == null ? '-' : st.contract"):
            self.assertEqual(version_equality(ok), [], ok)


class TestOneWayDependencies(unittest.TestCase):
    def test_client_packages_reference_only_contracts(self) -> None:
        for pkg, root in PACKAGES.items():
            files = package_files(root)
            self.assertGreater(len(files), 8, pkg)
            for rel in files:
                try:
                    text = _read(os.path.join(root, rel))
                except UnicodeDecodeError:
                    continue
                for rx in FORBIDDEN_REF[pkg]:
                    m = rx.search(text)
                    self.assertIsNone(m, f"{pkg}/{rel}: {m and m.group(0)}")
                self.assertEqual(escapes(root, rel, text), [], f"{pkg}/{rel}")

    def test_guard_catches_known_bad(self) -> None:
        rel = "tests/x.test.js"
        self.assertTrue(escapes(WEB, rel, "path.join(__dirname, '..', '..', 'luci-app-homenet')"))
        self.assertTrue(escapes(WEB, rel, 'INIT="$here/../../homenet-web/root"'))
        self.assertEqual(escapes(WEB, rel, "path.join(__dirname, '..', 'www')"), [])
        self.assertEqual(escapes(WEB, "tests/ui/stub/s.js", "require(path.join(__dirname, '..', '..', 'paths.js'))"), [])
        self.assertEqual(escapes(WEB, rel, "path.join(__dirname, '..', '..', 'contracts')"), [])
        self.assertIsNotNone(FORBIDDEN_REF["homenet-web"][0].search("see internal/surface/x.go"))
        self.assertIsNotNone(FORBIDDEN_REF["homenet-web"][1].search("luci-app-homenet/root/usr"))
        self.assertIsNotNone(FORBIDDEN_REF["luci-app-homenet"][1].search("homenet-web/www/app.js"))
        self.assertIsNone(FORBIDDEN_REF["luci-app-homenet"][1].search("opkg install homenet-web"))


if __name__ == "__main__":
    unittest.main()
