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
LUCI_JS = os.path.join(LUCI, "htdocs", "luci-static", "resources", "view", "homenet", "console.js")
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
        # v1.5.0 PR L: the port rules live in homenet web_config(_set) (Go) and
        # the init script; the LuCI 1 card shows the port only within the range
        # and posts it to web_config_set; the LuCI 2 view has no port at all.
        port = _contract("uci-homenet_web.json")["homenet_web"]["main"]["port"]
        js = _read(LUCI_JS)
        self.assertNotRegex(js, r"\b%d\b" % port["default"])
        htm = _read(LUCI_HTM)
        self.assertIn("web.port >= %d and web.port <= %d" % (port["min"], port["max"]), htm)
        self.assertIn('local port, enabled, running = %d, false, false' % port["default"], htm)
        self.assertIn('min="%d" max="%d"' % (port["min"], port["max"]), htm)
        go = _read(os.path.join(REPO, "internal", "surface", "rpcd_cfg_web.go"))
        self.assertIn("webAlwaysReserved = []int{%s}" % ", ".join(str(p) for p in port["reserved"]), go)
        self.assertIn("port < %d || port > %d" % (port["min"], port["max"]), go)
        self.assertIn("webDefaultPort = %d" % port["default"], go)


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
            self.assertGreater(len(files), 6, pkg)  # v1.5.0 PR L: luci-app-homenet ships 7 source files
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


# Every "E_*" code literal in the Go production sources (internal/, cmd/, no
# _test.go) must be in contracts/error.schema.json's code enum and vice versa,
# so a new backend error code cannot ship without a contract decision.
E_LITERAL = re.compile(r'"(E_[A-Z][A-Z_]*)"')


# Route B (homenet-serve) is a separate HTTP front end, not the router
# backend; its transport-layer codes are checked by test_route_b_codes.
ROUTE_B_DIRS = (os.path.join("internal", "serve"), os.path.join("cmd", "homenet-serve"))


def emitted_error_codes(root: str, route_b: bool = False) -> set[str]:
    codes: set[str] = set()
    for top in ("internal", "cmd"):
        for path in glob.glob(os.path.join(root, top, "**", "*.go"), recursive=True):
            if path.endswith("_test.go"):
                continue
            rel = os.path.relpath(path, root)
            if any(rel.startswith(d + os.sep) for d in ROUTE_B_DIRS) != route_b:
                continue
            with open(path, encoding="utf-8") as f:
                codes.update(E_LITERAL.findall(f.read()))
    return codes


def schema_error_codes() -> set[str]:
    with open(os.path.join(REPO, "contracts", "error.schema.json"), encoding="utf-8") as f:
        doc = json.load(f)
    return set(doc["$defs"]["code"]["enum"])


class TestErrorCodeEnum(unittest.TestCase):
    def test_emitted_codes_equal_schema_enum(self) -> None:
        emitted, schema = emitted_error_codes(REPO), schema_error_codes()
        self.assertEqual(sorted(emitted - schema), [], "emitted but not in contracts/error.schema.json")
        self.assertEqual(sorted(schema - emitted), [], "in the schema but never emitted by production code")
        self.assertGreaterEqual(len(emitted), 15)

    def test_guard_catches_planted_code(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "internal", "x")
            os.makedirs(pkg)
            with open(os.path.join(pkg, "x.go"), "w", encoding="utf-8") as f:
                f.write('package x\nconst a = "E_BUSY"\nconst b = "E_PLANTED_NEW"\n')
            with open(os.path.join(pkg, "x_test.go"), "w", encoding="utf-8") as f:
                f.write('package x\nconst c = "E_TEST_ONLY"\n')
            got = emitted_error_codes(tmp)
        self.assertEqual(got, {"E_BUSY", "E_PLANTED_NEW"})
        self.assertIn("E_PLANTED_NEW", got - schema_error_codes())

    def test_route_b_codes(self) -> None:
        # transport-layer codes of homenet-serve: the backend enum plus E_AUTH (a 401), nothing else
        got = emitted_error_codes(REPO, route_b=True)
        self.assertIn("E_AUTH", got)
        self.assertEqual(sorted(got - schema_error_codes() - {"E_AUTH"}), [])

if __name__ == "__main__":
    unittest.main()
