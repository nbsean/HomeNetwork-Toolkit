# SPDX-License-Identifier: GPL-3.0-or-later
"""homenet-web package contract (v1.3 S2-B).

Pins the IPK layout (paths, modes, deps, conffiles, reproducibility), the
Makefile <-> build-ipk.sh parity, the init-script guarantees (no -a / -X,
no wildcard bind, procd respawn, reload trigger), the ACL split and the UCI /
port rules against contracts/ (the only path read outside the package), the
shipped SPA hygiene
(SPDX, no storage / cookie / eval / external URL / mock transport / banned
wording, contract never compared to 3, size cap) and runs the sh init
harness plus the Node API client and diagnostic tests.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))  # homenet-web/tests
PKG = os.path.dirname(HERE)  # the homenet-web package root


def _contracts_dir() -> str:
    """The repository's contracts/ directory: the only path outside the
    package these tests read (found by walking up, no ../ chains)."""
    d = PKG
    while True:
        if os.path.isfile(os.path.join(d, "contracts", "README.md")):
            return os.path.join(d, "contracts")
        up = os.path.dirname(d)
        if up == d:
            raise RuntimeError("contracts/ not found above " + PKG)
        d = up


CONTRACTS = _contracts_dir()
WWW = os.path.join(PKG, "www")
ROOT = os.path.join(PKG, "root")
BUILD = os.path.join(PKG, "build-ipk.sh")
MAKEFILE = os.path.join(PKG, "Makefile")
INIT = os.path.join(ROOT, "etc", "init.d", "homenet-web")
HOTPLUG = os.path.join(ROOT, "etc", "hotplug.d", "iface", "90-homenet-web")
UCI = os.path.join(ROOT, "etc", "config", "homenet_web")
ACL = os.path.join(ROOT, "usr", "share", "rpcd", "acl.d", "homenet-web.json")
TEST_DIR = HERE

SPA_FILES = ["index.html", "app.css", "app.js", "page-overview.js", "page-routes.js", "page-inbound.js", "page-vps.js", "page-maintenance.js", "api.js", "qr.js", "lang.js", "lang-en.js"]
EXPECTED_PAYLOAD = {
    "etc/config/homenet_web": "0600",
    "etc/init.d/homenet-web": "0755",
    "etc/hotplug.d/iface/90-homenet-web": "0644",
    "usr/share/rpcd/acl.d/homenet-web.json": "0644",
    "usr/share/doc/homenet-web/NOTICE.md": "0644",
    **{"usr/share/homenet/www/" + f: "0644" for f in SPA_FILES},
}
# Source bytes (readable, with comments). The shipped (stripped) bytes are
# held to 320 KiB by test_strip_www.py and build-ipk.sh (v2.1.2; 280 KiB before).
# v2.1.2: source target 336 -> 368 KiB (the shipped cap is the binding one).
# v2.3.0: source target 368 -> 400 KiB, cap 384 -> 416 KiB (managed-node card; shipped stays <= 320 KiB).
SIZE_TARGET = 400 * 1024
SIZE_CAP = 416 * 1024

REQUIRE_NODE = os.environ.get("REQUIRE_NODE") == "1"
SVG_NS = "http://www.w3.org/2000/svg"

FORBIDDEN = [
    ("localStorage", re.compile(r"localStorage")),
    ("sessionStorage", re.compile(r"sessionStorage")),
    ("indexedDB", re.compile(r"indexedDB", re.I)),
    ("cookie", re.compile(r"cookie", re.I)),
    ("eval", re.compile(r"\beval\s*\(")),
    ("new Function", re.compile(r"\bnew\s+Function\b")),
    ("string timer", re.compile(r"set(?:Timeout|Interval)\s*\(\s*['\"`]")),
    ("console.", re.compile(r"\bconsole\s*\.")),
    ("import()", re.compile(r"\bimport\s*\(")),
    ("external URL", re.compile(r"(?:https?:)?//[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d+)?/?")),
    ("mock transport", re.compile(r"createMockTransport|mock=1|hn-mock|__HN_TRANSPORT__", re.I)),
    ("prototype chrome", re.compile(r"proto-bar|pbTheme|pbCaps|pbFault|setFault|setBackend")),
    ("contract compared to 3", re.compile(r"contract(?:_max)?\s*[!=]==?\s*3|3\s*[!=]==?\s*\w*contract")),
    ("banned wording", re.compile("\u673a\u573a|\u8ba2\u9605\u5546|qwrt|wqrt|openclash", re.I)),
]
# The only two allowed occurrences of the frozen intent wire key (api.js).
WIRE_KEY_LINES = (
    "  var SUB_KEY = 'airports'; // intent.json data-layer key (v2.1 schema), never rendered",
    "  var VIA_SUB_KEY = 'airport'; // intent.json data-layer key (v2.1 schema), never rendered",
)
SPDX = "SPDX-License-Identifier: GPL-3.0-or-later"


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return fh.read()


def _sh() -> str | None:
    for cand in ("sh", "dash", "bash"):
        p = shutil.which(cand)
        if p and os.name != "nt":
            return p
    return None


def _gnu_tar() -> bool:
    tar = shutil.which("tar")
    if not tar:
        return False
    try:
        out = subprocess.run([tar, "--version"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "GNU" in out


def _manifest() -> dict[str, tuple[str, str]]:
    text = _read(BUILD)
    m = re.search(r'^MANIFEST="\n(.*?)^"', text, re.S | re.M)
    assert m, "MANIFEST block missing"
    out = {}
    for line in m.group(1).splitlines():
        if line.strip():
            mode, dst, src = line.split()
            out[dst] = (mode, src)
    return out


class TestHomenetWebPackage(unittest.TestCase):
    # ---------------------------------------------------------------- layout
    def test_manifest_matches_expected_payload(self) -> None:
        man = _manifest()
        self.assertEqual({k: v[0] for k, v in man.items()}, EXPECTED_PAYLOAD)
        for dst, (_mode, src) in man.items():
            self.assertTrue(os.path.isfile(os.path.join(PKG, src)), src)

    def test_makefile_contract(self) -> None:
        mk = _read(MAKEFILE)
        self.assertIn("PKG_NAME:=homenet-web", mk)
        self.assertIn("PKG_VERSION:=4.8.0", mk)
        self.assertIn("PKG_RELEASE:=1", mk)
        self.assertIn("PKG_LICENSE:=GPL-3.0-or-later", mk)
        self.assertIn("DEPENDS:=+uhttpd +uhttpd-mod-ubus +rpcd +homenet", mk)
        self.assertIn("PKGARCH:=all", mk)
        self.assertRegex(mk, r"define Package/homenet-web/conffiles\n/etc/config/homenet_web\nendef")
        installed = set(re.findall(r"\$\(INSTALL_(?:BIN|DATA|CONF)\) \S+ \$\(1\)/(\S+)\n", mk))
        self.assertEqual(installed, set(EXPECTED_PAYLOAD), "Makefile install list differs from build-ipk.sh")
        self.assertIn("$(INSTALL_BIN) ./root/etc/init.d/homenet-web", mk)
        self.assertIn("$(INSTALL_CONF) ./root/etc/config/homenet_web", mk)
        for f in SPA_FILES:  # v1.5.0: js / css installed from the stripped PKG_BUILD_DIR copy
            src = "./www/" if f == "index.html" else "$(PKG_BUILD_DIR)/www/"
            self.assertIn(src + f + " $(1)/usr/share/homenet/www/" + f, mk)

    def test_maintainer_scripts_identical(self) -> None:
        mk, sh = _read(MAKEFILE), _read(BUILD)
        for name in ("postinst", "prerm"):
            m = re.search(r"define Package/homenet-web/%s\n(.*?)\nendef" % name, mk, re.S)
            s = re.search(r'cat > "\$ctrl_dir/%s" <<\'EOF\'\n(.*?)\nEOF' % name, sh, re.S)
            self.assertTrue(m and s, name)
            self.assertEqual(m.group(1).replace("$$", "$"), s.group(1), name)
        self.assertIn("/etc/init.d/rpcd reload", sh)

    def test_package_hooks_follow_service_state(self) -> None:
        build = _read(BUILD)
        for hook, present, failed, expected, code in (
            ("postinst", False, "", "reload enable status start", 0),
            ("postinst", True, "", "reload enable status restart", 0),
            ("prerm", False, "", "status disable", 0),
            ("prerm", True, "", "status stop disable", 0),
            ("postinst", False, "start", "reload enable status start", 7),
            ("postinst", True, "restart", "reload enable status restart", 7),
            ("prerm", True, "stop", "status stop", 7),
        ):
            with self.subTest(hook=hook, present=present, failed=failed):
                start = build.index('cat > "$ctrl_dir/%s" <<\'EOF\'\n' % hook)
                body = build[start:].split("\n", 1)[1].split("\nEOF", 1)[0]
                # Run the shipped hook with init commands recording actions on stderr.
                body = body.replace("/etc/init.d/homenet-web", "service_cmd").replace("/etc/init.d/rpcd", "service_cmd")
                stub = """service_cmd() {
    echo "$1" >&2
    [ "$1" != "$FAIL_ACTION" ] || return 7
    [ "$1" != status ] || [ "$PRESENT" = 1 ]
}
"""
                result = subprocess.run(["sh", "-c", stub + body],
                                        env=dict(os.environ, IPKG_INSTROOT="", PRESENT=str(int(present)), FAIL_ACTION=failed),
                                        capture_output=True, text=True)
                self.assertEqual(result.stderr.split(), expected.split())
                self.assertEqual(result.returncode, code)

    # ---------------------------------------------------------------- init / hotplug / uci
    def test_init_script_guarantees(self) -> None:
        text = _read(INIT)
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        self.assertTrue(text.startswith("#!/bin/sh /etc/rc.common\n"))
        self.assertIn(SPDX, text)
        self.assertIn("START=99", code)
        self.assertIn("USE_PROCD=1", code)
        self.assertIn("procd_set_param respawn", code)
        self.assertIn('procd_add_reload_trigger "homenet_web"', code)
        self.assertIn("ubus call network.interface.lan status", code)
        self.assertIn("jsonfilter", code)
        self.assertIn("uhttpd -f -h \"$HNW_DOCROOT\" -u /ubus -D -S -R -n 3", code)
        self.assertNotRegex(code, r"(^|\s)-(a|X)(\s|$)")
        self.assertNotIn("0.0.0.0", code)
        self.assertNotIn("[::]", code)
        self.assertNotIn("/etc/config/uhttpd", code)
        self.assertNotRegex(code, r"firewall|iptables|nft\s|fw3|fw4")
        self.assertIn("HNW_DOCROOT=/usr/share/homenet/www", code)
        self.assertIn("HNW_DEFAULT_PORT=8090", code)

    def test_hotplug_and_uci(self) -> None:
        hp = _read(HOTPLUG)
        self.assertIn(SPDX, hp)
        self.assertIn('[ "$ACTION" = "ifup" ] || exit 0', hp)
        self.assertIn('[ "$INTERFACE" = "lan" ] || exit 0', hp)
        self.assertIn("/etc/init.d/homenet-web enabled || exit 0", hp)
        uci = _read(UCI)
        self.assertIn(SPDX, uci)
        self.assertIn("config homenet_web 'main'", uci)
        self.assertIn("option enabled '1'", uci)
        self.assertIn("option port '8090'", uci)

    def test_init_harness(self) -> None:
        sh = _sh()
        if not sh:
            self.skipTest("POSIX sh is not available on this platform")
        proc = subprocess.run([sh, os.path.join(TEST_DIR, "init_test.sh")], capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertRegex(proc.stdout, r"\n\d+ passed, 0 failed\n")

    # ---------------------------------------------------------------- ACL (contracts/acl-groups.json)
    def test_acl_matches_contract_groups(self) -> None:
        acl = json.loads(_read(ACL))
        spec = json.loads(_read(os.path.join(CONTRACTS, "acl-groups.json")))
        names = spec["packages"]["homenet-web"]["group_names"]
        extras = spec["package_extras"]["homenet-web"]
        self.assertEqual(spec["packages"]["homenet-web"]["acl_file"], "homenet-web/root/usr/share/rpcd/acl.d/homenet-web.json")
        self.assertEqual(set(acl), set(names.values()))
        for group, rule in spec["groups"].items():
            entry = acl[names[group]]
            mode = rule["acl_mode"]
            self.assertEqual(set(entry), {"description", mode}, group)
            self.assertEqual(entry[mode]["ubus"][spec["object"]], rule["methods"], group)
            want_ubus = {spec["object"]} | set(extras.get(group, {}).get("ubus", {}))
            self.assertEqual(set(entry[mode]["ubus"]), want_ubus, group)
            for obj, methods in extras.get(group, {}).get("ubus", {}).items():
                self.assertEqual(entry[mode]["ubus"][obj], methods, f"{group}.{obj}")
            self.assertEqual(set(entry[mode]) - {"ubus"}, set(extras.get(group, {})) - {"ubus"}, group)
        self.assertEqual(acl["homenet-web"]["read"]["ubus"]["session"], ["access", "destroy"])
        methods = [m for rule in spec["groups"].values() for m in rule["methods"]]
        self.assertEqual(len(methods), 38)
        self.assertEqual(len(set(methods)), 38)

    # ---------------------------------------------------------------- UCI / init vs contracts/uci-homenet_web.json
    def test_uci_and_init_match_config_contract(self) -> None:
        cfg = json.loads(_read(os.path.join(CONTRACTS, "uci-homenet_web.json")))["homenet_web"]["main"]
        port, enabled = cfg["port"], cfg["enabled"]
        uci = _read(UCI)
        self.assertIn("config %s 'main'" % cfg["section_type"], uci)
        self.assertIn("option port '%d'" % port["default"], uci)
        self.assertIn("option enabled '%d'" % enabled["default"], uci)
        reserved = "/".join(str(p) for p in port["reserved"])
        self.assertIn("%d-%d, never %s" % (port["min"], port["max"], reserved), uci)
        code = "\n".join(l for l in _read(INIT).splitlines() if not l.lstrip().startswith("#"))
        self.assertIn("HNW_DEFAULT_PORT=%d" % port["default"], code)
        self.assertIn("\t\t%s) echo" % "|".join(str(p) for p in port["reserved"]), code)
        self.assertIn('[ "$_p" -lt %d ] || [ "$_p" -gt %d ]' % (port["min"], port["max"]), code)
        self.assertIn("_enabled=$(hnw_uci enabled %d)" % enabled["default"], code)
        # the harness exercises exactly the contract's reserved and boundary ports
        harness = _read(os.path.join(TEST_DIR, "init_test.sh"))
        self.assertIn("for p in %s; do" % " ".join(str(p) for p in port["reserved"]), harness)
        self.assertIn("for p in %d %d " % (port["min"] - 1, port["max"] + 1), harness)

    def test_contract_node_suite(self) -> None:
        node = os.environ.get("HOMENET_NODE") or shutil.which("node")
        if not node:
            if REQUIRE_NODE:
                self.fail("REQUIRE_NODE=1 but no node binary was found")
            self.skipTest("node is not installed")
        proc = subprocess.run([node, "--test", os.path.join(TEST_DIR, "contracts.test.js")], capture_output=True, text=True, timeout=180)
        self.assertEqual(proc.returncode, 0, proc.stdout[-3000:] + proc.stderr[-2000:])
    # ---------------------------------------------------------------- SPA hygiene
    def _spa(self) -> dict[str, str]:
        return {f: _read(os.path.join(WWW, f)) for f in SPA_FILES}

    def test_spa_tree_is_exactly_the_shipped_files(self) -> None:
        self.assertEqual(sorted(os.listdir(WWW)), sorted(SPA_FILES))

    def test_spa_spdx_utf8_lf(self) -> None:
        for name in SPA_FILES:
            with open(os.path.join(WWW, name), "rb") as payload:
                raw = payload.read()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), name)
            self.assertNotIn(b"\r", raw, name)
            self.assertIn(SPDX.encode(), raw[:200], name)
        for path in (INIT, HOTPLUG, UCI, BUILD, MAKEFILE, os.path.join(TEST_DIR, "init_test.sh")):
            self.assertIn(SPDX, _read(path)[:400], path)

    @staticmethod
    def _loader_wording(text: str) -> str:
        # The two static Base91 strings can spell arbitrary ASCII by chance.
        # Ignore only literal chunks at the loader's exact decode call sites.
        # lang.test.js verifies the decoded assets against their sources.
        chunks = r'"[^"\x60/\\\r\n]{1,2000}"(?:\+\n"[^"\x60/\\\r\n]{1,2000}")*'
        for name in ("size", "enSize"):
            text, count = re.subn(r"(?<![\w$.])decode\(" + chunks + r", " + name + r"\)", "decode(DATA, " + name + ")", text)
            if count != 1:
                raise AssertionError("unexpected offline loader payload for " + name)
        return text

    def test_loader_wording_scope(self) -> None:
        text = 'decode("qwrT"+\n"abcd", size); decode("wqrt", enSize); label="qwrt"'
        self.assertEqual(self._loader_wording(text), 'decode(DATA, size); decode(DATA, enSize); label="qwrt"')
        with self.assertRaises(AssertionError):
            self._loader_wording(text.replace('"abcd"', 'read()'))
        for invalid in (text.replace('decode(', 'other.decode('),
                        text.replace('qwrT', 'z' * 2001), text.replace('qwrT', 'https://other.invalid')):
            with self.assertRaises(AssertionError):
                self._loader_wording(invalid)

    def test_spa_forbidden_constructs(self) -> None:
        sources = self._spa()
        fragments = json.loads(_read(os.path.join(PKG, "assets", "markup.json")))
        for key, parts in fragments.items():
            sources["markup:" + key] = "\n".join(parts)
        for filename in ("services.json", "brands.json", "en.json", "messages.json"):
            sources["source:" + filename] = _read(os.path.join(PKG, "assets", filename))
        for name, text in sources.items():
            clean = text.replace(SVG_NS, "")
            for line in WIRE_KEY_LINES:
                clean = clean.replace(line, "")
            for label, rx in FORBIDDEN:
                value = clean
                if name == "lang-en.js" and label == "banned wording":
                    value = self._loader_wording(clean) + "\n" + _read(os.path.join(PKG, "assets", "app.css"))
                self.assertIsNone(rx.search(value), f"{name}: {label}: {rx.search(value)}")
            self.assertNotRegex(clean, re.compile(r"airport", re.I), name)

    def test_wire_key_exemption_is_closed(self) -> None:
        api = _read(os.path.join(WWW, "api.js"))
        for line in WIRE_KEY_LINES:
            self.assertEqual(api.split("\n").count(line), 1, line)

    def test_guard_catches_known_bad_snippets(self) -> None:
        rules = dict(FORBIDDEN)
        bad = {
            "localStorage": "localStorage.setItem('x', 1)", "cookie": "document.cookie = 'a'",
            "eval": "eval('1')", "external URL": "fetch('https://cdn.example.net/x.js')",
            "mock transport": "Api.createMockTransport()", "contract compared to 3": "if (st.contract === 3)",
            "banned wording": "\u673a\u573a",
        }
        for label, snippet in bad.items():
            self.assertIsNotNone(rules[label].search(snippet), label)

    def test_spa_gating_and_copy(self) -> None:
        # v2.1.2: the console is app.js plus the page-*.js files; the checks cover all of them
        app = "\n".join(_read(os.path.join(WWW, f)) for f in SPA_FILES if f.endswith(".js") and f not in ("api.js", "qr.js", "lang.js", "lang-en.js"))
        source = _read(os.path.join(PKG, "assets", "app.js"))
        self.assertIn("S.status.contract >= 4", source)
        self.assertRegex(app, r"\.status\.contract\s*>=\s*4\b")  # also check the shipped build
        # Check only literals actually referenced by each shipped bundle.
        # lang.test.js verifies the decoded fragment lists byte for byte.
        fragments = json.loads(_read(os.path.join(PKG, "assets", "markup.json")))
        labels = []
        for name in SPA_FILES:
            if name != "app.js" and not name.startswith("page-"):
                continue
            code = _read(os.path.join(WWW, name))
            key = re.search(r'HomeNetFragments\["([a-f0-9]+)"\]', code)
            self.assertIsNotNone(key, name)
            # The generated IIFE destructures its own content-addressed list.
            params = re.search(r"function\(\[([^\]]*)\]\)", code)
            self.assertIsNotNone(params, name)
            ids = [value.strip() for value in params[1].split(",")]
            self.assertEqual(len(ids), len(fragments[key[1]]), name)
            self.assertEqual(len(set(ids)), len(ids), name)
            used = set(re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", code[params.end():]))
            self.assertFalse(set(ids) - used, name)
            labels.extend(fragments[key[1]])
        app += "\n" + "\n".join(labels)
        self.assertIn("探测间隔下限 600 秒", app)
        self.assertIn("url-test 容差 100", app)
        for s in ("延迟加载", "5 秒超时", "常规组失败 5 次触发检查", "错峰探测"):
            self.assertIn(s, app)
        for gone in ("超时 8 s", "失败 3 次", "TCP 并发"):
            self.assertNotIn(gone, app)
        self.assertIn("技术详情", app)
        self.assertNotRegex(app, r"'contract ' \+")
        messages = json.loads(_read(os.path.join(PKG, "assets", "messages.json")))
        self.assertIn("window.HomeNetMessages.REASON_ZH", app)
        self.assertEqual(messages["REASON_ZH"]["action_busy"], "该服务器有其他操作正在进行，请稍后再试")
        self.assertIn('id="inpUser" value="root"', app)
        self.assertIsNone(re.search(r"(?:S\.status|\bst|\bstatus\(\))\.acme\b|[\x27\"]acme_status", app), "status.acme must not be read")
        css = _read(os.path.join(PKG, "assets", "app.css"))
        self.assertNotRegex(css, r"\.btn\s*\+\s*\.btn")
        self.assertRegex(css, r"\.btn-row, \.modal-foot, \.item-actions, \.dirty-actions, \.task-actions\s*\{[^}]*gap:\s*8px")

    def test_spa_size(self) -> None:
        total = sum(os.path.getsize(os.path.join(WWW, f)) for f in SPA_FILES)
        self.assertLessEqual(total, SIZE_CAP)
        self.assertLessEqual(total, SIZE_TARGET, f"www/ is {total} B (target {SIZE_TARGET})")

    # ---------------------------------------------------------------- node unit test
    def test_api_client_unit(self) -> None:
        node = os.environ.get("HOMENET_NODE") or shutil.which("node")
        if not node:
            if REQUIRE_NODE:
                self.fail("REQUIRE_NODE=1 but no node binary was found")
            self.skipTest("node is not installed")
        suites = ["api.test.js", "recovery.test.js"]
        proc = subprocess.run([node, "--test", *(os.path.join(TEST_DIR, f) for f in suites)],
                              capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout[-3000:] + proc.stderr[-2000:])

    # ---------------------------------------------------------------- IPK build
    def test_ipk_build(self) -> None:
        sh = _sh()
        if not sh or not _gnu_tar() or not shutil.which("gzip"):
            self.skipTest("POSIX sh, GNU tar and gzip are required for the IPK build check")
        env = dict(os.environ, SOURCE_DATE_EPOCH="1767225600")
        with tempfile.TemporaryDirectory() as base:
            digests = []
            for sub in ("a", "b"):
                out = os.path.join(base, sub)
                proc = subprocess.run([sh, BUILD, out], capture_output=True, text=True, timeout=120, env=env)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                ipk = os.path.join(out, "homenet-web_4.8.0-1_all.ipk")
                with open(ipk, "rb") as payload:
                    digests.append(payload.read())
            self.assertEqual(digests[0], digests[1], "IPK build is not reproducible")
            with tarfile.open(fileobj=io.BytesIO(digests[0]), mode="r:gz") as outer:
                names = sorted(n[2:] if n.startswith("./") else n for n in outer.getnames())
                self.assertEqual(names, ["control.tar.gz", "data.tar.gz", "debian-binary"])
                control_bytes = outer.extractfile("./control.tar.gz").read()
                data_bytes = outer.extractfile("./data.tar.gz").read()
            with tarfile.open(fileobj=io.BytesIO(control_bytes), mode="r:gz") as control:
                ctl = control.extractfile("./control").read().decode()
                conff = control.extractfile("./conffiles").read().decode()
                self.assertEqual(control.getmember("./postinst").mode & 0o777, 0o755)
                self.assertEqual(control.getmember("./prerm").mode & 0o777, 0o755)
            self.assertIn("Package: homenet-web\n", ctl)
            self.assertIn("Version: 4.8.0-1\n", ctl)
            self.assertIn("Depends: uhttpd, uhttpd-mod-ubus, rpcd, homenet (>= 4.0.0)\n", ctl)
            self.assertIn("Architecture: all\n", ctl)
            self.assertIn("License: GPL-3.0-or-later\n", ctl)
            self.assertEqual(conff, "/etc/config/homenet_web\n")
            payload = {}
            with tarfile.open(fileobj=io.BytesIO(data_bytes), mode="r:gz") as data:
                for m in data.getmembers():
                    rel = m.name[2:] if m.name.startswith("./") else m.name
                    self.assertEqual((m.uid, m.gid), (0, 0), rel)
                    if m.isfile():
                        payload[rel] = format(m.mode & 0o777, "04o")
                        body = data.extractfile(m).read()
                        if rel == "usr/share/doc/homenet-web/NOTICE.md":
                            self.assertEqual(body, _read(os.path.join(PKG, "assets", "NOTICE.md")).encode())
                            self.assertIn(b"MIT License", body)
                        if rel.startswith("usr/share/homenet/www/"):
                            src = os.path.join(WWW, os.path.basename(rel))
                            if rel.endswith((".js", ".css")):  # v1.5.0: shipped = strip-www.awk output
                                want = subprocess.run(["awk", "-v", "mode=" + rel.rsplit(".", 1)[1], "-v", "rel=www/" + os.path.basename(rel),
                                                       "-f", os.path.join(PKG, "strip-www.awk"), src], capture_output=True, check=True).stdout
                            else:
                                with open(src, "rb") as source:
                                    want = source.read()
                            self.assertEqual(body, want, rel)
                            self.assertNotRegex(body.decode(), r"createMockTransport|mock=1")
                    else:
                        self.assertTrue(m.isdir(), rel)
            self.assertEqual(payload, EXPECTED_PAYLOAD)


if __name__ == "__main__":
    unittest.main()
