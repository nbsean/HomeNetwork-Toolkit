#!/usr/bin/env python3
"""Regression guards for the LuCI 1 controller and the luci-app-homenet
maintainer scripts (PR-G3.1 P0: blank /cgi-bin/luci/admin on a LuCI 1 vendor firmware based on OpenWrt 21.02).

1. Lua 5.1 stub harness: loads controller/homenet.lua with the real Lua 5.1
   `module(..., package.seeall)` and calls index() under stubbed
   entry/firstchild/template/_ the way dispatcher.createtree() does (setfenv
   + plain call, no pcall around it). Every case runs twice: on the live
   closure and on a string.dump() round-trip, which is how LuCI's
   /tmp/luci-indexcache stores index() and which drops upvalues.
2. postinst/postrm: Makefile defines and build-ipk.sh heredocs are identical,
   both clear /tmp/luci-indexcache* and /tmp/luci-modulecache/* only when
   IPKG_INSTROOT is empty, ship in control.tar.gz as 0755, and pass ShellCheck.

CI sets REQUIRE_LUA=1 / REQUIRE_SHELLCHECK=1 so a missing tool is a failure
there; locally the corresponding tests skip.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(REPO_ROOT, "luci-app-homenet")
MAKEFILE = os.path.join(APP_DIR, "Makefile")
BUILD_SCRIPT = os.path.join(APP_DIR, "build-ipk.sh")
CONTROLLER_LUA = os.path.join(APP_DIR, "root", "usr", "lib", "lua", "luci", "controller", "homenet.lua")

SH = shutil.which("sh")
SHELLCHECK = shutil.which("shellcheck")
REQUIRE_LUA = os.environ.get("REQUIRE_LUA") == "1"
REQUIRE_SHELLCHECK = os.environ.get("REQUIRE_SHELLCHECK") == "1"

RPC_JS = "/www/luci-static/resources/rpc.js"
CACHE_CMDS = ("rm -f /tmp/luci-indexcache*", "rm -rf /tmp/luci-modulecache/*")

# (path, target type, template view, title, order, dependent, module) as in the source.
EXPECTED_ENTRIES = [
    ("admin/services/homenet", "firstchild", "", "HomeNet", "60", "false", "luci.controller.homenet"),
    ("admin/services/homenet/overview", "template", "homenet/overview", "运行总览", "10", "nil",
     "luci.controller.homenet"),
    ("admin/services/homenet/audit", "template", "homenet/audit", "安全审计与快照", "20", "nil",
     "luci.controller.homenet"),
    ("admin/services/homenet/console", "template", "homenet/console", "HomeNet 控制台", "30", "nil",
     "luci.controller.homenet"),
]

LOADERS = ("direct", "bytecode")

HARNESS = r"""
local controller_path, case, loader = arg[1], arg[2], arg[3]
local RPC_JS = "/www/luci-static/resources/rpc.js"
local real_open = io.open

local chunk = assert(loadfile(controller_path))
chunk("luci.controller.homenet")
local mod = package.loaded["luci.controller.homenet"]
assert(type(mod) == "table" and type(mod.index) == "function", "controller did not define index()")

local entries, opens, closes, stderr_writes = {}, {}, 0, 0
local stubs = {}
stubs.entry = function(path, target, title, order)
	if case == "entry_error" then
		error("attempt to index upvalue 'fs' (a nil value)")
	end
	-- dispatcher.entry() reads getfenv(2)._NAME; keep that contract.
	local node = { path = path, target = target, title = title, order = order,
		module = getfenv(2)._NAME }
	entries[#entries + 1] = node
	return node
end
stubs.firstchild = function() return { type = "firstchild" } end
stubs.template = function(name) return { type = "template", view = name } end
stubs._ = function(text) return text end
stubs.print = function() stderr_writes = stderr_writes + 1 end
stubs.io = {
	stderr = { write = function() stderr_writes = stderr_writes + 1 end },
	open = function(path, mode)
		opens[#opens + 1] = path .. "|" .. tostring(mode)
		if path == RPC_JS then
			if case == "rpcjs" then
				return { close = function() closes = closes + 1 end }
			end
			return nil, RPC_JS .. ": No such file or directory"
		end
		return real_open(path, mode)
	end,
}

-- dispatcher.createtree(): scope falls through to the dispatcher module,
-- which itself sees _G via package.seeall.
local scope = setmetatable({ _NAME = "luci.controller.homenet" }, {
	__index = function(_, key)
		if case == "io_error" and key == "io" then
			return nil
		end
		local v = stubs[key]
		if v ~= nil then
			return v
		end
		return _G[key]
	end,
})

local fn = mod.index
if loader == "bytecode" then
	-- luci.util.get_bytecode(): string.dump + loadstring loses upvalues.
	fn = assert(loadstring(string.dump(mod.index)))
end
setfenv(fn, scope)
local nret = select("#", fn())

io.write("CONTINUED\n")
io.write("NRET\t", nret, "\n")
for _, o in ipairs(opens) do
	io.write("OPEN\t", o, "\n")
end
io.write("CLOSES\t", closes, "\n")
io.write("STDERR_WRITES\t", stderr_writes, "\n")
for _, e in ipairs(entries) do
	io.write("ENTRY\t", table.concat(e.path, "/"), "\t", tostring(e.target and e.target.type), "\t",
		tostring(e.target and e.target.view or ""), "\t", tostring(e.title), "\t", tostring(e.order), "\t",
		tostring(e.dependent), "\t", tostring(e.module), "\n")
end
"""


def _find_lua51() -> str | None:
    for name in ("lua5.1", "lua"):
        path = shutil.which(name)
        if not path:
            continue
        proc = subprocess.run([path, "-v"], capture_output=True, text=True)
        if "Lua 5.1" in (proc.stdout + proc.stderr):
            return path
    return None


LUA = _find_lua51()


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


class TestLuci1ControllerLua(unittest.TestCase):
    def setUp(self) -> None:
        if LUA is None:
            if REQUIRE_LUA:
                self.fail("REQUIRE_LUA=1 but no Lua 5.1 interpreter (lua5.1) was found")
            self.skipTest("Lua 5.1 interpreter not installed")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.harness = os.path.join(self.tmp, "harness.lua")
        with open(self.harness, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(HARNESS)

    def _run(self, case: str, loader: str, controller: str = CONTROLLER_LUA) -> subprocess.CompletedProcess:
        return subprocess.run([LUA, self.harness, controller, case, loader], capture_output=True, timeout=30)

    def _ok(self, case: str, loader: str) -> tuple[list[tuple[str, ...]], dict[str, list[str]]]:
        proc = self._run(case, loader)
        out = proc.stdout.decode("utf-8")
        err = proc.stderr.decode("utf-8")
        self.assertEqual(proc.returncode, 0, f"{case}/{loader}: index() raised\n{out}{err}")
        self.assertEqual(err, "", f"{case}/{loader}: unexpected stderr")
        lines = out.splitlines()
        self.assertIn("CONTINUED", lines, f"{case}/{loader}: caller did not continue")
        fields: dict[str, list[str]] = {}
        entries = []
        for line in lines:
            parts = line.split("\t")
            if parts[0] == "ENTRY":
                entries.append(tuple(parts[1:]))
            else:
                fields.setdefault(parts[0], []).append("\t".join(parts[1:]))
        self.assertEqual(fields["NRET"], ["0"], f"{case}/{loader}: index() must return nothing")
        self.assertEqual(fields["STDERR_WRITES"], ["0"], f"{case}/{loader}: wrote to stderr/print")
        return entries, fields

    def test_rpcjs_absent_registers_three_entries(self) -> None:
        for loader in LOADERS:
            with self.subTest(loader=loader):
                entries, fields = self._ok("normal", loader)
                self.assertEqual(entries, EXPECTED_ENTRIES)
                self.assertEqual(fields["OPEN"], [RPC_JS + "|r"])
                self.assertEqual(fields["CLOSES"], ["0"])

    def test_rpcjs_present_registers_nothing_and_closes_handle(self) -> None:
        for loader in LOADERS:
            with self.subTest(loader=loader):
                entries, fields = self._ok("rpcjs", loader)
                self.assertEqual(entries, [])
                self.assertEqual(fields["OPEN"], [RPC_JS + "|r"])
                self.assertEqual(fields["CLOSES"], ["1"], "io.open handle must be closed")

    def test_entry_error_is_contained(self) -> None:
        for loader in LOADERS:
            with self.subTest(loader=loader):
                entries, _fields = self._ok("entry_error", loader)
                self.assertEqual(entries, [])

    def test_nil_io_error_is_contained(self) -> None:
        for loader in LOADERS:
            with self.subTest(loader=loader):
                entries, fields = self._ok("io_error", loader)
                self.assertEqual(entries, [])
                self.assertNotIn("OPEN", fields)

    def test_harness_detects_unguarded_and_upvalue_controllers(self) -> None:
        # Negative controls: prove the harness would have caught the defect.
        src = _read(CONTROLLER_LUA)
        guarded = "\tif not pcall(register) then\n\t\treturn\n\tend\n"
        self.assertIn(guarded, src)
        unguarded = os.path.join(self.tmp, "unguarded.lua")
        with open(unguarded, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(src.replace(guarded, "\tregister()\n"))
        proc = self._run("entry_error", "direct", unguarded)
        self.assertNotEqual(proc.returncode, 0, "harness must fail when index() is not pcall-guarded")
        self.assertIn(b"attempt to index upvalue 'fs'", proc.stderr)

        # Shape of the earlier controller: a module-level local used by index().
        legacy = os.path.join(self.tmp, "legacy.lua")
        with open(legacy, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(
                'module("luci.controller.homenet", package.seeall)\n'
                "local fs = { access = function() return false end }\n"
                "function index()\n"
                '\tif fs.access("/www/luci-static/resources/rpc.js") then return end\n'
                '\tentry({"admin", "services", "homenet"}, firstchild(), _("HomeNet"), 60)\n'
                "end\n"
            )
        self.assertEqual(self._run("normal", "direct", legacy).returncode, 0)
        proc = self._run("normal", "bytecode", legacy)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"attempt to index upvalue 'fs' (a nil value)", proc.stderr)


def _makefile_define(name: str) -> str:
    makefile = _read(MAKEFILE)
    match = re.search(r"^define Package/luci-app-homenet/" + name + r"\n(.*?)^endef$", makefile, re.S | re.M)
    if match is None:
        raise AssertionError(f"Makefile has no Package/luci-app-homenet/{name}")
    return match.group(1).replace("$$", "$")


def _build_heredoc(name: str) -> str:
    build = _read(BUILD_SCRIPT)
    match = re.search(r'^cat > "\$ctrl_dir/' + name + r"\" <<'EOF'\n(.*?)^EOF$", build, re.S | re.M)
    if match is None:
        raise AssertionError(f"build-ipk.sh does not write ./{name}")
    return match.group(1)


class TestMaintainerScriptsClearLuciCache(unittest.TestCase):
    def test_makefile_and_build_script_are_identical(self) -> None:
        for name in ("postinst", "postrm"):
            with self.subTest(script=name):
                self.assertEqual(_makefile_define(name), _build_heredoc(name))

    def test_scripts_clear_cache_only_outside_instroot(self) -> None:
        for name in ("postinst", "postrm"):
            with self.subTest(script=name):
                text = _build_heredoc(name)
                self.assertTrue(text.startswith("#!/bin/sh\n"))
                self.assertNotIn("\r", text)
                guarded = re.search(r'^if \[ -z "\$\{IPKG_INSTROOT\}" \]; then\n(.*?)^fi$', text, re.S | re.M)
                self.assertIsNotNone(guarded, f'{name}: cache clean-up must sit under [ -z "${{IPKG_INSTROOT}}" ]')
                for cmd in CACHE_CMDS:
                    self.assertIn(cmd, guarded.group(1))
                    self.assertEqual(text.count(cmd), 1, f"{name}: {cmd} outside the guard")
                self.assertTrue(text.endswith("exit 0\n"))
        self.assertIn('[ -n "${IPKG_INSTROOT}" ] || /etc/init.d/rpcd reload', _build_heredoc("postinst"))
        self.assertNotIn("rpcd", _build_heredoc("postrm"))

    def _exec(self, name: str, instroot: str | None) -> tuple[str, list[str]]:
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        tmp = os.path.join(base, "tmp")
        os.makedirs(os.path.join(tmp, "luci-modulecache"))
        for rel in ("luci-indexcache", "luci-indexcache.abc.json", "luci-modulecache/6C75",
                    "keep-me", "luci-sessions"):
            with open(os.path.join(tmp, rel), "w", encoding="utf-8") as handle:
                handle.write("x")
        reload_log = os.path.join(base, "reload.log")
        rpcd = os.path.join(base, "rpcd")
        with open(rpcd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(f'#!/bin/sh\necho "$1" >> "{reload_log}"\n')
        os.chmod(rpcd, 0o755)
        # Re-point only the absolute paths at a sandbox; logic is unchanged.
        script = _build_heredoc(name).replace("/tmp/", tmp + "/").replace("/etc/init.d/rpcd", rpcd)
        path = os.path.join(base, name)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(script)
        env = {k: v for k, v in os.environ.items() if k != "IPKG_INSTROOT"}
        if instroot is not None:
            env["IPKG_INSTROOT"] = instroot
        proc = subprocess.run([SH, path], capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        left = []
        for root, _dirs, files in os.walk(tmp):
            for f in files:
                left.append(os.path.relpath(os.path.join(root, f), tmp).replace(os.sep, "/"))
        self.assertTrue(os.path.isdir(os.path.join(tmp, "luci-modulecache")))
        reloads = _read(reload_log) if os.path.exists(reload_log) else ""
        return reloads, sorted(left)

    def test_scripts_execute_against_sandboxed_tmp(self) -> None:
        if not SH or os.name == "nt":
            self.skipTest("POSIX sh required")
        for name in ("postinst", "postrm"):
            with self.subTest(script=name, instroot="unset"):
                reloads, left = self._exec(name, None)
                self.assertEqual(left, ["keep-me", "luci-sessions"])
                self.assertEqual(reloads, "reload\n" if name == "postinst" else "")
            with self.subTest(script=name, instroot="set"):
                reloads, left = self._exec(name, "/some/rootfs")
                self.assertEqual(
                    left,
                    ["keep-me", "luci-indexcache", "luci-indexcache.abc.json",
                     "luci-modulecache/6C75", "luci-sessions"],
                )
                self.assertEqual(reloads, "")

    def test_shellcheck(self) -> None:
        if not SHELLCHECK:
            if REQUIRE_SHELLCHECK:
                self.fail("REQUIRE_SHELLCHECK=1 but shellcheck is not installed")
            self.skipTest("shellcheck is not installed")
        with tempfile.TemporaryDirectory() as base:
            paths = []
            for name in ("postinst", "postrm"):
                path = os.path.join(base, name)
                with open(path, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(_build_heredoc(name))
                paths.append(path)
            proc = subprocess.run([SHELLCHECK, "-s", "sh", *paths], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            print(f"\nshellcheck -s sh postinst postrm: rc={proc.returncode} (no findings)")

    def test_ipk_ships_postinst_and_postrm_0755(self) -> None:
        if not SH or os.name == "nt" or not shutil.which("tar") or not shutil.which("gzip"):
            self.skipTest("sh/tar/gzip required")
        with tempfile.TemporaryDirectory() as base:
            out_dir = os.path.join(base, "out")
            proc = subprocess.run([SH, BUILD_SCRIPT, out_dir], capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            (ipk,) = [os.path.join(out_dir, f) for f in os.listdir(out_dir) if f.endswith(".ipk")]
            with tarfile.open(ipk, "r:gz") as outer:
                control_bytes = outer.extractfile("./control.tar.gz").read()
            with tarfile.open(fileobj=io.BytesIO(control_bytes), mode="r:gz") as control:
                names = sorted(m.name for m in control.getmembers() if m.isfile())
                self.assertEqual(names, ["./control", "./postinst", "./postrm"])
                for name in ("postinst", "postrm"):
                    member = control.getmember("./" + name)
                    self.assertEqual(member.mode & 0o777, 0o755, name)
                    body = control.extractfile(member).read().decode("utf-8")
                    self.assertEqual(body, _build_heredoc(name))
                    self.assertEqual(body, _makefile_define(name))


if __name__ == "__main__":
    unittest.main()
