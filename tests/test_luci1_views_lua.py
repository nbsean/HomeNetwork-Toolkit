#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""LuCI 1 views must read homenet only under the logged-in session's rpcd ACL.

Details and upstream API references are in the comment below the imports.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest

# overview.htm / audit.htm are rendered by a real Lua 5.1 interpreter. A small
# compiler turns the LuCI template syntax used by these two files
# (<% code %>, <%= expr %>, <%: text %>, <%+ include %>) into a Lua chunk, which
# runs with stubbed luci.dispatcher (context.authsession), luci.util (ubus,
# pcdata) and luci.jsonc. The stub ubus records every call, so the tests prove:
#
# 1. an authorised session (session access -> {access = true}) gets the data;
# 2. no session, an empty session id, a missing luci.util.ubus, and a
#    "session access" answer that is false / an error / not a table / not the
#    boolean true are all refused, the page says so, and no homenet method is
#    ever called;
# 3. the session id never appears in the rendered page or on stderr, and goes
#    only into the in-process "session access" request;
# 4. no io.popen / os.execute and only the read methods status/audit/snapshots.
#
# API reference (upstream openwrt/luci, branch openwrt-21.02):
# modules/luci-base/luasrc/dispatcher.lua -- dispatch() sets
# context.authsession after session_retrieve(); _cbi() checks
# util.ubus("session", "access", {ubus_rpc_session, scope, object, function})
# and requires rv.access == true. libs/luci-lib-base/luasrc/util.lua -- ubus()
# returns nil, code on a ubus error and asserts when no connection can be made.
# openwrt/rpcd session.c rpc_handle_access() replies {"access": <bool>} and
# NOT_FOUND for an unknown session.
#
# CI sets REQUIRE_LUA=1, so a missing interpreter is a failure there; locally
# the Lua-driven tests skip.

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VIEW_DIR = os.path.join(REPO_ROOT, "luci-app-homenet", "root", "usr", "lib", "lua", "luci", "view", "homenet")
OVERVIEW_HTM = os.path.join(VIEW_DIR, "overview.htm")
AUDIT_HTM = os.path.join(VIEW_DIR, "audit.htm")
VIEWS = (OVERVIEW_HTM, AUDIT_HTM)

REQUIRE_LUA = os.environ.get("REQUIRE_LUA") == "1"

# 32 hex characters, the rpcd session id format; distinctive so a leak is
# detectable anywhere in the output.
SID = "5e551d0f5e551d0f5e551d0f5e551d0f"

DENIED_TEXT = "当前账号无权查看"
UNAVAILABLE_TEXT = "不可用"
READ_METHODS = {"status", "audit", "snapshots", "audit_v4"}  # T-C v1.3 S2-C: + audit_v4 (status card)
NO_WEB_TEXT = "安装 homenet-web 以使用完整控制台"
# v1.4 P1: shown instead of the install hint when the homenet_web read is denied
WEB_DENIED_TEXT = "当前账号无权读取 homenet_web 配置（需要 luci-app-homenet 读权限），无法显示控制台入口。"
# T-C v1.3 S2-C: the status card also reads UCI homenet_web.main (launcher
# port) under its own session access check (scope uci, object homenet_web,
# function read).
WEB_ACCESS = ("session", "access", "match", "uci", "homenet_web", "read")
WEB_GET = ("uci", "get", "none", "nil", "nil", "nil")

TOKEN_RE = re.compile(r"<%(.*?)%>", re.S)


def compile_template(src: str) -> str:
    """Translate the LuCI template subset used by these views into Lua."""
    out = []
    pos = 0

    def text(chunk: str) -> None:
        if chunk:
            assert "]==]" not in chunk
            # a long bracket drops one leading newline; keep it
            out.append("write([==[" + ("\n" if chunk.startswith("\n") else "") + chunk + "]==])\n")

    for m in TOKEN_RE.finditer(src):
        text(src[pos:m.start()])
        body = m.group(1)
        if body.startswith("="):
            out.append("write(tostring(" + body[1:].strip() + "))\n")
        elif body.startswith(":"):
            out.append("write(translate([==[" + body[1:] + "]==]))\n")
        elif body.startswith("+"):
            out.append('include("' + body[1:].strip() + '")\n')
        else:
            out.append(body + "\n")
        pos = m.end()
    text(src[pos:])
    return "".join(out)


HARNESS = r"""
local tpl_path, case, sid_value = arg[1], arg[2], arg[3]

local calls, popens, stderr_writes = {}, 0, {}
local buf = {}

local function record(obj, method, data)
	local c = { obj = obj, method = method, sid = "none" }
	if type(data) == "table" then
		for k, v in pairs(data) do
			if k == "ubus_rpc_session" then
				c.sid = (v == sid_value) and "match" or "other"
			elseif type(v) == "string" then
				c[k] = v
			end
		end
	end
	calls[#calls + 1] = c
end

local function allowed(method)
	if case == "authorized" or case == "backend_error" or case == "backend_nontable" or case == "hostile" or case:match("^web_") or case:match("^audit_v4_") then
		return case ~= "web_denied" or method ~= "read"
	end
	if case == "audit_only" then
		return method == "audit"
	end
	return false
end

local DATA = {
	status = { ok = true, config = { state = "CFG_STATE_MARK", loaded_state = "loaded" },
		runtime = { state = "RUNTIME_MARK", pid = 4242 }, memory = {}, oom = { count = 0 },
		uci = {}, tx = { state = "idle", generation_id = "TXGEN_MARK" } },
	audit_v4 = { ok = true, mode = "v4", generation_id = "GEN_MARK",
		summary = { fail = 2, warn = 3, info = 0 }, findings = {} },
	audit = { ok = true, summary = { pass = 7, warn = 0, fail = 0, unknown = 0 },
		findings = { { id = "FINDING_MARK", status = "pass", detail = "d" } },
		sensitive_groups = { g1 = { name = "GROUP_MARK", isolated = true } },
		rule_sets = {}, ports = {} },
	snapshots = { ok = true, total = 1, latest_mtime = "SNAP_MTIME_MARK",
		snapshots = { { name = "SNAP_NAME_MARK", size = 1, mtime = "m" } } },
}

if case == "hostile" then
	DATA.status.runtime.state = "<b>RT_HOSTILE</b>"
	DATA.audit_v4.mode = "<i>MODE_HOSTILE</i>"
	DATA.audit_v4.generation_id = "<script>GEN_HOSTILE</script>"
end
-- T-C v1.3 S2-D: the audit counts are usable only when audit_v4 says ok == true.
if case == "audit_v4_ok_missing" then
	DATA.audit_v4.ok = nil
elseif case == "audit_v4_ok_truthy" then
	DATA.audit_v4.ok = 1
end

local WEB = {
	web_ready = { values = { enabled = "1", port = "8091" } },
	web_default = { values = { enabled = "1" } },
	web_disabled = { values = { enabled = "0", port = "8090" } },
	web_invalid = { values = { enabled = "1", port = "80" } },
	web_hostile = { values = { enabled = "1", port = "8090\"><script>x</script>" } },
}

local function ubus(obj, method, data)
	record(obj, method, data)
	if obj == "session" and method == "access" then
		local fn = data and data["function"]
		if case == "access_error" then
			error("Unable to establish ubus connection")
		elseif case == "access_nil" then
			return nil, 4, "NOT_FOUND"
		elseif case == "access_string" then
			return "true"
		elseif case == "access_truthy" then
			return { access = 1 }
		elseif case == "access_missing" then
			return {}
		end
		return { access = allowed(fn) }
	end
	if obj == "homenet" then
		if case == "backend_error" then
			error("backend failure")
		elseif case == "backend_nontable" then
			return nil, 9, "UNKNOWN_ERROR"
		elseif case == "audit_v4_status_fail" and method == "status" then
			return nil, 9, "UNKNOWN_ERROR"
		end
		return DATA[method]
	end
	if obj == "uci" and method == "get" then
		if WEB[case] then return WEB[case] end
		return nil, 4, "NOT_FOUND"
	end
	return nil, 3, "METHOD_NOT_FOUND"
end

local function pcdata(s)
	s = tostring(s)
	return (s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub('"', "&quot;"))
end

package.loaded["luci.util"] = {
	ubus = (case ~= "no_ubus") and ubus or nil,
	pcdata = pcdata,
}
package.loaded["luci.jsonc"] = { parse = function() error("jsonc.parse must not be used") end }

local authsession = sid_value
if case == "no_session" then
	authsession = nil
elseif case == "empty_session" then
	authsession = ""
end
package.loaded["luci.dispatcher"] = { context = { authsession = authsession } }
if case == "no_dispatcher" then
	package.loaded["luci.dispatcher"] = nil
	package.preload["luci.dispatcher"] = function() error("module 'luci.dispatcher' not found") end
end

io.popen = function() popens = popens + 1; return nil end
os.execute = function() popens = popens + 1; return 1 end
io.stderr = { write = function(_, s) stderr_writes[#stderr_writes + 1] = tostring(s) end }

local env = setmetatable({
	write = function(s) buf[#buf + 1] = s end,
	translate = function(s) return s end,
	include = function(name) buf[#buf + 1] = "[[" .. name .. "]]" end,
}, { __index = _G })

local chunk = assert(loadfile(tpl_path))
setfenv(chunk, env)
chunk()

io.write("POPENS\t", popens, "\n")
for _, c in ipairs(calls) do
	io.write("CALL\t", c.obj, "\t", c.method, "\t", c.sid, "\t", tostring(c.scope), "\t",
		tostring(c.object), "\t", tostring(c["function"]), "\n")
end
io.write("STDERR\t", (table.concat(stderr_writes, ""):gsub("\n", " ")), "\n")
io.write("BEGIN_PAGE\n", table.concat(buf, ""))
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


class TestLuci1ViewsStatic(unittest.TestCase):
    """Source-level guards; run everywhere (no Lua needed)."""

    def test_no_root_shell_call_and_only_read_methods(self) -> None:
        for path in VIEWS:
            with self.subTest(view=os.path.basename(path)):
                tpl = _read(path)
                self.assertNotIn("io.popen", tpl)
                self.assertNotIn("os.execute", tpl)
                self.assertNotIn("ubus call", tpl)
                self.assertNotIn("luci.sys", tpl)
                self.assertNotIn("getcookie", tpl)
                self.assertIn("authsession", tpl)
                self.assertIn('pcall(util.ubus, "session", "access", {', tpl)
                self.assertIn("acl.access ~= true", tpl)
                called = set(re.findall(r'homenet_call\("([a-z_]+)"\)', tpl))
                self.assertTrue(called)
                self.assertLessEqual(called, READ_METHODS)
                self.assertNotIn("task_start", tpl)

    def test_template_compiler_covers_every_tag(self) -> None:
        for path in VIEWS:
            with self.subTest(view=os.path.basename(path)):
                for m in TOKEN_RE.finditer(_read(path)):
                    body = m.group(1)
                    # only the tag forms compile_template understands
                    self.assertFalse(body.startswith(("-", "#")), body[:20])
                compiled = compile_template(_read(path))
                self.assertNotIn("<%", compiled)
                self.assertNotIn("%>", compiled)


class TestLuci1ViewsLua(unittest.TestCase):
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

    def _compile(self, src: str, name: str) -> str:
        path = os.path.join(self.tmp, name + ".lua")
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(compile_template(src))
        return path

    def _run(self, lua_path: str, case: str) -> subprocess.CompletedProcess:
        return subprocess.run([LUA, self.harness, lua_path, case, SID], capture_output=True, timeout=30)

    def _render(self, view: str, case: str) -> dict:
        lua_path = self._compile(_read(view), os.path.basename(view) + "." + case)
        proc = self._run(lua_path, case)
        out = proc.stdout.decode("utf-8")
        err = proc.stderr.decode("utf-8")
        self.assertEqual(proc.returncode, 0, f"{case}: render failed\n{out}{err}")
        self.assertEqual(err, "", f"{case}: unexpected interpreter stderr")
        head, sep, page = out.partition("BEGIN_PAGE\n")
        self.assertEqual(sep, "BEGIN_PAGE\n", out)
        res = {"calls": [], "page": page, "stderr": ""}
        for line in head.splitlines():
            parts = line.split("\t")
            if parts[0] == "CALL":
                res["calls"].append(tuple(parts[1:]))
            elif parts[0] == "POPENS":
                res["popens"] = int(parts[1])
            elif parts[0] == "STDERR":
                res["stderr"] = "\t".join(parts[1:])
        self.assertNotIn(SID, out, f"{case}: session id leaked into output")
        self.assertEqual(res["popens"], 0, f"{case}: io.popen/os.execute used")
        self.assertIn("[[header]]", page)
        self.assertIn("[[footer]]", page)
        return res

    @staticmethod
    def _homenet_calls(res: dict) -> list[str]:
        return [c[1] for c in res["calls"] if c[0] == "homenet"]

    @staticmethod
    def _expected_methods(view: str) -> list[str]:
        # T-C v1.3 S2-C: the overview is the status card (status + audit_v4).
        return ["status", "audit_v4"] if view == OVERVIEW_HTM else ["audit", "snapshots"]

    def _expected_access(self, view: str) -> list[tuple[str, ...]]:
        out = [("session", "access", "match", "ubus", "homenet", m) for m in self._expected_methods(view)]
        return out + ([WEB_ACCESS] if view == OVERVIEW_HTM else [])

    def test_authorized_session_renders_data(self) -> None:
        # T-C v1.3 S2-C: the overview card shows runtime state, generation,
        # mode and the audit_v4 fail/warn counts (CFG_STATE_MARK and the PID
        # left with the old overview tables).
        marks = {OVERVIEW_HTM: ["RUNTIME_MARK", "GEN_MARK", "v4（意图编排）", "<strong>2</strong>", "<strong>3</strong>", NO_WEB_TEXT],
                 AUDIT_HTM: ["FINDING_MARK", "GROUP_MARK", "SNAP_NAME_MARK", "SNAP_MTIME_MARK"]}
        for view in VIEWS:
            with self.subTest(view=os.path.basename(view)):
                res = self._render(view, "authorized")
                expected = []
                for m in self._expected_methods(view):
                    # session access with the logged-in session id, then the call
                    expected.append(("session", "access", "match", "ubus", "homenet", m))
                    expected.append(("homenet", m, "none", "nil", "nil", "nil"))
                if view == OVERVIEW_HTM:
                    expected += [WEB_ACCESS, WEB_GET]
                self.assertEqual(res["calls"], expected)
                for mark in marks[view]:
                    self.assertIn(mark, res["page"])
                self.assertNotIn(DENIED_TEXT, res["page"])
                self.assertNotIn(UNAVAILABLE_TEXT, res["page"])

    def test_refused_paths_never_call_homenet(self) -> None:
        # case -> (page text, whether "session access" is reached)
        cases = {
            "no_session": (UNAVAILABLE_TEXT, False),
            "empty_session": (UNAVAILABLE_TEXT, False),
            "no_ubus": (UNAVAILABLE_TEXT, False),
            "no_dispatcher": (UNAVAILABLE_TEXT, False),
            "denied": (DENIED_TEXT, True),            # {access = false}
            "access_error": (UNAVAILABLE_TEXT, True),  # session access raises
            "access_nil": (DENIED_TEXT, True),        # nil, NOT_FOUND (unknown session)
            "access_string": (DENIED_TEXT, True),     # not a table
            "access_truthy": (DENIED_TEXT, True),     # access = 1, not boolean true
            "access_missing": (DENIED_TEXT, True),    # {} without access
        }
        for view in VIEWS:
            for case, (text, reaches_access) in cases.items():
                with self.subTest(view=os.path.basename(view), case=case):
                    res = self._render(view, case)
                    self.assertEqual(self._homenet_calls(res), [], "homenet must not be called")
                    self.assertIn(text, res["page"])
                    for mark in ("RUNTIME_MARK", "GEN_MARK", "FINDING_MARK", "SNAP_NAME_MARK"):
                        self.assertNotIn(mark, res["page"])
                    access = [c for c in res["calls"] if c[:2] == ("session", "access")]
                    self.assertEqual(len(access), len(res["calls"]))
                    if reaches_access:
                        self.assertEqual(access, self._expected_access(view))
                    else:
                        self.assertEqual(res["calls"], [])

    def test_each_method_is_authorised_separately(self) -> None:
        res = self._render(AUDIT_HTM, "audit_only")
        self.assertEqual(self._homenet_calls(res), ["audit"])
        self.assertIn("FINDING_MARK", res["page"])
        self.assertNotIn("SNAP_NAME_MARK", res["page"])
        self.assertEqual(res["page"].count(DENIED_TEXT), 1)

    def test_backend_failure_after_authorisation(self) -> None:
        for view in VIEWS:
            for case in ("backend_error", "backend_nontable"):
                with self.subTest(view=os.path.basename(view), case=case):
                    res = self._render(view, case)
                    self.assertEqual(self._homenet_calls(res), self._expected_methods(view))
                    self.assertIn("ubus:homenet", res["page"])
                    self.assertNotIn(DENIED_TEXT, res["page"])

    def test_audit_usable_only_when_ok_true(self) -> None:
        # T-C v1.3 S2-D: parity with the LuCI 2 card. The audit_v4 counts are
        # shown only for ok == true (a missing or truthy-but-not-true ok is
        # "审计不可用"), and the audit row still renders when status fails.
        for case in ("audit_v4_ok_missing", "audit_v4_ok_truthy"):
            with self.subTest(case=case):
                page = self._render(OVERVIEW_HTM, case)["page"]
                self.assertIn("RUNTIME_MARK", page)
                self.assertIn("审计不可用", page)
                self.assertNotIn("<strong>2</strong>", page)
                self.assertNotIn("v4（意图编排）", page)
        res = self._render(OVERVIEW_HTM, "audit_v4_status_fail")
        page = res["page"]
        self.assertEqual(self._homenet_calls(res), ["status", "audit_v4"])
        self.assertIn("ubus:homenet", page)
        self.assertNotIn("RUNTIME_MARK", page)
        self.assertIn("安全审计", page)
        self.assertIn("<strong>2</strong>", page)
        self.assertIn("<strong>3</strong>", page)
        self.assertEqual(page.count("<table"), page.count("</table>"))
        for case in ("backend_error", "denied"):
            with self.subTest(case=case):
                page = self._render(OVERVIEW_HTM, case)["page"]
                self.assertIn("审计不可用", page)
                self.assertEqual(page.count("<table"), page.count("</table>"))

    def test_launcher_states(self) -> None:
        # v1.3 S2-C: the launcher appears only for an enabled homenet-web with
        # a valid port (UCI homenet_web.main.port, default 8090); the href is
        # built client-side from the page hostname and that port.
        cases = {
            "web_ready": ('data-port="8091"', True),
            "web_default": ('data-port="8090"', True),
            "web_disabled": ("已安装但未启用", False),
            "web_invalid": ("端口配置无效", False),
            "web_hostile": ("端口配置无效", False),
            # T-C v1.4 P1: a denied homenet_web read shows the no-permission
            # hint, never the install hint (asserted below)
            "web_denied": (WEB_DENIED_TEXT, False),
            "authorized": (NO_WEB_TEXT, False),
        }
        for case, (text, launcher) in cases.items():
            with self.subTest(case=case):
                res = self._render(OVERVIEW_HTM, case)
                page = res["page"]
                self.assertIn(text, page)
                self.assertEqual('id="hn-launch"' in page, launcher)
                self.assertNotIn("<script>x", page)
                gets = [c for c in res["calls"] if c[:2] == ("uci", "get")]
                self.assertEqual(len(gets), 0 if case == "web_denied" else 1)
                if case == "web_denied":
                    self.assertNotIn(NO_WEB_TEXT, page)
                    self.assertNotIn("opkg install", page)
                    self.assertEqual(page.count(WEB_DENIED_TEXT), 1)
                    self.assertIn("RUNTIME_MARK", page)  # basic status still shows
                else:
                    self.assertNotIn(WEB_DENIED_TEXT, page)
                if launcher:
                    self.assertIn("window.location.hostname", page)
                    self.assertNotIn(NO_WEB_TEXT, page)
                    self.assertNotIn("http://192.", page)

    def test_status_values_are_escaped(self) -> None:
        res = self._render(OVERVIEW_HTM, "hostile")
        page = res["page"]
        for raw, esc in (("<b>RT_HOSTILE</b>", "&lt;b&gt;RT_HOSTILE&lt;/b&gt;"),
                         ("<i>MODE_HOSTILE</i>", "&lt;i&gt;MODE_HOSTILE&lt;/i&gt;"),
                         ("<script>GEN_HOSTILE</script>", "&lt;script&gt;GEN_HOSTILE&lt;/script&gt;")):
            self.assertNotIn(raw, page)
            self.assertIn(esc, page)

    def test_session_id_not_in_page_or_stderr(self) -> None:
        for view in VIEWS:
            for case in ("authorized", "denied", "access_error", "backend_error"):
                with self.subTest(view=os.path.basename(view), case=case):
                    res = self._render(view, case)
                    self.assertNotIn(SID, res["page"])
                    self.assertNotIn(SID, res["stderr"])

    def test_harness_detects_root_direct_call(self) -> None:
        # Negative control: the former body (shell ubus as root, no session
        # check) is caught by the harness for a session without access.
        legacy_fn = (
            "local function homenet_call(method)\n"
            "\tlocal f = io.popen(\"ubus call homenet \" .. method .. \" '{}' 2>/dev/null\", \"r\")\n"
            "\tif not f then return nil end\n"
            "\treturn nil\n"
            "end\n"
        )
        # T-C v1.3 S2-C: audit.htm keeps the original single-helper layout.
        src = _read(AUDIT_HTM)
        start = src.index("local function homenet_call(method)")
        end = src.index("local function v(x)")
        lua_path = self._compile(src[:start] + legacy_fn + "\n" + src[end:], "legacy")
        proc = self._run(lua_path, "denied")
        out = proc.stdout.decode("utf-8")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8"))
        self.assertIn("POPENS\t2", out)  # audit + snapshots
        self.assertNotIn("CALL\tsession\taccess", out)
        self.assertNotIn(DENIED_TEXT, out)


if __name__ == "__main__":
    unittest.main()
