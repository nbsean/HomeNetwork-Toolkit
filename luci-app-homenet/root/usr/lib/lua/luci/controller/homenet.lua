-- SPDX-License-Identifier: GPL-3.0-or-later
--
-- luci-app-homenet — LuCI 1 (Lua) controller for HomeNetwork Toolkit.
--
-- LuCI 2 renders this app client-side (htdocs/luci-static: the embedded
-- homenet-web console). On LuCI 2 the JS shim /www/luci-static/resources/
-- rpc.js exists, so skip registering the legacy Lua page to avoid duplicate
-- menu entries. On a LuCI 1 vendor firmware based on OpenWrt 21.02 that shim
-- is absent and one lean page is registered: a status card styled like the
-- homenet-web console, with the console enable switch, its port and an Open
-- Console button. The save action is POST-only with the LuCI CSRF token
-- (dispatcher post()), and it calls the homenet web_config_set method only
-- after the logged-in session's rpcd ACL allows it (never as root).
--
-- No nixio dependency: that vendor firmware's LuCI controller environment does
-- not expose the nixio.fs module (its require returns nil there), so file existence is
-- checked with pure Lua io.open.

module("luci.controller.homenet", package.seeall)

function index()
	-- Keep every helper inside index(): the LuCI dispatcher may cache index()
	-- as string.dump() bytecode, which drops upvalues, so module-level locals
	-- would be nil when the menu tree is rebuilt from that cache.
	local function file_exists(path)
		local f = io.open(path, "r")
		if f then
			f:close()
			return true
		end
		return false
	end

	local function register()
		if file_exists("/www/luci-static/resources/rpc.js") then
			return
		end

		entry({"admin", "services", "homenet"}, template("homenet/overview"), _("HomeNet"), 60).dependent = false
		entry({"admin", "services", "homenet", "web"}, post("action_web"), nil).leaf = true
	end

	-- A failure here must never propagate into the dispatcher's createtree(),
	-- which would blank every LuCI page; skip the HomeNet menu instead.
	if not pcall(register) then
		return
	end
end

-- action_web: the LuCI 1 card's console switch / port form. The dispatcher
-- already checked POST + CSRF token (post()). The change is made through
-- the homenet web_config_set method, only when "session access" for that
-- method is granted to the logged-in session; the reply decides the
-- redirect flag (ok / invalid / denied / error). No shell, no UCI write here.
function action_web()
	local http = require "luci.http"
	local util = require "luci.util"
	local disp = require "luci.dispatcher"
	local result = "error"
	local ok = pcall(function()
		local sid = disp.context and disp.context.authsession
		if type(sid) ~= "string" or sid == "" or type(util.ubus) ~= "function" then
			result = "denied"
			return
		end
		local acl = util.ubus("session", "access", {
			ubus_rpc_session = sid, scope = "ubus", object = "homenet", ["function"] = "web_config_set"
		})
		sid = nil
		if type(acl) ~= "table" or acl.access ~= true then
			result = "denied"
			return
		end
		local port = tonumber(http.formvalue("port") or "")
		if not port or port ~= math.floor(port) then
			result = "invalid"
			return
		end
		local r = util.ubus("homenet", "web_config_set", { enabled = (http.formvalue("enabled") == "1"), port = port })
		if type(r) == "table" and r.ok == true then
			result = "ok"
		elseif type(r) == "table" and r.code == "E_VALIDATION" then
			result = "invalid"
		end
	end)
	if not ok then
		result = "error"
	end
	http.redirect(disp.build_url("admin", "services", "homenet") .. "?web=" .. result)
end
