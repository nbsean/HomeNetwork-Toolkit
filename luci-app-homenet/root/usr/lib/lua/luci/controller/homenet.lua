-- luci-app-homenet — read-only LuCI 1 (Lua) controller for HomeNetwork Toolkit.
--
-- LuCI 2 renders this app client-side (htdocs/luci-static). On LuCI 2 the
-- JS shim /www/luci-static/resources/rpc.js exists, so skip registering the
-- legacy Lua views to avoid duplicate menu entries. On a LuCI 1 vendor
-- firmware based on OpenWrt 21.02 that shim is absent and the two read-only pages below are registered.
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

		entry({"admin", "services", "homenet"}, firstchild(), _("HomeNet"), 60).dependent = false
		entry({"admin", "services", "homenet", "overview"}, template("homenet/overview"), _("运行总览"), 10)
		entry({"admin", "services", "homenet", "audit"}, template("homenet/audit"), _("安全审计与快照"), 20)
		-- Static shell: no server-side data call; the page talks to /ubus itself.
		entry({"admin", "services", "homenet", "console"}, template("homenet/console"), _("HomeNet 控制台"), 30)
	end

	-- A failure here must never propagate into the dispatcher's createtree(),
	-- which would blank every LuCI page; skip the HomeNet menu instead.
	if not pcall(register) then
		return
	end
end
