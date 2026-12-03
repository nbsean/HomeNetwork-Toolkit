#
# SPDX-License-Identifier: GPL-3.0-or-later
#
# luci-app-homenet - LuCI views and console for HomeNetwork Toolkit.
#
# Architecture independent and SDK friendly so the same definition builds on
# 21.02, 23.05 and 24.10. The install list must stay identical to the payload
# staged by build-ipk.sh; tests/test_luci_app_homenet.py enforces that parity.
#

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-homenet
PKG_VERSION:=1.0.0
PKG_RELEASE:=18
PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=HomeNetwork Toolkit

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-homenet
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=HomeNetwork Toolkit dashboard and console
  DEPENDS:=+luci-base +rpcd +homenet
  PKGARCH:=all
endef

define Package/luci-app-homenet/description
 LuCI views (runtime overview, security audit, snapshot list) and the HomeNet
 console for the HomeNetwork Toolkit homenet backend. Access is split into
 three rpcd ACL groups: read (status, audit, snapshots, task status), diag
 (connectivity probe task) and admin (sync, apply and rollback tasks).
endef

# Pure POSIX sh + LuCI JS payloads, nothing to compile. The explicit empty
# Build/Compile stops the SDK default from running `make` inside PKG_BUILD_DIR,
# and Build/Prepare creates PKG_BUILD_DIR; the install rules below read ./root
# straight from the package directory and the stripped www/ copies from
# PKG_BUILD_DIR (see HomeNetStrip).
define Build/Prepare
	$(call Build/Prepare/Default)
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	# Pure script package: nothing to compile.
endef

# www/ *.js and *.css are stripped by the shared build-time helper
# ./strip.awk (the same file build-ipk.sh runs, never installed) into
# PKG_BUILD_DIR/www/ and installed from there; a strip guard failure stops
# the build. $(1)=js|css $(2)=path under htdocs/.
define HomeNetStrip
	mkdir -p $(PKG_BUILD_DIR)/www/$(dir $(2))
	awk -v mode=$(1) -v rel=www/$(2) -f ./strip.awk ./htdocs/$(2) > $(PKG_BUILD_DIR)/www/$(2)
endef

define Package/luci-app-homenet/install
	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(LN) /usr/bin/homenet $(1)/usr/libexec/rpcd/homenet
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-homenet.json $(1)/usr/share/rpcd/acl.d/luci-app-homenet.json
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-homenet.json $(1)/usr/share/luci/menu.d/luci-app-homenet.json
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/homenet
	$(call HomeNetStrip,js,luci-static/resources/view/homenet/overview.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/view/homenet/overview.js $(1)/www/luci-static/resources/view/homenet/overview.js
	$(call HomeNetStrip,js,luci-static/resources/view/homenet/audit.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/view/homenet/audit.js $(1)/www/luci-static/resources/view/homenet/audit.js
	$(call HomeNetStrip,js,luci-static/resources/view/homenet/console.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/view/homenet/console.js $(1)/www/luci-static/resources/view/homenet/console.js
	$(INSTALL_DIR) $(1)/www/luci-static/resources/homenet
	$(call HomeNetStrip,js,luci-static/resources/homenet/hn-core.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/homenet/hn-core.js $(1)/www/luci-static/resources/homenet/hn-core.js
	$(call HomeNetStrip,js,luci-static/resources/homenet/hn-qr.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/homenet/hn-qr.js $(1)/www/luci-static/resources/homenet/hn-qr.js
	$(call HomeNetStrip,js,luci-static/resources/homenet/hn-common.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/homenet/hn-common.js $(1)/www/luci-static/resources/homenet/hn-common.js
	$(call HomeNetStrip,js,luci-static/resources/homenet/hn-app.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/homenet/hn-app.js $(1)/www/luci-static/resources/homenet/hn-app.js
	$(call HomeNetStrip,css,luci-static/resources/homenet/hn.css)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/homenet/hn.css $(1)/www/luci-static/resources/homenet/hn.css
	$(call HomeNetStrip,js,luci-static/resources/homenet/hn-orchestrate.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/homenet/hn-orchestrate.js $(1)/www/luci-static/resources/homenet/hn-orchestrate.js
	$(call HomeNetStrip,js,luci-static/resources/homenet/hn-inbound.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/homenet/hn-inbound.js $(1)/www/luci-static/resources/homenet/hn-inbound.js
	$(call HomeNetStrip,js,luci-static/resources/homenet/hn-nezha.js)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/homenet/hn-nezha.js $(1)/www/luci-static/resources/homenet/hn-nezha.js
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/controller
	$(INSTALL_DATA) ./root/usr/lib/lua/luci/controller/homenet.lua $(1)/usr/lib/lua/luci/controller/homenet.lua
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/view/homenet
	$(INSTALL_DATA) ./root/usr/lib/lua/luci/view/homenet/overview.htm $(1)/usr/lib/lua/luci/view/homenet/overview.htm
	$(INSTALL_DATA) ./root/usr/lib/lua/luci/view/homenet/audit.htm $(1)/usr/lib/lua/luci/view/homenet/audit.htm
	$(INSTALL_DATA) ./root/usr/lib/lua/luci/view/homenet/console.htm $(1)/usr/lib/lua/luci/view/homenet/console.htm
endef

# postinst/postrm must stay byte-identical (after $$ -> $) to the scripts
# build-ipk.sh writes; tests/test_luci1_controller_lua.py enforces that.
# LuCI 1 keeps compiled controllers in /tmp/luci-modulecache and the menu index
# in /tmp/luci-indexcache*; drop both so an upgrade never runs stale bytecode.
define Package/luci-app-homenet/postinst
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	rm -f /tmp/luci-indexcache*
	rm -rf /tmp/luci-modulecache/*
fi
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/rpcd reload
exit 0
endef

define Package/luci-app-homenet/postrm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	rm -f /tmp/luci-indexcache*
	rm -rf /tmp/luci-modulecache/*
fi
exit 0
endef

$(eval $(call BuildPackage,luci-app-homenet))
