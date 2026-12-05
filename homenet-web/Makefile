#
# SPDX-License-Identifier: GPL-3.0-or-later
#
# homenet-web - standalone HomeNet web console (Route A).
#
# A dedicated uhttpd instance bound only to the LAN address serves the
# offline SPA from /usr/share/homenet/www and proxies same-origin /ubus
# JSON-RPC to rpcd. Architecture independent; the install list must stay
# identical to the payload staged by build-ipk.sh (enforced by
# homenet-web/tests/test_homenet_web_pkg.py).
#

include $(TOPDIR)/rules.mk

PKG_NAME:=homenet-web
PKG_VERSION:=1.0.0
PKG_RELEASE:=6
PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=HomeNetwork Toolkit

include $(INCLUDE_DIR)/package.mk

define Package/homenet-web
  SECTION:=net
  CATEGORY:=Network
  TITLE:=HomeNetwork Toolkit standalone web console (LAN only)
  DEPENDS:=+uhttpd +uhttpd-mod-ubus +rpcd +homenet
  PKGARCH:=all
endef

define Package/homenet-web/description
 Standalone HomeNet web console. A dedicated uhttpd instance listens only on
 the LAN IPv4 address (plus one optional ULA/global IPv6) on port 8090 by
 default, serves an offline single-page app and forwards same-origin /ubus
 calls to rpcd. Fail-closed: without a LAN IPv4 address it does not start.
 Access is split into three rpcd ACL groups: homenet-web (read),
 homenet-web-diag and homenet-web-admin.
endef

define Package/homenet-web/conffiles
/etc/config/homenet_web
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	# Pure script + static file package: nothing to compile.
endef

define Package/homenet-web/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/homenet_web $(1)/etc/config/homenet_web
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/homenet-web $(1)/etc/init.d/homenet-web
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./root/etc/hotplug.d/iface/90-homenet-web $(1)/etc/hotplug.d/iface/90-homenet-web
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/homenet-web.json $(1)/usr/share/rpcd/acl.d/homenet-web.json
	$(INSTALL_DIR) $(1)/usr/share/homenet/www
	$(INSTALL_DATA) ./www/index.html $(1)/usr/share/homenet/www/index.html
	$(INSTALL_DATA) ./www/app.css $(1)/usr/share/homenet/www/app.css
	$(INSTALL_DATA) ./www/app.js $(1)/usr/share/homenet/www/app.js
	$(INSTALL_DATA) ./www/api.js $(1)/usr/share/homenet/www/api.js
	$(INSTALL_DATA) ./www/qr.js $(1)/usr/share/homenet/www/qr.js
	$(INSTALL_DATA) ./www/lang.js $(1)/usr/share/homenet/www/lang.js
	$(INSTALL_DATA) ./www/lang-en.js $(1)/usr/share/homenet/www/lang-en.js
endef

# postinst/postrm must stay byte-identical (after $$ -> $) to the scripts
# build-ipk.sh writes; homenet-web/tests/test_homenet_web_pkg.py enforces that.
define Package/homenet-web/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/rpcd reload
/etc/init.d/homenet-web enable
/etc/init.d/homenet-web restart
exit 0
endef

define Package/homenet-web/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/homenet-web stop
/etc/init.d/homenet-web disable
exit 0
endef

$(eval $(call BuildPackage,homenet-web))
