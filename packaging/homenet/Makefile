#
# SPDX-License-Identifier: GPL-3.0-or-later
#
# homenet - Go single binary (rpcd backend + CLI) for HomeNetwork Toolkit.
#
# The binary is cross-compiled by CI (CGO_ENABLED=0, static) and staged under
# bin/<PKGARCH>/homenet with a matching homenet.sha256. The share files are
# staged verbatim from the repository under share/ (same relative layout as
# /usr/share/homenet). This package verifies the binary sha256 and installs:
#   /usr/bin/homenet (0755)
#   /usr/share/homenet/openclash/*.example.yaml, domestic-sensitive-direct.list,
#     HomeNet-v4.skeleton.yaml (v4 compiler data file, never embedded)
#   /usr/share/homenet/{backup/backup-manager.sh,security/security-audit.sh,
#     network/net-diag.sh} (0755): the permanent exec-legacy routes
#     (`homenet backup|audit|diag` exec /bin/bash on them), hence +bash.
#   /usr/share/homenet/vps/deploy-node.sh (0755): the one-click VPS
#     deploy script, sent to the VPS via Nezha fs.write, never run here.
#   /usr/share/homenet/vps/acme-renew.sh (0755): the operator-run own-domain
#     certificate renewal script (v1.3 B3c), copied to the VPS by hand.
#   /lib/upgrade/keep.d/homenet (0644): keeps /etc/homenet/ across sysupgrade.
#   /usr/share/doc/homenet/{LICENSE,THIRD_PARTY_NOTICES.md} (0644): GPL text and
#     the licences of the statically linked Go standard library and go-yaml.
# The install list must stay identical to the MANIFEST in build-ipk.sh;
# scripts/g3-final-gates.sh enforces that parity and the per-file sha256.
#
include $(TOPDIR)/rules.mk

PKG_NAME:=homenet
PKG_VERSION:=1.0.0
PKG_RELEASE:=35
PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=HomeNetwork Toolkit

include $(INCLUDE_DIR)/package.mk

# Default architecture: aarch64_cortex-a53 (ipq60xx) or x86_64; other
# targets override via CONFIG_TARGET_*.
ifeq ($(CONFIG_TARGET_x86_64),y)
  HOMENET_ARCH:=x86_64
else
  HOMENET_ARCH:=aarch64_cortex-a53
endif

define Package/homenet
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=HomeNetwork Toolkit Go single binary (rpcd backend + CLI)
  DEPENDS:=+bash
  PKGARCH:=$(HOMENET_ARCH)
endef

define Package/homenet/description
 Statically-linked Go single binary implementing the homenet ubus backend
 and CLI, plus the OpenClash templates and the domestic-sensitive list it
 renders from and the bash exec-legacy scripts (/usr/share/homenet).
endef

define Build/Prepare
	$(call Build/Prepare/Default)
endef

define Build/Compile
	# The binary is a prebuilt artifact; verify integrity, no compilation here.
	cd $(PKG_BUILD_DIR) && sha256sum -c ./bin/$(HOMENET_ARCH)/homenet.sha256 --quiet \
		|| { echo "homenet sha256 mismatch for $(HOMENET_ARCH)"; exit 1; }
endef

define Package/homenet/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/$(HOMENET_ARCH)/homenet $(1)/usr/bin/homenet
	$(INSTALL_DIR) $(1)/usr/share/homenet/backup
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/share/backup/backup-manager.sh $(1)/usr/share/homenet/backup/backup-manager.sh
	$(INSTALL_DIR) $(1)/usr/share/homenet/security
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/share/security/security-audit.sh $(1)/usr/share/homenet/security/security-audit.sh
	$(INSTALL_DIR) $(1)/usr/share/homenet/network
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/share/network/net-diag.sh $(1)/usr/share/homenet/network/net-diag.sh
	$(INSTALL_DIR) $(1)/usr/share/homenet/openclash
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/openclash/OpenClash-v3.1.2-Final.example.yaml $(1)/usr/share/homenet/openclash/OpenClash-v3.1.2-Final.example.yaml
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/openclash/gist-self-host.example.yaml $(1)/usr/share/homenet/openclash/gist-self-host.example.yaml
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/openclash/high_risk_custom.example.yaml $(1)/usr/share/homenet/openclash/high_risk_custom.example.yaml
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/openclash/landing_nodes.example.yaml $(1)/usr/share/homenet/openclash/landing_nodes.example.yaml
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/openclash/secrets.example.yaml $(1)/usr/share/homenet/openclash/secrets.example.yaml
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/openclash/domestic-sensitive-direct.list $(1)/usr/share/homenet/openclash/domestic-sensitive-direct.list
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/openclash/HomeNet-v4.skeleton.yaml $(1)/usr/share/homenet/openclash/HomeNet-v4.skeleton.yaml
	$(INSTALL_DIR) $(1)/usr/share/homenet/vps
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/share/vps/deploy-node.sh $(1)/usr/share/homenet/vps/deploy-node.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/share/vps/acme-renew.sh $(1)/usr/share/homenet/vps/acme-renew.sh
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/packaging/homenet/keep.d/homenet $(1)/lib/upgrade/keep.d/homenet
	$(INSTALL_DIR) $(1)/usr/share/doc/homenet
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/LICENSE $(1)/usr/share/doc/homenet/LICENSE
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/THIRD_PARTY_NOTICES.md $(1)/usr/share/doc/homenet/THIRD_PARTY_NOTICES.md
endef

$(eval $(call BuildPackage,homenet))