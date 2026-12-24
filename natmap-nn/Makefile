#
# Copyright (C) 2022-2026 OpenWrt.org
# This is free software, licensed under the MIT License.
#

include $(TOPDIR)/rules.mk

PKG_NAME:=natmap-nn
PKG_VERSION:=20261109
PKG_RELEASE:=4

# Upstream archive keeps the original project name; only the package is renamed.
PKG_SOURCE:=natmap-$(PKG_VERSION).tar.xz
PKG_SOURCE_URL:=https://github.com/heiher/natmap/releases/download/$(PKG_VERSION)
PKG_HASH:=1b34055b8df2b9bfd79d7fd519dedb6d1cca50e8bcf37b348e3c86760a718c88
PKG_SOURCE_SUBDIR:=natmap-$(PKG_VERSION)
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_SOURCE_SUBDIR)

PKG_MAINTAINER:=Richard Yu <yurichard3839@gmail.com>, Ray Wang <git@hev.cc>
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE

PKG_BUILD_FLAGS:=no-mips16
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/natmap-nn
  SECTION:=net
  CATEGORY:=Network
  TITLE:=TCP/UDP port mapping tool for full cone NAT
  URL:=https://github.com/heiher/natmap
endef

define Package/natmap-nn/description
Establish a TCP/UDP port mapping from an ISP NAT public address to a local
private address. Works with full cone NAT (NAT-1) and supports bind mode and
built-in forward mode.
endef

MAKE_FLAGS += REV_ID="$(PKG_VERSION)"

# Keep the UCI config file name so existing /etc/config/natmap files are
# preserved. LuCI writes "config natmap-nn" sections; the init script also
# accepts legacy "config natmap" sections from the upstream package.
define Package/natmap-nn/conffiles
/etc/config/natmap
endef

define Package/natmap-nn/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/natmap $(1)/usr/bin/natmap-nn

	$(INSTALL_DIR) $(1)/usr/lib/natmap-nn/
	$(INSTALL_BIN) ./files/natmap-update.sh $(1)/usr/lib/natmap-nn/update.sh

	$(INSTALL_DIR) $(1)/etc/config/
	$(INSTALL_CONF) ./files/natmap.config $(1)/etc/config/natmap

	$(INSTALL_DIR) $(1)/etc/init.d/
	$(INSTALL_BIN) ./files/natmap.init $(1)/etc/init.d/natmap-nn
endef

$(eval $(call BuildPackage,natmap-nn))
