# SPDX-License-Identifier: Apache-2.0

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for NATMap NN
LUCI_URL:=https://github.com/NNdroid/openwrt-pon-userspace
LUCI_DEPENDS:=+luci-base +natmap-nn
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-natmap-nn
PKG_VERSION:=1.0.0
PKG_RELEASE:=12
PKG_LICENSE:=Apache-2.0

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
