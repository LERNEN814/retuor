include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-retuor
PKG_VERSION:=1.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-only
PKG_MAINTAINER:=retuor

LUCI_TITLE:=Retuor - Minimalist Hardened Dual-Core (Mihomo + Concord) Manager for iStoreOS/OpenWrt fw4
LUCI_PKGARCH:=all
LUCI_DEPENDS:=+luci-base +luci-lua-runtime +kmod-tun +kmod-nft-tproxy +curl +ca-bundle +ip-full

define Package/$(PKG_NAME)/conffiles
/etc/config/retuor
/etc/retuor/custom/rules.list
/etc/retuor/custom/override.yaml
endef

define Package/$(PKG_NAME)/install
	$(call Package/$(PKG_NAME)/install/default,$(1))
	mkdir -p $(1)/www
	ln -sf /usr/share/retuor/ui/zashboard $(1)/www/retuor-ui
	find $(1) -type d -exec chmod 0755 {} +
	find $(1) -type f -exec chmod 0644 {} +
	chmod 0600 $(1)/etc/config/retuor
	chmod 0755 \
		$(1)/etc/init.d/retuor \
		$(1)/etc/hotplug.d/iface/90-retuor \
		$(1)/etc/uci-defaults/90-retuor \
		$(1)/usr/libexec/rpcd/luci.retuor \
		$(1)/usr/share/retuor/fw.sh \
		$(1)/usr/share/retuor/common.sh \
		$(1)/usr/share/retuor/yaml_merge.lua \
		$(1)/usr/share/retuor/updater.sh \
		$(1)/usr/share/retuor/migrate.sh
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ -x /etc/uci-defaults/90-retuor ]; then
	/etc/uci-defaults/90-retuor && rm -f /etc/uci-defaults/90-retuor
fi
[ -x /etc/init.d/firewall ] && /etc/init.d/firewall reload >/dev/null 2>&1 || true
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1 || true
rm -rf /tmp/luci-indexcache /tmp/luci-indexcache.* /tmp/luci-modulecache 2>/dev/null || true
exit 0
endef

define Package/$(PKG_NAME)/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ -x /etc/init.d/retuor ]; then
	/etc/init.d/retuor stop >/dev/null 2>&1 || true
	/etc/init.d/retuor disable >/dev/null 2>&1 || true
fi
exit 0
endef

define Package/$(PKG_NAME)/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ -x /etc/init.d/firewall ] && /etc/init.d/firewall reload >/dev/null 2>&1 || true
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1 || true
rm -rf /tmp/luci-indexcache /tmp/luci-indexcache.* /tmp/luci-modulecache 2>/dev/null || true
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
