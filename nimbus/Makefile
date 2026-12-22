include $(TOPDIR)/rules.mk

PKG_NAME:=nimbus
PKG_VERSION:=$(if $(NIMBUS_PKG_VERSION),$(NIMBUS_PKG_VERSION),0.1.0)
PKG_RELEASE:=$(if $(NIMBUS_PKG_RELEASE),$(NIMBUS_PKG_RELEASE),1)

PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=nimbus

include $(INCLUDE_DIR)/package.mk

define Package/nimbus
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Transparent proxy management core for sing-box
  PKGARCH:=all
  USERID:=nimbus:nimbus
  DEPENDS:= \
	+ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-ubus +ucode-mod-uloop \
	+rpcd-mod-ucode \
	+nftables-json +ip-full +ca-bundle +curl \
	+kmod-nft-core +kmod-nft-fib +kmod-nft-nat +kmod-nft-tproxy
endef

define Package/nimbus/description
  Modular transparent proxy controller for sing-box using native ucode,
  isolated inet nftables rules, dual-stack policy routing, and rpcd ubus APIs.
endef

define Package/nimbus/conffiles
/etc/config/nimbus
endef

define Package/nimbus/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0

[ -x /etc/init.d/nimbus ] && /etc/init.d/nimbus stop >/dev/null 2>&1 || true

nft delete table inet nimbus >/dev/null 2>&1 || true

rtable=$$(uci -q get nimbus.proxy.route_table 2>/dev/null || echo 100)
rtable=$$(printf '%s' "$$rtable" | sed 's/^0*\([0-9]\)/\1/')
case "$$rtable" in
	*[!0-9]*|'') rtable=100 ;;
esac
if [ "$${#rtable}" -gt 3 ] || [ "$$rtable" -lt 1 ] || [ "$$rtable" -gt 252 ]; then
	rtable=100
fi
while ip -4 rule del lookup "$$rtable" >/dev/null 2>&1; do :; done
while ip -6 rule del lookup "$$rtable" >/dev/null 2>&1; do :; done
ip -4 route flush table "$$rtable" >/dev/null 2>&1 || true
ip -6 route flush table "$$rtable" >/dev/null 2>&1 || true

if [ -f /usr/share/nimbus/route_manager.uc ]; then
	ucode -S -L /usr/share/nimbus -e "import * as rt from 'route_manager'; rt.cleanup_routes();" >/dev/null 2>&1 || true
fi

if [ -f /usr/share/nimbus/dns_manager.uc ]; then
	ucode -S -L /usr/share/nimbus -e "import * as dns from 'dns_manager'; dns.restore_dns();" >/dev/null 2>&1 || true
fi

if [ -f /etc/crontabs/root ] && grep -q '# nimbus-' /etc/crontabs/root 2>/dev/null; then
	tmp_cron=$$(mktemp /tmp/nimbus-prerm-cron.XXXXXX 2>/dev/null) || tmp_cron=""
	if [ -n "$$tmp_cron" ]; then
		chmod 0600 "$$tmp_cron"
		rc=0
		grep -v '# nimbus-' /etc/crontabs/root > "$$tmp_cron" || rc=$$?
		if [ "$$rc" -le 1 ] && mv -f "$$tmp_cron" /etc/crontabs/root; then
			[ -x /etc/init.d/cron ] && /etc/init.d/cron reload >/dev/null 2>&1 || true
		else
			rm -f "$$tmp_cron"
		fi
	fi
fi

rm -rf /var/run/nimbus >/dev/null 2>&1 || true

exit 0
endef

define Package/nimbus/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0

if [ -r /lib/functions.sh ]; then
	# shellcheck disable=SC1091
	. /lib/functions.sh
	group_exists nimbus || group_add_next nimbus >/dev/null 2>&1 || true
fi

if [ -x /etc/init.d/rpcd ]; then
	/etc/init.d/rpcd reload >/dev/null 2>&1 || true
fi

[ -x /etc/init.d/nimbus-guard ] && /etc/init.d/nimbus-guard enable >/dev/null 2>&1 || true

if [ "$${PKG_UPGRADE:-0}" = "1" ] && [ -x /etc/init.d/nimbus ]; then
	enabled=$$(uci -q get nimbus.global.enabled 2>/dev/null || echo 0)
	if [ "$$enabled" = "1" ]; then
		/etc/init.d/nimbus restart >/dev/null 2>&1 || true
	fi
fi

exit 0
endef

define Build/Compile
endef

define Package/nimbus/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/nimbus $(1)/etc/config/nimbus

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/nimbus $(1)/etc/init.d/nimbus
	$(INSTALL_BIN) ./files/etc/init.d/nimbus-guard $(1)/etc/init.d/nimbus-guard

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/etc/hotplug.d/iface/90-nimbus $(1)/etc/hotplug.d/iface/90-nimbus

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/99-nimbus $(1)/etc/uci-defaults/99-nimbus

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/nimbus $(1)/lib/upgrade/keep.d/nimbus

	$(INSTALL_DIR) $(1)/usr/share/nimbus
	$(INSTALL_DATA) ./files/usr/share/nimbus/common.uc $(1)/usr/share/nimbus/common.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/runtime_ctx.uc $(1)/usr/share/nimbus/runtime_ctx.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/state_store.uc $(1)/usr/share/nimbus/state_store.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/network.uc $(1)/usr/share/nimbus/network.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/config_composer.uc $(1)/usr/share/nimbus/config_composer.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/config_builder.uc $(1)/usr/share/nimbus/config_builder.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/nft_builder.uc $(1)/usr/share/nimbus/nft_builder.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/fw4_diag.uc $(1)/usr/share/nimbus/fw4_diag.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/nft_manager.uc $(1)/usr/share/nimbus/nft_manager.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/route_manager.uc $(1)/usr/share/nimbus/route_manager.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/dns_manager.uc $(1)/usr/share/nimbus/dns_manager.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/access_config.uc $(1)/usr/share/nimbus/access_config.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/access_manager.uc $(1)/usr/share/nimbus/access_manager.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/list_updater.uc $(1)/usr/share/nimbus/list_updater.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/profile_updater.uc $(1)/usr/share/nimbus/profile_updater.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/core_manager.uc $(1)/usr/share/nimbus/core_manager.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/rpc_transport.uc $(1)/usr/share/nimbus/rpc_transport.uc
	$(INSTALL_DATA) ./files/usr/share/nimbus/rpc_worker.uc $(1)/usr/share/nimbus/rpc_worker.uc
	$(INSTALL_BIN) ./files/usr/share/nimbus/supervisor.uc $(1)/usr/share/nimbus/supervisor.uc

	$(INSTALL_DIR) $(1)/usr/share/rpcd/ucode
	$(INSTALL_DATA) ./files/usr/share/rpcd/ucode/luci.nimbus.uc $(1)/usr/share/rpcd/ucode/luci.nimbus.uc

	$(INSTALL_DIR) $(1)/usr/share/ucode
	$(LN) ../nimbus $(1)/usr/share/ucode/nimbus
endef

$(eval $(call BuildPackage,nimbus))
