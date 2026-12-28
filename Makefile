# SPDX-License-Identifier: MIT
# luci-app-zwrt-ai —— ZWRT 零 Python 极薄 AI 运维诊断助手（<40KB，零常驻）
#
# 纯前端滑出式抽屉 + 极薄 ucode 转发代理（curl -K 零命令行密钥泄漏），
# 一键采集脱敏后的系统/5G/加速/风扇/内核诊断快照，兼容 DeepSeek / OpenAI / Gemini / 本地 Ollama。

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-zwrt-ai
PKG_VERSION:=1.2.1
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=AA9skillz-BN

include $(INCLUDE_DIR)/package.mk

define Package/$(PKG_NAME)
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=ZWRT 极薄 AI 运维诊断助手（零 Python）
  DEPENDS:=+luci-base +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-uci +curl +ca-bundle
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
  ZWRT 全架构零 Python 极薄 AI 运维诊断助手：无需 Python/SQLite/常驻守护，
  支持一键采集脱敏路由器健康快照并在任意页面通过 ⌘K 呼出 AI 运维抽屉进行故障排查。
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/conffiles
/etc/config/zwrt_ai
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/www/luci-static/resources/zwrt-ai
	$(INSTALL_DATA) ./htdocs/luci-static/resources/zwrt-ai/drawer.js \
		$(1)/www/luci-static/resources/zwrt-ai/drawer.js
	$(INSTALL_DATA) ./htdocs/luci-static/resources/zwrt-ai/ai.css \
		$(1)/www/luci-static/resources/zwrt-ai/ai.css

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/zwrt-ai
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/zwrt-ai/overview.js \
		$(1)/www/luci-static/resources/view/zwrt-ai/overview.js

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-zwrt-ai.json \
		$(1)/usr/share/luci/menu.d/luci-app-zwrt-ai.json

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-zwrt-ai.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-zwrt-ai.json

	$(INSTALL_DIR) $(1)/usr/share/rpcd/ucode
	$(INSTALL_DATA) ./root/usr/share/rpcd/ucode/zwrt-ai.uc \
		$(1)/usr/share/rpcd/ucode/zwrt-ai.uc

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/zwrt_ai \
		$(1)/etc/config/zwrt_ai

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./root/lib/upgrade/keep.d/luci-app-zwrt-ai \
		$(1)/lib/upgrade/keep.d/luci-app-zwrt-ai
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -f /tmp/luci-indexcache* 2>/dev/null
rm -rf /tmp/luci-modulecache/* 2>/dev/null
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
exit 0
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
