include $(TOPDIR)/rules.mk

# easytier — prebuilt upstream musl binaries (Q2 decision: the upstream
# luci-app-easytier feed packages the same zips, but unpinned; we pin the
# release + SHA256 per arch so the signed purewrt feed stays reproducible).
# Rust source builds in the SDK need the full rust host toolchain (~1h per
# arch) for zero benefit — upstream ships static musl binaries for every
# target we build.

PKG_NAME:=easytier
PKG_VERSION:=2.7.2
PKG_RELEASE:=1

# OpenWrt $(ARCH) → upstream release asset arch. Mirrors upstream
# easytier-noweb: all 32-bit arm subtargets use the lowest-common 'arm'
# build; per-CPU tuning isn't worth per-subtarget hash bookkeeping.
#
# One ET_HASH_<arch> line per asset, selected via ET_HASH_$(ET_ARCH):
# the update-deps easytier job rewrites these lines with sed when bumping
# PKG_VERSION — keep the `ET_HASH_<arch>:=<sha256>` shape machine-editable.
ET_HASH_x86_64:=5778924eea15fc83f5019cbc26f578bb7d20e9e597c9306244d3561304b1329f
ET_HASH_aarch64:=61e122eb92a778f8128629ebf4e606ba9f16adf1ca734e0b8a120cef0cd22234
ET_HASH_arm:=a2976d4d70bc1813fb5af5f5d5c3b095f6a47e10b373224607c8f9f99cdc3684
ET_HASH_mips:=4e50c314e50841475562c7e302cf006452d886bf65cbf98f0e54f83351b799f1
ET_HASH_mipsel:=2d5d401a7ea6ff096fc25bf05d76738e82ee548a9e0c9475f269dc28915a45a2

ET_ARCH:=$(ARCH)
ET_HASH:=$(ET_HASH_$(ET_ARCH))

PKG_SOURCE:=easytier-linux-$(ET_ARCH)-v$(PKG_VERSION).zip
PKG_SOURCE_URL:=https://github.com/EasyTier/EasyTier/releases/download/v$(PKG_VERSION)/
PKG_HASH:=$(ET_HASH)

PKG_LICENSE:=Apache-2.0
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=PureWRT Developers

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

# Prebuilt static musl binaries: SDK strip tooling doesn't always agree with
# foreign rustc output, and upstream already release-strips.
RSTRIP:=:
STRIP:=:

define Package/easytier
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Decentralized mesh VPN (PureWRT friend-mesh transport)
  URL:=https://github.com/EasyTier/EasyTier
  DEPENDS:=@(x86_64||aarch64||arm||mips||mipsel) +kmod-tun
endef

define Package/easytier/description
  EasyTier is a decentralized P2P mesh VPN. PureWRT uses it as the overlay
  transport for the friend-mesh feature; the purewrt-easytier init script
  runs it from the purewrt-generated TOML. Optional companion package —
  purewrt detects it at runtime and degrades gracefully when absent.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	unzip -o -j $(DL_DIR)/$(PKG_SOURCE) -d $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/easytier/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/easytier-core $(1)/usr/bin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/easytier-cli $(1)/usr/bin/
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/purewrt-easytier.init $(1)/etc/init.d/purewrt-easytier
endef

$(eval $(call BuildPackage,easytier))
