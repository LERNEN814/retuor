#!/bin/sh
# Standalone OpenWrt opkg .ipk builder for luci-app-retuor (zero SDK required).
# Enforces strict Linux permissions (umask 022, normalized 0755 dirs, 0644 files,
# 0600 sensitive config, explicit executable allowlist) to prevent NTFS 0777 leakage.

set -eu
umask 022

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)"
PKG_SRC="$REPO_ROOT/luci-app-retuor"
OUT_DIR="${1:-$REPO_ROOT/dist}"

PKG_NAME="luci-app-retuor"
PKG_VERSION="1.1.0"
PKG_RELEASE="1"
PKG_ARCH="all"
IPK_NAME="${PKG_NAME}_${PKG_VERSION}-${PKG_RELEASE}_${PKG_ARCH}.ipk"

STAGE="/tmp/retuor-ipk-stage.$$"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT INT TERM

mkdir -p "$STAGE/data/www" "$STAGE/control" "$OUT_DIR"

# 1. Stage root filesystem + LuCI static resources WITHOUT inheriting host/NTFS mode bits
cp -r "$PKG_SRC/root/." "$STAGE/data/"
cp -r "$PKG_SRC/htdocs/." "$STAGE/data/www/"

# Ensure required runtime directories and decoupled uhttpd Zashboard symlink exist
mkdir -p "$STAGE/data/etc/retuor/config" "$STAGE/data/etc/retuor/core" "$STAGE/data/etc/retuor/custom"
ln -s /usr/share/retuor/ui/zashboard "$STAGE/data/www/retuor-ui"

# Normalize line endings to LF on all text scripts/configs/JS/CSS/JSON
find "$STAGE/data" -type f \( \
	-name '*.sh' -o -name '*.lua' -o -name '*.js' -o -name '*.css' \
	-o -name '*.json' -o -name '*.nft' -o -name '*.list' -o -name '*.yaml' \
	-o -name 'retuor' -o -name '90-retuor' -o -name 'luci.retuor' \
\) -exec sed -i 's/\r$//' {} +

# Normalize ENTIRE staged tree first: zero group/other write anywhere
find "$STAGE/data" -type d -exec chmod 0755 {} +
find "$STAGE/data" -type f -exec chmod 0644 {} +

# Restrict UCI config containing controller_secret / proxy auth to root-only
chmod 0600 "$STAGE/data/etc/config/retuor"

# Grant execute bit ONLY to explicit script entrypoints
chmod 0755 \
	"$STAGE/data/etc/init.d/retuor" \
	"$STAGE/data/etc/hotplug.d/iface/90-retuor" \
	"$STAGE/data/etc/uci-defaults/90-retuor" \
	"$STAGE/data/usr/libexec/rpcd/luci.retuor" \
	"$STAGE/data/usr/share/retuor/fw.sh" \
	"$STAGE/data/usr/share/retuor/common.sh" \
	"$STAGE/data/usr/share/retuor/yaml_merge.lua" \
	"$STAGE/data/usr/share/retuor/updater.sh" \
	"$STAGE/data/usr/share/retuor/migrate.sh"

INSTALLED_SIZE="$(du -sk "$STAGE/data" | awk '{print $1}')"

# 2. Build control metadata
cat > "$STAGE/control/control" <<EOF
Package: ${PKG_NAME}
Version: ${PKG_VERSION}-${PKG_RELEASE}
Depends: luci-base, luci-lua-runtime, kmod-tun, kmod-nft-tproxy, curl, ca-bundle, ip-full
Section: luci
Architecture: ${PKG_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: retuor
Description: Minimalist, security-hardened dual-core (Mihomo + Concord) manager for iStoreOS/OpenWrt fw4 (zero Ruby, pure nftables, uhttpd-hosted Zashboard).
EOF

cat > "$STAGE/control/conffiles" <<'EOF'
/etc/config/retuor
/etc/retuor/custom/rules.list
/etc/retuor/custom/override.yaml
EOF

cat > "$STAGE/control/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
if [ -x /etc/uci-defaults/90-retuor ]; then
	/etc/uci-defaults/90-retuor && rm -f /etc/uci-defaults/90-retuor
fi
[ -x /etc/init.d/firewall ] && /etc/init.d/firewall reload >/dev/null 2>&1 || true
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1 || true
rm -rf /tmp/luci-indexcache /tmp/luci-indexcache.* /tmp/luci-modulecache 2>/dev/null || true
exit 0
EOF

cat > "$STAGE/control/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
if [ -x /etc/init.d/retuor ]; then
	/etc/init.d/retuor stop >/dev/null 2>&1 || true
	/etc/init.d/retuor disable >/dev/null 2>&1 || true
fi
exit 0
EOF

cat > "$STAGE/control/postrm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
[ -x /etc/init.d/firewall ] && /etc/init.d/firewall reload >/dev/null 2>&1 || true
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1 || true
rm -rf /tmp/luci-indexcache /tmp/luci-indexcache.* /tmp/luci-modulecache 2>/dev/null || true
exit 0
EOF

chmod 0644 "$STAGE/control/control" "$STAGE/control/conffiles"
chmod 0755 "$STAGE/control/postinst" "$STAGE/control/prerm" "$STAGE/control/postrm"
printf '2.0\n' > "$STAGE/debian-binary"
chmod 0644 "$STAGE/debian-binary"

# Remove stale previous release ipk in output dir if building default dist
rm -f "$OUT_DIR/${PKG_NAME}_"*.ipk

# 3. Pack data.tar.gz, control.tar.gz, and final .ipk (OpenWrt uses tar.gz outer container)
tar --numeric-owner --owner=0 --group=0 -C "$STAGE/data" -czf "$STAGE/data.tar.gz" .
tar --numeric-owner --owner=0 --group=0 -C "$STAGE/control" -czf "$STAGE/control.tar.gz" .
chmod 0644 "$STAGE/data.tar.gz" "$STAGE/control.tar.gz"
tar --numeric-owner --owner=0 --group=0 -C "$STAGE" -czf "$OUT_DIR/$IPK_NAME" ./debian-binary ./control.tar.gz ./data.tar.gz

echo "Built $OUT_DIR/$IPK_NAME ($(wc -c < "$OUT_DIR/$IPK_NAME") bytes)"
