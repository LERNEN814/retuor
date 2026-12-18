#!/bin/sh
# Safe migrator from existing OpenClash installation to luci-app-retuor.
# Never modifies or deletes /etc/openclash or /etc/config/openclash.
# Default mode fills missing items ONLY (never overwrites existing Retuor files).
# Pass `--overwrite` to explicitly replace existing files (automatically creating a timestamped backup).

set -u

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
COMMON_SH="${RETUOR_COMMON_SH:-$SCRIPT_DIR/common.sh}"
# shellcheck disable=SC1090
[ -r "$COMMON_SH" ] && . "$COMMON_SH"

OC_DIR="${RETUOR_OC_DIR:-/etc/openclash}"
RT_DIR="${RETUOR_RT_DIR:-/etc/retuor}"
OVERWRITE=0
ONLY_CONFIG="${RETUOR_OC_ONLY_CONFIG:-}"
while [ "$#" -gt 0 ]; do
	case "$1" in
		--overwrite) OVERWRITE=1 ;;
		--config)
			shift
			ONLY_CONFIG="${1:-}"
			;;
		--config=*)
			ONLY_CONFIG="${1#--config=}"
			;;
	esac
	shift
done

log_msg() {
	if command -v retuor_log >/dev/null 2>&1; then
		retuor_log "migrate" "$1"
	else
		printf '%s [migrate] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> /tmp/retuor.log 2>/dev/null || true
	fi
}

mkdir -p "$RT_DIR/config" "$RT_DIR/core" "$RT_DIR/custom"

BACKUP_DIR=""
ensure_backup() {
	if [ -z "$BACKUP_DIR" ]; then
		BACKUP_DIR="$RT_DIR/backup/migrate-$(date '+%Y%m%d-%H%M%S')"
		mkdir -p "$BACKUP_DIR"
	fi
}

COPIED_CONFIGS=0
SKIPPED_CONFIGS=0
COPIED_CORE=0
SKIPPED_CORE=0
COPIED_RULES=0
SKIPPED_RULES=0
COPIED_SUBS=0
COPIED_SECRET=0
COPIED_ASSETS=0

# 1. Copy YAML configs (all or restricted to --config)
if [ -d "$OC_DIR/config" ]; then
	for f in "$OC_DIR/config"/*.yaml "$OC_DIR/config"/*.yml; do
		[ -f "$f" ] || continue
		base="$(basename "$f")"
		if [ -n "$ONLY_CONFIG" ] && [ "$base" != "$ONLY_CONFIG" ]; then
			continue
		fi
		case "$base" in
			*..*|*/*) continue ;;
		esac
		if printf '%s\n' "$base" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.ya?ml$'; then
			dest="$RT_DIR/config/$base"
			if [ -f "$dest" ] && [ "$OVERWRITE" = "0" ]; then
				SKIPPED_CONFIGS=$((SKIPPED_CONFIGS + 1))
				continue
			fi
			if [ -f "$dest" ]; then
				ensure_backup
				cp -f "$dest" "$BACKUP_DIR/$base"
			fi
			cp -f "$f" "$dest"
			chmod 0644 "$dest"
			COPIED_CONFIGS=$((COPIED_CONFIGS + 1))
		fi
	done
fi

if command -v uci >/dev/null 2>&1; then
	# Set active config_file ONLY if Retuor does not already have one (or --overwrite)
	cur_cfg="$(uci -q get retuor.main.config_file 2>/dev/null || true)"
	if [ -z "$cur_cfg" ] || [ "$OVERWRITE" = "1" ]; then
		if [ -n "$ONLY_CONFIG" ] && [ -f "$RT_DIR/config/$ONLY_CONFIG" ]; then
			uci -q set "retuor.main.config_file=$ONLY_CONFIG"
		else
			oc_cfg="$(uci -q get openclash.config.config_path 2>/dev/null || true)"
			if [ -n "$oc_cfg" ]; then
				oc_base="$(basename "$oc_cfg")"
				if [ -f "$RT_DIR/config/$oc_base" ]; then
					uci -q set "retuor.main.config_file=$oc_base"
				fi
			fi
		fi
	fi

	# 2. Import subscription URLs (never duplicates existing names)
	idx=0
	while true; do
		sname="$(uci -q get "openclash.@config_subscribe[$idx].name" 2>/dev/null || true)"
		[ -n "$sname" ] || break
		saddr="$(uci -q get "openclash.@config_subscribe[$idx].address" 2>/dev/null || true)"
		sua="$(uci -q get "openclash.@config_subscribe[$idx].sub_ua" 2>/dev/null || echo 'clash-verge/v2.4.5')"
		sen="$(uci -q get "openclash.@config_subscribe[$idx].enabled" 2>/dev/null || echo 1)"
		if printf '%s\n' "$sname" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' && \
		   printf '%s\n' "$saddr" | grep -Eq '^https://[^[:space:][:cntrl:]]+$'; then
			dup=0
			j=0
			while true; do
				en="$(uci -q get "retuor.@subscription[$j].name" 2>/dev/null || true)"
				[ -n "$en" ] || break
				[ "$en" = "$sname" ] && dup=1 && break
				j=$((j + 1))
			done
			if [ "$dup" = "0" ]; then
				sec="$(uci -q add retuor subscription)"
				uci -q set "retuor.$sec.name=$sname"
				uci -q set "retuor.$sec.url=$saddr"
				uci -q set "retuor.$sec.ua=$sua"
				uci -q set "retuor.$sec.enabled=$sen"
				COPIED_SUBS=$((COPIED_SUBS + 1))
			fi
		fi
		idx=$((idx + 1))
	done

	# 3. Preserve iLink/OpenClash secret only if Retuor has none yet (or --overwrite)
	cur_secret="$(uci -q get retuor.main.controller_secret 2>/dev/null || true)"
	if [ -z "$cur_secret" ] || [ "$OVERWRITE" = "1" ]; then
		oc_secret=""
		if [ -r /etc/ilink/clash_secret ]; then
			oc_secret="$(head -n 1 /etc/ilink/clash_secret | tr -d '\r\n ')"
		fi
		if [ -z "$oc_secret" ]; then
			oc_secret="$(uci -q get openclash.config.dashboard_password 2>/dev/null || true)"
		fi
		if [ -n "$oc_secret" ]; then
			uci -q set "retuor.main.controller_secret=$oc_secret"
			COPIED_SECRET=1
		fi
	fi

	uci -q commit retuor
fi

# 4. Copy Mihomo binary (validate candidate with -v first)
cand_core=""
if [ -x "$OC_DIR/core/clash_meta" ]; then
	cand_core="$OC_DIR/core/clash_meta"
elif [ -x /usr/bin/mihomo ]; then
	cand_core="/usr/bin/mihomo"
fi
if [ -n "$cand_core" ]; then
	if [ -x "$RT_DIR/core/mihomo" ] && [ "$OVERWRITE" = "0" ]; then
		SKIPPED_CORE=1
	elif "$cand_core" -v >/dev/null 2>&1; then
		if [ -x "$RT_DIR/core/mihomo" ]; then
			ensure_backup
			cp -f "$RT_DIR/core/mihomo" "$BACKUP_DIR/mihomo.bak"
		fi
		cp -f "$cand_core" "$RT_DIR/core/mihomo"
		chmod 0755 "$RT_DIR/core/mihomo"
		COPIED_CORE=1
	fi
fi

# 5. Copy custom rules (only if OpenClash actually has active rules or ILINK block)
if [ -f "$OC_DIR/custom/openclash_custom_rules.list" ] && \
   grep -Eq '^[[:space:]]*-[[:space:]]+|^# ILINK-MANAGED-BEGIN$' "$OC_DIR/custom/openclash_custom_rules.list"; then
	rt_rules="$RT_DIR/custom/rules.list"
	has_existing_rules=0
	if [ -f "$rt_rules" ] && grep -Eq '^[[:space:]]*-[[:space:]]+' "$rt_rules"; then
		has_existing_rules=1
	fi
	if [ "$has_existing_rules" = "1" ] && [ "$OVERWRITE" = "0" ]; then
		SKIPPED_RULES=1
	else
		if [ -f "$rt_rules" ]; then
			ensure_backup
			cp -f "$rt_rules" "$BACKUP_DIR/rules.list.bak"
		fi
		cp -f "$OC_DIR/custom/openclash_custom_rules.list" "$rt_rules"
		chmod 0644 "$rt_rules"
		COPIED_RULES=1
	fi
fi

# 6. Copy proxy_provider, rule_provider, and GeoIP/GeoSite/MMDB assets needed by configs
copy_asset_file() {
	local src="$1"
	local dst="$2"
	[ -f "$src" ] || return 0
	if [ -f "$dst" ] && [ "$OVERWRITE" = "0" ]; then
		return 0
	fi
	mkdir -p "$(dirname "$dst")"
	if [ -f "$dst" ]; then
		ensure_backup
		cp -f "$dst" "$BACKUP_DIR/$(basename "$dst").bak"
	fi
	cp -f "$src" "$dst"
	chmod 0644 "$dst"
	COPIED_ASSETS=$((COPIED_ASSETS + 1))
}

for asset in GeoIP.dat GeoSite.dat Country.mmdb ASN.mmdb; do
	copy_asset_file "$OC_DIR/$asset" "$RT_DIR/$asset"
done
if [ -d "$OC_DIR/proxy_provider" ]; then
	for f in "$OC_DIR/proxy_provider"/*; do
		[ -f "$f" ] || continue
		base="$(basename "$f")"
		printf '%s\n' "$base" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || continue
		copy_asset_file "$f" "$RT_DIR/proxy_provider/$base"
	done
fi
if [ -d "$OC_DIR/rule_provider" ]; then
	for f in "$OC_DIR/rule_provider"/*; do
		[ -f "$f" ] || continue
		base="$(basename "$f")"
		printf '%s\n' "$base" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || continue
		copy_asset_file "$f" "$RT_DIR/rule_provider/$base"
	done
fi

log_msg "Migration finished (overwrite=$OVERWRITE only=$ONLY_CONFIG): configs=$COPIED_CONFIGS skipped_configs=$SKIPPED_CONFIGS core=$COPIED_CORE rules=$COPIED_RULES subs=$COPIED_SUBS secret=$COPIED_SECRET assets=$COPIED_ASSETS"
printf '{"ok":true,"configs":%d,"skipped_configs":%d,"core":%d,"skipped_core":%d,"rules":%d,"skipped_rules":%d,"subs":%d,"secret":%d,"assets":%d,"backup":"%s"}\n' \
	"$COPIED_CONFIGS" "$SKIPPED_CONFIGS" "$COPIED_CORE" "$SKIPPED_CORE" \
	"$COPIED_RULES" "$SKIPPED_RULES" "$COPIED_SUBS" "$COPIED_SECRET" "$COPIED_ASSETS" "$BACKUP_DIR"
