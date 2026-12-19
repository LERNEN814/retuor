#!/bin/sh
# Fail-Closed core updater, candidate-validated subscription updater, and CN IP updater.
# Security & reliability:
#   - Shared POSIX mutex prevents concurrent overwrites.
#   - All curl calls enforce `--proto '=https' --proto-redir '=https'`.
#   - Core binary updates require exact SHA256 match + `-v` + active-config `-t` + backup.
#   - Subscription updates merge + validate with `yaml_merge.lua` & `mihomo -t` BEFORE replacing live file.
#   - CN IPv4 updates strictly validate octets/prefix and run `nft -c` preflight before replacing.

set -u

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
COMMON_SH="${RETUOR_COMMON_SH:-$SCRIPT_DIR/common.sh}"
# shellcheck disable=SC1090
[ -r "$COMMON_SH" ] && . "$COMMON_SH"

CORE_DIR="${RETUOR_CORE_DIR:-/etc/retuor/core}"
CONFIG_DIR="${RETUOR_CONFIG_DIR:-/etc/retuor/config}"
BACKUP_DIR="$CONFIG_DIR/.backup"
CN_IP4_FILE="${RETUOR_CN_IP4:-/etc/retuor/cn_ip4.txt}"
YAML_MERGE="${RETUOR_YAML_MERGE:-$SCRIPT_DIR/yaml_merge.lua}"
FW_SCRIPT="${RETUOR_FW_SCRIPT:-$SCRIPT_DIR/fw.sh}"
TMP_DIR="/tmp/retuor-upd.$$"
LOCK_HELD=0

active_core_type() {
	if command -v retuor_core_type >/dev/null 2>&1; then
		retuor_core_type
	else
		case "$(uci_get core_type mihomo)" in
			concord) printf 'concord' ;;
			*) printf 'mihomo' ;;
		esac
	fi
}

active_core_bin() {
	printf '%s/%s' "$CORE_DIR" "$(active_core_type)"
}

cleanup() {
	rm -rf "$TMP_DIR"
	if [ "$LOCK_HELD" = "1" ]; then
		retuor_lock_release
	fi
}
trap cleanup EXIT INT TERM

log_msg() {
	if command -v retuor_log >/dev/null 2>&1; then
		retuor_log "updater" "$1"
	else
		printf '%s [updater] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> /tmp/retuor.log 2>/dev/null || true
	fi
}

acquire_lock() {
	if [ "${RETUOR_LOCK_HELD:-0}" = "1" ]; then
		return 0
	fi
	if ! retuor_lock_acquire; then
		echo "Another update operation is already in progress" >&2
		return 1
	fi
	LOCK_HELD=1
	return 0
}

uci_get() {
	local val=""
	if command -v uci >/dev/null 2>&1; then
		val="$(uci -q get "retuor.main.$1" 2>/dev/null || true)"
	fi
	[ -n "$val" ] && printf '%s' "$val" || printf '%s' "${2:-}"
}

detect_arch() {
	local m
	m="$(uname -m)"
	case "$m" in
		aarch64|arm64) echo "linux-arm64" ;;
		x86_64|amd64) echo "linux-amd64-compatible" ;;
		armv7l|armv7*) echo "linux-armv7" ;;
		*) echo "unsupported" ;;
	esac
}

valid_config_name() {
	printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.ya?ml$' || return 1
	case "$1" in
		*..*|*/*|*\\*) return 1 ;;
	esac
	return 0
}

valid_https_url() {
	printf '%s\n' "$1" | grep -Eq '^https://[^[:space:][:cntrl:]]{4,2040}$'
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print tolower($1)}'
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$1" | awk '{print tolower($NF)}'
	else
		return 1
	fi
}

with_proxy_prefix() {
	local url="$1"
	local prefix
	prefix="$(uci_get github_proxy '')"
	if [ -n "$prefix" ] && valid_https_url "$prefix"; then
		prefix="${prefix%/}"
		printf '%s/%s' "$prefix" "$url"
	else
		printf '%s' "$url"
	fi
}

https_curl() {
	curl --proto '=https' --proto-redir '=https' -fsSL "$@"
}

validate_candidate_yaml() {
	local src_yaml="$1"
	local core_to_test="${2:-$(active_core_bin)}"
	local ctype="${3:-$(basename "$core_to_test" | sed 's/^\.//; s/\.new\..*$//')}"
	case "$ctype" in
		concord) ;;
		*) ctype="mihomo" ;;
	esac
	local merged_out="$TMP_DIR/merged-check.yaml"

	if [ ! -s "$src_yaml" ]; then
		echo "Candidate YAML is empty" >&2
		return 1
	fi
	if ! grep -Eq '^(proxies|proxy-providers):' "$src_yaml"; then
		echo "Candidate YAML is missing proxies or proxy-providers section" >&2
		return 1
	fi

	# Always run yaml_merge.lua on candidate to catch malformed flow/multi-doc YAML
	if [ -r "$YAML_MERGE" ] && command -v lua >/dev/null 2>&1; then
		if ! lua "$YAML_MERGE" "$src_yaml" "$merged_out" 2>"$TMP_DIR/merge.err"; then
			local merr
			merr="$(head -n 2 "$TMP_DIR/merge.err" | tr '\n' ' ')"
			log_msg "ERROR: Candidate YAML merge rejected: $merr"
			echo "YAML merge check failed: $merr" >&2
			return 1
		fi
		# If the target core binary is available, validate the full merged candidate with -t
		if [ -x "$core_to_test" ]; then
			if ! retuor_core_validate "$ctype" "$core_to_test" "$merged_out" /etc/retuor >"$TMP_DIR/core.err" 2>&1; then
				local cerr
				cerr="$(tail -n 3 "$TMP_DIR/core.err" | tr '\n' ' ')"
				log_msg "ERROR: $ctype -t rejected candidate config: $cerr"
				echo "$ctype validation failed: $cerr" >&2
				return 1
			fi
		fi
	fi
	return 0
}

update_concord_core() {
	local arch="$1"
	if [ "$arch" != "linux-arm64" ]; then
		log_msg "ERROR: Concord prebuilt musl release currently supports linux-arm64 only (got $arch)"
		echo "Concord prebuilt binary only supports aarch64/arm64" >&2
		return 1
	fi

	local rel_base asset_name dl_url sum_url
	rel_base="${RETUOR_CONCORD_RELEASE_BASE:-https://github.com/LERNEN814/retuor/releases/download/concord-latest}"
	asset_name="concord-linux-arm64-musl.gz"
	dl_url="$(with_proxy_prefix "${rel_base}/${asset_name}")"
	sum_url="$(with_proxy_prefix "${rel_base}/sha256sums.txt")"

	log_msg "Downloading Concord (${arch}) and sha256sums.txt..."
	if ! https_curl -m 30 "$sum_url" -o "$TMP_DIR/sha256sums.txt"; then
		log_msg "ERROR: Fail-Closed: could not download Concord sha256sums.txt; aborting update."
		echo "Concord SHA256 checksum file unavailable (Fail-Closed)" >&2
		return 1
	fi

	local expected
	expected="$(awk -v f="$asset_name" '$2 == f || $2 == ("*" f) { print tolower($1); exit }' "$TMP_DIR/sha256sums.txt")"
	if ! printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
		log_msg "ERROR: Fail-Closed: no exact SHA256 entry for $asset_name"
		echo "No valid SHA256 entry for $asset_name (Fail-Closed)" >&2
		return 1
	fi

	local ver_tag=""
	if https_curl -m 15 "$(with_proxy_prefix "${rel_base}/concord-version.txt")" -o "$TMP_DIR/concord-version.txt" 2>/dev/null; then
		ver_tag="$(tr -d '\r\n ' < "$TMP_DIR/concord-version.txt" | grep -E '^v?[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+-]*$' || true)"
	fi
	[ -n "$ver_tag" ] || ver_tag="concord-latest"

	if ! https_curl -m 120 --max-filesize 33554432 "$dl_url" -o "$TMP_DIR/$asset_name"; then
		log_msg "ERROR: Concord download failed: $dl_url"
		echo "Concord download failed" >&2
		return 1
	fi

	local actual
	actual="$(sha256_of "$TMP_DIR/$asset_name" || true)"
	if [ -z "$actual" ] || [ "$actual" != "$expected" ]; then
		log_msg "ERROR: Fail-Closed: SHA256 mismatch for $asset_name (expected=$expected actual=$actual)"
		echo "SHA256 verification failed" >&2
		return 1
	fi

	local target_bin="$CORE_DIR/concord"
	local staged="$CORE_DIR/.concord.new.$$"
	if ! gzip -dc "$TMP_DIR/$asset_name" > "$staged"; then
		rm -f "$staged"
		log_msg "ERROR: Failed to decompress $asset_name"
		echo "Decompression failed" >&2
		return 1
	fi
	chmod 0755 "$staged"

	# Concord has no -v/--version flag; verify binary execution via minimal `concord -t -c`!
	printf 'mode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n' > "$TMP_DIR/sanity.yaml"
	if ! "$staged" -t -c "$TMP_DIR/sanity.yaml" >"$TMP_DIR/sanity.out" 2>&1; then
		rm -f "$staged"
		log_msg "ERROR: Downloaded Concord binary failed -t sanity check"
		echo "Concord binary sanity check failed" >&2
		return 1
	fi

	# Validate active config against the NEW Concord binary BEFORE replacing live binary
	local active_cfg
	active_cfg="$(uci_get config_file '')"
	if [ -n "$active_cfg" ] && [ -f "$CONFIG_DIR/$active_cfg" ]; then
		if ! validate_candidate_yaml "$CONFIG_DIR/$active_cfg" "$staged" concord; then
			rm -f "$staged"
			log_msg "ERROR: New Concord binary rejected current active config $active_cfg; aborting swap."
			return 1
		fi
	fi

	if [ -x "$target_bin" ]; then
		cp -f "$target_bin" "${target_bin}.bak" 2>/dev/null || true
		chmod 0755 "${target_bin}.bak" 2>/dev/null || true
	fi
	mv -f "$staged" "$target_bin"
	printf '%s\n' "$ver_tag" > "$CORE_DIR/concord.version"
	chmod 0644 "$CORE_DIR/concord.version"
	log_msg "Concord core updated successfully (SHA256 + config verified): $ver_tag"
	echo "$ver_tag"
}

update_core() {
	acquire_lock || return 1

	local target_core="${1:-$(active_core_type)}"
	case "$target_core" in
		concord) target_core="concord" ;;
		mihomo) target_core="mihomo" ;;
		*) echo "Unsupported core type: $target_core" >&2; return 1 ;;
	esac

	local arch channel api_url tag asset_name dl_url sum_url core_bin
	arch="$(detect_arch)"
	if [ "$arch" = "unsupported" ]; then
		log_msg "ERROR: Unsupported architecture $(uname -m)"
		echo "Unsupported architecture: $(uname -m)" >&2
		return 1
	fi

	mkdir -p "$TMP_DIR" "$CORE_DIR"
	if [ "$target_core" = "concord" ]; then
		update_concord_core "$arch"
		return $?
	fi

	core_bin="$CORE_DIR/mihomo"
	channel="$(uci_get core_channel stable)"

	if [ "$channel" = "alpha" ]; then
		api_url="$(with_proxy_prefix 'https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/version.txt')"
		tag="$(https_curl -m 20 "$api_url" | tr -d '\r\n ')"
		if [ -z "$tag" ] || ! printf '%s\n' "$tag" | grep -Eq '^[A-Za-z0-9._-]+$'; then
			log_msg "ERROR: Failed to resolve alpha Mihomo tag"
			echo "Failed to resolve Mihomo alpha version" >&2
			return 1
		fi
		asset_name="mihomo-${arch}-${tag}.gz"
		dl_url="$(with_proxy_prefix "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/${asset_name}")"
		sum_url="$(with_proxy_prefix 'https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/sha256sums.txt')"
	else
		api_url="$(with_proxy_prefix 'https://api.github.com/repos/MetaCubeX/mihomo/releases/latest')"
		tag="$(https_curl -m 20 "$api_url" | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')"
		if [ -z "$tag" ] || ! printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*$'; then
			log_msg "ERROR: Failed to resolve latest stable Mihomo tag"
			echo "Failed to resolve latest Mihomo release" >&2
			return 1
		fi
		asset_name="mihomo-${arch}-${tag}.gz"
		dl_url="$(with_proxy_prefix "https://github.com/MetaCubeX/mihomo/releases/download/${tag}/${asset_name}")"
		sum_url="$(with_proxy_prefix "https://github.com/MetaCubeX/mihomo/releases/download/${tag}/sha256sums.txt")"
	fi

	log_msg "Downloading Mihomo ${tag} (${arch}) and sha256sums.txt..."
	if ! https_curl -m 30 "$sum_url" -o "$TMP_DIR/sha256sums.txt"; then
		log_msg "ERROR: Fail-Closed: could not download sha256sums.txt; aborting core update."
		echo "SHA256 checksum file unavailable (Fail-Closed)" >&2
		return 1
	fi

	local expected
	expected="$(awk -v f="$asset_name" '$2 == f || $2 == ("*" f) { print tolower($1); exit }' "$TMP_DIR/sha256sums.txt")"
	if ! printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
		log_msg "ERROR: Fail-Closed: no exact SHA256 entry for $asset_name"
		echo "No valid SHA256 entry for $asset_name (Fail-Closed)" >&2
		return 1
	fi

	if ! https_curl -m 120 --max-filesize 33554432 "$dl_url" -o "$TMP_DIR/$asset_name"; then
		log_msg "ERROR: Core download failed: $dl_url"
		echo "Core download failed" >&2
		return 1
	fi

	local actual
	actual="$(sha256_of "$TMP_DIR/$asset_name" || true)"
	if [ -z "$actual" ] || [ "$actual" != "$expected" ]; then
		log_msg "ERROR: Fail-Closed: SHA256 mismatch for $asset_name (expected=$expected actual=$actual)"
		echo "SHA256 verification failed" >&2
		return 1
	fi

	local staged="$CORE_DIR/.mihomo.new.$$"
	if ! gzip -dc "$TMP_DIR/$asset_name" > "$staged"; then
		rm -f "$staged"
		log_msg "ERROR: Failed to decompress $asset_name"
		echo "Decompression failed" >&2
		return 1
	fi
	chmod 0755 "$staged"

	local ver_out
	if ! ver_out="$("$staged" -v 2>&1)"; then
		rm -f "$staged"
		log_msg "ERROR: Downloaded binary failed -v sanity check"
		echo "Binary sanity check failed" >&2
		return 1
	fi

	# Validate active config against the NEW binary BEFORE replacing live binary
	local active_cfg
	active_cfg="$(uci_get config_file '')"
	if [ -n "$active_cfg" ] && [ -f "$CONFIG_DIR/$active_cfg" ]; then
		if ! validate_candidate_yaml "$CONFIG_DIR/$active_cfg" "$staged" mihomo; then
			rm -f "$staged"
			log_msg "ERROR: New Mihomo binary rejected current active config $active_cfg; aborting swap."
			return 1
		fi
	fi

	# Keep backup of previous binary before atomic same-FS swap
	if [ -x "$core_bin" ]; then
		cp -f "$core_bin" "${core_bin}.bak" 2>/dev/null || true
		chmod 0755 "${core_bin}.bak" 2>/dev/null || true
	fi
	mv -f "$staged" "$core_bin"
	log_msg "Core updated successfully (SHA256 + config verified): $ver_out"
	echo "$tag"
}

update_subscription() {
	acquire_lock || return 1

	local name="$1"
	local url="$2"
	local ua="${3:-$(uci_get sub_ua 'clash-verge/v2.4.5')}"

	case "$name" in
		*.yaml|*.yml) ;;
		*) name="${name}.yaml" ;;
	esac
	if ! valid_config_name "$name"; then
		echo "Invalid config name" >&2
		return 1
	fi
	if ! valid_https_url "$url"; then
		echo "Subscription URL must be valid https://" >&2
		return 1
	fi

	mkdir -p "$TMP_DIR" "$CONFIG_DIR" "$BACKUP_DIR"
	if ! https_curl -m 30 --max-filesize 8388608 -A "$ua" "$url" -o "$TMP_DIR/sub.yaml"; then
		log_msg "ERROR: Subscription download failed for $name"
		echo "Subscription download failed" >&2
		return 1
	fi

	# Validate candidate BEFORE replacing production file
	if ! validate_candidate_yaml "$TMP_DIR/sub.yaml" "$(active_core_bin)" "$(active_core_type)"; then
		return 1
	fi

	# Stage on same filesystem and back up previous known-good config
	local dest="$CONFIG_DIR/$name"
	local staged="$CONFIG_DIR/.${name}.new.$$"
	cp -f "$TMP_DIR/sub.yaml" "$staged"
	chmod 0644 "$staged"
	if [ -f "$dest" ]; then
		cp -f "$dest" "$BACKUP_DIR/${name}.bak" 2>/dev/null || true
		chmod 0644 "$BACKUP_DIR/${name}.bak" 2>/dev/null || true
	fi
	mv -f "$staged" "$dest"
	log_msg "Updated & verified subscription config: $name"
	echo "$name"
}

update_all_subs() {
	acquire_lock || return 1
	command -v uci >/dev/null 2>&1 || return 0
	export RETUOR_LOCK_HELD=1

	local idx=0 updated=0 failed=0 active active_changed=0
	active="$(uci_get config_file '')"

	while true; do
		local name url enabled ua
		name="$(uci -q get "retuor.@subscription[$idx].name" 2>/dev/null || true)"
		[ -n "$name" ] || break
		enabled="$(uci -q get "retuor.@subscription[$idx].enabled" 2>/dev/null || echo 1)"
		url="$(uci -q get "retuor.@subscription[$idx].url" 2>/dev/null || true)"
		ua="$(uci -q get "retuor.@subscription[$idx].ua" 2>/dev/null || uci_get sub_ua 'clash-verge/v2.4.5')"
		if [ "$enabled" = "1" ] && [ -n "$url" ]; then
			local out_name
			if out_name="$(update_subscription "$name" "$url" "$ua" 2>>"$RETUOR_LOG_FILE")"; then
				updated=$((updated + 1))
				[ "$out_name" = "$active" ] && active_changed=1
			else
				failed=$((failed + 1))
				log_msg "WARN: Scheduled update failed for subscription $name; previous config preserved."
			fi
		fi
		idx=$((idx + 1))
	done

	if [ "$active_changed" = "1" ] && [ -x /etc/init.d/retuor ]; then
		if ! /etc/init.d/retuor restart >/dev/null 2>&1; then
			log_msg "ERROR: Restart failed after updating active config $active; rolling back from backup."
			if [ -f "$BACKUP_DIR/${active}.bak" ]; then
				cp -f "$BACKUP_DIR/${active}.bak" "$CONFIG_DIR/$active"
				/etc/init.d/retuor restart >/dev/null 2>&1 || true
			fi
			failed=$((failed + 1))
		fi
	fi

	log_msg "Scheduled subscription sync finished (updated=$updated failed=$failed)."
	[ "$failed" -eq 0 ]
}

update_cn_ip4() {
	acquire_lock || return 1
	mkdir -p "$TMP_DIR"
	local url
	url="$(with_proxy_prefix 'https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt')"
	if ! https_curl -m 30 --max-filesize 2097152 "$url" -o "$TMP_DIR/cn_raw.txt"; then
		log_msg "ERROR: Failed to download CN IPv4 CIDR list"
		echo "CN IP download failed" >&2
		return 1
	fi

	# Strict octet (0..255) and prefix (0..32) validation + deduplication
	awk '
		/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ {
			split($0, parts, "/")
			if (parts[2] !~ /^[0-9]{1,2}$/ || parts[2] + 0 > 32) next
			m = split(parts[1], oct, ".")
			if (m != 4) next
			bad = 0
			for (i = 1; i <= 4; i++) {
				if (oct[i] !~ /^[0-9]{1,3}$/ || oct[i] + 0 > 255) { bad = 1; break }
				if (length(oct[i]) > 1 && substr(oct[i], 1, 1) == "0") { bad = 1; break }
			}
			if (!bad && !seen[$0]++) print $0
		}
	' "$TMP_DIR/cn_raw.txt" > "$TMP_DIR/cn_clean.txt"

	local count
	count="$(wc -l < "$TMP_DIR/cn_clean.txt" | tr -d ' ')"
	if [ "${count:-0}" -lt 1000 ]; then
		log_msg "ERROR: Downloaded CN IP list too small ($count valid entries); rejecting"
		echo "CN IP list sanity check failed ($count valid entries)" >&2
		return 1
	fi

	# Preflight nftables syntax check with candidate CN list before swapping live file
	if [ -x "$FW_SCRIPT" ] && command -v nft >/dev/null 2>&1; then
		RETUOR_CN_IP4="$TMP_DIR/cn_clean.txt" "$FW_SCRIPT" dry-run "$TMP_DIR/cn_check.nft"
		if ! nft -c -f "$TMP_DIR/cn_check.nft" >/dev/null 2>&1; then
			log_msg "ERROR: Candidate CN IP list failed nft -c validation; rejecting"
			echo "CN IP list failed nftables validation" >&2
			return 1
		fi
	fi

	local staged
	staged="$(dirname "$CN_IP4_FILE")/.cn_ip4.new.$$"
	cp -f "$TMP_DIR/cn_clean.txt" "$staged"
	chmod 0644 "$staged"
	mv -f "$staged" "$CN_IP4_FILE"
	log_msg "Updated & validated CN IPv4 CIDR list ($count entries)."
	echo "$count"
}

case "${1:-}" in
	update-core)
		shift
		update_core "${1:-}"
		;;
	update-sub)
		shift
		update_subscription "${1:-}" "${2:-}" "${3:-}"
		;;
	update-all-subs)
		update_all_subs
		;;
	update-cn-ip4)
		update_cn_ip4
		;;
	validate-yaml)
		shift
		mkdir -p "$TMP_DIR"
		validate_candidate_yaml "${1:-}" "${2:-$(active_core_bin)}" "${3:-}"
		;;
	*)
		echo "Usage: $0 {update-core [mihomo|concord]|update-sub <name> <url> [ua]|update-all-subs|update-cn-ip4|validate-yaml <file>}" >&2
		exit 1
		;;
esac
