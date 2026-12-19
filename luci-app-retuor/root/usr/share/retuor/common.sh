#!/bin/sh
# Shared bounded logger, strict validators (CIDR4/CIDR6/port/cron), and POSIX mutex for luci-app-retuor.

RETUOR_LOG_FILE="${RETUOR_LOG_FILE:-/tmp/retuor.log}"
RETUOR_LOG_MAX_BYTES=262144
RETUOR_LOCK_DIR="${RETUOR_LOCK_DIR:-/tmp/retuor-op.lock}"

retuor_log_trim() {
	if [ -f "$RETUOR_LOG_FILE" ]; then
		local sz
		sz="$(wc -c < "$RETUOR_LOG_FILE" 2>/dev/null || echo 0)"
		if [ "${sz:-0}" -gt "$RETUOR_LOG_MAX_BYTES" ]; then
			if tail -n 300 "$RETUOR_LOG_FILE" > "${RETUOR_LOG_FILE}.tmp.$$" 2>/dev/null; then
				mv -f "${RETUOR_LOG_FILE}.tmp.$$" "$RETUOR_LOG_FILE" 2>/dev/null || rm -f "${RETUOR_LOG_FILE}.tmp.$$" 2>/dev/null
			else
				rm -f "${RETUOR_LOG_FILE}.tmp.$$" 2>/dev/null || true
			fi
		fi
		chmod 0600 "$RETUOR_LOG_FILE" 2>/dev/null || true
	fi
}

retuor_log() {
	local tag="$1"
	shift
	retuor_log_trim
	printf '%s [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$tag" "$*" >> "$RETUOR_LOG_FILE" 2>/dev/null || true
	chmod 0600 "$RETUOR_LOG_FILE" 2>/dev/null || true
}

retuor_valid_port() {
	case "${1:-}" in
		''|*[!0-9]*) return 1 ;;
		*) [ "$1" -ge 1 ] && [ "$1" -le 65535 ] ;;
	esac
}

# Strict IPv4 or IPv4/CIDR check: octets 0..255, optional prefix 0..32, no leading junk
retuor_valid_cidr4() {
	printf '%s\n' "${1:-}" | awk '
		BEGIN { ok = 0 }
		/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ {
			n = split($0, parts, "/")
			if (n > 2) exit 1
			if (n == 2) {
				if (parts[2] !~ /^[0-9]{1,2}$/ || parts[2] + 0 < 0 || parts[2] + 0 > 32) exit 1
			}
			m = split(parts[1], oct, ".")
			if (m != 4) exit 1
			for (i = 1; i <= 4; i++) {
				if (oct[i] !~ /^[0-9]{1,3}$/ || oct[i] + 0 < 0 || oct[i] + 0 > 255) exit 1
				if (length(oct[i]) > 1 && substr(oct[i], 1, 1) == "0") exit 1
			}
			ok = 1
		}
		END { exit (ok ? 0 : 1) }
	'
}

# Strict IPv6 or IPv6/CIDR check: valid hex groups, at most one :: compression, prefix 0..128
retuor_valid_cidr6() {
	printf '%s\n' "${1:-}" | awk '
		BEGIN { ok = 0 }
		{
			s = $0
			if (s == "" || s !~ /^[0-9a-fA-F:]+(\/[0-9]{1,3})?$/) exit 1
			n = split(s, parts, "/")
			if (n > 2) exit 1
			if (n == 2) {
				if (parts[2] + 0 < 0 || parts[2] + 0 > 128) exit 1
			}
			addr = parts[1]
			if (index(addr, ":") == 0) exit 1
			if (index(addr, ":::") > 0) exit 1
			# Count "::" occurrences
			tmp = addr
			dc = gsub(/::/, "::", tmp)
			if (dc > 1) exit 1
			if (dc == 1) {
				idx = index(addr, "::")
				left = substr(addr, 1, idx - 1)
				right = substr(addr, idx + 2)
				lc = (left == "") ? 0 : split(left, lg, ":")
				rc = (right == "") ? 0 : split(right, rg, ":")
				if (lc + rc >= 8) exit 1
				for (i = 1; i <= lc; i++) if (lg[i] !~ /^[0-9a-fA-F]{1,4}$/) exit 1
				for (i = 1; i <= rc; i++) if (rg[i] !~ /^[0-9a-fA-F]{1,4}$/) exit 1
			} else {
				gc = split(addr, g, ":")
				if (gc != 8) exit 1
				for (i = 1; i <= gc; i++) if (g[i] !~ /^[0-9a-fA-F]{1,4}$/) exit 1
			}
			ok = 1
		}
		END { exit (ok ? 0 : 1) }
	'
}

# Strict 5-field cron validator (blocks # comments, 6th command field, newlines, @reboot, letters)
retuor_valid_cron() {
	local expr="${1:-}"
	# Reject control chars, newlines, carriage returns, or anything outside [0-9*,/- ]
	case "$expr" in
		''|*[!0-9*,/\ \	-]*) return 1 ;;
	esac
	printf '%s\n' "$expr" | awk '
		function check_atom(atom, lo, hi,   sp, step, rg, a, b) {
			if (atom == "") return 0
			n_sp = split(atom, sp, "/")
			if (n_sp > 2) return 0
			if (n_sp == 2) {
				if (sp[2] !~ /^[0-9]+$/ || sp[2] + 0 < 1 || sp[2] + 0 > hi) return 0
			}
			base = sp[1]
			if (base == "*") return 1
			n_rg = split(base, rg, "-")
			if (n_rg == 1) {
				if (rg[1] !~ /^[0-9]+$/) return 0
				a = rg[1] + 0
				return (a >= lo && a <= hi)
			}
			if (n_rg == 2) {
				if (rg[1] !~ /^[0-9]+$/ || rg[2] !~ /^[0-9]+$/) return 0
				a = rg[1] + 0; b = rg[2] + 0
				return (a >= lo && b <= hi && a <= b)
			}
			return 0
		}
		function check_field(field, lo, hi,   parts, i, n) {
			if (field == "") return 0
			n = split(field, parts, ",")
			if (n < 1 || n > 12) return 0
			for (i = 1; i <= n; i++) {
				if (!check_atom(parts[i], lo, hi)) return 0
			}
			return 1
		}
		NR > 1 { exit 1 }
		{
			if (NF != 5) exit 1
			if (!check_field($1, 0, 59)) exit 1
			if (!check_field($2, 0, 23)) exit 1
			if (!check_field($3, 1, 31)) exit 1
			if (!check_field($4, 1, 12)) exit 1
			if (!check_field($5, 0, 7))  exit 1
			ok = 1
		}
		END { exit (ok ? 0 : 1) }
	'
}

# Portable POSIX directory-based mutex with stale-PID recovery
retuor_lock_acquire() {
	local lock_dir="${1:-$RETUOR_LOCK_DIR}"
	local timeout="${2:-30}"
	local waited=0
	while ! mkdir "$lock_dir" 2>/dev/null; do
		if [ -f "$lock_dir/pid" ]; then
			local old_pid
			old_pid="$(cat "$lock_dir/pid" 2>/dev/null || true)"
			if [ -n "$old_pid" ] && ! kill -0 "$old_pid" 2>/dev/null; then
				rm -rf "$lock_dir" 2>/dev/null || true
				continue
			fi
		fi
		waited=$((waited + 1))
		if [ "$waited" -ge "$timeout" ]; then
			return 1
		fi
		sleep 1
	done
	printf '%s\n' "$$" > "$lock_dir/pid"
	return 0
}

retuor_lock_release() {
	local lock_dir="${1:-$RETUOR_LOCK_DIR}"
	rm -rf "$lock_dir" 2>/dev/null || true
}

# Dual-core helpers (strictly allowlisted to mihomo | concord)
RETUOR_CORE_DIR="${RETUOR_CORE_DIR:-/etc/retuor/core}"

retuor_normalize_core_type() {
	case "${1:-}" in
		concord) printf 'concord' ;;
		*) printf 'mihomo' ;;
	esac
}

retuor_core_type() {
	local t=""
	if command -v uci >/dev/null 2>&1; then
		t="$(uci -q get retuor.main.core_type 2>/dev/null || true)"
	fi
	retuor_normalize_core_type "$t"
}

retuor_core_bin() {
	local t
	t="$(retuor_normalize_core_type "${1:-$(retuor_core_type)}")"
	printf '%s/%s' "$RETUOR_CORE_DIR" "$t"
}

# Exact /proc/<pid>/cmdline argv[0] match (avoids pgrep -f self/substring false positives).
retuor_core_pid() {
	local target="$1"
	local p pid exe
	for p in /proc/[0-9]*; do
		[ -r "$p/cmdline" ] || continue
		pid="${p#/proc/}"
		exe="$(tr '\0' '\n' < "$p/cmdline" 2>/dev/null | sed -n '1p' || true)"
		if [ "$exe" = "$target" ]; then
			printf '%s' "$pid"
			return 0
		fi
	done
	return 1
}

retuor_core_any_pid() {
	retuor_core_pid "$RETUOR_CORE_DIR/mihomo" && return 0
	retuor_core_pid "$RETUOR_CORE_DIR/concord" && return 0
	return 1
}

retuor_core_validate() {
	local ctype="$1"
	local cbin="$2"
	local cfg_file="$3"
	local work_dir="${4:-/etc/retuor}"
	case "$ctype" in
		concord)
			"$cbin" -t -c "$cfg_file"
			;;
		*)
			SAFE_PATHS="/usr/share/retuor/ui" "$cbin" -t -d "$work_dir" -f "$cfg_file"
			;;
	esac
}
