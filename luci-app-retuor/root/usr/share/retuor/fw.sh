#!/bin/sh
# Pure fw4/nftables atomic firewall & policy routing engine for luci-app-retuor.
# Uses an isolated `table inet retuor` (zero pollution of `inet fw4` or `/etc/config/dhcp`).
# Transactional apply: validates candidate with `nft -c -f` BEFORE touching routes or active table.

set -u

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
COMMON_SH="${RETUOR_COMMON_SH:-$SCRIPT_DIR/common.sh}"
# shellcheck disable=SC1090
[ -r "$COMMON_SH" ] && . "$COMMON_SH"

PROXY_MARK="0x162"
BYPASS_MARK="6666"
PROXY_TABLE="106"
TUN_DEV="retuor0"
TMP_DIR="${RETUOR_TMP_DIR:-/tmp/retuor}"
NFT_CAND="$TMP_DIR/rules.nft.cand"
NFT_ACTIVE="$TMP_DIR/rules.nft.active"
DNSMASQ_DROPIN="/tmp/dnsmasq.d/99-retuor-dns.conf"
CN_IP4_FILE="${RETUOR_CN_IP4:-/etc/retuor/cn_ip4.txt}"

log_msg() {
	if command -v retuor_log >/dev/null 2>&1; then
		retuor_log "fw" "$1"
	else
		printf '%s [fw] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> /tmp/retuor.log 2>/dev/null || true
	fi
}

uci_get() {
	local key="$1"
	local def="${2:-}"
	local val=""
	if command -v uci >/dev/null 2>&1; then
		val="$(uci -q get "retuor.main.$key" 2>/dev/null || true)"
	fi
	[ -n "$val" ] && printf '%s' "$val" || printf '%s' "$def"
}

get_lan_ifaces() {
	local ifaces=""
	if [ -n "${RETUOR_LAN_IFACES:-}" ]; then
		ifaces="$RETUOR_LAN_IFACES"
	elif command -v uci >/dev/null 2>&1; then
		local dev
		dev="$(uci -q get network.lan.device 2>/dev/null || uci -q get network.lan.ifname 2>/dev/null || true)"
		for d in $dev; do
			case "$d" in
				*[!A-Za-z0-9._-]*) ;;
				*) ifaces="$ifaces $d" ;;
			esac
		done
	fi
	[ -n "$ifaces" ] || ifaces="br-lan"
	printf '%s' "$ifaces"
}

get_wan_ipv4() {
	local ips=""
	if command -v ip >/dev/null 2>&1; then
		local dev
		dev="$(ip -4 route show default 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
		if [ -n "$dev" ]; then
			ips="$(ip -4 -o addr show dev "$dev" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1)"
		fi
	fi
	printf '%s' "$ips"
}

get_wan_ipv6() {
	local ips=""
	if command -v ip >/dev/null 2>&1; then
		local dev
		dev="$(ip -6 route show default 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
		if [ -n "$dev" ]; then
			ips="$(ip -6 -o addr show dev "$dev" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1)"
		fi
	fi
	printf '%s' "$ips"
}

format_csv_set() {
	awk 'NF { if (n++) printf ", "; printf "%s", $0 }'
}

# Strict IPv4 CIDR filter (octets 0..255, prefix 0..32)
filter_valid_cn_ip4() {
	awk '
		/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ {
			n = split($0, parts, "/")
			if (n > 2) next
			if (n == 2 && (parts[2] !~ /^[0-9]{1,2}$/ || parts[2] + 0 > 32)) next
			m = split(parts[1], oct, ".")
			if (m != 4) next
			bad = 0
			for (i = 1; i <= 4; i++) {
				if (oct[i] !~ /^[0-9]{1,3}$/ || oct[i] + 0 > 255) { bad = 1; break }
				if (length(oct[i]) > 1 && substr(oct[i], 1, 1) == "0") { bad = 1; break }
			}
			if (bad) next
			if (!seen[$0]++) {
				if (cnt++) printf ", "
				printf "%s", $0
			}
		}
	' "$1"
}

emit_lan_ac_rules() {
	local ac_mode="$1"
	local v6="$2"
	local v4_csv="$3"
	local v6_csv="$4"

	if [ "$ac_mode" = "white" ]; then
		if [ -z "$v4_csv" ] && [ -z "$v6_csv" ]; then
			# Fail-closed: empty whitelist proxies/hijacks NO LAN clients
			echo "        return"
			return
		fi
		if [ -n "$v4_csv" ]; then
			echo "        meta nfproto ipv4 ip saddr != @lan_ac_v4 return"
		else
			echo "        meta nfproto ipv4 return"
		fi
		if [ "$v6" = "1" ]; then
			if [ -n "$v6_csv" ]; then
				echo "        meta nfproto ipv6 ip6 saddr != @lan_ac_v6 return"
			else
				echo "        meta nfproto ipv6 return"
			fi
		fi
	elif [ "$ac_mode" = "black" ]; then
		[ -n "$v4_csv" ] && echo "        ip saddr @lan_ac_v4 return"
		if [ "$v6" = "1" ] && [ -n "$v6_csv" ]; then
			echo "        ip6 saddr @lan_ac_v6 return"
		fi
	fi
}

build_nft_ruleset() {
	local out_file="$1"
	local proxy_mode="${RETUOR_PROXY_MODE:-$(uci_get proxy_mode fake-ip-tun)}"
	local ipv6="${RETUOR_IPV6:-$(uci_get ipv6 0)}"
	local router_self="${RETUOR_ROUTER_SELF:-$(uci_get router_self_proxy 1)}"
	local bypass_cn="${RETUOR_BYPASS_CN:-$(uci_get bypass_cn_ip 1)}"
	local disable_quic="${RETUOR_DISABLE_QUIC:-$(uci_get disable_quic 1)}"
	local lan_ac_mode="${RETUOR_LAN_AC_MODE:-$(uci_get lan_ac_mode off)}"
	local lan_ac_ips="${RETUOR_LAN_AC_IPS:-$(uci_get lan_ac_ips '')}"
	local bypass_ports="${RETUOR_BYPASS_PORTS:-$(uci_get bypass_ports '')}"
	local dns_mode="${RETUOR_DNS_MODE:-$(uci_get dns_mode nft-hijack)}"
	local dns_port="${RETUOR_DNS_PORT:-$(uci_get dns_port 7874)}"
	local mixed_port="${RETUOR_MIXED_PORT:-$(uci_get mixed_port 7890)}"
	local tproxy_port="${RETUOR_TPROXY_PORT:-$(uci_get tproxy_port 7895)}"
	local controller_bind="${RETUOR_CONTROLLER_BIND:-$(uci_get controller_bind lan-guarded)}"
	local controller_port="${RETUOR_CONTROLLER_PORT:-$(uci_get controller_port 9090)}"
	local fake_ip_range="${RETUOR_FAKE_IP_RANGE:-$(uci_get fake_ip_range 198.18.0.1/16)}"
	local fake_ip_range6="${RETUOR_FAKE_IP_RANGE6:-$(uci_get fake_ip_range6 fc00::/18)}"

	retuor_valid_port "$dns_port" || dns_port="7874"
	retuor_valid_port "$mixed_port" || mixed_port="7890"
	retuor_valid_port "$tproxy_port" || tproxy_port="7895"
	retuor_valid_port "$controller_port" || controller_port="9090"
	retuor_valid_cidr4 "$fake_ip_range" || fake_ip_range="198.18.0.1/16"
	retuor_valid_cidr6 "$fake_ip_range6" || fake_ip_range6="fc00::/18"

	local is_tun=1
	local is_fakeip=1
	case "$proxy_mode" in
		fake-ip-tun) is_tun=1; is_fakeip=1 ;;
		redir-host-tun) is_tun=1; is_fakeip=0 ;;
		tproxy) is_tun=0; is_fakeip=1 ;;
		*) proxy_mode="fake-ip-tun"; is_tun=1; is_fakeip=1 ;;
	esac

	# Local IPv4 elements (RFC1918 + loopback + CGNAT + multicast + dynamic WAN IPv4)
	local local_v4_items="0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4"
	local wip
	for wip in $(get_wan_ipv4); do
		if retuor_valid_cidr4 "$wip"; then
			local_v4_items="$local_v4_items, $wip"
		fi
	done

	local local_v6_items="::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, fe80::/10, fc00::/7, ff00::/8"
	if [ "$ipv6" = "1" ]; then
		for wip in $(get_wan_ipv6); do
			if retuor_valid_cidr6 "$wip"; then
				local_v6_items="$local_v6_items, $wip"
			fi
		done
	fi

	# Split LAN AC IPs cleanly into IPv4 and IPv6 sets with strict validation
	local lan_ac_v4_csv=""
	local lan_ac_v6_csv=""
	if [ "$lan_ac_mode" = "black" ] || [ "$lan_ac_mode" = "white" ]; then
		lan_ac_v4_csv="$(for ip in $lan_ac_ips; do retuor_valid_cidr4 "$ip" && printf '%s\n' "$ip"; done | format_csv_set)"
		lan_ac_v6_csv="$(for ip in $lan_ac_ips; do retuor_valid_cidr6 "$ip" && printf '%s\n' "$ip"; done | format_csv_set)"
		if [ "$lan_ac_mode" = "white" ] && [ -z "$lan_ac_v4_csv" ] && [ -z "$lan_ac_v6_csv" ]; then
			log_msg "WARN: LAN whitelist mode enabled with no valid IPs; failing closed (no LAN clients proxied)."
		fi
	fi

	local bypass_ports_csv=""
	if [ -n "$bypass_ports" ]; then
		bypass_ports_csv="$(for p in $bypass_ports; do retuor_valid_port "$p" && printf '%s\n' "$p"; done | format_csv_set)"
	fi

	# Build LAN interface lists (lan_only for QUIC/LAN rules; allowed_ifaces includes lo for input_guard)
	local lan_only_ifaces=""
	local allowed_ifaces='"lo"'
	local iface
	for iface in $(get_lan_ifaces); do
		allowed_ifaces="$allowed_ifaces, \"$iface\""
		if [ -n "$lan_only_ifaces" ]; then
			lan_only_ifaces="$lan_only_ifaces, \"$iface\""
		else
			lan_only_ifaces="\"$iface\""
		fi
	done

	local guard_ports_csv
	guard_ports_csv="$(printf '%s\n%s\n%s\n%s\n' "$controller_port" "$mixed_port" "$tproxy_port" "$dns_port" | sort -nu | format_csv_set)"

	local cn_ip4_csv=""
	if [ "$bypass_cn" = "1" ] && [ -r "$CN_IP4_FILE" ]; then
		cn_ip4_csv="$(filter_valid_cn_ip4 "$CN_IP4_FILE")"
	fi

	mkdir -p "$(dirname "$out_file")"
	{
		echo "table inet retuor"
		echo "delete table inet retuor"
		echo ""
		echo "table inet retuor {"
		echo "    set local_v4 {"
		echo "        type ipv4_addr"
		echo "        flags interval"
		echo "        auto-merge"
		echo "        elements = { $local_v4_items }"
		echo "    }"

		if [ "$ipv6" = "1" ]; then
			echo "    set local_v6 {"
			echo "        type ipv6_addr"
			echo "        flags interval"
			echo "        auto-merge"
			echo "        elements = { $local_v6_items }"
			echo "    }"
		fi

		if [ -n "$cn_ip4_csv" ]; then
			echo "    set cn_ip4 {"
			echo "        type ipv4_addr"
			echo "        flags interval"
			echo "        auto-merge"
			echo "        elements = { $cn_ip4_csv }"
			echo "    }"
		fi

		if [ -n "$lan_ac_v4_csv" ]; then
			echo "    set lan_ac_v4 {"
			echo "        type ipv4_addr"
			echo "        flags interval"
			echo "        auto-merge"
			echo "        elements = { $lan_ac_v4_csv }"
			echo "    }"
		fi

		if [ "$ipv6" = "1" ] && [ -n "$lan_ac_v6_csv" ]; then
			echo "    set lan_ac_v6 {"
			echo "        type ipv6_addr"
			echo "        flags interval"
			echo "        auto-merge"
			echo "        elements = { $lan_ac_v6_csv }"
			echo "    }"
		fi

		if [ -n "$bypass_ports_csv" ]; then
			echo "    set bypass_ports {"
			echo "        type inet_service"
			echo "        elements = { $bypass_ports_csv }"
			echo "    }"
		fi

		# 1. WAN Port Protection (prevents WAN access to 9090/7890/7895/7874)
		if [ "$controller_bind" = "lan-guarded" ] || [ "$controller_bind" = "loopback" ]; then
			echo ""
			echo "    chain input_guard {"
			echo "        type filter hook input priority filter - 5; policy accept;"
			echo "        iifname != { $allowed_ifaces } meta l4proto { tcp, udp } th dport { $guard_ports_csv } reject"
			echo "    }"
		fi

		# 2. DNS Hijack (zero mutation of /etc/config/dhcp)
		if [ "$dns_mode" = "nft-hijack" ]; then
			local dns_proto=""
			[ "$ipv6" = "1" ] || dns_proto="meta nfproto ipv4 "
			echo ""
			echo "    chain dns_prerouting {"
			echo "        type nat hook prerouting priority dstnat - 1; policy accept;"
			echo "        iifname != { $lan_only_ifaces } return"
			[ "$is_tun" = "1" ] && echo "        iifname \"$TUN_DEV\" return"
			emit_lan_ac_rules "$lan_ac_mode" "$ipv6" "$lan_ac_v4_csv" "$lan_ac_v6_csv"
			echo "        ${dns_proto}meta l4proto { tcp, udp } th dport 53 redirect to :$dns_port"
			echo "    }"

			if [ "$router_self" = "1" ]; then
				echo ""
				echo "    chain dns_output {"
				echo "        type nat hook output priority dstnat - 1; policy accept;"
				echo "        meta mark $BYPASS_MARK return"
				echo "        ${dns_proto}meta l4proto { tcp, udp } th dport 53 redirect to :$dns_port"
				echo "    }"
			fi
		fi

		# 3. Transparent Proxy Prerouting + Output
		if [ "$is_tun" = "1" ]; then
			echo ""
			echo "    chain prerouting {"
			echo "        type filter hook prerouting priority mangle; policy accept;"
			echo "        meta mark $BYPASS_MARK return"
			echo "        iifname \"$TUN_DEV\" return"
			echo "        ct direction reply return"
			emit_lan_ac_rules "$lan_ac_mode" "$ipv6" "$lan_ac_v4_csv" "$lan_ac_v6_csv"
			if [ "$is_fakeip" = "1" ]; then
				echo "        ip daddr $fake_ip_range meta l4proto { tcp, udp } meta mark set $PROXY_MARK return"
				[ "$ipv6" = "1" ] && echo "        ip6 daddr $fake_ip_range6 meta l4proto { tcp, udp } meta mark set $PROXY_MARK return"
			fi
			echo "        ip daddr @local_v4 return"
			[ "$ipv6" = "1" ] && echo "        ip6 daddr @local_v6 return"
			[ -n "$bypass_ports_csv" ] && echo "        meta l4proto { tcp, udp } th dport @bypass_ports return"
			[ -n "$cn_ip4_csv" ] && echo "        ip daddr @cn_ip4 return"
			if [ "$ipv6" = "1" ]; then
				echo "        meta l4proto { tcp, udp } meta mark set $PROXY_MARK"
			else
				echo "        meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set $PROXY_MARK"
			fi
			echo "    }"

			if [ "$router_self" = "1" ] || [ "$is_fakeip" = "1" ]; then
				echo ""
				echo "    chain output {"
				echo "        type route hook output priority mangle; policy accept;"
				echo "        meta mark $BYPASS_MARK return"
				echo "        ct direction reply return"
				if [ "$is_fakeip" = "1" ]; then
					echo "        ip daddr $fake_ip_range meta l4proto { tcp, udp } meta mark set $PROXY_MARK return"
					[ "$ipv6" = "1" ] && echo "        ip6 daddr $fake_ip_range6 meta l4proto { tcp, udp } meta mark set $PROXY_MARK return"
				fi
				if [ "$router_self" = "1" ]; then
					echo "        ip daddr @local_v4 return"
					[ "$ipv6" = "1" ] && echo "        ip6 daddr @local_v6 return"
					[ -n "$bypass_ports_csv" ] && echo "        meta l4proto { tcp, udp } th dport @bypass_ports return"
					[ -n "$cn_ip4_csv" ] && echo "        ip daddr @cn_ip4 return"
					if [ "$ipv6" = "1" ]; then
						echo "        meta l4proto { tcp, udp } meta mark set $PROXY_MARK"
					else
						echo "        meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set $PROXY_MARK"
					fi
				fi
				echo "    }"
			fi
		else
			# TProxy Mode (TCP + UDP)
			echo ""
			echo "    chain prerouting {"
			echo "        type filter hook prerouting priority mangle; policy accept;"
			echo "        meta mark $BYPASS_MARK return"
			echo "        ct direction reply return"
			emit_lan_ac_rules "$lan_ac_mode" "$ipv6" "$lan_ac_v4_csv" "$lan_ac_v6_csv"
			if [ "$is_fakeip" = "1" ]; then
				echo "        ip daddr $fake_ip_range meta l4proto { tcp, udp } meta mark set $PROXY_MARK tproxy ip to 127.0.0.1:$tproxy_port accept"
				[ "$ipv6" = "1" ] && echo "        ip6 daddr $fake_ip_range6 meta l4proto { tcp, udp } meta mark set $PROXY_MARK tproxy ip6 to [::1]:$tproxy_port accept"
			fi
			echo "        ip daddr @local_v4 return"
			[ "$ipv6" = "1" ] && echo "        ip6 daddr @local_v6 return"
			[ -n "$bypass_ports_csv" ] && echo "        meta l4proto { tcp, udp } th dport @bypass_ports return"
			[ -n "$cn_ip4_csv" ] && echo "        ip daddr @cn_ip4 return"
			echo "        meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set $PROXY_MARK tproxy ip to 127.0.0.1:$tproxy_port accept"
			if [ "$ipv6" = "1" ]; then
				echo "        meta nfproto ipv6 meta l4proto { tcp, udp } meta mark set $PROXY_MARK tproxy ip6 to [::1]:$tproxy_port accept"
			fi
			echo "    }"

			if [ "$router_self" = "1" ] || [ "$is_fakeip" = "1" ]; then
				echo ""
				echo "    chain output {"
				echo "        type route hook output priority mangle; policy accept;"
				echo "        meta mark $BYPASS_MARK return"
				if [ "$is_fakeip" = "1" ]; then
					echo "        ip daddr $fake_ip_range meta l4proto { tcp, udp } meta mark set $PROXY_MARK return"
					[ "$ipv6" = "1" ] && echo "        ip6 daddr $fake_ip_range6 meta l4proto { tcp, udp } meta mark set $PROXY_MARK return"
				fi
				if [ "$router_self" = "1" ]; then
					echo "        ip daddr @local_v4 return"
					[ "$ipv6" = "1" ] && echo "        ip6 daddr @local_v6 return"
					[ -n "$bypass_ports_csv" ] && echo "        meta l4proto { tcp, udp } th dport @bypass_ports return"
					[ -n "$cn_ip4_csv" ] && echo "        ip daddr @cn_ip4 return"
					if [ "$ipv6" = "1" ]; then
						echo "        meta l4proto { tcp, udp } meta mark set $PROXY_MARK"
					else
						echo "        meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set $PROXY_MARK"
					fi
				fi
				echo "    }"
			fi
		fi

		# 4. QUIC Rejection (strictly scoped to LAN ingress AND respecting LAN ACL)
		if [ "$disable_quic" = "1" ]; then
			local quic_proto=""
			[ "$ipv6" = "1" ] || quic_proto="meta nfproto ipv4 "
			echo ""
			echo "    chain quic_block {"
			echo "        type filter hook forward priority filter - 2; policy accept;"
			echo "        iifname != { $lan_only_ifaces } return"
			emit_lan_ac_rules "$lan_ac_mode" "$ipv6" "$lan_ac_v4_csv" "$lan_ac_v6_csv"
			echo "        ip daddr @local_v4 return"
			[ "$ipv6" = "1" ] && echo "        ip6 daddr @local_v6 return"
			[ -n "$cn_ip4_csv" ] && echo "        ip daddr @cn_ip4 return"
			echo "        ${quic_proto}udp dport 443 reject"
			echo "    }"
		fi

		echo "}"
	} > "$out_file"
}

setup_routes() {
	local proxy_mode ipv6
	proxy_mode="$(uci_get proxy_mode fake-ip-tun)"
	ipv6="$(uci_get ipv6 0)"

	# Replace route in table 106 in-place (no gap on reload)
	if [ "$proxy_mode" = "tproxy" ]; then
		ip -4 route replace local 0.0.0.0/0 dev lo table "$PROXY_TABLE" 2>/dev/null || true
	else
		ip -4 route replace default dev "$TUN_DEV" table "$PROXY_TABLE" 2>/dev/null || true
	fi
	if ! ip -4 rule show 2>/dev/null | grep -Eq "fwmark ${PROXY_MARK}(/| ).*lookup ${PROXY_TABLE}"; then
		ip -4 rule add fwmark "$PROXY_MARK" lookup "$PROXY_TABLE" pref 1888 2>/dev/null || true
	fi

	if [ "$ipv6" = "1" ]; then
		if [ "$proxy_mode" = "tproxy" ]; then
			ip -6 route replace local ::/0 dev lo table "$PROXY_TABLE" 2>/dev/null || true
		else
			ip -6 route replace default dev "$TUN_DEV" table "$PROXY_TABLE" 2>/dev/null || true
		fi
		if ! ip -6 rule show 2>/dev/null | grep -Eq "fwmark ${PROXY_MARK}(/| ).*lookup ${PROXY_TABLE}"; then
			ip -6 rule add fwmark "$PROXY_MARK" lookup "$PROXY_TABLE" pref 1888 2>/dev/null || true
		fi
	else
		while ip -6 rule del fwmark "$PROXY_MARK" table "$PROXY_TABLE" 2>/dev/null; do :; done
		ip -6 route flush table "$PROXY_TABLE" 2>/dev/null || true
	fi
}

cleanup_routes() {
	while ip -4 rule del fwmark "$PROXY_MARK" table "$PROXY_TABLE" 2>/dev/null; do :; done
	ip -4 route flush table "$PROXY_TABLE" 2>/dev/null || true
	while ip -6 rule del fwmark "$PROXY_MARK" table "$PROXY_TABLE" 2>/dev/null; do :; done
	ip -6 route flush table "$PROXY_TABLE" 2>/dev/null || true
}

apply_dnsmasq_dropin() {
	local dns_mode dns_port
	dns_mode="$(uci_get dns_mode nft-hijack)"
	dns_port="$(uci_get dns_port 7874)"
	retuor_valid_port "$dns_port" || dns_port="7874"

	if [ "$dns_mode" = "dnsmasq-dropin" ]; then
		mkdir -p "$(dirname "$DNSMASQ_DROPIN")"
		cat > "$DNSMASQ_DROPIN" <<EOF
# Temporary Retuor DNS drop-in (removed on stop; /etc/config/dhcp is never mutated)
no-resolv
server=127.0.0.1#${dns_port}
EOF
		[ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
	else
		cleanup_dnsmasq_dropin
	fi
}

cleanup_dnsmasq_dropin() {
	if [ -f "$DNSMASQ_DROPIN" ]; then
		rm -f "$DNSMASQ_DROPIN"
		[ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
	fi
}

cmd_apply() {
	mkdir -p "$TMP_DIR"
	build_nft_ruleset "$NFT_CAND"

	# Step 1: Validate candidate ruleset BEFORE modifying routes, active table, or dnsmasq
	local err_file="$TMP_DIR/nft.err.$$"
	if ! nft -c -f "$NFT_CAND" >"$err_file" 2>&1; then
		log_msg "ERROR: nft -c preflight failed; previous active rules preserved: $(head -n 3 "$err_file" | tr '\n' ' ')"
		rm -f "$NFT_CAND" "$err_file"
		return 1
	fi

	# Step 2: Apply validated candidate atomically
	if ! nft -f "$NFT_CAND" >"$err_file" 2>&1; then
		log_msg "ERROR: nft -f failed; attempting rollback: $(head -n 3 "$err_file" | tr '\n' ' ')"
		rm -f "$NFT_CAND" "$err_file"
		if [ -f "$NFT_ACTIVE" ]; then
			nft -f "$NFT_ACTIVE" >/dev/null 2>&1 || log_msg "ERROR: Rollback to previous nft rules also failed."
		fi
		return 1
	fi
	rm -f "$err_file"
	mv -f "$NFT_CAND" "$NFT_ACTIVE"

	# Step 3: Synchronize policy routing & optional dnsmasq drop-in
	setup_routes
	apply_dnsmasq_dropin
	log_msg "Applied table inet retuor ($(uci_get proxy_mode fake-ip-tun), dns=$(uci_get dns_mode nft-hijack))"
}

cmd_stop() {
	nft delete table inet retuor 2>/dev/null || true
	cleanup_routes
	cleanup_dnsmasq_dropin
	rm -f "$NFT_CAND" "$NFT_ACTIVE"
}

case "${1:-}" in
	apply|reload_wan)
		cmd_apply
		;;
	stop)
		cmd_stop
		;;
	dry-run)
		out="${2:-$NFT_CAND}"
		build_nft_ruleset "$out"
		;;
	*)
		echo "Usage: $0 {apply|stop|reload_wan|dry-run [file]}" >&2
		exit 1
		;;
esac
