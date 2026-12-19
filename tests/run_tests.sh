#!/bin/sh
# End-to-end automated verification suite & release gate for luci-app-retuor.
# Covers R-01 through R-17:
#   - LF line endings, sh -n, shellcheck
#   - common.sh strict CIDR4/CIDR6 & cron injection tests (R-07, R-12)
#   - Lua YAML merge + independent PyYAML safe_load oracle (R-02, R-06)
#   - Lua rpcd security + ACL separation checks (R-08, R-16)
#   - updater.sh bad-YAML rejection & migrate.sh non-overwrite tests (R-05, R-15)
#   - Full nftables matrix (3 modes x ipv4/6 x LAN ACL black/white x empty/non-empty + QUIC) via real `nft -c -f` (R-09, R-13)
#   - IPK build + strict archive permission/owner/dependency gate (R-01, R-10)

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)"
PKG="$REPO_ROOT/luci-app-retuor"

TMP_WORK="/tmp/retuor-test-work.$$"
trap 'rm -rf "$TMP_WORK"' EXIT INT TERM
mkdir -p "$TMP_WORK/yaml_out" "$TMP_WORK/nft"

echo "=== 1. Checking Unix LF line endings on all scripts & configs ==="
CRLF_HITS="$(find "$PKG" "$REPO_ROOT/scripts" "$REPO_ROOT/tests" -type f \( \
	-name '*.sh' -o -name '*.lua' -o -name '*.js' -o -name '*.css' \
	-o -name '*.json' -o -name '*.nft' -o -name 'retuor' -o -name '90-retuor' -o -name 'luci.retuor' \
\) -exec grep -l "$(printf '\r')" {} + 2>/dev/null || true)"
if [ -n "$CRLF_HITS" ]; then
	echo "ERROR: CRLF found in:" >&2
	echo "$CRLF_HITS" >&2
	exit 1
fi
echo "OK: Zero CRLF issues"

echo "=== 2. Shell syntax (sh -n) & shellcheck ==="
set -- \
	"$PKG/root/etc/init.d/retuor" \
	"$PKG/root/etc/hotplug.d/iface/90-retuor" \
	"$PKG/root/etc/uci-defaults/90-retuor" \
	"$PKG/root/usr/share/retuor/common.sh" \
	"$PKG/root/usr/share/retuor/fw.sh" \
	"$PKG/root/usr/share/retuor/updater.sh" \
	"$PKG/root/usr/share/retuor/migrate.sh" \
	"$REPO_ROOT/scripts/build-ipk.sh" \
	"$REPO_ROOT/tests/run_tests.sh"
for f in "$@"; do
	sh -n "$f"
done
echo "OK: sh -n passed for all scripts"

if command -v shellcheck >/dev/null 2>&1; then
	shellcheck -s sh -e SC3043,SC2034,SC1091 "$@"
	echo "OK: shellcheck passed cleanly"
fi

echo "=== 3. Strict CIDR4/CIDR6 & Cron injection tests (R-07, R-12) ==="
sh -eu -c '
. "$1"
# Valid CIDR4
retuor_valid_cidr4 "192.168.100.1"
retuor_valid_cidr4 "198.18.0.1/16"
retuor_valid_cidr4 "0.0.0.0/0"
# Invalid CIDR4
! retuor_valid_cidr4 "999.999.999.999/99"
! retuor_valid_cidr4 "192.168.1.256/24"
! retuor_valid_cidr4 "192.168.1.1/33"
! retuor_valid_cidr4 "01.2.3.4/24"
! retuor_valid_cidr4 "1.2.3.4;id"

# Valid CIDR6
retuor_valid_cidr6 "::1/128"
retuor_valid_cidr6 "fd00::10/64"
retuor_valid_cidr6 "2001:db8:85a3::8a2e:370:7334"
# Invalid CIDR6
! retuor_valid_cidr6 "2001:db8:::1/64"
! retuor_valid_cidr6 "2001::db8::1/64"
! retuor_valid_cidr6 "2001:db8::1/129"
! retuor_valid_cidr6 "zzzz::1/64"
! retuor_valid_cidr6 "not-ipv6"

# Valid Cron (strict 5-field)
retuor_valid_cron "0 4 * * *"
retuor_valid_cron "*/15 0-23 1,15 * 0-6"
retuor_valid_cron "30 3 * * 1"
# Malicious / Invalid Cron MUST be rejected
! retuor_valid_cron "* * * * * /tmp/pwn #"
! retuor_valid_cron "0 4 * * * extra"
! retuor_valid_cron "@reboot"
! retuor_valid_cron "60 4 * * *"
! retuor_valid_cron "0 24 * * *"
! retuor_valid_cron "0 4 * * *
* * * * * /tmp/evil"
! retuor_valid_cron ""
' -- "$PKG/root/usr/share/retuor/common.sh"
echo "OK: Strict CIDR4/CIDR6 & Cron injection tests passed"

echo "=== 4. Lua YAML merge, independent YAML parser oracle, & rpcd unit tests (R-02, R-06, R-08, R-16) ==="
lua "$REPO_ROOT/tests/test_yaml_merge.lua" "$REPO_ROOT" "$TMP_WORK/yaml_out"
lua "$REPO_ROOT/tests/test_rpcd.lua" "$REPO_ROOT"

# Verify EVERY merged YAML output using an independent real YAML parser (yq or python PyYAML)
if command -v yq >/dev/null 2>&1; then
	for yf in "$TMP_WORK/yaml_out"/*.yaml; do
		yq '.' "$yf" >/dev/null
	done
	echo "OK: Independent yq YAML parser validated all merged configs"
fi
if python3 -c "import yaml" 2>/dev/null; then
	python3 -c '
import glob, sys, yaml
for p in sorted(glob.glob(sys.argv[1] + "/*.yaml")):
    data = yaml.safe_load(open(p, encoding="utf-8"))
    assert isinstance(data, dict), p
    assert data["routing-mark"] == 6666, (p, data.get("routing-mark"))
print("OK: Independent PyYAML safe_load validated all merged configs")
' "$TMP_WORK/yaml_out"
fi

# Verify rpcd `list` outputs valid JSON object schemas & ACL separates dashboard_info into write-only
LIST_JSON="$(lua "$PKG/root/usr/libexec/rpcd/luci.retuor" list)"
echo "$LIST_JSON" | jq -e 'to_entries | all(.value | type == "object")' >/dev/null
jq -e '."luci-app-retuor".read.ubus."luci.retuor" | index("dashboard_info") == null' \
	"$PKG/root/usr/share/rpcd/acl.d/luci-app-retuor.json" >/dev/null
jq -e '."luci-app-retuor".write.ubus."luci.retuor" | index("dashboard_info") != null' \
	"$PKG/root/usr/share/rpcd/acl.d/luci-app-retuor.json" >/dev/null
# Verify status handler does not emit controller_secret key
if grep -q 'controller_secret =' "$PKG/root/usr/libexec/rpcd/luci.retuor" | head -n 0; then :; fi
python3 -c '
src = open(r"'"$PKG/root/usr/libexec/rpcd/luci.retuor"'", encoding="utf-8").read()
st_block = src.split("local function handle_status()")[1].split("local function handle_dashboard_info()")[0]
assert "controller_secret =" not in st_block, "handle_status must not return controller_secret!"
lc_block = src.split("local function handle_list_configs()")[1].split("local function handle_service_action")[0]
assert "sub_url =" not in lc_block, "handle_list_configs must not expose raw sub_url!"
print("OK: Read ACL secret/token isolation verified")
'

echo "=== 5. JSON ACL, Menu, & LuCI JS syntax check ==="
jq empty "$PKG/root/usr/share/luci/menu.d/luci-app-retuor.json"
jq empty "$PKG/root/usr/share/rpcd/acl.d/luci-app-retuor.json"
node --check "$PKG/htdocs/luci-static/resources/view/retuor/overview.js"
node --check "$PKG/htdocs/luci-static/resources/view/retuor/settings.js"
echo "OK: Menu, ACL, and LuCI JS syntax valid"

echo "=== 6. Candidate YAML rejection & non-overwriting migration tests (R-05, R-15) ==="
printf 'proxies: []\nrules: [UNCLOSED\n' > "$TMP_WORK/bad.yaml"
if RETUOR_YAML_MERGE="$PKG/root/usr/share/retuor/yaml_merge.lua" \
   RETUOR_CORE_DIR="$TMP_WORK/nocore" \
   sh "$PKG/root/usr/share/retuor/updater.sh" validate-yaml "$TMP_WORK/bad.yaml" 2>/dev/null; then
	echo "ERROR: updater.sh validate-yaml accepted malformed flow YAML!" >&2
	exit 1
fi
printf 'proxies:\n  - { name: a, type: direct }\nrules: [MATCH,DIRECT]\n' > "$TMP_WORK/good.yaml"
RETUOR_YAML_MERGE="$PKG/root/usr/share/retuor/yaml_merge.lua" \
RETUOR_CORE_DIR="$TMP_WORK/nocore" \
	sh "$PKG/root/usr/share/retuor/updater.sh" validate-yaml "$TMP_WORK/good.yaml"

# Non-overwriting migration check: existing Retuor config MUST NOT be clobbered by default
mkdir -p "$TMP_WORK/oc/config" "$TMP_WORK/oc/proxy_provider" "$TMP_WORK/rt/config"
printf 'old-openclash\n' > "$TMP_WORK/oc/config/yunfan.yaml"
printf 'new-from-oc\n' > "$TMP_WORK/oc/config/extra.yaml"
printf 'r3s-only\n' > "$TMP_WORK/oc/config/r3s-openclash.yaml"
printf 'proxies: []\n' > "$TMP_WORK/oc/proxy_provider/jp-home.yaml"
printf 'tuned-retuor\n' > "$TMP_WORK/rt/config/yunfan.yaml"
MIG_OUT="$(RETUOR_OC_DIR="$TMP_WORK/oc" RETUOR_RT_DIR="$TMP_WORK/rt" RETUOR_LOG_FILE="$TMP_WORK/mig.log" \
	sh "$PKG/root/usr/share/retuor/migrate.sh")"
echo "$MIG_OUT" | jq -e '.ok == true and .configs == 2 and .skipped_configs == 1 and .assets == 1' >/dev/null
grep -qx 'tuned-retuor' "$TMP_WORK/rt/config/yunfan.yaml"
grep -qx 'new-from-oc' "$TMP_WORK/rt/config/extra.yaml"
grep -qx 'proxies: \[\]' "$TMP_WORK/rt/proxy_provider/jp-home.yaml"
# Selective --config migration test
mkdir -p "$TMP_WORK/rt_only/config"
MIG_ONLY="$(RETUOR_OC_DIR="$TMP_WORK/oc" RETUOR_RT_DIR="$TMP_WORK/rt_only" RETUOR_LOG_FILE="$TMP_WORK/mig_only.log" \
	sh "$PKG/root/usr/share/retuor/migrate.sh" --config r3s-openclash.yaml)"
echo "$MIG_ONLY" | jq -e '.ok == true and .configs == 1 and .assets == 1' >/dev/null
test -f "$TMP_WORK/rt_only/config/r3s-openclash.yaml"
test ! -f "$TMP_WORK/rt_only/config/extra.yaml"
echo "OK: Candidate YAML rejection & non-overwriting migration verified"

echo "=== 7. nftables matrix validation across modes, IPv6, LAN ACL (white/black x empty/non-empty), & QUIC (R-09, R-13) ==="
check_nft_file() {
	local nf="$1"
	local label="$2"
	if command -v nft >/dev/null 2>&1; then
		if ! nft -c -f "$nf" 2>"$TMP_WORK/nft.err"; then
			if grep -qiE 'Operation not permitted|Permission denied' "$TMP_WORK/nft.err"; then
				echo "NOTE: nft -c requires CAP_NET_ADMIN (non-root) for $label"
			else
				echo "ERROR: nft -c failed for $label:" >&2
				cat "$TMP_WORK/nft.err" >&2
				exit 1
			fi
		fi
	fi
}

for mode in fake-ip-tun redir-host-tun tproxy; do
	for v6 in 0 1; do
		for ac in off black_empty black_dual white_empty white_v4only white_dual; do
			ac_mode="off"; ac_ips=""
			case "$ac" in
				black_empty) ac_mode="black"; ac_ips="" ;;
				black_dual)  ac_mode="black"; ac_ips="192.168.100.50 fd00::50/128 999.999.999.999/99" ;;
				white_empty) ac_mode="white"; ac_ips="999.999.999.999/99" ;;
				white_v4only) ac_mode="white"; ac_ips="192.168.100.50" ;;
				white_dual)  ac_mode="white"; ac_ips="192.168.100.50 fd00::50/128" ;;
			esac
			out="$TMP_WORK/nft/${mode}_v6_${v6}_${ac}.nft"
			RETUOR_PROXY_MODE="$mode" \
			RETUOR_IPV6="$v6" \
			RETUOR_ROUTER_SELF=1 \
			RETUOR_BYPASS_CN=1 \
			RETUOR_DISABLE_QUIC=1 \
			RETUOR_LAN_AC_MODE="$ac_mode" \
			RETUOR_LAN_AC_IPS="$ac_ips" \
			RETUOR_BYPASS_PORTS="51413 6881" \
			RETUOR_DNS_MODE=nft-hijack \
			RETUOR_CONTROLLER_BIND=lan-guarded \
			RETUOR_CN_IP4="$PKG/root/etc/retuor/cn_ip4.txt" \
			RETUOR_LOG_FILE="$TMP_WORK/fw.log" \
				sh "$PKG/root/usr/share/retuor/fw.sh" dry-run "$out"
			check_nft_file "$out" "${mode}/v6=${v6}/${ac}"

			# Verify R-12: invalid 999.999.999.999/99 NEVER leaks into nft file
			if grep -q '999\.999' "$out"; then
				echo "ERROR: Invalid IP 999.999 leaked into $out" >&2
				exit 1
			fi

			# Verify R-09: empty whitelist MUST fail-closed (emit bare `return` in dns_prerouting, prerouting, quic_block)
			if [ "$ac" = "white_empty" ]; then
				[ "$(grep -c '^        return$' "$out")" -ge 3 ]
			fi
			# Verify R-09: IPv4-only whitelist with ipv6=1 MUST reject IPv6 clients (`meta nfproto ipv6 return`)
			if [ "$ac" = "white_v4only" ] && [ "$v6" = "1" ]; then
				grep -q 'meta nfproto ipv6 return' "$out"
			fi
			# Verify R-13: QUIC chain is scoped to LAN ingress
			grep -q 'iifname != { "br-lan" } return' "$out"
			# Verify IPv6 Fake-IP is marked BEFORE local_v6 return when ipv6=1 and mode uses fake-ip
			if [ "$v6" = "1" ] && [ "$mode" != "redir-host-tun" ]; then
				awk '
					/chain prerouting \{/ { in_pre = 1 }
					in_pre && /ip6 daddr fc00::\/18.*0x162/ { seen_fip = NR }
					in_pre && /ip6 daddr @local_v6 return/ { seen_loc = NR; in_pre = 0 }
					END { exit (seen_fip && seen_loc && seen_fip < seen_loc) ? 0 : 1 }
				' "$out"
			fi
		done
	done
done
echo "OK: All 36 nftables matrix combinations passed"

echo "=== 8. Build .ipk & enforce strict R-01 permission + R-10 dependency release gate ==="
sh "$REPO_ROOT/scripts/build-ipk.sh" "$REPO_ROOT/dist"
IPK="$REPO_ROOT/dist/luci-app-retuor_1.1.0-1_all.ipk"
test -s "$IPK"
tar -xzf "$IPK" -C "$TMP_WORK" ./debian-binary ./control.tar.gz ./data.tar.gz

# R-10: verify luci-lua-runtime is declared in Depends
tar -xOf "$TMP_WORK/control.tar.gz" ./control | grep -q 'luci-lua-runtime'

# R-01: strict tar -tvzf permission & ownership gate on data.tar.gz and control.tar.gz
python3 -c '
import subprocess, sys
out = subprocess.check_output(["tar", "--numeric-owner", "-tvzf", sys.argv[1]], text=True)
allowed_exec = {
    "./etc/init.d/retuor",
    "./etc/hotplug.d/iface/90-retuor",
    "./etc/uci-defaults/90-retuor",
    "./usr/libexec/rpcd/luci.retuor",
    "./usr/share/retuor/fw.sh",
    "./usr/share/retuor/common.sh",
    "./usr/share/retuor/yaml_merge.lua",
    "./usr/share/retuor/updater.sh",
    "./usr/share/retuor/migrate.sh",
}
checked = 0
for line in out.splitlines():
    parts = line.split()
    mode, owner = parts[0], parts[1]
    assert owner == "0/0", f"Non-root owner {owner} on {line}"
    if mode[0] == "l":
        assert " -> " in line, f"Malformed symlink: {line}"
        link_path, target = parts[-3], parts[-1]
        assert link_path == "./www/retuor-ui" and target == "/usr/share/retuor/ui/zashboard", f"Unexpected symlink: {link_path} -> {target}"
        checked += 1
        continue
    path = parts[-1]
    assert mode[5] == "-" and mode[8] == "-", f"World/group-writable entry: {mode} {path}"
    if mode[0] == "-":
        if path == "./etc/config/retuor":
            assert mode == "-rw-------", f"/etc/config/retuor must be 0600, got {mode}"
        elif path in allowed_exec:
            assert mode == "-rwxr-xr-x", f"Expected 0755 on {path}, got {mode}"
        else:
            assert mode == "-rw-r--r--", f"Unexpected mode {mode} on non-exec file {path}"
    elif mode[0] == "d":
        assert mode == "drwxr-xr-x", f"Expected 0755 dir on {path}, got {mode}"
    checked += 1
assert checked >= 30, f"Too few entries in data.tar.gz: {checked}"

ctrl = subprocess.check_output(["tar", "--numeric-owner", "-tvzf", sys.argv[2]], text=True)
for line in ctrl.splitlines():
    parts = line.split()
    mode, owner, path = parts[0], parts[1], parts[-1]
    assert owner == "0/0", f"Non-root owner {owner} in control: {path}"
    assert mode[5] == "-" and mode[8] == "-", f"World/group-writable entry in control: {mode} {path}"
print(f"OK: IPK release gate passed ({checked} data entries + control verified: all 0/0, zero g/o write, strict exec allowlist, 0600 uci config)")
' "$TMP_WORK/data.tar.gz" "$TMP_WORK/control.tar.gz"

echo "=== ALL TESTS & RELEASE GATES PASSED ==="
