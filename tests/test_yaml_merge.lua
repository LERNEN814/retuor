#!/usr/bin/lua
-- Unit & regression tests for /usr/share/retuor/yaml_merge.lua
-- Covers R-02 (override protection), R-06 (flow rules, comments, multi-doc, DNS fake-ip alignment).
-- Optional arg[2]: output directory to dump merged YAML samples for independent PyYAML safe_load verification.

local repo = arg[1] or "."
local dump_dir = arg[2]
package.path = repo .. "/luci-app-retuor/root/usr/share/retuor/?.lua;" .. package.path
local ym = require("yaml_merge")

local passed, failed = 0, 0
local function assert_eq(name, actual, expected)
	if actual == expected then
		passed = passed + 1
	else
		failed = failed + 1
		io.stderr:write(string.format("FAIL [%s]: expected %q, got %q\n", name, tostring(expected), tostring(actual)))
	end
end

local function assert_true(name, cond, msg)
	if cond then
		passed = passed + 1
	else
		failed = failed + 1
		io.stderr:write(string.format("FAIL [%s]: %s\n", name, msg or "condition false"))
	end
end

local function dump_yaml(name, content)
	if not dump_dir or not content then return end
	local f = io.open(dump_dir .. "/" .. name .. ".yaml", "wb")
	if f then f:write(content); f:close() end
end

-- 1. YAML quoting / injection resistance
assert_eq("yaml_quote_special",
	ym.yaml_quote('sec"ret\n`id`\\x'),
	'"sec\\"ret\\n`id`\\\\x"')

-- 2. UCI parser (options + multi-value lists + escaped single quotes)
local uci_sample = table.concat({
	"retuor.main=retuor",
	"retuor.main.enabled='1'",
	"retuor.main.proxy_mode='fake-ip-tun'",
	"retuor.main.controller_secret='abc'\\''def'",
	"retuor.main.nameserver='https://dns.alidns.com/dns-query' '127.0.0.1:6053'",
}, "\n")
local parsed_uci = ym.parse_uci_show(uci_sample)
assert_eq("uci_enabled", parsed_uci.enabled, "1")
assert_eq("uci_escaped_quote", parsed_uci.controller_secret, "abc'def")
assert_eq("uci_list_len", #parsed_uci.nameserver, 2)
assert_eq("uci_list_2", parsed_uci.nameserver[2], "127.0.0.1:6053")

-- 3. R-02: override.yaml MUST NOT hijack ANY security/firewall-managed key
local sample_yaml = "\239\187\191" .. table.concat({
	"# Leading user subscription comment",
	"port: 7890",
	"mixed-port: 9999",
	"external-controller: 0.0.0.0:1234",
	"secret: old-secret",
	"dns:",
	"  enable: false",
	"  listen: 127.0.0.1:5353",
	"  fake-ip-range: 198.19.0.1/16",
	"  nameserver:",
	"    - 8.8.8.8",
	"proxies:",
	"  - &base { name: HK-1, type: ss, server: hk.example.com, port: 443 }",
	"  - { <<: *base, name: HK-2, port: 444 }",
	"proxy-groups:",
	"  - name: 🎯 最终出口",
	"    type: select",
	"    proxies:",
	"      - HK-1",
	"      - HK-2",
	"rules:",
	"  - MATCH,🎯 最终出口",
}, "\r\n")

local custom_rules = table.concat({
	"# user rules",
	"rules:",
	"- DOMAIN-SUFFIX,local.test,DIRECT",
}, "\n")

local ilink_rules = table.concat({
	"rules:",
	"# ILINK-MANAGED-BEGIN",
	"- SRC-IP-CIDR,192.168.100.55/32,DIRECT",
	"- DOMAIN-SUFFIX,blocked.test,REJECT",
	"# ILINK-MANAGED-END",
	"- DOMAIN-SUFFIX,ignored-outside-block.test,DIRECT",
}, "\n")

local cfg = {
	proxy_mode = "fake-ip-tun",
	tun_stack = "system",
	ipv6 = "0",
	mixed_port = "7890",
	controller_bind = "lan-guarded",
	controller_port = "9090",
	controller_secret = 'my"secret',
	dns_manage = "1",
	dns_port = "7874",
	fake_ip_range = "198.18.0.1/16",
	enable_custom_rules = "1",
	ilink_compat_rules = "1",
	enable_override = "1",
	proxy_auth = "1",
	auth_user = "admin",
	auth_pass = "p@ss:123",
}

local hostile_override = table.concat({
	"routing-mark: 9999",
	"external-controller: 0.0.0.0:1337",
	"secret: ''",
	"mixed-port: 1111",
	"bind-address: '0.0.0.0'",
	"authentication:",
	"  - 'evil:pass'",
	"tun:",
	"  enable: false",
	"dns:",
	"  enable: false",
	"sniffer:",
	"  enable: true",
	"  parse-pure-ip: true",
}, "\n")

local merged, err = ym.merge(sample_yaml, cfg, custom_rules, hostile_override, ilink_rules)
assert_true("merge_ok", merged ~= nil and err == nil, tostring(err))
dump_yaml("01_main_protected", merged)

assert_true("no_bom_or_cr", not merged:find("\r", 1, true) and merged:sub(1, 3) ~= "\239\187\191", "CR or BOM leaked")
assert_true("leading_comment_preserved", merged:find("# Leading user subscription comment", 1, true) ~= nil, "leading comment dropped")
assert_true("has_mixed_port", merged:find("mixed%-port: 7890") ~= nil and merged:find("mixed%-port: 1111") == nil, "mixed-port hijacked")
assert_true("routing_mark_protected", merged:find("routing%-mark: 6666") ~= nil and merged:find("routing%-mark: 9999") == nil, "routing-mark hijacked")
assert_true("controller_protected", merged:find('external-controller: "0.0.0.0:9090"', 1, true) ~= nil and merged:find("1337", 1, true) == nil, "external-controller hijacked")
assert_true("secret_protected", merged:find('secret: "my\\"secret"', 1, true) ~= nil and merged:find("secret: ''", 1, true) == nil, "secret hijacked")
assert_true("tun_protected", merged:find('device: "retuor0"', 1, true) ~= nil and merged:find("tun:\n  enable: false", 1, true) == nil, "tun disabled by override")
assert_true("dns_protected", merged:find("dns:\n  enable: true", 1, true) ~= nil and merged:find("dns:\n  enable: false", 1, true) == nil, "dns disabled by override")
assert_true("auth_protected", merged:find('  - "admin:p@ss:123"', 1, true) ~= nil and merged:find("evil:pass", 1, true) == nil, "auth hijacked")
assert_true("sniffer_override_allowed", merged:find("sniffer:\n  enable: true", 1, true) ~= nil, "safe override sniffer missing")
assert_true("anchors_preserved", merged:find("&base", 1, true) ~= nil and merged:find("<<: *base", 1, true) ~= nil, "YAML anchors broken")
assert_true("emoji_group_preserved", merged:find("🎯 最终出口", 1, true) ~= nil, "emoji group broken")
assert_true("custom_rule_injected", merged:find("  - DOMAIN-SUFFIX,local.test,DIRECT", 1, true) ~= nil, "custom rule missing")
assert_true("ilink_rule_injected", merged:find("  - SRC-IP-CIDR,192.168.100.55/32,DIRECT", 1, true) ~= nil, "ilink managed rule missing")
assert_true("ilink_outside_ignored", merged:find("ignored-outside-block.test", 1, true) == nil, "non-managed rule leaked")

local p_custom = merged:find("DOMAIN-SUFFIX,local.test,DIRECT", 1, true)
local p_match = merged:find("MATCH,🎯 最终出口", 1, true)
assert_true("rule_ordering", p_custom and p_match and p_custom < p_match, "custom rules not prepended before MATCH")

-- 4. R-06: Flow-style rules `rules: [MATCH,DIRECT]` + quoted items + `rules: [] # comment`
local flow_yaml = table.concat({
	"proxies:",
	"  - { name: demo, type: direct }",
	'rules: ["DOMAIN-SUFFIX,a.com,DIRECT", \'IP-CIDR,1.1.1.1/32,DIRECT\', MATCH,DIRECT] # inline comment',
}, "\n")
local merged_flow, ferr = ym.merge(flow_yaml, cfg, custom_rules, "", "")
assert_true("flow_rules_ok", merged_flow ~= nil and ferr == nil, tostring(ferr))
dump_yaml("02_flow_rules", merged_flow)
assert_true("flow_converted_to_block",
	merged_flow:find("rules:\n  - DOMAIN-SUFFIX,local.test,DIRECT\n", 1, true) ~= nil and
	merged_flow:find("rules: %[") == nil,
	"flow rules not converted cleanly to block sequence")
assert_true("flow_items_preserved",
	merged_flow:find('  - "DOMAIN-SUFFIX,a.com,DIRECT"', 1, true) ~= nil and
	merged_flow:find("  - MATCH", 1, true) ~= nil,
	"flow rule items lost")

local empty_comment_yaml = table.concat({
	"proxies:",
	"  - { name: demo, type: direct }",
	"rules: [] # empty flow with comment",
}, "\n")
local merged_ec, ec_err = ym.merge(empty_comment_yaml, cfg, custom_rules, "", "")
assert_true("empty_comment_rules_ok", merged_ec ~= nil and ec_err == nil, tostring(ec_err))
dump_yaml("03_empty_comment_rules", merged_ec)
assert_true("empty_comment_converted",
	merged_ec:find("rules:\n  - DOMAIN-SUFFIX,local.test,DIRECT\n", 1, true) ~= nil,
	"empty commented rules not converted")

-- 5. R-06: Malformed flow rules & multi-document YAML MUST fail closed (return nil, err)
local bad_flow = "proxies: []\nrules: [MATCH,DIRECT\n"
local m_bad, e_bad = ym.merge(bad_flow, cfg, custom_rules, "", "")
assert_true("malformed_flow_rejected", m_bad == nil and e_bad ~= nil, "malformed flow rules should fail closed")

local multi_doc = "proxies: []\n---\nrules: []\n"
local m_md, e_md = ym.merge(multi_doc, cfg, custom_rules, "", "")
assert_true("multidoc_rejected", m_md == nil and e_md ~= nil, "multi-doc YAML should fail closed")

-- 6. R-06: Unmanaged DNS (`dns_manage=0`) aligns listen, enhanced-mode, AND fake-ip-range with UCI/fw.sh
local cfg_unmanaged = {
	proxy_mode = "tproxy",
	ipv6 = "1",
	tproxy_port = "7895",
	dns_manage = "0",
	dns_port = "7874",
	fake_ip_range = "198.18.0.1/16",
}
local merged2, err2 = ym.merge(sample_yaml, cfg_unmanaged, "", "", "")
assert_true("unmanaged_dns_ok", merged2 ~= nil and err2 == nil, tostring(err2))
dump_yaml("04_unmanaged_dns_tproxy_v6", merged2)
assert_true("tproxy_port_present", merged2:find("tproxy-port: 7895", 1, true) ~= nil, "tproxy-port missing")
assert_true("tun_disabled_in_tproxy", merged2:find("tun:\n  enable: false", 1, true) ~= nil, "tun not disabled")
assert_true("upstream_dns_listen_v6", merged2:find('listen: ":7874"', 1, true) ~= nil, "listen not :7874")
assert_true("upstream_dns_fakeip_aligned",
	merged2:find('fake-ip-range: "198.18.0.1/16"', 1, true) ~= nil and
	merged2:find("198.19.0.1/16", 1, true) == nil,
	"unmanaged DNS fake-ip-range diverged from UCI/firewall")
assert_true("upstream_dns_kept_8888", merged2:find("8.8.8.8", 1, true) ~= nil, "upstream nameserver lost")

local cfg_v6_managed = {
	proxy_mode = "fake-ip-tun",
	ipv6 = "1",
	dns_manage = "1",
	dns_port = "7874",
	fake_ip_range = "198.18.0.1/16",
	fake_ip_range6 = "fc00::/18",
}
local merged_v6, err_v6 = ym.merge(sample_yaml, cfg_v6_managed, "", "", "")
assert_true("managed_v6_dns_ok", merged_v6 ~= nil and err_v6 == nil, tostring(err_v6))
dump_yaml("05_managed_v6", merged_v6)
assert_true("managed_v6_fakeip6", merged_v6:find('fake-ip-range6: "fc00::/18"', 1, true) ~= nil, "managed fake-ip-range6 missing")
assert_true("mihomo_emits_external_ui", merged_v6:find("external-ui:", 1, true) ~= nil, "mihomo should emit external-ui")

-- 7. Dual-core: Concord mode omits external-ui while preserving routing-mark & TUN/DNS invariants
local cfg_concord = {
	core_type = "concord",
	proxy_mode = "fake-ip-tun",
	tun_stack = "mixed",
	ipv6 = "1",
	dns_manage = "1",
	dns_port = "7874",
	fake_ip_range = "198.18.0.1/16",
	fake_ip_range6 = "fc00::/18",
}
local merged_cc, err_cc = ym.merge(sample_yaml, cfg_concord, "", "", "")
assert_true("concord_merge_ok", merged_cc ~= nil and err_cc == nil, tostring(err_cc))
dump_yaml("06_concord_tun", merged_cc)
assert_true("concord_omits_external_ui", merged_cc:find("external-ui:", 1, true) == nil, "concord must omit external-ui")
assert_true("concord_keeps_routing_mark", merged_cc:find("routing-mark: 6666", 1, true) ~= nil, "concord must preserve routing-mark: 6666")
assert_true("concord_keeps_tun_dev", merged_cc:find('device: "retuor0"', 1, true) ~= nil, "concord must preserve retuor0")

print(string.format("test_yaml_merge: %d passed, %d failed", passed, failed))
if failed > 0 then os.exit(1) end
