#!/usr/bin/lua
-- Pure Lua 5.1 structural YAML merger for luci-app-retuor.
-- Zero Ruby, zero unsafe deserialization, zero shell interpolation.
-- Guarantees:
--   - Preserves leading comments, YAML anchors/aliases, and emoji proxy-group names.
--   - Protects ALL UI/firewall-managed keys from being hijacked by override.yaml.
--   - Handles block, empty, null, commented, single-line & multi-line flow `rules:` sequences cleanly.
--   - Rejects malformed flow sequences or multi-document YAML instead of emitting corrupt output.

local M = {}

local function read_file(path)
	local f = io.open(path, "rb")
	if not f then return nil end
	local data = f:read("*a")
	f:close()
	return data
end

local function write_file(path, content)
	local f, err = io.open(path, "wb")
	if not f then return nil, err end
	f:write(content)
	f:close()
	return true
end

local function trim(s)
	return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

local function normalize_newlines(text)
	if not text then return "" end
	if text:sub(1, 3) == "\239\187\191" then
		text = text:sub(4)
	end
	return (text:gsub("\r\n", "\n"):gsub("\r", "\n"))
end

-- Produce a safe YAML double-quoted scalar.
local function yaml_quote(s)
	s = tostring(s or "")
	local escaped = s
		:gsub("\\", "\\\\")
		:gsub('"', '\\"')
		:gsub("\n", "\\n")
		:gsub("\r", "\\r")
		:gsub("\t", "\\t")
		:gsub("[%z\1-\8\11\12\14-\31]", "")
	return '"' .. escaped .. '"'
end
M.yaml_quote = yaml_quote

local function to_bool(val, default)
	if val == nil or val == "" then return default end
	local s = tostring(val):lower()
	if s == "1" or s == "true" or s == "yes" or s == "on" then return true end
	if s == "0" or s == "false" or s == "no" or s == "off" then return false end
	return default
end

local function to_port(val, default)
	local n = tonumber(val)
	if n and n >= 1 and n <= 65535 and math.floor(n) == n then
		return n
	end
	return default
end

local function split_lines(text)
	local lines = {}
	text = normalize_newlines(text)
	if text == "" then return lines end
	if text:sub(-1) ~= "\n" then text = text .. "\n" end
	for line in text:gmatch("([^\n]*)\n") do
		lines[#lines + 1] = line
	end
	return lines
end

-- Strip an unquoted trailing `# comment` from a YAML line fragment.
local function strip_inline_comment(s)
	local in_sq, in_dq, esc = false, false, false
	for i = 1, #s do
		local c = s:sub(i, i)
		if esc then
			esc = false
		elseif in_dq then
			if c == "\\" then esc = true
			elseif c == '"' then in_dq = false end
		elseif in_sq then
			if c == "'" then
				if s:sub(i + 1, i + 1) == "'" then
					esc = true
				else
					in_sq = false
				end
			end
		else
			if c == '"' then
				in_dq = true
			elseif c == "'" then
				in_sq = true
			elseif c == "#" and (i == 1 or s:sub(i - 1, i - 1):match("%s")) then
				return trim(s:sub(1, i - 1))
			end
		end
	end
	return trim(s)
end
M.strip_inline_comment = strip_inline_comment

-- Parse a YAML flow sequence `[ ... ]` (single-line or multi-line) into a list of rule strings.
-- Returns list, nil on success; nil, err on malformed syntax.
local function parse_flow_sequence(raw)
	local s = trim(raw)
	if s:sub(1, 1) ~= "[" then
		return nil, "flow sequence must start with ["
	end

	-- Find matching closing ']' outside quotes
	local in_sq, in_dq, esc = false, false, false
	local depth = 0
	local close_pos = nil
	for i = 1, #s do
		local c = s:sub(i, i)
		if esc then
			esc = false
		elseif in_dq then
			if c == "\\" then esc = true
			elseif c == '"' then in_dq = false end
		elseif in_sq then
			if c == "'" then
				if s:sub(i + 1, i + 1) == "'" then esc = true else in_sq = false end
			end
		else
			if c == '"' then in_dq = true
			elseif c == "'" then in_sq = true
			elseif c == "[" then depth = depth + 1
			elseif c == "]" then
				depth = depth - 1
				if depth == 0 then
					close_pos = i
					break
				end
			end
		end
	end

	if not close_pos then
		return nil, "unclosed flow sequence in rules"
	end

	local trailing = strip_inline_comment(s:sub(close_pos + 1))
	if trailing ~= "" then
		return nil, "unexpected trailing content after flow sequence: " .. trailing
	end

	local inner = trim(s:sub(2, close_pos - 1))
	if inner == "" then
		return {}, nil
	end

	-- Split top-level comma-separated items respecting quotes and nested brackets
	local items = {}
	local cur = {}
	in_sq, in_dq, esc = false, false, false
	local nest = 0
	local function flush_item()
		local val = trim(table.concat(cur))
		cur = {}
		if val ~= "" then
			items[#items + 1] = val
		end
	end

	for i = 1, #inner do
		local c = inner:sub(i, i)
		if esc then
			cur[#cur + 1] = c
			esc = false
		elseif in_dq then
			cur[#cur + 1] = c
			if c == "\\" then esc = true
			elseif c == '"' then in_dq = false end
		elseif in_sq then
			cur[#cur + 1] = c
			if c == "'" then
				if inner:sub(i + 1, i + 1) == "'" then esc = true else in_sq = false end
			end
		else
			if c == '"' then
				in_dq = true
				cur[#cur + 1] = c
			elseif c == "'" then
				in_sq = true
				cur[#cur + 1] = c
			elseif c == "[" or c == "{" then
				nest = nest + 1
				cur[#cur + 1] = c
			elseif c == "]" or c == "}" then
				nest = nest - 1
				cur[#cur + 1] = c
			elseif c == "," and nest == 0 then
				flush_item()
			else
				cur[#cur + 1] = c
			end
		end
	end
	flush_item()
	return items, nil
end
M.parse_flow_sequence = parse_flow_sequence

-- Detect a column-0 YAML mapping key, e.g. `proxy-groups:` or `"dns":`.
local function parse_top_key(line)
	if line == "" then return nil end
	local first = line:sub(1, 1)
	if first == " " or first == "\t" or first == "#" or first == "-" then
		return nil
	end
	if line:match("^%-%-%-%s*$") or line:match("^%.%.%.%s*$") then
		return nil
	end
	local key, rest = line:match("^([A-Za-z0-9_][A-Za-z0-9_.%-]*):(.*)$")
	if key then return key, rest end
	key, rest = line:match('^"([^"]+)":(.*)$')
	if key then return key, rest end
	key, rest = line:match("^'([^']+)':(.*)$")
	if key then return key, rest end
	return nil
end
M.parse_top_key = parse_top_key

-- Split YAML text into ordered top-level sections. Rejects multi-document YAML mid-file.
local function split_sections(text)
	local lines = split_lines(text)
	local sections = {}
	local current = { key = nil, rest = nil, lines = {} }
	sections[1] = current
	local seen_key = false

	for _, line in ipairs(lines) do
		if line:match("^%-%-%-%s*$") then
			if seen_key then
				return nil, "multi-document YAML (mid-file '---') is not supported"
			end
			-- Leading document start marker: omit cleanly
		elseif line:match("^%.%.%.%s*$") then
			if seen_key then
				break
			end
		else
			local key, rest = parse_top_key(line)
			if key then
				seen_key = true
				current = { key = key, rest = rest, lines = { line } }
				sections[#sections + 1] = current
			else
				current.lines[#current.lines + 1] = line
			end
		end
	end
	return sections, nil
end
M.split_sections = split_sections

local function extract_rule_lines(text)
	local out = {}
	for _, line in ipairs(split_lines(text)) do
		local t = trim(line)
		if t ~= "" and not t:match("^#") and not t:match("^rules:%s*$") then
			local body = t:match("^%-%s*(.+)$")
			if body and body ~= "" then
				body = body:gsub("[%z\r\n]", "")
				if body ~= "" then
					out[#out + 1] = "  - " .. body
				end
			end
		end
	end
	return out
end
M.extract_rule_lines = extract_rule_lines

local function extract_ilink_managed_rules(text)
	local out = {}
	local active = false
	for _, line in ipairs(split_lines(text)) do
		local t = trim(line)
		if t == "# ILINK-MANAGED-BEGIN" then
			active = true
		elseif t == "# ILINK-MANAGED-END" then
			active = false
		elseif active then
			local body = t:match("^%-%s*(.+)$")
			if body and body ~= "" then
				body = body:gsub("[%z\r\n]", "")
				if body ~= "" then
					out[#out + 1] = "  - " .. body
				end
			end
		end
	end
	return out
end
M.extract_ilink_managed_rules = extract_ilink_managed_rules

local function build_list_block(indent, items)
	local lines = {}
	for _, item in ipairs(items or {}) do
		local v = trim(item)
		if v ~= "" then
			lines[#lines + 1] = indent .. "- " .. yaml_quote(v)
		end
	end
	return lines
end

-- Patch an existing upstream `dns:` section (when dns_manage == 0) so listen,
-- enhanced-mode, AND fake-ip-range remain 100% aligned with fw.sh!
local function patch_upstream_dns(section_lines, dns_port, is_fakeip, ipv6, fake_ip_range)
	local out = { "dns:" }
	local has_enable, has_listen, has_enhanced, has_fip = false, false, false, false
	local listen_val = (ipv6 and ":" or "0.0.0.0:") .. tostring(dns_port)
	local fip_range = trim(fake_ip_range)
	if fip_range == "" then fip_range = "198.18.0.1/16" end

	for i = 2, #section_lines do
		local line = section_lines[i]
		local indent, subkey = line:match("^([ \t]+)([A-Za-z0-9_%-]+):(.*)$")
		if indent and #indent <= 4 then
			if subkey == "enable" then
				out[#out + 1] = indent .. "enable: true"
				has_enable = true
			elseif subkey == "listen" then
				out[#out + 1] = indent .. "listen: " .. yaml_quote(listen_val)
				has_listen = true
			elseif subkey == "enhanced-mode" then
				out[#out + 1] = indent .. "enhanced-mode: " .. (is_fakeip and "fake-ip" or "redir-host")
				has_enhanced = true
			elseif subkey == "fake-ip-range" and is_fakeip then
				out[#out + 1] = indent .. "fake-ip-range: " .. yaml_quote(fip_range)
				has_fip = true
			else
				out[#out + 1] = line
			end
		else
			out[#out + 1] = line
		end
	end
	local ins = 2
	if not has_enable then table.insert(out, ins, "  enable: true"); ins = ins + 1 end
	if not has_listen then table.insert(out, ins, "  listen: " .. yaml_quote(listen_val)); ins = ins + 1 end
	if not has_enhanced then
		table.insert(out, ins, "  enhanced-mode: " .. (is_fakeip and "fake-ip" or "redir-host"))
		ins = ins + 1
	end
	if is_fakeip and not has_fip then
		table.insert(out, ins, "  fake-ip-range: " .. yaml_quote(fip_range))
	end
	return out
end

local function build_managed_header(cfg)
	local core_type = tostring(cfg.core_type or "mihomo"):lower()
	if core_type ~= "concord" then core_type = "mihomo" end
	local proxy_mode = cfg.proxy_mode or "fake-ip-tun"
	local is_tun = (proxy_mode == "fake-ip-tun" or proxy_mode == "redir-host-tun")
	local is_fakeip = (proxy_mode == "fake-ip-tun" or proxy_mode == "tproxy")
	local tun_stack = cfg.tun_stack or "system"
	if tun_stack ~= "system" and tun_stack ~= "gvisor" and tun_stack ~= "mixed" then
		tun_stack = "system"
	end

	local mixed_port = to_port(cfg.mixed_port, 7890)
	local tproxy_port = to_port(cfg.tproxy_port, 7895)
	local dns_port = to_port(cfg.dns_port, 7874)
	local controller_port = to_port(cfg.controller_port, 9090)
	local controller_bind = cfg.controller_bind or "lan-guarded"
	local bind_host = (controller_bind == "loopback") and "127.0.0.1" or "0.0.0.0"

	local ipv6 = to_bool(cfg.ipv6, false)
	local allow_lan = to_bool(cfg.allow_lan, true)
	local log_level = cfg.log_level or "warning"
	if log_level ~= "silent" and log_level ~= "error" and log_level ~= "warning"
		and log_level ~= "info" and log_level ~= "debug" then
		log_level = "warning"
	end

	local lines = {
		"# Generated by luci-app-retuor — do not edit /tmp/retuor/config.yaml directly",
		"mixed-port: " .. tostring(mixed_port),
	}
	if not is_tun then
		lines[#lines + 1] = "tproxy-port: " .. tostring(tproxy_port)
	end
	lines[#lines + 1] = "allow-lan: " .. (allow_lan and "true" or "false")
	lines[#lines + 1] = "bind-address: " .. yaml_quote(allow_lan and "*" or "127.0.0.1")
	lines[#lines + 1] = "ipv6: " .. (ipv6 and "true" or "false")
	lines[#lines + 1] = "log-level: " .. yaml_quote(log_level)
	lines[#lines + 1] = "unified-delay: true"
	lines[#lines + 1] = "tcp-concurrent: true"
	lines[#lines + 1] = "find-process-mode: off"
	lines[#lines + 1] = "routing-mark: 6666"
	lines[#lines + 1] = "external-controller: " .. yaml_quote(bind_host .. ":" .. tostring(controller_port))
	if core_type ~= "concord" then
		lines[#lines + 1] = "external-ui: " .. yaml_quote("/usr/share/retuor/ui/zashboard")
	end
	lines[#lines + 1] = "secret: " .. yaml_quote(cfg.controller_secret or "")
	lines[#lines + 1] = "external-controller-cors:"
	lines[#lines + 1] = "  allow-private-network: false"
	lines[#lines + 1] = "  allow-origins:"
	lines[#lines + 1] = '    - "*"'

	if to_bool(cfg.proxy_auth, false) and trim(cfg.auth_user) ~= "" and trim(cfg.auth_pass) ~= "" then
		lines[#lines + 1] = "authentication:"
		lines[#lines + 1] = "  - " .. yaml_quote(trim(cfg.auth_user) .. ":" .. trim(cfg.auth_pass))
	end

	lines[#lines + 1] = "profile:"
	lines[#lines + 1] = "  store-selected: true"
	lines[#lines + 1] = "  store-fake-ip: true"

	lines[#lines + 1] = "tun:"
	if is_tun then
		lines[#lines + 1] = "  enable: true"
		lines[#lines + 1] = "  stack: " .. yaml_quote(tun_stack)
		lines[#lines + 1] = '  device: "retuor0"'
		lines[#lines + 1] = "  auto-route: false"
		lines[#lines + 1] = "  auto-detect-interface: true"
		lines[#lines + 1] = "  strict-route: false"
		lines[#lines + 1] = "  dns-hijack:"
		lines[#lines + 1] = '    - "any:53"'
		lines[#lines + 1] = '    - "tcp://any:53"'
	else
		lines[#lines + 1] = "  enable: false"
	end

	if to_bool(cfg.dns_manage, true) then
		local fake_ip_range = trim(cfg.fake_ip_range)
		if fake_ip_range == "" then fake_ip_range = "198.18.0.1/16" end
		local def_ns = (type(cfg.default_nameserver) == "table" and #cfg.default_nameserver > 0)
			and cfg.default_nameserver or { "223.5.5.5", "119.29.29.29" }
		local ns = (type(cfg.nameserver) == "table" and #cfg.nameserver > 0)
			and cfg.nameserver or { "https://dns.alidns.com/dns-query", "https://doh.pub/dns-query" }
		local fb = (type(cfg.fallback) == "table" and #cfg.fallback > 0)
			and cfg.fallback or { "https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query" }
		local fip_filter = (type(cfg.fake_ip_filter) == "table" and #cfg.fake_ip_filter > 0)
			and cfg.fake_ip_filter or { "*.lan", "*.local", "*.ddnsto.com", "time.*.com", "ntp.*.com" }

		lines[#lines + 1] = "dns:"
		lines[#lines + 1] = "  enable: true"
		lines[#lines + 1] = "  listen: " .. yaml_quote((ipv6 and ":" or "0.0.0.0:") .. tostring(dns_port))
		lines[#lines + 1] = "  ipv6: " .. (ipv6 and "true" or "false")
		lines[#lines + 1] = "  enhanced-mode: " .. (is_fakeip and "fake-ip" or "redir-host")
		lines[#lines + 1] = "  fake-ip-range: " .. yaml_quote(fake_ip_range)
		if is_fakeip and ipv6 then
			local fake_ip_range6 = trim(cfg.fake_ip_range6)
			if fake_ip_range6 == "" then fake_ip_range6 = "fc00::/18" end
			lines[#lines + 1] = "  fake-ip-range6: " .. yaml_quote(fake_ip_range6)
		end
		lines[#lines + 1] = "  respect-rules: " .. (to_bool(cfg.respect_rules, true) and "true" or "false")
		lines[#lines + 1] = "  default-nameserver:"
		for _, l in ipairs(build_list_block("    ", def_ns)) do lines[#lines + 1] = l end
		lines[#lines + 1] = "  nameserver:"
		for _, l in ipairs(build_list_block("    ", ns)) do lines[#lines + 1] = l end
		lines[#lines + 1] = "  fallback:"
		for _, l in ipairs(build_list_block("    ", fb)) do lines[#lines + 1] = l end
		if is_fakeip then
			lines[#lines + 1] = "  fake-ip-filter:"
			for _, l in ipairs(build_list_block("    ", fip_filter)) do lines[#lines + 1] = l end
		end
	end

	return lines
end

-- All UI/firewall-managed keys that BOTH upstream subscriptions AND override.yaml are prevented from hijacking.
local MANAGED_KEYS = {
	["port"] = true,
	["socks-port"] = true,
	["mixed-port"] = true,
	["redir-port"] = true,
	["tproxy-port"] = true,
	["allow-lan"] = true,
	["bind-address"] = true,
	["ipv6"] = true,
	["log-level"] = true,
	["routing-mark"] = true,
	["external-controller"] = true,
	["external-controller-tls"] = true,
	["external-ui"] = true,
	["external-ui-name"] = true,
	["external-ui-url"] = true,
	["secret"] = true,
	["external-controller-cors"] = true,
	["authentication"] = true,
	["profile"] = true,
	["tun"] = true,
}

-- Header-only defaults that override.yaml IS allowed to customize safely (non-security tuning)
local OVERRIDE_ALLOWED_HEADER_KEYS = {
	["unified-delay"] = true,
	["tcp-concurrent"] = true,
	["find-process-mode"] = true,
}

-- Merge a `rules:` section safely with prepended custom_rules (handles block, empty, null, flow).
local function merge_rules_section(sec, custom_rules)
	local rest_clean = strip_inline_comment(sec.rest or "")

	-- Always validate flow sequence syntax even if custom_rules is empty
	if rest_clean:sub(1, 1) == "[" then
		local combined = { rest_clean }
		for i = 2, #sec.lines do
			local cl = strip_inline_comment(sec.lines[i])
			if cl ~= "" then
				combined[#combined + 1] = cl
			end
		end
		local items, err = parse_flow_sequence(table.concat(combined, " "))
		if not items then
			return nil, err
		end
		if #custom_rules == 0 then
			return sec.lines, nil
		end
		local out = { "rules:" }
		for _, r in ipairs(custom_rules) do out[#out + 1] = r end
		for _, item in ipairs(items) do
			out[#out + 1] = "  - " .. item
		end
		return out, nil
	end

	if #custom_rules == 0 then
		return sec.lines, nil
	end

	local out = { "rules:" }
	for _, r in ipairs(custom_rules) do out[#out + 1] = r end

	-- Case 1: `rules:` (empty rest -> normal block sequence in subsequent lines)
	if rest_clean == "" then
		for i = 2, #sec.lines do
			out[#out + 1] = sec.lines[i]
		end
		return out, nil
	end

	-- Case 2: `rules: null` or `rules: ~`
	if rest_clean == "null" or rest_clean == "~" then
		return out, nil
	end

	-- Unsupported non-sequence syntax on `rules:` line -> fail closed!
	return nil, "unsupported rules syntax: " .. rest_clean
end

-- Main pure-function merge:
-- merge(source_yaml, cfg, custom_rules_text, override_yaml_text, ilink_rules_text) -> string|nil, err
function M.merge(source_yaml, cfg, custom_rules_text, override_yaml_text, ilink_rules_text)
	cfg = cfg or {}
	local dns_manage = to_bool(cfg.dns_manage, true)
	local proxy_mode = cfg.proxy_mode or "fake-ip-tun"
	local is_fakeip = (proxy_mode == "fake-ip-tun" or proxy_mode == "tproxy")
	local dns_port = to_port(cfg.dns_port, 7874)
	local ipv6 = to_bool(cfg.ipv6, false)
	local fake_ip_range = trim(cfg.fake_ip_range)
	if fake_ip_range == "" then fake_ip_range = "198.18.0.1/16" end

	local src_sections, src_err = split_sections(source_yaml or "")
	if not src_sections then
		return nil, src_err
	end

	-- Collect custom rules (deduplicated, preserving order)
	local custom_rules = {}
	local seen_rule = {}
	if to_bool(cfg.enable_custom_rules, true) then
		if custom_rules_text and custom_rules_text ~= "" then
			for _, r in ipairs(extract_rule_lines(custom_rules_text)) do
				if not seen_rule[r] then
					seen_rule[r] = true
					custom_rules[#custom_rules + 1] = r
				end
			end
		end
		if to_bool(cfg.ilink_compat_rules, true) and ilink_rules_text and ilink_rules_text ~= "" then
			for _, r in ipairs(extract_ilink_managed_rules(ilink_rules_text)) do
				if not seen_rule[r] then
					seen_rule[r] = true
					custom_rules[#custom_rules + 1] = r
				end
			end
		end
	end

	-- Parse optional override top-level sections, strictly blocking managed security/firewall keys
	local override_map = {}
	local override_order = {}
	if to_bool(cfg.enable_override, false) and override_yaml_text and trim(override_yaml_text) ~= "" then
		local ov_sections, ov_err = split_sections(override_yaml_text)
		if not ov_sections then
			return nil, "override.yaml: " .. tostring(ov_err)
		end
		for _, sec in ipairs(ov_sections) do
			if sec.key then
				local blocked = MANAGED_KEYS[sec.key] or (sec.key == "dns" and dns_manage)
				if not blocked then
					if not override_map[sec.key] then
						override_order[#override_order + 1] = sec.key
					end
					override_map[sec.key] = sec.lines
				end
			end
		end
	end

	local out = {}
	local function emit(lines)
		for _, l in ipairs(lines) do
			out[#out + 1] = l
		end
	end

	-- 1. Emit managed header (only OVERRIDE_ALLOWED_HEADER_KEYS may be replaced by override.yaml)
	local header_lines = build_managed_header(cfg)
	if next(override_map) ~= nil then
		local h_sections = split_sections(table.concat(header_lines, "\n"))
		for _, sec in ipairs(h_sections) do
			if not sec.key or not (OVERRIDE_ALLOWED_HEADER_KEYS[sec.key] and override_map[sec.key]) then
				emit(sec.lines)
			end
		end
	else
		emit(header_lines)
	end

	-- 2. Emit upstream sections (preserving leading comments, anchors, proxies, proxy-groups, providers)
	local has_rules_section = false
	local has_dns_section = false

	for _, sec in ipairs(src_sections) do
		local k = sec.key
		if not k then
			-- Preserve non-empty leading comments from source YAML
			for _, l in ipairs(sec.lines) do
				if trim(l):match("^#") then
					out[#out + 1] = l
				end
			end
		elseif MANAGED_KEYS[k] or OVERRIDE_ALLOWED_HEADER_KEYS[k] then
			-- Replaced by managed header (or allowed override)
		elseif override_map[k] then
			-- Emitted from override.yaml below
		elseif k == "dns" then
			has_dns_section = true
			if not dns_manage then
				emit(patch_upstream_dns(sec.lines, dns_port, is_fakeip, ipv6, fake_ip_range))
			end
		elseif k == "rules" then
			has_rules_section = true
			local merged_rules, r_err = merge_rules_section(sec, custom_rules)
			if not merged_rules then
				return nil, r_err
			end
			emit(merged_rules)
		else
			emit(sec.lines)
		end
	end

	-- If dns_manage == 0 but source config had no dns block at all, emit minimal aligned DNS
	if not dns_manage and not has_dns_section and not override_map["dns"] then
		local min_dns = {
			"dns:",
			"  enable: true",
			"  listen: " .. yaml_quote((ipv6 and ":" or "0.0.0.0:") .. tostring(dns_port)),
			"  enhanced-mode: " .. (is_fakeip and "fake-ip" or "redir-host"),
		}
		if is_fakeip then
			min_dns[#min_dns + 1] = "  fake-ip-range: " .. yaml_quote(fake_ip_range)
		end
		min_dns[#min_dns + 1] = "  nameserver:"
		min_dns[#min_dns + 1] = '    - "223.5.5.5"'
		min_dns[#min_dns + 1] = '    - "119.29.29.29"'
		emit(min_dns)
	end

	-- If source had no `rules:` section at all and we have custom rules, append them
	if not has_rules_section and #custom_rules > 0 and not override_map["rules"] then
		out[#out + 1] = "rules:"
		emit(custom_rules)
	end

	-- 3. Emit override.yaml sections (if override contains `rules`, also prepend custom rules safely)
	for _, k in ipairs(override_order) do
		if k == "rules" and #custom_rules > 0 then
			local ov_sec = { key = "rules", rest = override_map[k][1]:match("^[^:]+:(.*)$") or "", lines = override_map[k] }
			local merged_ov_rules, r_err = merge_rules_section(ov_sec, custom_rules)
			if not merged_ov_rules then
				return nil, "override.yaml: " .. tostring(r_err)
			end
			emit(merged_ov_rules)
		else
			emit(override_map[k])
		end
	end

	return table.concat(out, "\n") .. "\n", nil
end

-- Parse `uci -q show retuor` output into a flat config table (supports option & list).
local function parse_uci_show(raw)
	local cfg = {}
	for _, line in ipairs(split_lines(raw)) do
		local key, val = line:match("^retuor%.main%.([A-Za-z0-9_]+)=(.+)$")
		if key and val then
			local items = {}
			local i = 1
			local len = #val
			while i <= len do
				while i <= len and val:sub(i, i) == " " do i = i + 1 end
				if i > len then break end
				if val:sub(i, i) == "'" then
					i = i + 1
					local buf = {}
					while i <= len do
						if val:sub(i, i + 3) == "'\\''" then
							buf[#buf + 1] = "'"
							i = i + 4
						elseif val:sub(i, i) == "'" then
							i = i + 1
							break
						else
							buf[#buf + 1] = val:sub(i, i)
							i = i + 1
						end
					end
					items[#items + 1] = table.concat(buf)
				else
					local j = val:find(" ", i, true) or (len + 1)
					items[#items + 1] = val:sub(i, j - 1)
					i = j + 1
				end
			end
			if key == "default_nameserver" or key == "nameserver"
				or key == "fallback" or key == "fake_ip_filter"
				or key == "lan_ac_ips" or key == "bypass_ports" then
				cfg[key] = items
			else
				cfg[key] = items[1] or ""
			end
		end
	end
	return cfg
end
M.parse_uci_show = parse_uci_show

local function load_uci_config()
	local h = io.popen("/sbin/uci -q show retuor 2>/dev/null")
	if not h then return {} end
	local raw = h:read("*a") or ""
	h:close()
	return parse_uci_show(raw)
end

-- CLI entrypoint: yaml_merge.lua <input_yaml> <output_yaml>
local is_cli = arg and arg[0] and (arg[0] == "yaml_merge.lua" or arg[0]:match("[/\\]yaml_merge%.lua$"))
if is_cli and arg[1] and arg[2] then
	local src_path = arg[1]
	local dst_path = arg[2]
	local src = read_file(src_path)
	if not src then
		io.stderr:write("retuor: cannot read source config: " .. tostring(src_path) .. "\n")
		os.exit(1)
	end
	local cfg = load_uci_config()
	local custom_rules = read_file("/etc/retuor/custom/rules.list")
	local override_yaml = read_file("/etc/retuor/custom/override.yaml")
	local ilink_rules = read_file("/etc/openclash/custom/openclash_custom_rules.list")
	local merged, merge_err = M.merge(src, cfg, custom_rules, override_yaml, ilink_rules)
	if not merged then
		io.stderr:write("retuor: yaml_merge failed: " .. tostring(merge_err) .. "\n")
		os.exit(1)
	end
	local ok, err = write_file(dst_path, merged)
	if not ok then
		io.stderr:write("retuor: cannot write merged config: " .. tostring(err) .. "\n")
		os.exit(1)
	end
	os.exit(0)
end

return M
