#!/usr/bin/lua
-- Security & validation unit tests for /usr/libexec/rpcd/luci.retuor
-- Covers filename/URL/UA/custom sandbox, URL token masking (R-08), and bounded tail log reading (R-16).

local repo = arg[1] or "."
local rpcd_path = repo .. "/luci-app-retuor/root/usr/libexec/rpcd/luci.retuor"

local saved_arg = arg
arg = { [0] = rpcd_path, [1] = "--test-exports" }
local exp = dofile(rpcd_path)
arg = saved_arg

local passed, failed = 0, 0
local function check(name, cond, msg)
	if cond then
		passed = passed + 1
	else
		failed = failed + 1
		io.stderr:write(string.format("FAIL [%s]: %s\n", name, msg or "assertion failed"))
	end
end

-- 1. Config filename whitelist & traversal/injection rejection
check("cfg_valid_yaml", exp.valid_config_name("yunfan.yaml"))
check("cfg_valid_yml", exp.valid_config_name("sub_01-prod.yml"))
check("cfg_reject_traversal", not exp.valid_config_name("../shadow.yaml"))
check("cfg_reject_slash", not exp.valid_config_name("a/b.yaml"))
check("cfg_reject_dotfile", not exp.valid_config_name(".hidden.yaml"))
check("cfg_reject_quote_injection", not exp.valid_config_name("a';id;'.yaml"))
check("cfg_reject_cmd_sub", not exp.valid_config_name("$(reboot).yaml"))
check("cfg_reject_non_yaml", not exp.valid_config_name("yunfan.sh"))
check("cfg_reject_nul", not exp.valid_config_name("a\0b.yaml"))

-- 2. Subscription name validation
check("sub_valid", exp.valid_sub_name("yunfan_main-1"))
check("sub_reject_space", not exp.valid_sub_name("bad name"))
check("sub_reject_traversal", not exp.valid_sub_name(".."))
check("sub_reject_shell", not exp.valid_sub_name("a;rm"))

-- 3. HTTPS URL validation
check("url_valid_https", exp.valid_https_url("https://sub.example.com/api/v1/client?token=abc_123&flag=clash"))
check("url_reject_http", not exp.valid_https_url("http://sub.example.com/a"))
check("url_reject_space_inject", not exp.valid_https_url("https://sub.example.com/a $(id)"))
check("url_reject_newline", not exp.valid_https_url("https://sub.example.com/a\nreboot"))
check("url_reject_file", not exp.valid_https_url("file:///etc/shadow"))

-- 4. User-Agent validation
check("ua_valid", exp.valid_ua("clash-verge/v2.4.5"))
check("ua_reject_quote", not exp.valid_ua("clash'$(id)"))
check("ua_reject_backtick", not exp.valid_ua("clash`id`"))

-- 5. Custom file key sandbox
check("custom_rules", exp.valid_custom_key("rules"))
check("custom_override", exp.valid_custom_key("override"))
check("custom_reject_etc", not exp.valid_custom_key("/etc/shadow"))
check("custom_reject_other", not exp.valid_custom_key("config"))

-- 6. shellquote safety
check("shellquote_basic", exp.shellquote("a'b") == "'a'\\''b'")

-- 7. R-08: Subscription URL token masking
check("mask_url_hides_token",
	exp.mask_url("https://sub.example.com/api/v1/sub?token=SUPER_SECRET_123") == "https://sub.example.com/***")
check("mask_url_empty", exp.mask_url("") == "")

-- 8. Dual-core helpers
check("core_normalize_mihomo", exp.normalize_core_type("mihomo") == "mihomo")
check("core_normalize_concord", exp.normalize_core_type("concord") == "concord")
check("core_normalize_unknown_defaults", exp.normalize_core_type("meow") == "mihomo")
check("core_version_base_strips_plus", exp.version_base("v0.1.0+3") == "v0.1.0")
check("core_version_base_plain", exp.version_base("v1.19.34") == "v1.19.34")

-- 9. R-16: Bounded tail reader never loads more than max_bytes
local tmp_log = "/tmp/retuor-test-tail.log"
local f = io.open(tmp_log, "wb")
for i = 1, 2000 do
	f:write(string.format("line-%04d: %s\n", i, string.rep("x", 60)))
end
f:close()
local tail = exp.read_file_tail(tmp_log, 4096)
os.remove(tmp_log)
check("tail_bounded_size", #tail <= 4096 and #tail > 0)
check("tail_has_last_line", tail:find("line-2000:", 1, true) ~= nil)
check("tail_dropped_first_line", tail:find("line-0001:", 1, true) == nil)

print(string.format("test_rpcd: %d passed, %d failed", passed, failed))
if failed > 0 then os.exit(1) end
