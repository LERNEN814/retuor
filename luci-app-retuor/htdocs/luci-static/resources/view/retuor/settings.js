'use strict';
'require view';
'require form';
'require rpc';
'require uci';
'require ui';

var callStatus = rpc.declare({
	object: 'luci.retuor',
	method: 'status',
	expect: {}
});

var callReadCustom = rpc.declare({
	object: 'luci.retuor',
	method: 'read_custom',
	params: [ 'file' ],
	expect: {}
});

var callSaveCustom = rpc.declare({
	object: 'luci.retuor',
	method: 'save_custom',
	params: [ 'file', 'content' ],
	expect: {}
});

var callResetSecret = rpc.declare({
	object: 'luci.retuor',
	method: 'reset_secret',
	expect: {}
});

var callUpdateCore = rpc.declare({
	object: 'luci.retuor',
	method: 'update_core',
	params: [ 'core' ],
	expect: {}
});

var callUpdateCnIp = rpc.declare({
	object: 'luci.retuor',
	method: 'update_cn_ip',
	expect: {}
});

var callMigrate = rpc.declare({
	object: 'luci.retuor',
	method: 'migrate_openclash',
	params: [ 'overwrite' ],
	expect: {}
});

var callServiceAction = rpc.declare({
	object: 'luci.retuor',
	method: 'service_action',
	params: [ 'op' ],
	expect: {}
});

return view.extend({
	load: function() {
		return Promise.all([
			callStatus(),
			callReadCustom('rules'),
			callReadCustom('override')
		]);
	},

	render: function(loaded) {
		var st = loaded[0] || {};
		var rulesText = (loaded[1] && loaded[1].content) ? loaded[1].content : '';
		var overrideText = (loaded[2] && loaded[2].content) ? loaded[2].content : '';

		var m = new form.Map(
			'retuor',
			'Retuor 设置',
			'所有核心配置均收纳于此页面。保存并应用后先经 nft -c 预检再切换独立表 table inet retuor，绝不改写 /etc/config/dhcp。'
		);

		var s = m.section(form.NamedSection, 'main', 'retuor');
		s.anonymous = true;
		s.addremove = false;

		s.tab('proxy', '代理与网络');
		s.tab('dns', 'DNS 设置');
		s.tab('panel', '面板与端口');
		s.tab('rules', '自定义规则与覆写');
		s.tab('maintenance', '内核与维护');

		/* ==================== Tab 1: 代理与网络 ==================== */
		var o = s.taboption('proxy', form.Flag, 'enabled', '启用 Retuor 服务', '开机自启并在保存应用时拉起代理引擎。');
		o.rmempty = false;

		o = s.taboption('proxy', form.ListValue, 'proxy_mode', '透明代理模式',
			'NanoPi R3S 推荐使用 Fake-IP TUN（与现有习惯一致，稳定接管 TCP/UDP）。');
		o.value('fake-ip-tun', 'Fake-IP + TUN（推荐）');
		o.value('redir-host-tun', 'Redir-Host + TUN');
		o.value('tproxy', '纯 nftables TProxy（TCP + UDP）');
		o.default = 'fake-ip-tun';

		o = s.taboption('proxy', form.ListValue, 'tun_stack', 'TUN 协议栈',
			'Linux 6.6 内核下 system 栈吞吐最高、CPU 占用最低。');
		o.value('system', 'system（高性能推荐）');
		o.value('mixed', 'mixed（混合栈）');
		o.value('gvisor', 'gvisor（纯用户态）');
		o.default = 'system';
		o.depends('proxy_mode', 'fake-ip-tun');
		o.depends('proxy_mode', 'redir-host-tun');

		o = s.taboption('proxy', form.Flag, 'ipv6', '启用 IPv6 代理', '同时接管 IPv6 DNS 与转发流量。');
		o.default = '0';

		o = s.taboption('proxy', form.Flag, 'router_self_proxy', '代理路由器本机流量',
			'开启后路由器自身发起的外部请求（如 opkg、内核更新、工具体检）也将经由分流规则处理。');
		o.default = '1';

		o = s.taboption('proxy', form.Flag, 'bypass_cn_ip', '绕过中国大陆 IP',
			'在 nftables 层直接放行大陆 IPv4（当前共 ' + String(st.cn_ip_count || 0) + ' 条 CIDR），显著降低国内大流量对 Mihomo 的 CPU 占用。');
		o.default = '1';

		o = s.taboption('proxy', form.Flag, 'disable_quic', '拦截国外 UDP 443 (QUIC)',
			'仅作用于 LAN 入站且遵循下方局域网访问控制（豁免客户端不受影响）。');
		o.default = '1';

		o = s.taboption('proxy', form.ListValue, 'lan_ac_mode', '局域网访问控制',
			'白名单模式为空时自动 fail-closed（不代理任何 LAN 客户端），防止误配置导致全量代理。');
		o.value('off', '全部设备均走代理');
		o.value('black', '黑名单模式（列表内 IP 跳过代理与 QUIC 拦截）');
		o.value('white', '白名单模式（仅列表内 IP 走代理）');
		o.default = 'off';

		o = s.taboption('proxy', form.DynamicList, 'lan_ac_ips', '局域网控制 IP 列表',
			'支持 IPv4 与 IPv6（单个地址或 CIDR，例如 192.168.100.50、fd00::10/128）。开启 IPv6 且需豁免双栈设备时建议同时填写其 IPv6 地址。');
		o.datatype = 'or(cidr4,cidr6)';
		o.depends('lan_ac_mode', 'black');
		o.depends('lan_ac_mode', 'white');

		o = s.taboption('proxy', form.DynamicList, 'bypass_ports', '跳过代理的目标端口', '可选，例如填写 BT/PT 或专用直连端口。');
		o.datatype = 'port';

		/* ==================== Tab 2: DNS 设置 ==================== */
		o = s.taboption('dns', form.ListValue, 'dns_mode', 'DNS 接管方式',
			'所有模式均绝不持久化修改 /etc/config/dhcp，停用即恢复系统原 DNS，避免与 iStoreOS 向导或 SmartDNS 冲突。');
		o.value('nft-hijack', 'nftables 53 端口原子劫持（推荐）');
		o.value('dnsmasq-dropin', 'dnsmasq 临时 drop-in（/tmp/dnsmasq.d）');
		o.value('off', '不接管（由外部 SmartDNS / AdGuardHome 处理）');
		o.default = 'nft-hijack';

		o = s.taboption('dns', form.Value, 'dns_port', 'Mihomo DNS 监听端口');
		o.datatype = 'port';
		o.default = '7874';

		o = s.taboption('dns', form.Flag, 'dns_manage', '由 Retuor 托管配置中的 dns 段',
			'关闭时将保留订阅 YAML 自带的 dns 配置，仅自动对齐监听端口、enhanced-mode 与 Fake-IP 网段以保持与防火墙一致。');
		o.default = '1';

		o = s.taboption('dns', form.Value, 'fake_ip_range', 'Fake-IP 网段', '同时作为 Mihomo DNS 与 nftables 的唯一网段来源。');
		o.datatype = 'cidr4';
		o.default = '198.18.0.1/16';

		o = s.taboption('dns', form.Flag, 'respect_rules', '遵循分流规则解析 (respect-rules)');
		o.default = '1';
		o.depends('dns_manage', '1');

		o = s.taboption('dns', form.DynamicList, 'default_nameserver', 'Bootstrap DNS（用于解析 DoH 域名）');
		o.depends('dns_manage', '1');

		o = s.taboption('dns', form.DynamicList, 'nameserver', '国内/默认上游 DNS',
			'可填 DoH/UDP，也可直接指向 R3S 本机 SmartDNS（如 127.0.0.1:6053）。');
		o.depends('dns_manage', '1');

		o = s.taboption('dns', form.DynamicList, 'fallback', '国外解析上游 DNS');
		o.depends('dns_manage', '1');

		o = s.taboption('dns', form.DynamicList, 'fake_ip_filter', 'Fake-IP 过滤域名',
			'命中此列表的域名直接返回真实 IP（已默认内置 *.lan、*.ddnsto.com、NTP、STUN 等）。');
		o.depends('dns_manage', '1');

		/* ==================== Tab 3: 面板与端口 ==================== */
		o = s.taboption('panel', form.Value, 'mixed_port', '混合代理端口 (HTTP / SOCKS5)',
			'默认 7890，与 iLink 出口 IP 检测保持一致。');
		o.datatype = 'port';
		o.default = '7890';

		o = s.taboption('panel', form.Value, 'tproxy_port', 'TProxy 监听端口');
		o.datatype = 'port';
		o.default = '7895';

		o = s.taboption('panel', form.Flag, 'allow_lan', '允许局域网设备直连代理端口');
		o.default = '1';

		o = s.taboption('panel', form.ListValue, 'controller_bind', '控制器监听与访问保护',
			'lan-guarded 模式允许本机 iLink (127.0.0.1) 与局域网浏览器打开 Zashboard（局域网明文 HTTP），并在 nftables 层阻断一切 WAN 侧请求；公网访问请走 iLink/DDNSTO。');
		o.value('lan-guarded', '本机 + 局域网（WAN 侧防火墙阻断，推荐）');
		o.value('loopback', '仅本机 127.0.0.1（仅限 iLink / SSH 隧道）');
		o.value('all', '全部接口（不建议暴露公网）');
		o.default = 'lan-guarded';

		o = s.taboption('panel', form.Value, 'controller_port', 'External Controller 端口',
			'默认 9090，与 iLink 网关及内置 Zashboard 对齐。');
		o.datatype = 'port';
		o.default = '9090';

		o = s.taboption('panel', form.Value, 'controller_secret', 'Controller 访问密钥',
			'首次安装已自动随机生成；开启 iLink 联动时会自动同步到 /etc/ilink/clash_secret（不会暴露给只读 ACL）。');
		o.password = true;

		o = s.taboption('panel', form.Button, '_reset_secret', '重置随机密钥');
		o.inputtitle = '生成新密钥';
		o.inputstyle = 'apply';
		o.onclick = function() {
			if (!window.confirm('重置后需重启 Retuor 生效，已开启同步时会自动更新 iLink 密钥。确认继续？'))
				return;
			return callResetSecret().then(function(res) {
				if (res && res.ok) {
					ui.addNotification(null, E('p', '已生成新的 32 位随机密钥，重启服务后生效。'), 'info');
					window.location.reload();
				} else {
					ui.addNotification(null, E('p', (res && res.error) || '生成失败'), 'danger');
				}
			});
		};

		o = s.taboption('panel', form.Flag, 'proxy_auth', '启用 HTTP / SOCKS5 代理认证');
		o.default = '0';

		o = s.taboption('panel', form.Value, 'auth_user', '代理认证用户名');
		o.depends('proxy_auth', '1');

		o = s.taboption('panel', form.Value, 'auth_pass', '代理认证密码', '密钥不会明文写入任何日志文件。');
		o.password = true;
		o.depends('proxy_auth', '1');

		o = s.taboption('panel', form.ListValue, 'log_level', 'Mihomo 日志级别',
			'推荐 warning 以减少刷写频率。');
		o.value('silent', 'silent（静默）');
		o.value('error', 'error');
		o.value('warning', 'warning（推荐）');
		o.value('info', 'info');
		o.value('debug', 'debug');
		o.default = 'warning';

		/* ==================== Tab 4: 自定义规则与覆写 ==================== */
		o = s.taboption('rules', form.Flag, 'enable_custom_rules', '启用前置自定义规则',
			'在订阅规则之前插入下列规则；保留 # ILINK-MANAGED-BEGIN/END 块即可兼容 iLink 规则联动。');
		o.default = '1';

		o = s.taboption('rules', form.TextValue, '_custom_rules', '前置规则内容 (/etc/retuor/custom/rules.list)');
		o.rows = 12;
		o.monospace = true;
		o.depends('enable_custom_rules', '1');
		o.cfgvalue = function() { return rulesText; };
		o.write = function(section_id, value) {
			rulesText = value || '';
			return callSaveCustom('rules', rulesText).then(function(res) {
				if (!res || !res.ok)
					throw new Error((res && res.error) || '保存 rules.list 失败');
			});
		};
		o.remove = function() {};

		o = s.taboption('rules', form.Flag, 'enable_override', '启用高级顶层 YAML 覆写',
			'仅允许合并非冲突顶层段（如 sniffer、geox-url、hosts、ntp）；受防火墙与 UI 托管的安全/端口/TUN/控制器/托管 DNS 字段受保护不可被覆写。');
		o.default = '0';

		o = s.taboption('rules', form.TextValue, '_override_yaml', 'YAML 覆写片段 (/etc/retuor/custom/override.yaml)');
		o.rows = 12;
		o.monospace = true;
		o.depends('enable_override', '1');
		o.cfgvalue = function() { return overrideText; };
		o.write = function(section_id, value) {
			overrideText = value || '';
			return callSaveCustom('override', overrideText).then(function(res) {
				if (!res || !res.ok)
					throw new Error((res && res.error) || '保存 override.yaml 失败');
			});
		};
		o.remove = function() {};

		/* ==================== Tab 5: 内核与维护 ==================== */
		var mihomoDesc = st.mihomo_installed ? (st.mihomo_version || '已安装') : '未安装';
		var concordDesc = st.concord_installed ? (st.concord_version || '已安装') : '未安装';

		o = s.taboption('maintenance', form.ListValue, 'core_type', '代理内核（双内核可插拔）',
			'Mihomo：' + mihomoDesc + ' · Concord (Rust)：' + concordDesc +
			(st.running_core ? (' · 当前运行：' + st.running_core) : '') +
			'（架构：' + (st.arch || '-') + '）。Zashboard 由 uhttpd (/retuor-ui) 独立托管，双内核共用。' +
			'注：Concord 为实验性低内存/低 CPU 内核（当前 v0.1.0+3 已知在 jp_home OpenVPN file provider 上返回 0 节点，需 OpenVPN 节点请保留 Mihomo）。');
		o.value('mihomo', 'Mihomo（Go，默认稳定）');
		o.value('concord', 'Concord（Rust，实验性低开销）');
		o.default = 'mihomo';

		o = s.taboption('maintenance', form.ListValue, 'core_channel', 'Mihomo 内核通道',
			'更新强制同源 SHA256 Fail-Closed 校验、HTTPS-only 重定向与当前配置 -t 兼容预检。');
		o.value('stable', 'Official Stable（推荐）');
		o.value('alpha', 'Prerelease Alpha');
		o.default = 'stable';

		o = s.taboption('maintenance', form.Value, 'github_proxy', 'GitHub 下载加速前缀（可选）',
			'留空则直连 GitHub；如需镜像加速请填完整 https:// 前缀（注意：校验文件与内核来自同一前缀，不构成独立第三方签名）。');
		o.placeholder = 'https://ghfast.top';

		o = s.taboption('maintenance', form.Button, '_update_mihomo', 'Mihomo 内核更新',
			'当前状态：' + mihomoDesc);
		o.inputtitle = '更新 Mihomo 内核';
		o.inputstyle = 'apply';
		o.onclick = function() {
			ui.addNotification(null, E('p', '正在下载 Mihomo 内核并执行 SHA256 与配置兼容预检，请稍候...'), 'info');
			return callUpdateCore('mihomo').then(function(res) {
				if (res && res.ok) {
					ui.addNotification(null, E('p',
						'Mihomo 内核更新完成（' + (res.version || '') + '）' +
						(res.restarted ? '，已重启并生效。' : '，未影响当前运行内核。')
					), 'info');
				} else {
					ui.addNotification(null, E('p', (res && res.error) || 'Mihomo 更新失败'), 'danger');
				}
			});
		};

		o = s.taboption('maintenance', form.Button, '_update_concord', 'Concord 内核更新 (Rust)',
			'当前状态：' + concordDesc + '（来自 LERNEN814/retuor 的 concord-latest 静态 musl 构建）。');
		o.inputtitle = '更新 Concord 内核';
		o.inputstyle = 'action';
		o.onclick = function() {
			ui.addNotification(null, E('p', '正在下载 Concord 静态 musl 内核并执行 SHA256 与配置预检，请稍候...'), 'info');
			return callUpdateCore('concord').then(function(res) {
				if (res && res.ok) {
					ui.addNotification(null, E('p',
						'Concord 内核更新完成（' + (res.version || '') + '）' +
						(res.restarted ? '，已重启并生效。' : '，切换为 Concord 并保存应用后生效。')
					), 'info');
				} else {
					ui.addNotification(null, E('p', (res && res.error) || 'Concord 更新失败'), 'danger');
				}
			});
		};

		o = s.taboption('maintenance', form.Button, '_update_cn_ip', '中国大陆 IP 列表',
			'当前有效条目数：' + String(st.cn_ip_count || 0) + '（更新前执行严格 CIDR 与 nft -c 预检）。');
		o.inputtitle = '立即更新 CN IPv4';
		o.inputstyle = 'action';
		o.onclick = function() {
			return callUpdateCnIp().then(function(res) {
				if (res && res.ok) {
					ui.addNotification(null, E('p',
						'已校验更新 CN IPv4 列表（共 ' + String(res.count || 0) + ' 条）' +
						(res.fw_reloaded ? '并已重载防火墙。' : '。')
					), 'info');
				} else {
					ui.addNotification(null, E('p', (res && res.error) || '更新失败'), 'danger');
				}
			});
		};

		o = s.taboption('maintenance', form.Value, 'sub_ua', '默认订阅 User-Agent');
		o.default = 'clash-verge/v2.4.5';

		o = s.taboption('maintenance', form.Flag, 'sub_auto_update', '开启定时自动更新订阅',
			'通过系统 crond 执行，后端严格校验五段固定时间字段，无常驻轮询进程。');
		o.default = '0';

		o = s.taboption('maintenance', form.ListValue, 'sub_update_cron', '定时更新频率');
		o.value('0 4 * * *', '每天凌晨 04:00（推荐）');
		o.value('0 */12 * * *', '每 12 小时（00:00 / 12:00）');
		o.value('0 4 * * 1', '每周一凌晨 04:00');
		o.value('0 3 1 * *', '每月 1 日凌晨 03:00');
		o.default = '0 4 * * *';
		o.depends('sub_auto_update', '1');

		o = s.taboption('maintenance', form.Flag, 'ilink_sync_secret', 'iLink 密钥自动同步',
			(st.ilink_detected ? '已检测到 /etc/ilink 目录。' : '未检测到 /etc/ilink 目录，开启后在安装 iLink 时自动生效。') +
			'启动或重置密钥时自动写入 /etc/ilink/clash_secret（0640 root:ilink）。');
		o.default = '1';

		o = s.taboption('maintenance', form.Flag, 'ilink_compat_rules', '兼容读取 iLink 托管规则段',
			'若尚未迁移 iLink 适配器，自动合并 /etc/openclash/custom/openclash_custom_rules.list 中的 # ILINK-MANAGED 规则。');
		o.default = '1';

		o = s.taboption('maintenance', form.Button, '_migrate_oc', '从 OpenClash 补缺导入',
			'不会修改或删除 OpenClash 原文件；默认仅补缺复制，绝不覆盖 Retuor 已有同名配置、内核或规则。');
		o.inputtitle = '补缺导入';
		o.inputstyle = 'action';
		o.onclick = function() {
			return callMigrate(false).then(function(res) {
				if (res && res.ok) {
					ui.addNotification(null, E('p',
						'导入完成：新增配置 ' + (res.configs || 0) + ' 个（跳过已有 ' + (res.skipped_configs || 0) +
						'）、订阅 ' + (res.subs || 0) + ' 个、内核 ' + (res.core ? '已复制' : (res.skipped_core ? '已有保留' : '未发现')) +
						'、规则 ' + (res.rules ? '已复制' : (res.skipped_rules ? '已有保留' : '未发现'))
					), 'info');
				} else {
					ui.addNotification(null, E('p', (res && res.error) || '导入失败'), 'danger');
				}
			});
		};

		return m.render();
	},

	handleSaveApply: function(ev, mode) {
		return this.handleSave(ev).then(function() {
			return ui.changes.apply(mode == '0');
		}).then(function() {
			return uci.load('retuor');
		}).then(function() {
			var enabled = uci.get('retuor', 'main', 'enabled');
			if (enabled === '1') {
				return callServiceAction('restart').then(function(res) {
					if (res && res.ok) {
						ui.addNotification(null, E('p', '设置已保存并重新加载 Retuor 服务。'), 'info');
					} else {
						ui.addNotification(null, E('p', '设置已保存，但重启失败：' + ((res && res.error) || '请查看运行日志')), 'danger');
					}
				});
			}
			return callServiceAction('stop').then(function() {
				ui.addNotification(null, E('p', '设置已保存，Retuor 服务保持停止状态。'), 'info');
			});
		});
	}
});
