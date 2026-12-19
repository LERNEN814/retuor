'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require dom';

var callStatus = rpc.declare({
	object: 'luci.retuor',
	method: 'status',
	expect: {}
});

var callDashboardInfo = rpc.declare({
	object: 'luci.retuor',
	method: 'dashboard_info',
	expect: {}
});

var callListConfigs = rpc.declare({
	object: 'luci.retuor',
	method: 'list_configs',
	expect: {}
});

var callReadLogs = rpc.declare({
	object: 'luci.retuor',
	method: 'read_logs',
	params: [ 'lines' ],
	expect: {}
});

var callServiceAction = rpc.declare({
	object: 'luci.retuor',
	method: 'service_action',
	params: [ 'op' ],
	expect: {}
});

var callSetMode = rpc.declare({
	object: 'luci.retuor',
	method: 'set_mode',
	params: [ 'mode' ],
	expect: {}
});

var callSwitchConfig = rpc.declare({
	object: 'luci.retuor',
	method: 'switch_config',
	params: [ 'name' ],
	expect: {}
});

var callUploadConfig = rpc.declare({
	object: 'luci.retuor',
	method: 'upload_config',
	params: [ 'name', 'content' ],
	expect: {}
});

var callDeleteConfig = rpc.declare({
	object: 'luci.retuor',
	method: 'delete_config',
	params: [ 'name' ],
	expect: {}
});

var callAddSub = rpc.declare({
	object: 'luci.retuor',
	method: 'add_subscription',
	params: [ 'name', 'url', 'ua', 'enabled' ],
	expect: {}
});

var callUpdateSub = rpc.declare({
	object: 'luci.retuor',
	method: 'update_subscription',
	params: [ 'name' ],
	expect: {}
});

var callClearLogs = rpc.declare({
	object: 'luci.retuor',
	method: 'clear_logs',
	expect: {}
});

var callMigrate = rpc.declare({
	object: 'luci.retuor',
	method: 'migrate_openclash',
	params: [ 'overwrite' ],
	expect: {}
});

function formatBytes(bytes) {
	var n = Number(bytes) || 0;
	if (n < 1024) return n + ' B';
	if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
	if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MB';
	return (n / 1073741824).toFixed(2) + ' GB';
}

function formatTime(ts) {
	if (!ts) return '-';
	var d = new Date(Number(ts) * 1000);
	return d.toLocaleString();
}

function proxyModeLabel(mode) {
	if (mode === 'fake-ip-tun') return 'Fake-IP TUN';
	if (mode === 'redir-host-tun') return 'Redir-Host TUN';
	if (mode === 'tproxy') return 'TProxy';
	return mode || '-';
}

function coreDisplayName(coreType) {
	return coreType === 'concord' ? 'Concord 内核 (Rust)' : 'Mihomo 内核';
}

return view.extend({
	load: function() {
		return Promise.all([
			callStatus(),
			callListConfigs(),
			callReadLogs(80)
		]);
	},

	showZashboardFallbackModal: function(url) {
		ui.showModal('打开 Zashboard 面板', [
			E('p', '浏览器拦截了新标签页自动打开，请点击下方按钮直接访问：'),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, '关闭'),
				' ',
				E('a', {
					'class': 'btn cbi-button-action',
					'href': url,
					'target': '_blank',
					'rel': 'noopener noreferrer',
					'click': function() { ui.hideModal(); }
				}, '打开 Zashboard 面板')
			])
		]);
	},

	openZashboard: function(st) {
		var self = this;
		if (!st.running || st.controller_bind === 'loopback') {
			ui.addNotification(null, E('p',
				st.controller_bind === 'loopback'
					? '当前仅监听 127.0.0.1，请在「设置 → 面板与端口」切为 lan-guarded 后直连打开'
					: '请先启动 Retuor 服务'
			), 'warning');
			return;
		}
		// Open blank tab synchronously inside the click gesture so browsers do not block the popup.
		var popup = null;
		try {
			popup = window.open('about:blank', '_blank');
		} catch (e) {
			popup = null;
		}
		// Fetch controller secret strictly on-demand via write-ACL `dashboard_info`
		return callDashboardInfo().then(function(info) {
			if (!info || !info.ok) {
				if (popup && !popup.closed) popup.close();
				ui.addNotification(null, E('p', '无写权限或无法获取面板连接信息'), 'danger');
				return;
			}
			var host = window.location.hostname;
			var port = info.controller_port || 9090;
			var secret = info.controller_secret || '';
			var q = 'hostname=' + encodeURIComponent(host) +
				'&port=' + encodeURIComponent(String(port)) +
				'&http=true';
			if (secret)
				q += '&secret=' + encodeURIComponent(secret);
			// Served statically by uhttpd (/www/retuor-ui) so Mihomo and Concord share the exact same panel.
			var url = window.location.origin + '/retuor-ui/#/setup?' + q;
			if (popup && !popup.closed) {
				try {
					popup.location.href = url;
					popup.opener = null;
				} catch (e) {
					self.showZashboardFallbackModal(url);
				}
			} else {
				self.showZashboardFallbackModal(url);
			}
		}).catch(function(err) {
			if (popup && !popup.closed) popup.close();
			ui.addNotification(null, E('p', '打开面板失败：' + String(err)), 'danger');
		});
	},

	notifyResult: function(res, okText) {
		if (res && res.ok) {
			ui.addNotification(null, E('p', okText || '操作成功'), 'info');
			return true;
		}
		ui.addNotification(null, E('p', (res && res.error) ? res.error : '操作失败'), 'danger');
		return false;
	},

	openAddSubModal: function(refreshFn) {
		var nameInput = E('input', { type: 'text', placeholder: '例如 yunfan' });
		var urlInput = E('input', { type: 'url', placeholder: 'https://...' });
		var uaInput = E('input', { type: 'text', value: 'clash-verge/v2.4.5' });

		ui.showModal('导入订阅', [
			E('div', { 'class': 'retuor-modal-field' }, [
				E('label', '配置名称（字母/数字/下划线/短横线）'),
				nameInput
			]),
			E('div', { 'class': 'retuor-modal-field' }, [
				E('label', '订阅链接（仅允许 HTTPS 且禁止跳转至明文 HTTP）'),
				urlInput
			]),
			E('div', { 'class': 'retuor-modal-field' }, [
				E('label', 'User-Agent'),
				uaInput
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, '取消'),
				' ',
				E('button', {
					'class': 'btn cbi-button-action',
					'click': ui.createHandlerFn(this, function() {
						var name = (nameInput.value || '').trim();
						var url = (urlInput.value || '').trim();
						var ua = (uaInput.value || '').trim();
						return callAddSub(name, url, ua, true).then(function(res) {
							ui.hideModal();
							if (this.notifyResult(res, '订阅已校验并导入：' + (res.name || name)))
								return refreshFn();
						}.bind(this));
					})
				}, '下载、校验并保存')
			])
		]);
	},

	openUploadModal: function(refreshFn) {
		var nameInput = E('input', { type: 'text', placeholder: 'custom.yaml' });
		var fileInput = E('input', {
			type: 'file',
			accept: '.yaml,.yml',
			change: function() {
				if (fileInput.files && fileInput.files[0] && !nameInput.value)
					nameInput.value = fileInput.files[0].name;
			}
		});

		ui.showModal('上传本地 YAML 配置', [
			E('div', { 'class': 'retuor-modal-field' }, [
				E('label', '选择 YAML 文件（最大 4 MB，写入前将执行合并与内核预检）'),
				fileInput
			]),
			E('div', { 'class': 'retuor-modal-field' }, [
				E('label', '保存文件名'),
				nameInput
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, '取消'),
				' ',
				E('button', {
					'class': 'btn cbi-button-action',
					'click': ui.createHandlerFn(this, function() {
						var file = fileInput.files && fileInput.files[0];
						if (!file) {
							ui.addNotification(null, E('p', '请先选择 YAML 文件'), 'warning');
							return;
						}
						if (file.size > 4194304) {
							ui.addNotification(null, E('p', '文件超过 4 MB 限制'), 'danger');
							return;
						}
						var name = (nameInput.value || file.name || '').trim();
						return new Promise(function(resolve, reject) {
							var reader = new FileReader();
							reader.onload = function() { resolve(String(reader.result || '')); };
							reader.onerror = function() { reject(new Error('文件读取失败')); };
							reader.readAsText(file);
						}).then(function(content) {
							return callUploadConfig(name, content);
						}).then(function(res) {
							ui.hideModal();
							if (this.notifyResult(res, '配置已校验并上传：' + (res.name || name)))
								return refreshFn();
						}.bind(this));
					})
				}, '校验并上传')
			])
		]);
	},

	renderStatusCard: function(st, refreshFn) {
		var self = this;
		var activeCore = st.running_core || st.core_type || 'mihomo';
		var coreLabel = coreDisplayName(activeCore);
		var badge;
		if (!st.core_exists && !st.running) {
			badge = E('span', { 'class': 'retuor-badge retuor-badge-stop' }, '● 未安装 ' + coreLabel);
		} else if (st.running) {
			badge = E('span', { 'class': 'retuor-badge retuor-badge-ok' }, '● 运行中');
		} else {
			badge = E('span', { 'class': 'retuor-badge retuor-badge-stop' }, '● 已停止');
		}

		var modeButtons = ['rule', 'global', 'direct'].map(function(m) {
			var label = m === 'rule' ? '规则' : (m === 'global' ? '全局' : '直连');
			var active = (st.mode || '').toLowerCase() === m;
			return E('button', {
				'class': 'retuor-mode-btn' + (active ? ' active' : ''),
				'disabled': !st.running ? '' : null,
				'click': ui.createHandlerFn(self, function() {
					return callSetMode(m).then(function(res) {
						if (self.notifyResult(res, '已切换模式：' + label))
							return refreshFn();
					});
				})
			}, label);
		});

		var zashDisabled = !st.running || st.controller_bind === 'loopback';
		var zashTitle = st.controller_bind === 'loopback'
			? '当前仅监听 127.0.0.1，请在「设置 → 面板与端口」切为 lan-guarded 后直连打开'
			: '由 uhttpd 静态托管的 Zashboard 控制面板（Mihomo / Concord 共用，仅写权限可用）';

		var verLabel = (!st.core_exists && !st.running) ? '未安装' : (
			st.core_switch_pending
				? ('运行 ' + activeCore + ' / 目标 ' + (st.core_type || 'mihomo'))
				: (st.restart_required
					? ('运行 ' + st.running_version + ' / 已装 ' + st.core_version)
					: ((st.running_version || st.core_version || '已安装') + ' (' + (st.arch || '-') + ')'))
		);

		var titleBadges = [
			E('h3', { 'class': 'retuor-title' }, 'Retuor 代理引擎'),
			badge,
			st.nft_active
				? E('span', { 'class': 'retuor-badge retuor-badge-info' }, 'nftables 已接管')
				: E('span', { 'class': 'retuor-badge retuor-badge-muted' }, '防火墙直通')
		];
		if (st.core_switch_pending) {
			titleBadges.push(E('span', { 'class': 'retuor-badge retuor-badge-stop' }, '切换内核待重启'));
		} else if (st.restart_required) {
			titleBadges.push(E('span', { 'class': 'retuor-badge retuor-badge-stop' }, '新内核待重启'));
		}

		var children = [
			E('div', { 'class': 'retuor-header' }, [
				E('div', { 'class': 'retuor-title-row' }, titleBadges),
				E('div', { 'class': 'retuor-mode-group', 'title': '实时切换分流模式（无需重启）' }, modeButtons)
			]),
			E('div', { 'class': 'retuor-stats' }, [
				E('div', { 'class': 'retuor-stat' }, [
					E('div', { 'class': 'retuor-stat-label' }, coreLabel),
					E('div', { 'class': 'retuor-stat-val' }, verLabel)
				]),
				E('div', { 'class': 'retuor-stat' }, [
					E('div', { 'class': 'retuor-stat-label' }, '透明代理 / DNS'),
					E('div', { 'class': 'retuor-stat-val' }, proxyModeLabel(st.proxy_mode) + ' · ' + (st.dns_mode || '-'))
				]),
				E('div', { 'class': 'retuor-stat' }, [
					E('div', { 'class': 'retuor-stat-label' }, '当前配置'),
					E('div', { 'class': 'retuor-stat-val' }, st.config_file || '未选择')
				]),
				E('div', { 'class': 'retuor-stat' }, [
					E('div', { 'class': 'retuor-stat-label' }, '连接 / 内存'),
					E('div', { 'class': 'retuor-stat-val' }, st.running
						? (String(st.connections || 0) + ' 连接 · ' + ((Number(st.memory_kb) || 0) / 1024).toFixed(1) + ' MB')
						: '-')
				]),
				E('div', { 'class': 'retuor-stat' }, [
					E('div', { 'class': 'retuor-stat-label' }, '累计流量'),
					E('div', { 'class': 'retuor-stat-val' }, st.running
						? ('↑ ' + formatBytes(st.upload_total) + ' / ↓ ' + formatBytes(st.download_total))
						: '-')
				])
			]),
			E('div', { 'class': 'retuor-actions' }, [
				E('button', {
					'class': 'btn cbi-button-positive',
					'disabled': st.running ? '' : null,
					'click': ui.createHandlerFn(self, function() {
						return callServiceAction('start').then(function(res) {
							self.notifyResult(res, 'Retuor 已启动');
							return refreshFn();
						});
					})
				}, '启动'),
				E('button', {
					'class': 'btn cbi-button-action',
					'click': ui.createHandlerFn(self, function() {
						return callServiceAction('restart').then(function(res) {
							self.notifyResult(res, 'Retuor 已重启');
							return refreshFn();
						});
					})
				}, '重启'),
				E('button', {
					'class': 'btn cbi-button-negative',
					'disabled': !st.running ? '' : null,
					'click': ui.createHandlerFn(self, function() {
						return callServiceAction('stop').then(function(res) {
							self.notifyResult(res, 'Retuor 已停止并清除防火墙规则');
							return refreshFn();
						});
					})
				}, '停止'),
				E('button', {
					'class': 'btn',
					'disabled': !st.running ? '' : null,
					'click': ui.createHandlerFn(self, function() {
						return callServiceAction('reload_fw').then(function(res) {
							self.notifyResult(res, 'nftables 规则已校验并重载');
							return refreshFn();
						});
					})
				}, '重载防火墙'),
				E('span', { 'class': 'retuor-spacer' }),
				E('button', {
					'class': 'btn cbi-button-action',
					'disabled': zashDisabled ? '' : null,
					'title': zashTitle,
					'click': function(ev) {
						if (ev && ev.preventDefault) ev.preventDefault();
						return self.openZashboard(st);
					}
				}, '打开 Zashboard 面板')
			])
		];

		if (st.openclash_detected && (!st.core_exists || !st.config_file)) {
			children.push(E('div', { 'class': 'retuor-banner', 'style': 'margin-top:14px' }, [
				E('div', '检测到旧版 OpenClash，可补缺复制其配置、Mihomo 内核、规则与密钥（不会删除 OpenClash 原文件，也不会覆盖 Retuor 已有同名文件）。'),
				E('button', {
					'class': 'btn cbi-button-action',
					'click': ui.createHandlerFn(self, function() {
						return callMigrate(false).then(function(res) {
							if (res && res.ok) {
								ui.addNotification(null, E('p',
									'已补缺导入 ' + (res.configs || 0) + ' 个配置（跳过 ' + (res.skipped_configs || 0) +
									'）、' + (res.subs || 0) + ' 个订阅' + (res.core ? '及 Mihomo 内核' : '')
								), 'info');
								return refreshFn();
							}
							self.notifyResult(res);
						});
					})
				}, '从 OpenClash 补缺导入')
			]));
		}

		return E('div', { 'class': 'retuor-card' }, children);
	},

	renderConfigsCard: function(cfgData, refreshFn) {
		var self = this;
		var list = Array.isArray(cfgData) ? cfgData : ((cfgData && Array.isArray(cfgData.configs)) ? cfgData.configs : []);

		var rows = list.length ? list.map(function(item) {
			var badges = [ E('strong', item.name) ];
			if (item.active)
				badges.push(' ', E('span', { 'class': 'retuor-badge retuor-badge-ok' }, '当前生效'));
			if (item.has_sub)
				badges.push(' ', E('span', {
					'class': 'retuor-badge retuor-badge-info',
					'title': item.sub_host || '已绑定订阅'
				}, '订阅'));

			var ops = [
				E('button', {
					'class': 'btn cbi-button-action',
					'disabled': item.active ? '' : null,
					'click': ui.createHandlerFn(self, function() {
						return callSwitchConfig(item.name).then(function(res) {
							if (self.notifyResult(res, '已切换至 ' + item.name))
								return refreshFn();
						});
					})
				}, item.active ? '使用中' : '切换')
			];

			if (item.has_sub) {
				ops.push(' ', E('button', {
					'class': 'btn',
					'click': ui.createHandlerFn(self, function() {
						return callUpdateSub(item.name).then(function(res) {
							if (self.notifyResult(res, '已校验并更新订阅 ' + item.name))
								return refreshFn();
						});
					})
				}, '更新'));
			}

			ops.push(' ', E('button', {
				'class': 'btn cbi-button-negative',
				'disabled': item.active ? '' : null,
				'click': ui.createHandlerFn(self, function() {
					if (!window.confirm('确认删除配置文件 ' + item.name + '？')) return;
					return callDeleteConfig(item.name).then(function(res) {
						if (self.notifyResult(res, '已删除 ' + item.name))
							return refreshFn();
					});
				})
			}, '删除'));

			return E('tr', [
				E('td', badges),
				E('td', formatBytes(item.size)),
				E('td', formatTime(item.mtime)),
				E('td', { 'class': 'right' }, ops)
			]);
		}) : [
			E('tr', [
				E('td', { 'colspan': '4', 'class': 'retuor-muted' }, '暂无配置文件。可点击右上角「导入订阅」、「上传 YAML」或从 OpenClash 导入。')
			])
		];

		return E('div', { 'class': 'retuor-card' }, [
			E('div', { 'class': 'retuor-header' }, [
				E('h3', { 'class': 'retuor-title' }, '配置与订阅'),
				E('div', { 'class': 'retuor-actions' }, [
					E('button', {
						'class': 'btn cbi-button-action',
						'click': function() { self.openAddSubModal(refreshFn); }
					}, '+ 导入订阅'),
					E('button', {
						'class': 'btn',
						'click': function() { self.openUploadModal(refreshFn); }
					}, '上传 YAML'),
					E('button', {
						'class': 'btn',
						'click': ui.createHandlerFn(self, function() {
							return callUpdateSub('__all__').then(function(res) {
								if (self.notifyResult(res, '全部订阅已校验刷新'))
									return refreshFn();
							});
						})
					}, '更新全部')
				])
			]),
			E('table', { 'class': 'retuor-table' }, [
				E('thead', [
					E('tr', [
						E('th', '配置文件'),
						E('th', '大小'),
						E('th', '修改时间'),
						E('th', { 'class': 'right' }, '操作')
					])
				]),
				E('tbody', rows)
			])
		]);
	},

	renderLogsCard: function(logData, refreshFn) {
		var self = this;
		var lines = Array.isArray(logData) ? logData : ((logData && Array.isArray(logData.lines)) ? logData.lines : []);
		return E('div', { 'class': 'retuor-card' }, [
			E('div', { 'class': 'retuor-header' }, [
				E('h3', { 'class': 'retuor-title' }, '运行日志'),
				E('div', { 'class': 'retuor-actions' }, [
					E('button', {
						'class': 'btn',
						'click': function() { return refreshFn(); }
					}, '刷新'),
					E('button', {
						'class': 'btn',
						'click': ui.createHandlerFn(self, function() {
							return callClearLogs().then(function() { return refreshFn(); });
						})
					}, '清空')
				])
			]),
			E('pre', { 'class': 'retuor-log-box' }, lines.length ? lines.join('\n') : '暂无日志')
		]);
	},

	render: function(data) {
		var self = this;
		var statusSlot = E('div');
		var configsSlot = E('div');
		var logsSlot = E('div');

		function updateView(res) {
			dom.content(statusSlot, self.renderStatusCard(res[0] || {}, refreshAll));
			dom.content(configsSlot, self.renderConfigsCard(res[1] || {}, refreshAll));
			dom.content(logsSlot, self.renderLogsCard(res[2] || {}, refreshAll));
		}

		function refreshAll() {
			return self.load().then(updateView);
		}

		updateView(data);
		// Skip polling when browser tab is hidden to avoid unnecessary router load
		poll.add(function() {
			if (document.hidden) return;
			return callStatus().then(function(st) {
				dom.content(statusSlot, self.renderStatusCard(st || {}, refreshAll));
			});
		}, 5);

		return E('div', { 'class': 'retuor-wrap' }, [
			E('link', { 'rel': 'stylesheet', 'href': L.resource('retuor/retuor.css') + '?v=1.1.0-1' }),
			statusSlot,
			configsSlot,
			logsSlot
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
