/*
 * HomeNet UI pages: four-page console (overview, routing, inbound,
 * maintenance) with in-app page switching. Shared by both shells.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (root, factory) {
	var HN = root.HomeNet = root.HomeNet || {};
	factory(HN, root);
	if (typeof module === 'object' && module.exports)
		module.exports = HN;
}(typeof window !== 'undefined' ? window : globalThis, function (HN, root) {
	'use strict';

	var ERR_TEXT = {
		E_PENDING_TX: '存在未完成的事务，只允许回滚',
		E_BUSY: '已有任务在运行，请等待其结束',
		E_INVALID_PARAM: '参数不被后端接受',
		E_NOT_FOUND: '任务不存在或已被清理',
		E_INTERNAL: '后端内部错误',
		E_UNAVAILABLE: '快照目录不可用',
		E_USAGE: '前后端版本不匹配',
		E_VALIDATION: '校验未通过',
		E_CONFLICT: '配置已被其他会话修改',
		E_STALE: '预检结果已过期，请重新预检',
		E_IN_USE: '仍被配置引用',
		E_SCHEMA_UNSUPPORTED: '配置版本高于本程序支持的版本',
		E_TIMEOUT: '任务超时，状态未知',
		E_RATE_LIMIT: '操作过于频繁，请等待冷却结束',
		E_CONFIRM: '确认编号不匹配',
		UI_DENIED: '当前账号无权执行此操作',
		UI_AUTH_REQUIRED: '需要登录',
		UI_NOT_INTEGRATED: '尚未接入',
		UI_TRANSPORT: '无法连接后端',
		UI_TIMEOUT: '请求超时，后端未应答；未自动重发，请先刷新确认任务状态',
		UI_SCHEMA_MISMATCH: '后端数据版本不兼容',
		UI_BAD_RESPONSE: '后端返回格式无法识别',
		UI_INVALID_SNAPSHOT: '请从快照列表中选择',
		UI_INVALID_TASK_ID: '任务编号格式不正确'
	};

	var WARN_TEXT = {
		uci_unavailable: 'UCI 不可读',
		meminfo_unavailable: '内存信息不可读',
		dmesg_unavailable: '内核日志不可读',
		tx_state_unreadable: '事务状态文件不可读'
	};

	function errText(res) {
		var t = ERR_TEXT[res.code] || '操作失败';
		return t + '（' + res.code + (res.detail ? '：' + res.detail : '') + '）';
	}

	function val(x) {
		return x === null || x === undefined || x === '' ? '—' : String(x);
	}

	// Non-negative integer from a number or a numeric string, else null.
	function num(x) {
		return typeof x === 'number' && x >= 0 && Math.floor(x) === x ? x : typeof x === 'string' && /^\d{1,15}$/.test(x.trim()) ? Number(x) : null;
	}

	function yesNo(x) {
		return x === true ? '是' : x === false ? '否' : '未知';
	}

	// UI-F12: Chinese labels for raw UCI values; the raw value stays visible.
	var UCI_TEXT = {
		'fake-ip': '虚拟 IP 模式', 'redir-host': '真实 IP 模式', 'Meta': 'Meta 内核', 'Dev': '开发版内核', 'TUN': 'TUN 内核'
	};

	function uciVal(x) {
		var v = val(x);
		return UCI_TEXT[v] ? v + '（' + UCI_TEXT[v] + '）' : v;
	}

	// E6 status.env: code -> short Chinese text; unknown codes show raw.
	var ENV_TEXT = {
		openclash_not_installed: '未安装 OpenClash', openclash_init_missing: '缺少 OpenClash 启动脚本',
		openclash_config_missing: '缺少 OpenClash UCI 配置', uci_missing: '缺少 uci', core_missing: '未找到内核',
		core_exec_failed: '内核无法运行', core_version_unreadable: '无法读取内核版本', core_version_old: '内核低于 v1.19.2',
		smart_enabled_unsupported: '已开 Smart 但内核不支持', intent_protocol_unsupported: '配置用到内核不支持的协议',
		ruby_missing: '缺少 ruby', ruby_yaml_missing: '缺少 ruby-yaml', curl_missing: '缺少 curl',
		ca_bundle_missing: '缺少 CA 证书', bash_missing: '缺少 bash', ubus_missing: '缺少 ubus', firewall_none: '未识别防火墙',
		tproxy_module_missing: '缺少 TPROXY 模块', overlay_space_low: 'overlay 空间不足', tmp_space_low: '/tmp 空间不足',
		mem_low: '可用内存低于 24 MiB', dns_ipv6_uci_mismatch: 'DNS IPv6 与 UCI 不一致', core_version_alpha: 'Alpha 内核，无版本号',
		openclash_version_untested: 'OpenClash 低于 0.48.002', pkg_db_unreadable: '无法读取软件包库', ip_missing: '缺少 ip',
		nslookup_missing: '缺少 nslookup', netstat_ss_missing: '缺少 netstat / ss', dep_dnsmasq_full_missing: '缺少 dnsmasq-full',
		dep_ip_full_missing: '缺少 ip-full', dep_kmod_tun_missing: '缺少 kmod-tun', dep_unzip_missing: '缺少 unzip',
		dep_jsonfilter_missing: '缺少 jsonfilter'
	};
	var ENV_STATE = { ok: [ 'ok', '正常' ], warn: [ 'warn', '有警告' ], bad: [ 'bad', '有严重问题' ] };
	var ENV_CAP = { supported: '支持', unsupported: '不支持', unknown: '未知' };
	var ENV_CAP_NAME = { smart: 'Smart', anytls_out: 'AnyTLS 出站', anytls_in: 'AnyTLS 入站', trojan_in: 'Trojan 入站', hysteria2: 'Hysteria2', direct_nameserver: 'direct-nameserver' };
	var ENV_PROBE = { done: '已探测', skipped_low_mem: '内存不足，已跳过', skipped_busy: '事务进行中，已跳过', not_run: '未探测' };

	var FINDING_GROUPS = [
		[ /^i1_|^graph/, '拓扑防成环' ], [ /^i2_|^i3_/, '前置隔离' ], [ /^i4_|^sensitive_/, '高敏隔离' ],
		[ /^rule_/, 'C1–C10 规则顺序' ], [ /inbound/, '入站隔离' ]
	];

	var SEV_TEXT = { fatal: '严重', fail: '失败', warn: '警告', info: '提示' };

	function findingGroup(code) {
		for (var i = 0; i < FINDING_GROUPS.length; i++)
			if (FINDING_GROUPS[i][0].test(code)) return FINDING_GROUPS[i][1];
		return '其他';
	}

	function createApp(mount, opts) {
		var doc = mount.ownerDocument;
		var h = function (t, a, k) { return HN.h(doc, t, a, k); };
		var api = opts.api;
		var confirmFn = opts.confirm || function (msg) { return root.confirm(msg); };
		var guard = HN.createWriteGuard();
		var banner = HN.createTxBanner(doc, guard);
		var taskbar = HN.createTaskBar(doc, api, opts.timers);
		var body = h('div', { 'class': 'hn-body' });
		var tabs = h('ul', { 'class': 'cbi-tabmenu hn-tabs', role: 'tablist' });
		var state = { page: null, status: null, snapshots: null, perms: {}, btns: {} };
		var T = opts.timers || { set: function (f, ms) { return setTimeout(f, ms); }, clear: function (t) { clearTimeout(t); } };
		var buttons = {};

		var PAGES = [
			{ id: 'overview', title: '概览', render: renderOverview },
			{ id: 'routing', title: '线路与分流', render: renderRouting },
			{ id: 'inbound', title: '外部回连', render: renderInbound, admin: true },
			{ id: 'maint', title: '维护与同步', render: renderMaint }
		];

		function table(rows) {
			return h('table', { 'class': 'table' }, rows.map(function (r) {
				return h('tr', { 'class': 'tr' }, [
					h('td', { 'class': 'td left', width: '34%', text: r[0] }),
					h('td', { 'class': 'td left' }, [ r[1] ])
				]);
			}));
		}

		function section(title, kids) {
			return h('div', { 'class': 'cbi-section' }, [ h('h3', { text: title }) ].concat(kids));
		}

		function notice(text, kind) {
			return h('p', { 'class': 'alert-message ' + (kind || 'warning'), text: text });
		}

		function notIntegrated(what) {
			return section(what, [ notice('尚未接入：后端接口尚未提供，本区域暂不可用。', 'notice') ]);
		}

		function refreshStatus() {
			return api.status().then(function (res) {
				state.status = res;
				banner.update(res);
				return res;
			});
		}

		function refreshSnapshots() {
			return api.snapshots().then(function (res) {
				state.snapshots = res;
				return res;
			});
		}

		function renderOverview(box) {
			return Promise.all([ refreshStatus(), api.audit(), api.call('audit_v4') ]).then(function (r) {
				var s = r[0], a = r[1], v4 = r[2];
				box.appendChild(metrics(s, v4));
				probeCard(box, s);
				if (!s.ok) {
					box.appendChild(section('运行状态', [ notice('无法读取状态：' + errText(s)) ]));
				} else {
					var d = s.data, cfg = d.config || {}, rt = d.runtime || {}, mem = d.memory || {},
						oom = d.oom || {}, uci = d.uci || {}, tx = d.tx || {};
					var warn = (d.warnings || []).map(function (w) { return WARN_TEXT[w] || w; });
					box.appendChild(h('p', { 'class': 'hn-hint', text: '采集时间（UTC）：' + val(d.collected_at) }));
					if (warn.length)
						box.appendChild(notice('告警：' + warn.join('，')));
					box.appendChild(section('配置与运行', [ table([
						[ '配置状态', val(cfg.state) ], [ '加载态', val(cfg.loaded_state) ],
						[ '运行配置路径', h('code', { text: val(cfg.config_path) }) ],
						[ '服务状态', val(rt.state) ], [ '核心 PID', val(rt.pid) ],
						[ '连续运行（秒）', val(rt.uptime_seconds) ],
						[ '内存（可用 / 总计 KB）', val(mem.available_kb) + ' / ' + val(mem.total_kb) ],
						[ 'OOM 计数', val(oom.count) ],
						[ '内核类型（core_type）', uciVal(uci.core_type) ], [ '运行模式（operation_mode）', uciVal(uci.operation_mode) ]
					]) ]));
					box.appendChild(renderEnv(d.env));
					var txRows = [
						[ '事务状态', val(tx.state) ], [ '未完成事务标记', yesNo(tx.pending_present) ],
						[ '阶段', val(tx.phase) ], [ '更新时间（UTC）', val(tx.updated_at_utc) ]
					];
					if (typeof tx.generation_id === 'string' && tx.generation_id)
						txRows.push([ '代际', h('code', { text: tx.generation_id }) ]);
					box.appendChild(section('事务', [ table(txRows) ]));
				}
				if (!a.ok) {
					box.appendChild(section('安全审计', [ notice('无法读取审计：' + errText(a)) ]));
				} else {
					var sum = a.data.summary || {};
					box.appendChild(section('安全审计', [
						table([ [ '通过 / 警告 / 失败 / 未知', [ sum.pass, sum.warn, sum.fail, sum.unknown ].map(val).join(' / ') ] ]),
						h('ul', { 'class': 'hn-findings' }, (a.data.findings || []).map(function (f) {
							return h('li', { 'data-status': f.status }, [ h('code', { text: f.id }), ' ' + val(f.status) + '：' + val(f.detail) ]);
						}))
					]));
				}
				box.appendChild(renderAuditV4(v4));
			});
		}

		// U1 S7, Contract v2 only (status.contract === 2): probe of the paths in
		// use. The server enforces a 60 s cooldown (E_RATE_LIMIT +
		// retry_after_s); the countdown only mirrors a server value (the
		// E_RATE_LIMIT reply, or a retry_after_s hint on a success reply)
		// and is never invented by the client.
		function probeCard(box, s) {
			if (!(s.ok && s.data.contract === 2)) return;
			var cd = h('span', { 'class': 'hn-hint hn-cool', 'aria-live': 'polite' });
			var card = h('div', { 'class': 'hn-taskcard hn-probe' });
			box.appendChild(section('当前出口探测', [ h('p', { 'class': 'hn-hint', text: '只探测正在使用的出口（Proxies 当前选择与高风险业务组的当前成员），服务端限制 60 秒一次。不提供“全部测速”：同时探测所有节点容易触发订阅限速，并消耗蜂窝流量；后台健康检查已覆盖其余节点。' }), card ]));
			writeButton(card, 'probe_active', '探测当前出口', 'task_start_probe', {}, function () {
				return startTask('probe', function () { return api.startProbe({ scope: 'active' }); }).then(function (res) {
					var ra = res ? (res.ok ? res.data.retry_after_s : res.retry_after_s) : null;
					if (res && (res.ok || res.code === 'E_RATE_LIMIT') && typeof ra === 'number' && ra > 0 && ra <= 3600) cool(Math.ceil(ra));
				});
			});
			card.appendChild(cd);
			function cool(n) {
				var b = buttons.probe_active;
				if (!b || !cd.parentNode) return;
				T.clear(state.cool);
				state.cool = null;
				b.off(n > 0);
				cd.textContent = n > 0 ? '冷却中：' + n + ' 秒后可再次探测' : '';
				if (n > 0) state.cool = T.set(function () { cool(n - 1); }, 1000);
			}
		}

		// Overview metric strip: 4 tiles from replies already fetched (status,
		// audit_v4); no extra call. Wording never claims success.
		function metrics(s, v4) {
			var d = s.ok ? s.data : {}, rt = d.runtime || {}, mem = d.memory || {}, oom = d.oom || {};
			// UI-F23: the backend sends counters as strings ("400000") and the
			// running state as 运行中; numbers are accepted as well.
			var avail = num(mem.available_kb), total = num(mem.total_kb);
			var pct = avail !== null && total > 0 ? Math.round(avail * 100 / total) + '%' : '—';
			var oc = num(oom.count);
			var vp = v4.ok ? v4.data.pass : null;
			return h('div', { 'class': 'hn-metrics', role: 'group', 'aria-label': '运行概况' }, [
				HN.metric(doc, '服务', val(rt.state), rt.state === 'running' || rt.state === '运行中' ? 'ok' : rt.state ? 'warn' : 'muted'),
				HN.metric(doc, '可用内存', pct, 'muted'),
				HN.metric(doc, 'OOM 计数', val(oc), oc === null ? 'muted' : oc > 0 ? 'warn' : 'ok'),
				HN.metric(doc, '策略审计', vp === true ? '通过' : vp === false ? '未通过' : '—', vp === true ? 'ok' : vp === false ? 'bad' : 'muted')
			]);
		}

		// E6 runtime environment (status.env): state badge, F/W counts, core
		// and firewall in the head, checks folded. Detected by doctor --env
		// or sync; this card never starts a check.
		function renderEnv(e) {
			e = e || {};
			var st = ENV_STATE[e.state] || [ 'muted', '未检测' ], c = e.counts || {}, core = e.core || {}, caps = e.capabilities || {};
			var checks = Array.isArray(e.checks) ? e.checks : [];
			var head = h('p', { 'class': 'hn-env-head' }, [
				HN.badge(doc, st[0], st[1]), ' ', HN.badge(doc, c.fatal ? 'bad' : 'muted', '严重 ' + val(c.fatal)), ' ',
				HN.badge(doc, c.warn ? 'warn' : 'muted', '警告 ' + val(c.warn)),
				e.stale ? HN.badge(doc, 'warn', '结果可能过期') : ''
			]);
			var fold = h('details', { 'class': 'hn-fold' }, [ h('summary', { text: '检测明细（' + checks.length + ' 项）' }),
				h('ul', { 'class': 'hn-findings' }, checks.map(function (k) {
					return h('li', { 'data-status': k.level }, [ (SEV_TEXT[k.level] || val(k.level)) + '：' + (ENV_TEXT[k.code] || val(k.code)) + ' ', h('code', { text: val(k.code) }) ]);
				})),
				table(Object.keys(ENV_CAP_NAME).map(function (k) { return [ ENV_CAP_NAME[k], ENV_CAP[caps[k]] || val(caps[k]) ]; })
					.concat([ [ '能力探测', ENV_PROBE[e.probe_state] || val(e.probe_state) ] ]))
			]);
			return section('运行环境', [ head, table([
				[ '内核', val(core.version) + ' / ' + val(core.flavor) ], [ '防火墙', val(e.firewall) ],
				[ '检测时间（UTC）', e.checked_at ? val(e.checked_at) : '尚未检测（运行 homenet doctor --env 或同步后生成）' ]
			]), fold ]);
		}

		// audit_v4: summary on top, findings folded by category.
		function renderAuditV4(r) {
			if (!r.ok)
				return section('策略审计（v4）', [ notice('无法读取策略审计：' + errText(r), 'notice') ]);
			var d = r.data, sum = d.summary || {}, fs = Array.isArray(d.findings) ? d.findings : [];
			var modeText = { v3: 'v3（未启用声明式配置）', v4: 'v4', invalid: '配置无效' }[d.mode] || val(d.mode);
			var groups = {};
			fs.forEach(function (f) { (groups[findingGroup(f.code)] = groups[findingGroup(f.code)] || []).push(f); });
			var fold = h('details', { 'class': 'hn-fold' }, [ h('summary', { text: '展开审计明细（' + fs.length + ' 项）' }) ]);
			Object.keys(groups).forEach(function (g) {
				fold.appendChild(h('h4', { text: g }));
				fold.appendChild(h('ul', { 'class': 'hn-findings' }, groups[g].map(function (f) {
					return h('li', { 'data-status': f.severity }, [ h('code', { text: f.code }), ' ' + (SEV_TEXT[f.severity] || val(f.severity)) + '：' + HN.showPath(val(f.path)) ]);
				})));
			});
			return section('策略审计（v4）', [
				table([
					[ '模式', modeText ], [ '审计结论', h('span', { 'class': 'hn-sev', 'data-status': d.pass === true ? 'pass' : 'fail', text: d.pass === true ? '通过' : '未通过' }) ],
					[ '配置偏离已生效代际', yesNo(d.intent_drift) ],
					[ '当前生效代际', d.generation_id ? h('code', { text: d.generation_id }) : '—' ],
					[ '失败 / 警告 / 提示', [ sum.fail, sum.warn, sum.info ].map(val).join(' / ') ]
				]),
				h('p', { 'class': 'hn-hint', text: '入站隔离使用的路由器接口地址（router_addrs）仅在同步（sync）时采集；路由器接口 IP 变化后须重新同步。' }),
				fold
			]);
		}

		// Page modules (hn-orchestrate.js, hn-inbound.js, hn-nezha.js) get one
		// shared context; a missing module renders "尚未接入".
		function ctx() {
			return {
				doc: doc, h: h, api: api, guard: guard, taskbar: taskbar, confirm: confirmFn, perms: state.perms,
				host: rootNode, section: section, notice: notice, table: table, val: val, yesNo: yesNo,
				errText: errText, writeButton: writeButton, runTask: runTask, refreshStatus: refreshStatus,
				holdButton: function (key, b) { if (buttons[key]) buttons[key].off(b); },
				cfgFold: function (f) { state.cfgFold = f; },
				reload: function () { return show(state.page); }, timers: opts.timers, deps: opts.deps,
				// View switch only (no task is started by it).
				go: function (id) { return show(id); }
			};
		}

		function module(name, what) {
			return function (box) {
				var m = HN.pages && HN.pages[name];
				if (!m) { box.appendChild(notIntegrated(what)); return Promise.resolve(); }
				return m(box, ctx());
			};
		}

		function renderRouting(box) { return module('routing', '线路与分流')(box); }
		function renderInbound(box) { return module('inbound', '外部回连')(box); }

		// Start a task and wait for its end: { res, end: {res, phase} | null }.
		function runTask(start) {
			state.taskKey = state.clicked;
			Object.keys(buttons).forEach(function (k) { buttons[k].busy(true); });
			return start().then(function (res) {
				if (res.ok && typeof res.data.task_id === 'string')
					return taskbar.track(res.data.task_id).then(function (end) { return { res: res, end: end }; });
				Object.keys(buttons).forEach(function (k) { buttons[k].busy(false); });
				return { res: res, end: null };
			});
		}
		function startTask(name, start, msg) {
			if (msg && !confirmFn(msg))
				return Promise.resolve(null);
			state.taskKey = state.clicked;
			Object.keys(buttons).forEach(function (k) { buttons[k].busy(true); });
			// One request per click; a timed-out write is reported, not re-sent.
			return start().then(function (res) {
				if (res.ok && typeof res.data.task_id === 'string') {
					taskbar.track(res.data.task_id);
				} else {
					Object.keys(buttons).forEach(function (k) { buttons[k].busy(false); });
					taskbar.node.hidden = false;
					HN.clear(taskbar.node);
					taskbar.node.appendChild(h('span', { 'class': 'hn-task-state', text: errText(res) }));
				}
				return res;
			});
		}

		function writeButton(box, key, label, method, opts, onClick) {
			var btn = h('button', { type: 'button', 'class': 'btn cbi-button ' + (opts.cls || 'cbi-button-action'), text: label, onclick: function (ev) {
				state.clicked = key;
				try { return onClick(ev); } finally { state.clicked = null; }
			} });
			state.btns[key] = btn;
			var p = state.perms[method];
			buttons[key] = guard.register(btn, { rollback: !!opts.rollback, denied: p === false, off: !!opts.off });
			var note = p === false ? h('span', { 'class': 'hn-hint', text: ' 当前账号无权执行' }) : null;
			box.appendChild(h('div', { 'class': 'hn-action' }, [ btn, note ]));
			return btn;
		}

		// Snapshot cards (RQ-5, U4-b): row 1 name + size badge, row 2 UTC time
		// + a rollback button on the shared write path (rollback()).
		function snapCards(list, rollback) {
			return h('ul', { 'class': 'hn-snaps' }, list.map(function (s, i) {
				var t = HN.fmtTime(s.mtime), size = HN.fmtBytes(s.size);
				var row = h('div', { 'class': 'hn-snap-row' }, [ h('span', { 'class': 'hn-time', text: t }) ]);
				writeButton(row, 'rollback' + i, '回滚', 'task_start_rollback', { rollback: true, cls: 'cbi-button-reset' }, function () { return rollback(s.name); })
					.setAttribute('aria-label', '回滚到快照 ' + s.name);
				return h('li', { 'class': 'hn-snap', 'data-snapshot': s.name, 'aria-label': '快照 ' + s.name + '，' + t + '（UTC），' + size }, [
					h('div', { 'class': 'hn-snap-row' }, [ h('code', { 'class': 'hn-snap-name', text: s.name }), HN.badge(doc, 'muted', size) ]), row
				]);
			}));
		}

		function renderMaint(box) {
			return Promise.all([ refreshStatus(), refreshSnapshots() ]).then(function (r) {
				var st = r[0], snaps = r[1];
				var actions = h('div', { 'class': 'hn-taskcard' });
				box.appendChild(section('任务', [ actions ]));
				// Unknown transaction state is never shown as "no transaction".
				if (banner.mode() === 'unknown')
					actions.appendChild(notice('事务状态未知：' + errText(st) + '。除回滚外的写操作已暂时禁用。'));
				writeButton(actions, 'probe', '连通性探测', 'task_start_probe', {}, function () {
					return startTask('probe', api.startProbe);
				});
				writeButton(actions, 'sync', '同步（生成新配置）', 'task_start_sync', {}, function () {
					return startTask('sync', api.startSync);
				});
				writeButton(actions, 'apply', '应用到现网', 'task_start_apply', { cls: 'cbi-button-apply' }, function () {
					return startTask('apply', api.startApply, '应用会修改正在运行的网络配置，确定继续？');
				});

				var rb = section('快照与回滚', []);
				box.appendChild(rb);
				var select = h('select', { 'class': 'cbi-input-select', 'aria-label': '回滚目标快照' });
				// One write path for both entry points (cards and select).
				var rollback = function (name) {
					if (!name) return null;
					return startTask('rollback', function () { return api.startRollback(name, snaps.ok ? snaps.data : null); },
						'将回滚到 ' + name + '，确定继续？');
				};
				if (!snaps.ok) {
					rb.appendChild(notice('无法读取快照：' + errText(snaps)));
				} else {
					var list = snaps.data.snapshots || [];
					rb.appendChild(h('p', { 'class': 'hn-hint', text: '共 ' + val(snaps.data.total) + ' 个' + (snaps.data.truncated ? '（列表已截断）' : '') + '；修改时间（UTC）' }));
					rb.appendChild(snapCards(list, rollback));
					select.appendChild(h('option', { value: '', text: '— 选择快照 —' }));
					list.forEach(function (s) { select.appendChild(h('option', { value: s.name, text: s.name })); });
				}
				rb.appendChild(select);
				writeButton(rb, 'rollback', '回滚到所选快照', 'task_start_rollback', { rollback: true, cls: 'cbi-button-reset' }, function () {
					return rollback(select.value);
				});
				var nz = h('div', { 'class': 'hn-nezha-host' });
				box.appendChild(nz);
				return module('nezha', '哪吒 VPS 同步')(nz);
			});
		}

		function show(id) {
			HN.closeModals();
			taskbar.stop();
			T.clear(state.cool);
			state.cool = null;
			Object.keys(buttons).forEach(function (k) { delete buttons[k]; });
			state.btns = {};
			state.cfgFold = state.taskKey = null;
			guard.reset();
			state.page = id;
			HN.clear(body);
			var page = PAGES.filter(function (p) { return p.id === id; })[0];
			Array.prototype.forEach.call(tabs.childNodes, function (li) {
				var on = li.getAttribute('data-page') === id;
				li.className = 'tabmenu-item-' + li.getAttribute('data-page') + (on ? ' cbi-tab' : ' cbi-tab-disabled');
				if (li.firstChild) li.firstChild.setAttribute('aria-selected', on ? 'true' : 'false');
			});
			var box = h('div', { 'class': 'hn-page', 'data-page': id });
			body.appendChild(box);
			// Development transport only: never shown in release packages.
			if (api.dev) box.appendChild(h('p', { 'class': 'alert-message notice', text: '开发预览：以下数据来自本地模拟，不代表设备状态。' }));
			return page.render(box);
		}

		// Task bar actions: 去配置 opens the Nezha settings fold (no call);
		// 重试 clicks the write button that started the task, so its confirm
		// and gating apply. A task not started from a page button (apply
		// loop) has no safe retry and gets no button.
		taskbar.onAction(function (kind) {
			var k = state.taskKey;
			if (kind === 'cfg' && state.cfgFold) return [ '去配置', function () {
				var f = state.cfgFold;
				if (f) { f.open = true; if (f.scrollIntoView) f.scrollIntoView(); }
			} ];
			return kind === 'retry' && k && state.btns[k] ? [ '重试', function () {
				var b = state.btns[k];
				if (b && b.parentNode && !b.disabled) b.click();
			} ] : null;
		});

		taskbar.onUpdate(function (res, phase) {
			if (phase === 'poll') return;
			Object.keys(buttons).forEach(function (k) { buttons[k].busy(false); });
			if (phase === 'final' && state.page === 'maint') refreshStatus();
		});

		// Tab visibility only. Hiding "外部回连" for accounts without the admin
		// group is a convenience; rpcd's ACL check on every call is the actual
		// boundary, whatever this check returns.
		var permNames = [ 'task_start_probe', 'task_start_sync', 'task_start_apply', 'task_start_rollback',
			'intent_set', 'secret_set', 'inbound_rotate', 'inbound_export', 'task_start_nezha_pull', 'nezha_import',
			'task_start_vps_deploy', 'task_start_vps_cleanup' ];
		var rootNode = h('div', { 'class': 'hn-root' });
		var ready = Promise.all(permNames.map(function (m) { return api.can(m); })).then(function (r) {
			permNames.forEach(function (m, i) { state.perms[m] = r[i]; });
			PAGES.forEach(function (p) {
				if (p.admin && state.perms.task_start_apply === false) return;
				tabs.appendChild(h('li', { 'data-page': p.id }, [
					h('a', { href: '#', role: 'tab', text: p.title, onclick: function (ev) { ev.preventDefault(); show(p.id); } })
				]));
			});
			HN.clear(mount);
			[ h('h2', { text: 'HomeNet 控制台' }), banner.node, tabs, taskbar.node, body ].forEach(function (n) { rootNode.appendChild(n); });
			mount.appendChild(rootNode);
			HN.syncTheme(rootNode);
			return show(opts.page || 'overview');
		});

		return { ready: ready, show: show, guard: guard, banner: banner, taskbar: taskbar, state: state, buttons: buttons };
	}

	// LuCI 1 host login prompt rendered inside the console. The password goes from
	// the field straight to the core's login call; nothing is kept here.
	function loginPrompt(mount) {
		var doc = mount.ownerDocument;
		return function (retry) {
			return new Promise(function (resolve) {
				var user = HN.h(doc, 'input', { type: 'text', 'class': 'cbi-input-text', value: 'root', autocomplete: 'username', 'aria-label': '用户名' });
				var box = HN.h(doc, 'div', { 'class': 'cbi-section hn-login' });
				var secret = HN.createSecretInput(doc, {
					label: '密码', autocomplete: 'current-password', submitText: '登录',
					onSubmit: function (pw) { var u = user.value; mount.removeChild(box); resolve({ username: u, password: pw }); },
					onCancel: function () { mount.removeChild(box); resolve(null); }
				});
				box.appendChild(HN.h(doc, 'h3', { text: retry ? '登录失败，请重试' : '请登录以访问 HomeNet' }));
				box.appendChild(HN.h(doc, 'p', {}, [ user, ' ', secret.node ]));
				mount.insertBefore(box, mount.firstChild);
			});
		};
	}

	function boot(mount, env) {
		if (env.kind === 'qwrt' && !env.onAuthRequired)
			env.onAuthRequired = loginPrompt(mount);
		return createApp(mount, { api: HN.createApi(HN.pickTransport(env)) });
	}

	HN.createApp = createApp;
	HN.boot = boot;
	HN.errText = errText;
	HN.val = val;
	HN.ENV_TEXT = ENV_TEXT;
}));
