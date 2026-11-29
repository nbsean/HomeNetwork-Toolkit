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

	function yesNo(x) {
		return x === true ? '是' : x === false ? '否' : '未知';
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
		var state = { page: null, status: null, snapshots: null, perms: {} };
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
			return Promise.all([ refreshStatus(), api.audit() ]).then(function (r) {
				var s = r[0], a = r[1];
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
						[ 'core_type', val(uci.core_type) ], [ 'operation_mode', val(uci.operation_mode) ]
					]) ]));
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
			});
		}

		// Pages backed by planned methods. Without a development transport the
		// adapter answers UI_NOT_INTEGRATED and the page says so; it never
		// fabricates data.
		function devTag() {
			return api.dev ? h('p', { 'class': 'alert-message notice', text: '开发预览：以下数据来自本地模拟，不代表设备状态。' }) : null;
		}

		function renderRouting(box) {
			return api.pending('intent_get').then(function (res) {
				if (!res.ok) {
					box.appendChild(res.code === 'UI_NOT_INTEGRATED' ? notIntegrated('线路与分流') : section('线路与分流', [ notice(errText(res)) ]));
					return;
				}
				var g = (res.data.intent && res.data.intent.general) || {};
				box.appendChild(section('线路与分流', [ devTag(), table([
					[ '配置修订号', val(res.data.revision) ],
					[ '默认落地池', val(g.default_landing_pool) ],
					[ '低成本池', val(g.low_cost_pool) ],
					[ 'IPv6', yesNo(g.ipv6) ]
				]) ]));
			});
		}

		function renderInbound(box) {
			return api.pending('inbound_export').then(function (res) {
				if (!res.ok) {
					box.appendChild(res.code === 'UI_NOT_INTEGRATED' ? notIntegrated('外部回连') : section('外部回连', [ notice(errText(res)) ]));
					return;
				}
				var out = h('span', { 'class': 'hn-hint' });
				var secret = HN.createSecretInput(doc, {
					label: '端点凭据', submitText: '保存',
					onSubmit: function (v) {
						api.pending('secret_set', { ref: 'inbound_endpoint', value: v }).then(function (r) {
							out.textContent = r.ok ? ' 已保存（不回显）' : ' ' + errText(r);
						});
					}
				});
				var text = typeof res.data.export_bundle === 'string' ? res.data.export_bundle : '';
				box.appendChild(section('外部回连', [
					devTag(),
					text ? HN.createQr(doc, text, 220) : notice('没有可导出的内容'),
					h('p', {}, [ secret.node, out ])
				]));
			});
		}

		function startTask(name, start, msg) {
			if (msg && !confirmFn(msg))
				return Promise.resolve(null);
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
			var btn = h('button', { type: 'button', 'class': 'btn cbi-button ' + (opts.cls || 'cbi-button-action'), text: label, onclick: onClick });
			var p = state.perms[method];
			buttons[key] = guard.register(btn, { rollback: !!opts.rollback, denied: p === false });
			var note = p === false ? h('span', { 'class': 'hn-hint', text: ' 当前账号无权执行' }) : null;
			box.appendChild(h('div', { 'class': 'hn-action' }, [ btn, note ]));
			return btn;
		}

		function renderMaint(box) {
			return Promise.all([ refreshStatus(), refreshSnapshots() ]).then(function (r) {
				var st = r[0], snaps = r[1];
				var actions = section('任务', []);
				box.appendChild(actions);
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
				if (!snaps.ok) {
					rb.appendChild(notice('无法读取快照：' + errText(snaps)));
				} else {
					var list = snaps.data.snapshots || [];
					rb.appendChild(h('p', { 'class': 'hn-hint', text: '共 ' + val(snaps.data.total) + ' 个' + (snaps.data.truncated ? '（列表已截断）' : '') }));
					rb.appendChild(h('table', { 'class': 'table' }, list.map(function (s) {
						return h('tr', { 'class': 'tr' }, [
							h('td', { 'class': 'td left' }, [ h('code', { text: s.name }) ]),
							h('td', { 'class': 'td left', text: HN.fmtBytes(s.size) }),
							h('td', { 'class': 'td left', text: val(s.mtime) })
						]);
					})));
					select.appendChild(h('option', { value: '', text: '— 选择快照 —' }));
					list.forEach(function (s) { select.appendChild(h('option', { value: s.name, text: s.name })); });
				}
				rb.appendChild(select);
				writeButton(rb, 'rollback', '回滚到所选快照', 'task_start_rollback', { rollback: true, cls: 'cbi-button-reset' }, function () {
					var name = select.value;
					if (!name) return null;
					return startTask('rollback', function () { return api.startRollback(name, snaps.ok ? snaps.data : null); },
						'将回滚到 ' + name + '，确定继续？');
				});
			});
		}

		function show(id) {
			taskbar.stop();
			Object.keys(buttons).forEach(function (k) { delete buttons[k]; });
			guard.reset();
			state.page = id;
			HN.clear(body);
			var page = PAGES.filter(function (p) { return p.id === id; })[0];
			Array.prototype.forEach.call(tabs.childNodes, function (li) {
				li.className = 'tabmenu-item-' + li.getAttribute('data-page') + (li.getAttribute('data-page') === id ? ' cbi-tab' : ' cbi-tab-disabled');
			});
			var box = h('div', { 'class': 'hn-page', 'data-page': id });
			body.appendChild(box);
			return page.render(box);
		}

		taskbar.onUpdate(function (res, phase) {
			if (phase === 'poll') return;
			Object.keys(buttons).forEach(function (k) { buttons[k].busy(false); });
			if (phase === 'final' && state.page === 'maint') refreshStatus();
		});

		// Tab visibility only. Hiding "外部回连" for accounts without the admin
		// group is a convenience; rpcd's ACL check on every call is the actual
		// boundary, whatever this check returns.
		var permNames = [ 'task_start_probe', 'task_start_sync', 'task_start_apply', 'task_start_rollback' ];
		var ready = Promise.all(permNames.map(function (m) { return api.can(m); })).then(function (r) {
			permNames.forEach(function (m, i) { state.perms[m] = r[i]; });
			PAGES.forEach(function (p) {
				if (p.admin && state.perms.task_start_apply === false) return;
				tabs.appendChild(h('li', { 'data-page': p.id }, [
					h('a', { href: '#', text: p.title, onclick: function (ev) { ev.preventDefault(); show(p.id); } })
				]));
			});
			HN.clear(mount);
			mount.appendChild(h('div', { 'class': 'hn-root' }, [
				h('h2', { text: 'HomeNet 控制台' }), banner.node, tabs, taskbar.node, body
			]));
			return show(opts.page || 'overview');
		});

		return { ready: ready, show: show, guard: guard, banner: banner, taskbar: taskbar, state: state, buttons: buttons };
	}

	// QWRT login prompt rendered inside the console. The password goes from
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
}));
