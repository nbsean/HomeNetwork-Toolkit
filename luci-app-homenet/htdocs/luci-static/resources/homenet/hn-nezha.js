/*
 * HomeNet UI page module: Nezha VPS sync on the maintenance page.
 * Whitelisted VPS states are online / offline / unknown; "unknown" is never
 * shown as offline or failed. Token scope warnings are shown prominently.
 * Settings (panel, read-only token, whitelist, global options) are written
 * through the shared intent draft and its "check and apply" loop.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (root, factory) {
	var HN = root.HomeNet = root.HomeNet || {};
	factory(HN);
	if (typeof module === 'object' && module.exports)
		module.exports = HN;
}(typeof window !== 'undefined' ? window : globalThis, function (HN) {
	'use strict';

	var STATUS_TEXT = { online: '在线', offline: '离线', unknown: '未知' };
	var RESULT_TEXT = { NEZHA_OK: '全部成功', NEZHA_PARTIAL: '部分成功', NEZHA_UNKNOWN: '状态未知' };
	var WARN_TEXT = {
		pat_scope_excessive: '当前访问令牌带有写入 / 执行等高权限。拉取仍只使用只读工具，但请尽快更换为只读令牌。',
		pat_scope_unbounded: '当前访问令牌未限定服务器范围，请更换为只限白名单服务器的只读令牌。',
		vps_not_visible: '白名单中的服务器不在当前令牌的可见范围内，其状态将保持未知。'
	};

	function arr(x) {
		return Array.isArray(x) ? x : [];
	}

	// Closed status set; anything else is unknown.
	function statusOf(s) {
		return STATUS_TEXT[s] ? s : 'unknown';
	}

	function warnings(c, list) {
		var h = c.h;
		var ws = arr(list).filter(function (w) { return w && typeof w.code === 'string'; });
		if (!ws.length) return null;
		return h('div', { 'class': 'hn-nezha-warn alert-message danger', role: 'alert' }, [ h('strong', { text: '令牌权限警告' }),
			h('ul', {}, ws.map(function (w) {
				return h('li', { 'data-code': w.code }, [ h('code', { text: w.code }), ' ' + (w.vps_id ? '服务器 ' + w.vps_id + '：' : '') + (WARN_TEXT[w.code] || '未知告警') ]);
			})) ]);
	}

	// Task reason "warnings=a,b@3" (closed tokens) -> [{code, vps_id}].
	function reasonWarnings(reason) {
		var m = /(?:^|;)warnings=([^;]*)/.exec(String(reason || ''));
		if (!m) return [];
		return m[1].split(',').filter(Boolean).map(function (t) {
			var p = t.split('@');
			return { code: p[0], vps_id: p[1] ? parseInt(p[1], 10) : 0 };
		});
	}

	function render(box, c0) {
		var h = c0.h;
		var sec = c0.section('哪吒 VPS 同步', []);
		box.appendChild(sec);
		return Promise.all([ c0.api.call('nezha_status'), c0.api.call('intent_get') ]).then(function (r) {
			var st = r[0], ig = r[1];
			var c = Object.create(c0);
			var taskWarn = h('div', { 'class': 'hn-nezha-taskwarn' });
			var result = h('p', { 'class': 'hn-nezha-result' });
			if (!st.ok) {
				sec.appendChild(c.notice('无法读取哪吒状态：' + c.errText(st)));
			} else {
				var d = st.data;
				if (!d.configured)
					sec.appendChild(c.notice('尚未完成配置：请在下方折叠区启用哪吒并绑定面板地址与只读令牌。', 'notice'));
				var w = warnings(c, d.warnings);
				if (w) sec.appendChild(w);
				sec.appendChild(taskWarn);
				sec.appendChild(h('p', { 'class': 'hn-hint' }, [ '最近拉取：', h('span', { 'class': 'hn-time', text: c.val(d.pulled_at) }),
					d.result_code ? '（' + (RESULT_TEXT[d.result_code] || d.result_code) + '）' : '', d.cache_readable === false ? ' · 缓存不可读' : '' ]));
				var picks = {};
				var rows = arr(d.vps).map(function (v) {
					var s = statusOf(v.status);
					var nodes = v.export && Array.isArray(v.export.nodes) ? v.export.nodes : [];
					var cell = h('div', {});
					if (v.export_available && nodes.length) {
						picks[v.vps_id] = [];
						nodes.forEach(function (n) {
							var cb = h('input', { type: 'checkbox', value: n.name, 'aria-label': '导入 ' + n.name });
							picks[v.vps_id].push(cb);
							cell.appendChild(h('label', { 'class': 'hn-cand' }, [ cb, ' ' + n.name + '（' + c.val(n.region) + ' · ' + c.val(n.protocol) + '）' ]));
						});
						if (c.perms.nezha_import !== false)
							cell.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-action', text: '导入所选', onclick: function () { return doImport(v.vps_id); } }));
					} else {
						cell.appendChild(h('span', { 'class': 'hn-hint', text: v.export_reject ? '导出被拒绝（' + v.export_reject + '）' : '无可用导出' }));
					}
					return h('tr', { 'class': 'tr', 'data-vps': String(v.vps_id) }, [
						h('td', { 'class': 'td left', text: String(v.vps_id) }),
						h('td', { 'class': 'td left' }, [ h('span', { 'class': 'hn-vps-status', 'data-status': s, text: STATUS_TEXT[s] }),
							v.reason ? h('span', { 'class': 'hn-hint', text: ' ' + v.reason }) : null ]),
						h('td', { 'class': 'td left hn-time', text: c.val(v.last_ok_at) }),
						h('td', { 'class': 'td left', text: v.export ? c.val(v.export.nodes_sha256_prefix) : '—' }),
						h('td', { 'class': 'td left' }, [ cell ])
					]);
				});
				sec.appendChild(rows.length ? h('div', { 'class': 'hn-table-scroll' }, [ h('table', { 'class': 'table hn-vps' }, [
					h('tr', { 'class': 'tr table-titles' }, [ '服务器', '状态', '最近成功', '导出摘要', '候选节点' ].map(function (t) { return h('th', { 'class': 'th left', text: t }); }))
				].concat(rows)) ]) : c.notice('白名单为空。', 'notice'));

				function doImport(id) {
					var names = picks[id].filter(function (cb) { return cb.checked; }).map(function (cb) { return cb.value; });
					if (!names.length) { result.textContent = '请先勾选候选节点'; return null; }
					if (!c.confirm('将服务器 ' + id + ' 的 ' + names.length + ' 个候选节点导入为自建节点？导入只修改配置，需在「线路与分流」检查并生效后才会使用。')) return null;
					return c.api.call('nezha_import', { vps_id: id, nodes: names }).then(function (x) {
						result.textContent = x.ok ? '已导入：' + arr(x.data.imported).join('，') + '（配置修订号 ' + c.val(x.data.revision) + '）。请到「线路与分流」检查并生效。'
							: c.errText(x) + (x.errors && x.errors.length ? '：' + x.errors.map(function (e) { return HN.showPath(e.path) + ' ' + e.code; }).join('，') : '');
					});
				}
			}
			var act = h('div', { 'class': 'hn-action' });
			sec.appendChild(act);
			c.writeButton(act, 'nezha_pull', '立即拉取', 'task_start_nezha_pull', {}, function () {
				result.textContent = '';
				return c.runTask(c.api.startNezhaPull).then(function (t) {
					HN.clear(taskWarn);
					if (!t.end) { result.textContent = c.errText(t.res); return; }
					var e = t.end, td = e.res && e.res.ok ? e.res.data : null;
					if (e.phase === 'timeout' || e.phase === 'stale' || !td) {
						result.textContent = '拉取状态未知' + (td && td.result_code ? '（' + td.result_code + '）' : '') + '；已缓存的状态保持不变。';
					} else if (e.phase === 'final') {
						result.textContent = '拉取结束：' + (RESULT_TEXT[td.result_code] || c.val(td.result_code));
						var w2 = warnings(c, reasonWarnings(td.reason));
						if (w2) taskWarn.appendChild(w2);
					}
				});
			});
			sec.appendChild(result);
			sec.appendChild(settings(c, ig));
		});
	}

	function settings(c, ig) {
		var h = c.h;
		var fold = h('details', { 'class': 'hn-fold' }, [ h('summary', { text: '哪吒面板、只读令牌、服务器白名单与全局选项' }) ]);
		if (!ig.ok) {
			fold.appendChild(c.notice('无法读取配置：' + c.errText(ig)));
			return fold;
		}
		var data = ig.data;
		c.enums = data.enums || {};
		var dr = HN.intentEditor.createDraft(c, data);
		c.draft = dr.draft;
		c.errors = dr.errors;
		var body = h('div', {});
		fold.appendChild(dr.errBox);
		fold.appendChild(body);
		fold.appendChild(dr.bar);
		var nkind = { title: '哪吒', spec: [
			{ k: 'enabled', label: '启用', t: 'bool', def: false },
			{ k: 'panel_ref', label: '面板地址凭据引用', t: 'ref', ref: 'url' },
			{ k: 'pat_ref', label: '只读令牌凭据引用', t: 'ref', ref: 'token' },
			{ k: 'vps_whitelist', label: '服务器 ID 白名单（每行一个）', t: 'lines' }
		] };
		var e = c.enums;
		var gkind = { title: '全局选项', spec: [
			{ k: 'ipv6', label: 'IPv6', t: 'bool' }, { k: 'geodata_loader', label: '地理数据加载', t: 'enum', opts: e.geodata_loader },
			{ k: 'health_interval_s', label: '探活间隔（秒）', t: 'int' }
		] };
		function draw() {
			HN.clear(body);
			var d = dr.draft(), nz = d.nezha || {}, g = d.general || {};
			body.appendChild(h('p', { 'class': 'hn-hint', text: '拉取只使用内置只读工具：' + arr(e.nezha_tools).join('、') + '。' }));
			body.appendChild(c.table([
				[ '启用', c.yesNo(nz.enabled) ], [ '面板地址引用', c.val(nz.panel_ref) ], [ '只读令牌引用', c.val(nz.pat_ref) ],
				[ '服务器白名单', arr(nz.vps_whitelist).join('，') || '—' ],
				[ 'IPv6', c.yesNo(g.ipv6) ], [ '地理数据加载', c.val(g.geodata_loader) ], [ '探活间隔（秒）', c.val(g.health_interval_s) ]
			]));
			if (!dr.canWrite) return;
			body.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button', text: '编辑哪吒设置', onclick: function () {
				HN.intentEditor.editDialog(c, data, nkind, nz, 'nezha', function (v) {
					v.vps_whitelist = arr(v.vps_whitelist).map(function (x) { return /^[0-9]+$/.test(x) ? parseInt(x, 10) : x; });
					var x = JSON.parse(JSON.stringify(dr.draft()));
					x.nezha = v;
					dr.setDraft(x);
				});
			} }));
			body.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button', text: '编辑全局选项', onclick: function () {
				HN.intentEditor.editDialog(c, data, gkind, g, 'general', function (v) {
					var x = JSON.parse(JSON.stringify(dr.draft()));
					x.general = v;
					dr.setDraft(x);
				});
			} }));
		}
		dr.onChange(draw);
		draw();
		return fold;
	}

	HN.pages = HN.pages || {};
	HN.pages.nezha = render;
	HN.nezhaReasonWarnings = reasonWarnings;
}));
