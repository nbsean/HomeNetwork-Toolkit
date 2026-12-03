/*
 * HomeNet UI page module: routing (subscriptions, self-hosted nodes and
 * pools, high-risk services, custom rules and tunnels) plus the shared
 * intent draft and the four-step "check and apply" loop.
 * Every enumerated choice comes from intent_get.enums; the page derives no
 * policy of its own. Plain ES6, DOM via createElement/textContent only.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (root, factory) {
	var HN = root.HomeNet = root.HomeNet || {};
	factory(HN);
	if (typeof module === 'object' && module.exports)
		module.exports = HN;
}(typeof window !== 'undefined' ? window : globalThis, function (HN) {
	'use strict';

	var ROLE_TEXT = { standard: '标准', low_cost: '低成本', fallback: '兜底' };
	var DIFF_TEXT = { added: '新增', removed: '删除', modified: '修改' };
	// Display text only; the closed set itself is intent_get.enums.node_modes.
	var MODE_TEXT = { relay: '中转', direct: '直连' };
	var OLD_BACKEND = '后端版本过旧，需升级 homenet ≥ 1.0.0-10';

	function modeText(m) {
		return m === undefined || m === null || m === '' ? '—' : MODE_TEXT[m] || String(m);
	}

	// UI-F14: node modes from intent_get.enums.node_modes only. Missing or not
	// a non-empty array: null (fail-closed, the mode select is disabled).
	function nodeModes(e) {
		var m = e && e.node_modes;
		return Array.isArray(m) && m.length && m.every(function (x) { return typeof x === 'string' && x; }) ? m : null;
	}

	function clone(x) {
		return x === undefined ? undefined : JSON.parse(JSON.stringify(x));
	}

	function arr(x) {
		return Array.isArray(x) ? x : [];
	}

	function hasGen(d) {
		return !!d && typeof d.generation_id === 'string' && d.generation_id !== '';
	}

	// U1 S2: Contract v2 global network preset (general.network_preset).
	var PRESETS = [
		[ 'standard', '标准有线', '按探活间隔健康检查（默认 300 秒），保持当前默认值。' ],
		[ 'weak', '弱网 / 蜂窝', '探活间隔至少 600 秒、url-test 容差放宽到 100 ms，减少误切换与流量、电量消耗。' ]
	];
	var SENS_TEXT = [ [ 'ai', 'AI 与高敏' ], [ 'hq_ip', '高质量 IP' ] ];

	function str(x) {
		return typeof x === 'string' && x !== '';
	}

	// U1 S4: relay_spof (B3 warn, path groups.<prefix>S-<id>) explained in
	// Chinese: the shared relay front, the escape path, and the high-risk
	// groups, which stay fail-closed (never offered a bypass).
	function spofBox(c, list) {
		var h = c.h, sens = c.draft().sensitive || {};
		var rows = list.map(function (f) {
			var m = /S-(\S+)$/.exec(String(f.path || ''));
			return [ '订阅前置 ' + (m ? m[1] : '—'), '默认落地池或多数业务组的中转节点都只经过该前置', '在默认落地池加入直连自建节点或依赖其它订阅前置的节点，作为独立出口' ];
		}).concat(SENS_TEXT.map(function (s) {
			var v = sens[s[0]] || {};
			return [ s[1] + '（高风险）', '不参与判断', v.fail_closed === false ? '已放宽（fail_closed 关闭）' : '保持 fail-closed：不追加旁路，前置失效时宁可断开也不换出口' ];
		}));
		return h('div', { 'class': 'alert-message warning hn-spof', 'data-code': 'relay_spof' }, [
			h('strong', { text: '中转单点（relay_spof）' }),
			h('p', { text: '以下中转节点都依赖同一个订阅前置；该前置故障时，默认落地池或多数业务组会同时失效。本告警不阻止应用，但需勾选下方确认。' }),
			h('div', { 'class': 'hn-table-scroll' }, [ h('table', { 'class': 'table' }, [ h('tr', { 'class': 'tr table-titles' }, [ '共用前置 / 组', '影响', '建议' ].map(function (t) {
				return h('th', { 'class': 'th left', text: t });
			})) ].concat(rows.map(function (r) {
				return h('tr', { 'class': 'tr' }, r.map(function (t) { return h('td', { 'class': 'td left', text: t }); }));
			}))) ])
		]);
	}

	// U1 S5: APPLY_FAILED_RESTORED panel; Contract v2 task_status adds
	// attribution {egress_chain[], providers[{name, nodes, status}],
	// restored_snapshot} (names and counts only).
	function restoredPanel(c, s) {
		var h = c.h, at = c.v2 && s.attribution && typeof s.attribution === 'object' ? s.attribution : null;
		var rows = [ [ '当前状态', '新配置未通过上线验证，已自动恢复到应用前的配置' ] ];
		if (at) {
			var chain = arr(at.egress_chain).filter(str).slice(0, 3);
			rows.push([ '出口链', chain.length ? chain.join(' → ') : '—' ]);
			rows.push([ '订阅状态', h('span', {}, arr(at.providers).filter(function (p) { return p && str(p.name); }).map(function (p) {
				var n = typeof p.nodes === 'number' ? p.nodes : null;
				return HN.badge(c.doc, n === 0 ? 'bad' : n === null ? 'muted' : 'ok', p.name + '：' + (n === null ? '—' : n + ' 个节点') + (str(p.status) ? ' · ' + p.status : ''));
			})) ]);
			rows.push([ '已恢复快照', c.val(at.restored_snapshot) ]);
		}
		return h('div', { 'class': 'alert-message danger hn-restored', role: 'alert' }, [
			h('strong', { text: '上线失败，已自动恢复（APPLY_FAILED_RESTORED）' }), c.table(rows),
			h('p', { 'class': 'hn-hint', text: '订阅节点数为 0 通常表示订阅拉取失败或被拒（例如 HTTP 403）。请检查订阅，或把默认落地池改为自建池后重新检查并应用。' })
		]);
	}

	function metaOf(data, ref) {
		return arr(data.secrets_meta).filter(function (m) { return m && m.ref === ref; })[0] || null;
	}

	// Generic form over one intent object. spec: [{k, label, t, opts, ref,
	// fields}], t in text | int | enum | nenum (nullable) | bool | lines |
	// multi | via | ref. Keys outside spec are kept as they are.
	function createForm(c, data, obj, base, errs, spec) {
		var h = c.h, rows = [];
		var node = h('div', { 'class': 'hn-form' });
		spec.forEach(function (f) {
			var path = base + '.' + f.k, v = obj[f.k], input, extra = null;
			if (f.t === 'bool') {
				input = h('input', { type: 'checkbox', 'aria-label': f.label });
				input.checked = v === undefined ? f.def !== false : v === true;
			} else if (f.t === 'enum' || f.t === 'nenum' || f.t === 'via') {
				input = h('select', { 'class': 'cbi-input-select', 'aria-label': f.label });
				var opts = f.t === 'via' ? viaOptions(data, c) : [ [ '', f.t === 'nenum' ? '（无）' : '（缺省）' ] ].concat(arr(f.opts).map(function (o) { return [ o, f.text ? f.text(o) : o ]; }));
				opts.forEach(function (o) { input.appendChild(h('option', { value: o[0], text: o[1] })); });
				input.value = f.t === 'via' ? viaValue(v) : v === undefined || v === null ? '' : String(v);
				if (f.t === 'via') {
					extra = h('select', { 'class': 'cbi-input-select', 'aria-label': '前置地区' }, [ h('option', { value: '', text: '（任意地区）' }) ]
						.concat(arr(c.enums.regions).map(function (r) { return h('option', { value: r, text: r }); })));
					extra.value = v && v.region ? v.region : '';
				}
				// Fail-closed field (e.g. node_modes missing from enums): the
				// select is disabled, the stored value is kept as it is.
				if (f.off) {
					input.disabled = true;
					input.setAttribute('aria-disabled', 'true');
					extra = h('span', { 'class': 'hn-hint hn-field-off', role: 'alert', text: ' ' + f.off });
				}
			} else if (f.t === 'multi') {
				input = h('span', { 'class': 'hn-multi' });
				arr(f.opts).forEach(function (o) {
					var cb = h('input', { type: 'checkbox', value: o, 'aria-label': o });
					cb.checked = arr(v).indexOf(o) >= 0;
					input.appendChild(h('label', {}, [ cb, ' ' + o + ' ' ]));
				});
			} else if (f.t === 'lines') {
				input = h('textarea', { 'class': 'cbi-input-textarea', rows: 3, 'aria-label': f.label });
				input.value = arr(v).join('\n');
			} else {
				input = h('input', { type: 'text', 'class': 'cbi-input-text', 'aria-label': f.label });
				input.value = v === undefined || v === null ? '' : String(v);
			}
			if (f.t === 'ref')
				extra = HN.createCredField(c.doc, {
					api: c.api, type: f.ref, fields: f.fields, multiline: f.multiline, label: '凭据内容', meta: metaOf(data, obj[f.k]),
					canWrite: c.perms.secret_set !== false, confirm: c.confirm, ref: function () { return input.value.trim(); }
				}).node;
			var bad = errs.filter(function (e) { return e.path === path || e.path.indexOf(path + '[') === 0 || e.path.indexOf(path + '.') === 0; });
			var row = h('div', { 'class': 'cbi-value' + (bad.length ? ' hn-field-error' : ''), 'data-path': path }, [
				h('label', { 'class': 'cbi-value-title', text: f.label }),
				h('div', { 'class': 'cbi-value-field' }, [ input, extra,
					bad.length ? h('span', { 'class': 'hn-err-code', text: ' ' + bad.map(function (e) { return e.code; }).join(' ') }) : null ])
			]);
			rows.push({ f: f, input: input, extra: extra });
			node.appendChild(row);
		});

		function read() {
			var out = clone(obj) || {};
			rows.forEach(function (r) {
				var f = r.f, x = r.input, s;
				if (f.off) return;
				if (f.t === 'bool') { out[f.k] = x.checked === true; return; }
				if (f.t === 'multi') {
					out[f.k] = Array.prototype.slice.call(x.childNodes).map(function (l) { return l.childNodes[0]; })
						.filter(function (cb) { return cb.checked; }).map(function (cb) { return cb.value; });
					return;
				}
				if (f.t === 'lines') {
					out[f.k] = String(x.value).split('\n').map(function (t) { return t.trim(); }).filter(Boolean);
					return;
				}
				if (f.t === 'via') { out[f.k] = viaRead(x.value, r.extra.value); return; }
				s = String(x.value).trim();
				if (s === '') {
					if (f.t === 'nenum') out[f.k] = null; else delete out[f.k];
				} else if (f.t === 'int') {
					out[f.k] = /^-?[0-9]+$/.test(s) ? parseInt(s, 10) : s;
				} else {
					out[f.k] = s;
				}
			});
			return out;
		}

		return { node: node, read: read };
	}

	// Relay front choices: by role (enums.roles) or by one subscription id.
	function viaOptions(data, c) {
		var o = [ [ '', '直连（无前置）' ] ];
		arr(c.enums.roles).forEach(function (r) { o.push([ 'role:' + r, '按角色：' + (ROLE_TEXT[r] || r) ]); });
		arr(c.draft()[HN.SUB_KEY]).forEach(function (s) { if (s && s.id) o.push([ 'sub:' + s.id, '订阅 ' + s.id ]); });
		return o;
	}

	function viaValue(v) {
		if (!v || typeof v !== 'object') return '';
		if (v.role) return 'role:' + v.role;
		return v[HN.VIA_SUB_KEY] ? 'sub:' + v[HN.VIA_SUB_KEY] : '';
	}

	function viaRead(sel, region) {
		if (!sel) return null;
		if (sel.indexOf('role:') === 0) return { role: sel.slice(5) };
		var o = {};
		o[HN.VIA_SUB_KEY] = sel.slice(4);
		if (region) o.region = region;
		return o;
	}

	function viaText(v) {
		if (!v || typeof v !== 'object') return '直连';
		if (v.role) return '前置：' + (ROLE_TEXT[v.role] || v.role);
		return '前置：订阅 ' + v[HN.VIA_SUB_KEY] + (v.region ? ' / ' + v.region : '');
	}

	// Item kinds shown on the cards. Field lists describe the form only;
	// all allowed values come from intent_get.enums.
	function kinds(c) {
		var e = c.enums, d = c.draft();
		var pools = arr(d.self_pools).map(function (p) { return p.id; });
		var nodes = arr(d.self_nodes).map(function (n) { return n.id; });
		var targets = [];
		arr(e.rule_targets).forEach(function (t) {
			if (/^pool:</.test(t)) pools.forEach(function (p) { targets.push('pool:' + p); });
			else targets.push(t);
		});
		var label = { k: 'label', label: '显示名', t: 'text' };
		// V6: node fields per protocol (vault closed set).
		var V = [ 'vless-reality' ], H = [ 'hysteria2' ];
		function mbps(v) { return /^[1-9][0-9]{0,4}$/.test(v) && v <= 65535; }
		return {
			sub: { key: HN.SUB_KEY, title: '订阅', spec: [
				{ k: 'id', label: '编号', t: 'text' }, { k: 'role', label: '角色', t: 'enum', opts: e.roles, text: function (r) { return ROLE_TEXT[r] || r; } },
				{ k: 'priority', label: '优先级（小者优先）', t: 'int' },
				{ k: 'subscription_ref', label: '订阅地址凭据引用', t: 'ref', ref: 'url' },
				{ k: 'filter', label: '节点过滤词', t: 'text' }, { k: 'health_interval_s', label: '探活间隔（秒）', t: 'int' }, label ] },
			node: { key: 'self_nodes', title: '自建节点', spec: [
				{ k: 'id', label: '编号', t: 'text' }, { k: 'region', label: '地区', t: 'enum', opts: e.regions },
				{ k: 'node_ref', label: '节点参数凭据引用', t: 'ref', ref: 'node', fields: [
					{ key: 'protocol', label: '协议', options: arr(e.node_protocols) }, { key: 'server', label: '服务器' }, { key: 'port', label: '端口' },
					{ key: 'sni', label: 'SNI' }, { key: 'uuid', label: 'UUID', p: V }, { key: 'public_key', label: '公钥', p: V }, { key: 'short_id', label: 'short_id', p: V },
					{ key: 'password', label: '密码', p: [ 'anytls', H[0] ] }, { key: 'fingerprint', label: '证书指纹 SHA-256', p: H, ok: function (v) { return /^[0-9a-f]{64}$/.test(v); } },
					{ key: 'up', label: '上行 Mbps', p: H, ok: mbps }, { key: 'down', label: '下行 Mbps', p: H, ok: mbps } ] },
				{ k: 'mode', label: '模式', t: 'enum', opts: nodeModes(e) || [], off: nodeModes(e) ? null : OLD_BACKEND, text: modeText },
				{ k: 'via', label: '中转前置', t: 'via' }, label ] },
			pool: { key: 'self_pools', title: '自建池', spec: [
				{ k: 'id', label: '编号', t: 'text' }, { k: 'members', label: '成员节点', t: 'multi', opts: nodes },
				{ k: 'strategy', label: '策略', t: 'enum', opts: e.pool_strategies }, label ] },
			general: { title: '基础落地与全局选项', spec: [
				{ k: 'default_landing_pool', label: '默认落地池', t: 'nenum', opts: pools },
				{ k: 'low_cost_pool', label: '低成本落地池', t: 'nenum', opts: pools },
				{ k: 'ipv6', label: 'IPv6', t: 'bool' }, { k: 'geodata_loader', label: '地理数据加载', t: 'enum', opts: e.geodata_loader },
				{ k: 'find_process_mode', label: '进程匹配', t: 'enum', opts: e.find_process_mode },
				{ k: 'health_interval_s', label: '探活间隔（秒）', t: 'int' }, { k: 'rule_profile', label: '规则档位', t: 'enum', opts: e.rule_profile } ] },
			sens: { title: '高风险业务', spec: [
				{ k: 'pools', label: '绑定自建池', t: 'multi', opts: pools }, { k: 'fail_closed', label: '失败即拒绝（fail_closed）', t: 'bool' },
				{ k: 'fallback', label: '放宽时的兜底', t: 'enum', opts: e.sensitive_fallback } ] },
			rule: { key: 'custom_rules', title: '自定义规则', spec: [
				{ k: 'type', label: '类型', t: 'enum', opts: e.rule_types }, { k: 'value', label: '匹配值', t: 'text' },
				{ k: 'target', label: '去向', t: 'enum', opts: targets }, { k: 'no_resolve', label: '不解析（no-resolve）', t: 'bool', def: false } ] },
			tunnel: { key: 'tunnels', title: '隧道', spec: [
				{ k: 'id', label: '编号', t: 'text' }, { k: 'cidrs', label: '私网直连网段（每行一个）', t: 'lines' },
				{ k: 'fake_ip_filter', label: 'fake-ip 过滤域名（每行一个）', t: 'lines' }, label ] }
		};
	}

	// Shared draft over intent_get: card edits change the draft; when it
	// differs from the stored intent the "check and apply" bar appears.
	function createDraft(c, data) {
		var h = c.h;
		var base = typeof data.revision === 'number' ? data.revision : 0;
		var saved = data.intent && typeof data.intent === 'object' ? data.intent : {};
		var draft = clone(saved);
		var errs = [];
		var listeners = [];
		var canWrite = c.perms.intent_set !== false;
		var bar = h('div', { 'class': 'hn-draftbar', hidden: true });
		var errBox = h('div', { 'class': 'hn-errlist' });

		function dirty() {
			return JSON.stringify(draft) !== JSON.stringify(saved);
		}

		function changed() {
			bar.hidden = !dirty() && !errs.length;
			HN.clear(bar);
			if (!bar.hidden) {
				bar.appendChild(h('span', { text: dirty() ? '有未发布的修改' : '上次检查未通过' }));
				var b = h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-apply', text: '检查并生效', onclick: function () { return loop(); } });
				var g = c.guard.register(b, { denied: !canWrite });
				bar.appendChild(b);
				bar.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button', text: '放弃修改', onclick: function () { draft = clone(saved); errs = []; renderErrs(); changed(); fire(); } }));
				g.busy(false);
			}
		}

		function renderErrs() {
			HN.clear(errBox);
			if (!errs.length) return;
			errBox.appendChild(c.notice('校验未通过（E_VALIDATION），请按下列位置修改：', 'warning'));
			errBox.appendChild(h('ul', { 'class': 'hn-errs' }, errs.map(function (e) {
				return h('li', { 'data-path': e.path }, [ h('span', { text: HN.showPath(e.path) + ' ' }), h('code', { text: e.code }) ]);
			})));
		}

		function fire() {
			listeners.forEach(function (f) { f(); });
		}

		// Step 1..4 in one dialog.
		function loop() {
			var m = HN.openModal(c.doc, c.host, { id: 'apply-loop', title: '检查并生效' });
			var out = h('div', { 'class': 'hn-steps' });
			m.body.appendChild(out);
			// Chinese sentence; a raw code goes into the collapsed fold.
			function step(t, code) {
				var p = HN.say(h('p', { 'class': 'hn-step' }), t, code);
				if (!m.closed()) out.appendChild(p);
				return p;
			}
			step('① 保存草稿（intent_set，基线修订号 ' + base + '）…');
			return c.api.call('intent_set', { base_revision: base, intent: draft }).then(function (r) {
				if (m.closed()) return null;
				if (!r.ok) {
					if (r.code === 'E_CONFLICT') {
						step('配置已被其他会话修改（E_CONFLICT）。请刷新后重新编辑；本页的修改不会自动合并。');
						m.foot.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-action', text: '刷新', onclick: function () { m.close(); c.reload(); } }));
					} else if (r.code === 'E_VALIDATION') {
						errs = arr(r.errors);
						renderErrs();
						changed();
						fire();
						step('校验未通过（E_VALIDATION），共 ' + errs.length + ' 处，已在页面中标出。');
					} else {
						step(c.errText(r));
					}
					return null;
				}
				errs = [];
				renderErrs();
				base = r.data.revision;
				saved = clone(draft);
				changed();
				fire();
				return precheck(m, out, step);
			});
		}

		// Footer action buttons (apply / re-precheck) belong to one precheck
		// round. A new round or an E_STALE voids them: they are disabled and
		// removed, so the footer never holds an apply bound to an old report.
		function dropActs(m) {
			(m.acts || []).forEach(function (b) {
				b.disabled = true;
				b.setAttribute('aria-disabled', 'true');
				if (b.parentNode) b.parentNode.removeChild(b);
			});
			m.acts = [];
		}

		function addAct(m, b) {
			if (m.closed()) return;
			(m.acts = m.acts || []).push(b);
			m.foot.appendChild(b);
		}

		function precheck(m, out, step) {
			dropActs(m);
			var seq = m.seq = (m.seq || 0) + 1;
			step('② 渲染预检（task_start_sync，每 2 秒查询一次）…');
			return c.runTask(c.api.startSync).then(function (t) {
				if (m.closed() || m.seq !== seq) return null;
				if (!t.end) { step(c.errText(t.res)); return null; }
				var d = t.end.res && t.end.res.ok ? t.end.res.data : null;
				if (t.end.phase !== 'final' || !d || d.state !== 'succeeded') {
					step(t.end.phase === 'timeout' || t.end.phase === 'stale' ? '预检状态未知，请到概览页确认后重试。' :
						t.end.phase === 'cancelled' ? '已离开页面。' : '预检未成功：' + (d ? HN.STATE_TEXT[d.state] || d.state : '无法查询任务'), d ? d.result_code : t.end.res && t.end.res.code);
					return null;
				}
				step('③ 差异与审计审查（render_report）…');
				return c.api.renderReport(t.res.data.task_id).then(function (rep) {
					if (m.closed() || m.seq !== seq) return null;
					if (!rep.ok) {
						if (rep.code === 'E_STALE') step('预检结果已过期，请重新预检。', 'E_STALE');
						else step(c.errText(rep));
						if (rep.code === 'E_STALE') retryButton(m, out, step);
						return null;
					}
					review(m, out, step, rep.data, seq);
					return rep.data;
				});
			});
		}

		function retryButton(m, out, step) {
			dropActs(m);
			addAct(m, h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-action', text: '重新预检', 'data-action': 'reprecheck', onclick: function () {
				if (m.closed()) return null;
				HN.clear(out);
				return precheck(m, out, step);
			} }));
		}

		function review(m, out, step, d, seq) {
			var fs = arr(d.findings);
			var fails = fs.filter(function (f) { return f.severity === 'fail'; });
			var warns = fs.filter(function (f) { return f.severity === 'warn'; });
			var diff = d.diff || {}, g = diff.groups || {}, px = diff.proxies || {};
			out.appendChild(HN.createTabs(c.doc, [
				{ id: 'groups', title: '策略组变化', render: function () {
					return h('div', {}, [ 'added', 'removed', 'modified' ].map(function (k) {
						return h('p', {}, [ h('strong', { text: DIFF_TEXT[k] + '（' + arr(g[k]).length + '）：' }), arr(g[k]).join('，') || '无' ]);
					}));
				} },
				{ id: 'counts', title: '代理与规则计数', render: function () {
					return c.table([ [ '代理', c.val(px.before) + ' → ' + c.val(px.after) + '（' + c.val(px.delta) + '）' ] ]
						.concat(arr(diff.rules).map(function (r) { return [ String(r.segment), c.val(r.before) + ' → ' + c.val(r.after) + '（' + c.val(r.delta) + '）' ]; })));
				} },
				{ id: 'findings', title: '告警（' + fs.length + '）', render: function () {
					return h('ul', { 'class': 'hn-findings' }, fs.map(function (f) {
						return h('li', { 'data-status': f.severity }, [ h('code', { text: f.code }), ' ' + f.severity + '：' + HN.showPath(c.val(f.path)) ]);
					}));
				} }
			]).node);
			var apply = h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-apply', text: '应用', 'data-action': 'apply' });
			// UI-F16: apply needs the generation_id of this report; without a
			// non-empty one it is blocked (never an apply without parameters).
			var noGen = !hasGen(d);
			var blocked = fails.length > 0 || d.can_apply !== true || noGen;
			var ack = null, busy = false;
			function sync() {
				var off = busy || m.seq !== seq || blocked || (ack !== null && ack.checked !== true);
				apply.disabled = off;
				if (off) apply.setAttribute('aria-disabled', 'true');
				else apply.removeAttribute('aria-disabled');
			}
			if (noGen) {
				out.appendChild(c.notice('预检结果缺少代际（generation_id），已禁止应用。请重新预检；若仍缺失，请升级后端。', 'danger'));
			} else if (blocked) {
				out.appendChild(c.notice('存在 ' + fails.length + ' 项失败（fail），已禁止应用。请修改配置后重新检查。', 'danger'));
			} else if (warns.length) {
				var spof = warns.filter(function (f) { return f.code === 'relay_spof'; });
				if (spof.length) out.appendChild(spofBox(c, spof));
				ack = h('input', { type: 'checkbox', 'aria-label': '我已知晓上述告警项', onchange: sync, onclick: sync });
				out.appendChild(h('label', { 'class': 'hn-ack' }, [ ack, ' 我已知晓上述告警项（' + warns.length + ' 项 warn）' ]));
			}
			apply.addEventListener('click', function () {
				sync();
				if (apply.disabled) return null;
				return confirmApply(m, out, step, d, seq, function (b) { busy = b; sync(); });
			});
			sync();
			addAct(m, apply);
		}

		// Step 4: second confirmation with the generation id, then apply with
		// it. E_STALE asks for a new precheck; there is no retry without it.
		function confirmApply(m, out, step, d, seq, setBusy) {
			var cm = HN.openModal(c.doc, c.host, { id: 'apply-confirm', title: '确认应用', closeText: '取消' });
			cm.body.appendChild(c.table([
				[ '代际（generation_id）', h('code', { text: c.val(d.generation_id) }) ],
				[ '策略组 新增 / 删除 / 修改', [ 'added', 'removed', 'modified' ].map(function (k) { return arr((d.diff || {}).groups && d.diff.groups[k]).length; }).join(' / ') ],
				[ '代理变化', c.val(d.diff && d.diff.proxies && d.diff.proxies.delta) ]
			]));
			cm.body.appendChild(c.notice('应用会修改正在运行的网络配置。', 'warning'));
			// U1 S5: downtime guidance (measured ranges, not a promise).
			cm.body.appendChild(h('div', { 'class': 'hn-downtime' }, [
				HN.metric(c.doc, '预计中断（应用）', '约 26–38 秒', 'warn'),
				HN.metric(c.doc, '若失败自动回滚', '约 13–19 秒', 'muted')
			]));
			cm.body.appendChild(h('p', { 'class': 'hn-hint', text: '应用会重启代理内核，期间所有代理连接中断；上线验证失败时自动恢复到应用前的配置。以上时长为实测参考区间。' }));
			cm.foot.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-apply', text: '确认应用', onclick: function () {
				var gen = d.generation_id;
				cm.close();
				// Only the report of the latest precheck may be applied, and
				// only with its non-empty generation_id (UI-F16).
				if (m.closed() || m.seq !== seq || !hasGen(d)) return null;
				setBusy(true);
				step('④ 应用（task_start_apply，代际 ' + gen + '）…');
				return c.runTask(function () { return c.api.startApply(gen); }).then(function (t) {
					if (m.closed() || m.seq !== seq) return null;
					if (!t.end) {
						if (t.res.code === 'E_STALE') step('预检结果已过期，请重新预检；不会以不带代际的方式重试。', 'E_STALE');
						else step(c.errText(t.res));
						if (t.res.code === 'E_STALE') retryButton(m, out, step);
						else setBusy(false);
						return null;
					}
					var s = t.end.res && t.end.res.ok ? t.end.res.data : null;
					step(t.end.phase === 'final' && s ? '应用结束：' + (HN.STATE_TEXT[s.state] || s.state) : '应用状态未知，请到概览页确认。', s && s.result_code);
					// Contract v2 only: a v1 backend keeps the plain step line.
					if (c.v2 && t.end.phase === 'final' && s && s.state === 'recovered' && !m.closed()) out.appendChild(restoredPanel(c, s));
					if (c.refreshStatus) c.refreshStatus();
					return null;
				});
			} }));
		}

		changed();
		return {
			draft: function () { return draft; },
			errors: function () { return errs; },
			setDraft: function (d) { draft = d; changed(); fire(); },
			canWrite: canWrite, bar: bar, errBox: errBox, loop: loop,
			onChange: function (f) { listeners.push(f); }
		};
	}

	// Opens the edit dialog for one object; save writes it back to the draft.
	function editDialog(c, data, kind, obj, base, onSave) {
		var m = HN.openModal(c.doc, c.host, { id: 'edit', title: '编辑：' + kind.title, closeText: '取消' });
		var f = createForm(c, data, obj, base, c.errors(), kind.spec);
		m.body.appendChild(f.node);
		m.foot.appendChild(c.h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-apply', text: '保存到草稿', onclick: function () {
			var v = f.read();
			m.close();
			onSave(v);
		} }));
		return m;
	}

	function render(box, c0) {
		return c0.api.call('intent_get').then(function (res) {
			var h = c0.h;
			if (!res.ok) {
				box.appendChild(c0.section('线路与分流', [ c0.notice('无法读取配置：' + c0.errText(res)) ]));
				return;
			}
			var data = res.data;
			var c = Object.create(c0);
			c.enums = data.enums || {};
			// Contract v2 feature detect: only intent_get.contract === 2 shows the
			// v1.2.0 controls; an older backend keeps the v1 page unchanged.
			c.v2 = data.contract === 2;
			var dr = createDraft(c, data);
			c.draft = dr.draft;
			c.errors = dr.errors;
			var cards = h('div', { 'class': 'hn-cards' });
			box.appendChild(c.section('线路与分流', [
				h('p', { 'class': 'hn-hint', text: '配置修订号 ' + c.val(data.revision) + (data.present ? '' : '（尚未创建声明式配置，保存后生成）') }),
				data.present && data.valid === false ? c.notice('已存储的配置未通过校验，请按下方位置修改后重新检查。') : null,
				dr.canWrite ? null : h('p', { 'class': 'hn-hint', text: '当前账号只读：可预览，无法编辑与发布。' }),
				dr.errBox, cards
			]));
			box.appendChild(dr.bar);

			function rowErr(path) {
				return dr.errors().some(function (e) { return e.path === path || e.path.indexOf(path + '.') === 0 || e.path.indexOf(path + '[') === 0; });
			}

			function row(name, role, ok, path, onEdit, onDel) {
				return h('li', { 'class': 'hn-row' + (rowErr(path) ? ' hn-field-error' : ''), 'data-path': path }, [
					h('span', { 'class': 'hn-dot', 'data-status': ok === true ? 'pass' : ok === false ? 'warn' : 'unknown' }),
					h('span', { 'class': 'hn-row-name', text: name }), h('span', { 'class': 'hn-hint', text: ' ' + role + ' ' }),
					dr.canWrite && onEdit ? h('button', { type: 'button', 'class': 'btn cbi-button', text: '编辑', onclick: onEdit }) : null,
					dr.canWrite && onDel ? h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-remove', text: '移除', onclick: onDel }) : null
				]);
			}

			function card(title, kids, adds) {
				return h('div', { 'class': 'hn-card cbi-section' }, [ h('h4', { text: title }), h('ul', { 'class': 'hn-rows' }, kids),
					dr.canWrite ? h('div', {}, adds) : null ]);
			}

			function refOk(ref) {
				var mm = metaOf(data, ref);
				return mm ? mm.configured === true : false;
			}

			function listRows(K, key, fmt) {
				var list = arr(dr.draft()[key]);
				return list.map(function (it, i) {
					var p = key + '[' + i + ']';
					return row(fmt(it).name, fmt(it).role, fmt(it).ok, p, function () {
						editDialog(c, data, K, it, p, function (v) { var d = clone(dr.draft()); d[key][i] = v; dr.setDraft(d); });
					}, function () { var d = clone(dr.draft()); d[key].splice(i, 1); dr.setDraft(d); });
				});
			}

			function add(K, key, title) {
				return h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-add', text: '+ ' + title, onclick: function () {
					editDialog(c, data, K, {}, key + '[' + arr(dr.draft()[key]).length + ']', function (v) {
						var d = clone(dr.draft());
						d[key] = arr(d[key]).concat([ v ]);
						dr.setDraft(d);
					});
				} });
			}

			// U1 S2: global preset cards; a choice edits the draft only (the
			// shared check-and-apply bar publishes it).
			function presetCard(d) {
				var g = d.general || {}, cur = g.network_preset === 'weak' ? 'weak' : 'standard';
				return h('div', { 'class': 'hn-card cbi-section hn-preset' }, [ h('h4', { text: '网络环境预设（全局）' }),
					h('div', { 'class': 'hn-radios', role: 'radiogroup', 'aria-label': '网络环境预设' }, PRESETS.map(function (p) {
						var r = h('input', { type: 'radio', name: 'hn-preset', value: p[0], disabled: !dr.canWrite, onchange: function () {
							var x = clone(dr.draft());
							x.general = x.general || {};
							x.general.network_preset = p[0];
							dr.setDraft(x);
						} });
						r.checked = cur === p[0];
						return h('label', { 'class': 'hn-radio' + (r.checked ? ' hn-on' : '') }, [ r, ' ', h('strong', { text: p[1] }), h('span', { 'class': 'hn-hint', text: p[2] }) ]);
					})),
					h('p', { 'class': 'hn-hint', text: '探活间隔当前为 ' + c.val(g.health_interval_s) + ' 秒（缺省 300）；弱网预设在编译时取其与 600 的较大值，仍可在“基础落地与全局”中手动调整。' })
				]);
			}

			// U1 S3: pure self-hosted (no subscription). Display only; the
			// backend validator decides (self node + default landing pool).
			function pureNote(d) {
				var n = arr(d.self_nodes).length, land = (d.general || {}).default_landing_pool;
				var ok = n > 0 && str(land);
				return h('li', { 'class': 'hn-pure' }, [ HN.badge(c.doc, ok ? 'ok' : 'warn', '纯自建 · 无订阅'), ' ',
					h('span', { 'class': 'hn-hint', text: ok ? '共 ' + n + ' 个自建节点；Proxies 只包含默认落地池 ' + land + '，不生成订阅组。' :
						'纯自建需要至少 1 个自建节点，并在“基础落地与全局”中设置默认落地池。' }) ]);
			}

			function draw() {
				var K = kinds(c), d = dr.draft();
				HN.clear(cards);
				var subs = arr(d[HN.SUB_KEY]);
				if (c.v2) cards.appendChild(presetCard(d));
				cards.appendChild(card('订阅', listRows(K.sub, HN.SUB_KEY, function (s) {
					return { name: s.label || s.id || '（未命名）', role: (ROLE_TEXT[s.role] || c.val(s.role)) + ' · 优先级 ' + c.val(s.priority), ok: refOk(s.subscription_ref) };
				}).concat(subs.length ? [ h('li', { 'class': 'hn-hint', text: subs.length === 1 ? '单订阅：精简模式' : '多订阅：主备模式（共 ' + subs.length + ' 个）' }) ] : c.v2 ? [ pureNote(d) ] : []), [ add(K.sub, HN.SUB_KEY, '订阅') ]));
				var g = d.general || {};
				cards.appendChild(card('自建节点与池', listRows(K.node, 'self_nodes', function (n) {
					return { name: n.label || n.id || '（未命名）', role: c.val(n.region) + ' · ' + modeText(n.mode) + ' · ' + viaText(n.via), ok: refOk(n.node_ref) };
				}).concat(listRows(K.pool, 'self_pools', function (p) {
					return { name: '池 ' + (p.label || p.id || '（未命名）'), role: c.val(p.strategy) + ' · ' + arr(p.members).length + ' 个成员', ok: null };
				})).concat([ row('基础落地与全局', '默认落地 ' + c.val(g.default_landing_pool) + ' · 低成本 ' + c.val(g.low_cost_pool), null, 'general', function () {
					editDialog(c, data, K.general, g, 'general', function (v) { var x = clone(dr.draft()); x.general = v; dr.setDraft(x); });
				}) ]), [ add(K.node, 'self_nodes', '节点'), ' ', add(K.pool, 'self_pools', '池') ]));
				var sens = d.sensitive || {};
				cards.appendChild(card('高风险业务', [ [ 'ai', 'AI 与高敏' ], [ 'hq_ip', '高质量 IP' ] ].map(function (s) {
					var v = sens[s[0]] || {};
					return row(s[1], arr(v.pools).length + ' 个池 · ' + (v.fail_closed === false ? '已放宽' : '失败即拒绝'), v.fail_closed !== false, 'sensitive.' + s[0], function () {
						editDialog(c, data, K.sens, v, 'sensitive.' + s[0], function (nv) { var x = clone(dr.draft()); x.sensitive = x.sensitive || {}; x.sensitive[s[0]] = nv; dr.setDraft(x); });
					});
				}), []));
				cards.appendChild(card('自定义与隧道', listRows(K.rule, 'custom_rules', function (r) {
					return { name: c.val(r.type) + ' ' + c.val(r.value), role: '→ ' + c.val(r.target), ok: null };
				}).concat(listRows(K.tunnel, 'tunnels', function (t) {
					return { name: '隧道 ' + (t.label || t.id || '（未命名）'), role: arr(t.cidrs).length + ' 个网段', ok: null };
				})), [ add(K.rule, 'custom_rules', '规则'), ' ', add(K.tunnel, 'tunnels', '隧道') ]));
			}

			dr.onChange(draw);
			draw();
		});
	}

	HN.pages = HN.pages || {};
	HN.pages.routing = render;
	HN.intentEditor = { createDraft: createDraft, createForm: createForm, editDialog: editDialog, viaText: viaText };
}));
