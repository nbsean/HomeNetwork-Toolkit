/*
 * HomeNet UI page module: external inbound (return-home) listeners.
 * Key rotation shows the one-time client once; the export dialog has three
 * tabs (offline QR + URI, portable YAML, single-node YAML / JSON). Every
 * close path of both dialogs destroys their DOM and drops the credential
 * variables. This page never touches the firewall.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (root, factory) {
	var HN = root.HomeNet = root.HomeNet || {};
	factory(HN);
	if (typeof module === 'object' && module.exports)
		module.exports = HN;
}(typeof window !== 'undefined' ? window : globalThis, function (HN) {
	'use strict';

	var MODE_TEXT = { local: '内网', 'public': '公网' };
	var ROUTE_TEXT = { split_isolated: '分流隔离', home_direct: '回家直连' };
	var BANNER = '本工具绝不修改防火墙，WAN 端口须手动放行。';

	// Live credential references of the open dialogs; tests read the count
	// to prove that closing drops them.
	var live = { rotate: null, exportBundle: null };

	function arr(x) {
		return Array.isArray(x) ? x : [];
	}

	function rotateDialog(c, l, cipherChoices) {
		var h = c.h;
		var m = HN.openModal(c.doc, c.host, { id: 'rotate', title: '轮换密钥：' + l.id, closeText: '取消', onClose: function () { live.rotate = null; } });
		m.body.appendChild(c.notice('轮换后旧密钥立即失效，使用旧配置的设备将断开连接，需要重新导入。', 'warning'));
		var ref = h('input', { type: 'text', 'class': 'cbi-input-text', 'aria-label': '凭据引用名' });
		ref.value = l.cred_ref || ('in_' + l.id);
		var cipher = null;
		m.body.appendChild(h('p', {}, [ '凭据引用名 ', ref ]));
		if (l.protocol === 'ss2022' && cipherChoices.length) {
			cipher = h('select', { 'class': 'cbi-input-select', 'aria-label': '加密方式' }, [ h('option', { value: '', text: '（后端缺省）' }) ]
				.concat(cipherChoices.map(function (x) { return h('option', { value: x, text: x }); })));
			m.body.appendChild(h('p', {}, [ '加密方式 ', cipher ]));
		}
		var go = h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-negative', text: '确认轮换', onclick: function () {
			var r = String(ref.value).trim();
			if (!HN.REF_RE.test(r)) { out.textContent = '引用名无效'; return null; }
			var p = { ref: r, protocol: l.protocol };
			if (cipher && cipher.value) p.ss_cipher = cipher.value;
			go.disabled = true;
			return c.api.call('inbound_rotate', p).then(function (res) {
				if (m.closed()) return;
				if (!res.ok) { go.disabled = false; out.textContent = c.errText(res); return; }
				showOnce(c, m, res.data);
				res = null;
			});
		} });
		var out = h('p', { 'class': 'hn-hint' });
		m.foot.insertBefore(go, m.foot.firstChild);
		m.body.appendChild(out);
		return m;
	}

	function showOnce(c, m, d) {
		var h = c.h;
		live.rotate = d.one_time_client;
		HN.clear(m.body);
		HN.clear(m.foot);
		var text = JSON.stringify(d.one_time_client, null, 2);
		var pre = h('pre', { 'class': 'hn-secret-view', text: text });
		m.body.appendChild(pre);
		m.body.appendChild(h('div', { 'class': 'hn-redbox', role: 'alert', text: '此密钥仅本次显示，关闭后不可再次查看；后续请使用本页「导出 / 扫码」，或经 SSH 读取 ' +
			(typeof d.export_path === 'string' ? d.export_path : '导出目录中的客户端文件') + '（权限 0600），或重新轮换。' }));
		var st = h('span', { 'class': 'hn-hint' });
		m.foot.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button', text: '复制', onclick: function () {
			return HN.copyText(text).then(function (ok) { st.textContent = ok ? ' 已复制' : ' 无法访问剪贴板，请手动选择复制'; });
		} }));
		m.foot.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-action', text: '我已保存，关闭', onclick: function () { text = null; m.close(); } }));
		m.foot.appendChild(st);
		d = null;
	}

	function exportDialog(c, l) {
		var h = c.h;
		// hold.b is the only reference to the bundle; every close path drops it.
		var hold = { b: null };
		var m = HN.openModal(c.doc, c.host, { id: 'export', title: '导出 / 扫码：' + l.id, closeText: '取消', onClose: function () { live.exportBundle = null; hold.b = null; } });
		m.body.appendChild(c.notice('导出内容包含可直接连接本路由器的凭据。请仅在可信设备上查看与保存，勿截图外传。', 'warning'));
		var host = null, port = null;
		if (!l.endpoint_ref) {
			m.body.appendChild(h('p', { 'class': 'hn-hint', text: '该入站未绑定公网端点。可在此临时填写（只用于本次导出，不保存）：' }));
			host = h('input', { type: 'text', 'class': 'cbi-input-text', 'aria-label': '临时主机', autocomplete: 'off' });
			port = h('input', { type: 'text', 'class': 'cbi-input-text', 'aria-label': '临时端口', autocomplete: 'off' });
			m.body.appendChild(h('p', {}, [ '主机 ', host, ' 端口 ', port ]));
		}
		var out = h('p', { 'class': 'hn-hint' });
		m.body.appendChild(out);
		var go = h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-action', text: '我了解风险，导出', onclick: function () {
			var p = { listener_id: l.id };
			if (host && String(host.value).trim()) {
				p.endpoint_override = { host: String(host.value).trim() };
				if (String(port.value).trim()) p.endpoint_override.port = parseInt(String(port.value).trim(), 10);
			}
			if (host) { host.value = ''; port.value = ''; }
			go.disabled = true;
			return c.api.call('inbound_export', p).then(function (res) {
				p = null;
				if (m.closed()) return;
				if (!res.ok) { go.disabled = false; out.textContent = c.errText(res); return; }
				hold.b = res.data.export_bundle || {};
				showBundle(c, m, hold, l);
				res = null;
			});
		} });
		m.foot.insertBefore(go, m.foot.firstChild);
		return m;
	}

	function showBundle(c, m, hold, l) {
		var h = c.h;
		live.exportBundle = hold.b;
		function b() { return hold.b || {}; }
		HN.clear(m.body);
		var fname = 'homenet-' + l.id;
		function textBlock(text, name) {
			var st = h('span', { 'class': 'hn-hint' });
			return h('div', {}, [
				h('pre', { 'class': 'hn-secret-view', text: text }),
				h('button', { type: 'button', 'class': 'btn cbi-button', text: '复制', onclick: function () {
					return HN.copyText(text).then(function (ok) { st.textContent = ok ? ' 已复制' : ' 无法访问剪贴板'; });
				} }),
				name ? h('button', { type: 'button', 'class': 'btn cbi-button', text: '下载', onclick: function () {
					st.textContent = HN.downloadText(c.doc, name, text, c.deps) ? ' 已下载' : ' 当前浏览器不支持下载';
				} }) : null,
				st
			]);
		}
		m.body.appendChild(HN.createTabs(c.doc, [
			{ id: 'qr', title: '手机扫码', render: function () {
				var uri = typeof b().uri === 'string' ? b().uri : '';
				return h('div', {}, [ uri ? h('div', { 'class': 'hn-qr-box' }, [ HN.createQr(c.doc, uri, 240) ]) : c.notice('该协议没有标准分享链接'), uri ? textBlock(uri) : null ]);
			} },
			{ id: 'portable', title: '便携完整 YAML', render: function () {
				return h('div', {}, [ typeof b().notice === 'string' && b().notice ? h('p', { 'class': 'hn-hint', text: b().notice }) : null,
					textBlock(String(b().clash_portable_yaml || ''), fname + '-portable.yaml') ]);
			} },
			{ id: 'node', title: '单节点 YAML / JSON', render: function () {
				return h('div', {}, [ h('h4', { text: 'YAML' }), textBlock(String(b().clash_node_yaml || ''), fname + '-node.yaml'),
					h('h4', { text: 'JSON' }), textBlock(JSON.stringify(b().client_json || {}, null, 2), fname + '.json') ]);
			} }
		]).node);
		HN.clear(m.foot);
		m.foot.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button', text: '关闭', onclick: function () { m.close(); } }));
	}

	function render(box, c0) {
		var h = c0.h;
		var banner = h('div', { 'class': 'hn-fwbanner alert-message warning', role: 'note', 'data-closable': 'false', text: BANNER });
		box.appendChild(h('h3', { text: '外部回连' }));
		box.appendChild(banner);
		return c0.api.call('intent_get').then(function (res) {
			if (!res.ok) {
				box.appendChild(c0.notice('无法读取配置：' + c0.errText(res)));
				return;
			}
			var data = res.data;
			var c = Object.create(c0);
			c.enums = data.enums || {};
			var dr = HN.intentEditor.createDraft(c, data);
			c.draft = dr.draft;
			c.errors = dr.errors;
			var cards = h('div', { 'class': 'hn-cards' });
			box.appendChild(dr.errBox);
			box.appendChild(cards);
			box.appendChild(dr.bar);
			var caps = data.capabilities || {};
			var ciphers = arr(caps.ss_ciphers);
			var canRotate = c.perms.inbound_rotate !== false, canExport = c.perms.inbound_export !== false;
			var e = c.enums;
			var spec = [
				{ k: 'id', label: '编号', t: 'text' }, { k: 'mode', label: '模式', t: 'enum', opts: e.listener_modes, text: function (x) { return MODE_TEXT[x] || x; } },
				{ k: 'protocol', label: '协议', t: 'enum', opts: e.listener_protocols }, { k: 'listen', label: '监听地址', t: 'text' },
				{ k: 'port', label: '端口', t: 'int' }, { k: 'route_mode', label: '路由模式', t: 'enum', opts: e.route_modes, text: function (x) { return ROUTE_TEXT[x] || x; } },
				{ k: 'cert_ref', label: '证书凭据引用', t: 'ref', ref: 'pem_pair', fields: [ { key: 'cert', label: '证书', multiline: true }, { key: 'key', label: '私钥', multiline: true } ] },
				{ k: 'endpoint_ref', label: '公网端点凭据引用', t: 'ref', ref: 'endpoint', fields: [ { key: 'host', label: '主机' }, { key: 'external_port', label: '外部端口' } ] },
				{ k: 'reality_dest', label: 'Reality 伪装目标', t: 'text' }, { k: 'reality_server_names', label: 'Reality SNI（每行一个）', t: 'lines' }
			];
			var kind = { title: '入站', spec: spec };
			var gkind = { title: '外部回连全局', spec: [ { k: 'enabled', label: '启用外部回连', t: 'bool', def: false }, { k: 'lan_allow', label: '允许访问的局域网段（每行一个）', t: 'lines' } ] };

			function draw() {
				HN.clear(cards);
				var inb = dr.draft().inbound || {};
				var ls = arr(inb.listeners);
				cards.appendChild(h('div', { 'class': 'hn-card cbi-section' }, [
					h('h4', { text: '全局' }),
					c.table([ [ '启用', c.yesNo(inb.enabled) ], [ '允许访问的局域网段', arr(inb.lan_allow).join('，') || '—' ] ]),
					dr.canWrite ? h('button', { type: 'button', 'class': 'btn cbi-button', text: '编辑', onclick: function () {
						HN.intentEditor.editDialog(c, data, gkind, inb, 'inbound', function (v) {
							var d = JSON.parse(JSON.stringify(dr.draft()));
							v.listeners = arr((d.inbound || {}).listeners);
							d.inbound = v;
							dr.setDraft(d);
						});
					} }) : null
				]));
				if (!ls.length) cards.appendChild(c.notice('尚未配置入站。', 'notice'));
				ls.forEach(function (l, i) {
					var path = 'inbound.listeners[' + i + ']';
					var pub = l.mode === 'public';
					cards.appendChild(h('div', { 'class': 'hn-card cbi-section', 'data-listener': l.id }, [
						h('h4', {}, [ String(l.id), ' ', h('span', { 'class': 'hn-badge', 'data-mode': l.mode, text: MODE_TEXT[l.mode] || c.val(l.mode) }) ]),
						c.table([
							[ '协议', c.val(l.protocol) ], [ '端口', c.val(l.port) ], [ '路由模式', ROUTE_TEXT[l.route_mode] || c.val(l.route_mode) ],
							[ 'WAN 端口', pub ? h('span', { 'class': 'hn-wan', 'data-state': 'readonly', text: '只读：本工具不检查也不修改防火墙放行；同步（sync）任务日志会提示未见放行规则的端口' })
								: h('span', { 'class': 'hn-hint', text: '内网入站，不经 WAN' }) ]
						]),
						h('div', { 'class': 'hn-action' }, [
							canExport ? h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-action', text: '导出 / 扫码', onclick: function () { exportDialog(c, l); } }) : null,
							canRotate ? h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-negative', text: '轮换密钥', onclick: function () { rotateDialog(c, l, ciphers); } }) : null,
							dr.canWrite ? h('button', { type: 'button', 'class': 'btn cbi-button', text: '编辑', onclick: function () {
								HN.intentEditor.editDialog(c, data, kind, l, path, function (v) {
									var d = JSON.parse(JSON.stringify(dr.draft()));
									d.inbound.listeners[i] = v;
									dr.setDraft(d);
								});
							} }) : null
						])
					]));
				});
				var max = caps.limits && typeof caps.limits.listeners === 'number' ? caps.limits.listeners : 0;
				if (dr.canWrite && ls.length < max)
					cards.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-add', text: '+ 入站', onclick: function () {
						HN.intentEditor.editDialog(c, data, kind, {}, 'inbound.listeners[' + ls.length + ']', function (v) {
							var d = JSON.parse(JSON.stringify(dr.draft()));
							d.inbound = d.inbound || { enabled: false, lan_allow: [], listeners: [] };
							d.inbound.listeners = arr(d.inbound.listeners).concat([ v ]);
							d.inbound.lan_allow = arr(d.inbound.lan_allow);
							if (typeof d.inbound.enabled !== 'boolean') d.inbound.enabled = false;
							dr.setDraft(d);
						});
					} }));
			}
			dr.onChange(draw);
			draw();
		});
	}

	HN.pages = HN.pages || {};
	HN.pages.inbound = render;
	HN.inboundLive = function () { return (live.rotate ? 1 : 0) + (live.exportBundle ? 1 : 0); };
}));
