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

	// Empty / not-configured state: body-size hint, not an alert box.
	function empty(c, text) {
		return c.h('p', { 'class': 'hn-hint hn-empty', text: text });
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
			var pullBadge = h('span', { 'class': 'hn-nezha-pullstate' });
			// RQ-1: only configured === false holds the pull back; an unreadable
			// nezha_status is unknown, not "not configured".
			var notCfg = !!(st.ok && st.data.configured === false);
			if (!st.ok) {
				sec.appendChild(c.notice('无法读取哪吒状态：' + c.errText(st)));
			} else {
				var d = st.data;
				if (!d.configured)
					sec.appendChild(empty(c, '尚未完成配置：请在下方折叠区启用哪吒并绑定面板地址与只读令牌。'));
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
				].concat(rows)) ]) : empty(c, '白名单为空。'));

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
			var act = h('div', { 'class': 'hn-taskcard' });
			sec.appendChild(act);
			var pull = c.writeButton(act, 'nezha_pull', '立即拉取', 'task_start_nezha_pull', { off: notCfg }, function () {
				if (notCfg) return null;
				result.textContent = '';
				return c.runTask(c.api.startNezhaPull).then(function (t) {
					HN.clear(taskWarn);
					if (!t.end) { result.textContent = c.errText(t.res); return; }
					var e = t.end, td = e.res && e.res.ok ? e.res.data : null;
					var unk = '拉取状态未知；已缓存的状态保持不变。';
					if (e.phase === 'timeout' || e.phase === 'stale' || !td) {
						HN.say(result, unk, td && td.result_code);
						setPullState(null);
					} else if (e.phase === 'final') {
						var oc = HN.taskOutcome(td, e.phase);
						if (td.result_code === 'NEZHA_UNKNOWN') {
							var why = String(td.reason || '').split(';')[0];
							if (oc[2] === 'not_configured') result.textContent = '拉取跳过：哪吒未配置';
							else HN.say(result, unk, /^[a-z0-9_]{1,40}$/.test(why) ? why : '');
						} else {
							result.textContent = '拉取结束：' + (RESULT_TEXT[td.result_code] || c.val(td.result_code));
						}
						setPullState(oc);
						// Skipped as not configured: re-read the config state; the
						// button is held off only when configured is false.
						if (oc[2] === 'not_configured')
							c.api.call('nezha_status').then(function (r) {
								if (r.ok && r.data.configured === false) { notCfg = true; c.holdButton('nezha_pull', true); }
							});
						var w2 = warnings(c, reasonWarnings(td.reason));
						if (w2) taskWarn.appendChild(w2);
					}
				});
			});
			function setPullState(oc) {
				HN.clear(pullBadge);
				if (oc && oc[0] === 'warn') pullBadge.appendChild(HN.badge(c.doc, 'warn', oc[1]));
			}
			pull.parentNode.appendChild(pullBadge);
			if (notCfg) {
				setPullState([ 'warn', '未配置（跳过）', 'not_configured' ]);
				pull.setAttribute('title', '哪吒尚未配置，拉取已跳过');
			}
			sec.appendChild(result);
			// Contract v2 feature detect (intent_get.contract === 2): hy2 SNI and
			// VPS cleanup; an older backend keeps the v1 controls only.
			c.v2 = !!(ig.ok && ig.data.contract === 2);
			var s = settings(c, ig);
			// Admin only (same check as the settings editor): accounts without
			// write access get no deploy entry at all. rpcd's ACL on the call
			// stays the security boundary. Both conditions must hold.
			if (s.canWrite && c.perms.task_start_vps_deploy !== false) sec.appendChild(deployEntry(c, s.data));
			if (c.v2 && s.canWrite && c.perms.task_start_vps_cleanup !== false) sec.appendChild(cleanupEntry(c, s.data, st.ok ? st.data : null));
			sec.appendChild(s.fold);
			if (c.cfgFold) c.cfgFold(s.fold);
		});
	}

	// ---- One-click VPS deploy (task_start_vps_deploy, admin) ----
	// Form fields follow the backend whitelist; the backend stays the final
	// judge. The one-time deploy token is read once on submit, its input is
	// emptied and removed before the request is sent, and nothing keeps it.
	// The deploy never syncs or applies: the user goes to 「线路与分流」.
	// V6: hysteria2 sends sni / dest as "" (UDP; firewall is manual).
	var DEPLOY_PROTOCOLS = [ 'vless-reality', 'hysteria2' ];
	var DEPLOY_FW = '需在 VPS 防火墙手动放行 UDP 端口；本工具不会修改防火墙';
	var DEPLOY_DEADLINE_S = 300;
	var DEPLOY_LABEL = {
		vps_id: '目标服务器', protocol: '协议', port: '端口', sni: 'SNI', dest: '回落目标（dest）', node_name: '节点名',
		region: '地区', auto_import: '自动导入', deploy_pat: '一次性部署令牌', intent: '声明式配置', nezha: '哪吒设置'
	};
	var DEPLOY_RE = {
		host: /^[a-zA-Z0-9.-]{3,128}$/,
		node_name: /^[a-z0-9_]{1,24}$/,
		deploy_pat: /^nzp_[A-Za-z0-9_-]{16,256}$/
	};
	var DEPLOY_DONE = {
		VPS_DEPLOY_OK: '已部署（未导入），请前往『线路与分流』手动执行预检与应用',
		VPS_DEPLOY_IMPORTED: '已部署并已导入，请前往『线路与分流』手动执行预检与应用'
	};
	var DEPLOY_REASON = {
		request: '部署参数无效', panel_url: '哪吒面板地址不可用', deploy_pat: '部署令牌无效', vps_not_whitelisted: '服务器不在白名单内',
		script: '部署脚本无效', script_missing: '部署脚本缺失', not_configured: '哪吒尚未配置完成', deploy_budget: '部署超出时间预算',
		tools_missing: '面板缺少部署所需工具', pat_scope_unbounded: '部署令牌未限定服务器范围', pat_scope_multiple_servers: '部署令牌覆盖多台服务器',
		pat_scope_wrong_server: '部署令牌不属于目标服务器', pat_scope_insufficient: '部署令牌缺少执行或写入权限',
		remote_timeout: '远端执行超时', remote_incomplete: '远端执行未完成', export_node_missing: '导出中未找到该节点', import_unavailable: '自动导入不可用'
	};
	var DEPLOY_REASON_PREFIX = [
		[ 'whoami_', '令牌自检失败' ], [ 'tools_list_', '读取面板工具列表失败' ], [ 'fs_write_', '脚本写入服务器失败' ],
		[ 'server_exec_', '远端执行失败' ], [ 'remote_exit_', '远端脚本异常退出' ], [ 'pull_', '只读拉回导出失败' ], [ 'import_', '自动导入失败' ]
	];

	// Same as the backend (internal/nezha/deploy.go validHost): the outer
	// pattern plus vault.ValidDomain (1-253 bytes, labels of 1-63 letters,
	// digits or '-', no leading/trailing '-', no empty label).
	function validHost(s) {
		if (typeof s !== 'string' || !DEPLOY_RE.host.test(s) || s.length > 253) return false;
		return s.split('.').every(function (l) {
			return l.length >= 1 && l.length <= 63 && /^[A-Za-z0-9-]+$/.test(l) && l.charAt(0) !== '-' && l.charAt(l.length - 1) !== '-';
		});
	}

	// U1 S6: hysteria2 certificate name, mirroring vps/deploy-node.sh
	// hy2_name(): lowercase [a-z0-9.-] only, 2+ labels, labels 1-63 without
	// a leading or trailing '-', total <= 253, a non-numeric last label (no
	// IP literal), neutral (no acme/cert/priv/key/fullchain/begin). Returns
	// the failed rules as Chinese text, [] when the name is accepted.
	function hy2Errors(s) {
		var e = [], labs = s.split('.');
		if (/[A-Z]/.test(s)) e.push('必须全部小写');
		if (/[^A-Za-z0-9.-]/.test(s)) e.push('只允许字母、数字、“-”和“.”（不允许空格、引号、*、/、:、; 等字符）');
		if (labs.length < 2) e.push('至少两段（例如 edge-a.internal）');
		if (labs.some(function (l) { return !l.length || l.length > 63 || l.charAt(0) === '-' || l.charAt(l.length - 1) === '-'; }))
			e.push('每段长度 1–63，不能为空，首尾不能是“-”');
		if (s.length > 253) e.push('总长度不能超过 253');
		if (/^[0-9]+$/.test(labs[labs.length - 1])) e.push('不能是 IP 地址（最后一段不能全为数字）');
		if (/acme|cert|priv|key|fullchain|begin/i.test(s)) e.push('不能含 acme、cert、priv、key、fullchain、begin');
		return e;
	}

	// host:port, cut at the last ':' (the host pattern has no ':').
	function validDest(s) {
		var i = typeof s === 'string' ? s.lastIndexOf(':') : -1;
		if (i < 0) return false;
		var port = s.slice(i + 1);
		return validHost(s.slice(0, i)) && /^[1-9][0-9]{0,4}$/.test(port) && parseInt(port, 10) <= 65535;
	}

	function deployReason(r) {
		var code = typeof r === 'string' && r ? r : '';
		if (!code) return '部署失败（原因未知）';
		if (DEPLOY_REASON[code]) return DEPLOY_REASON[code] + '（' + code + '）';
		for (var i = 0; i < DEPLOY_REASON_PREFIX.length; i++)
			if (code.indexOf(DEPLOY_REASON_PREFIX[i][0]) === 0) return DEPLOY_REASON_PREFIX[i][1] + '（' + code + '）';
		return code;
	}

	// Highest stage number seen in the (redacted) log tail, 0 when none.
	function deployStage(tail) {
		var n = 0;
		arr(tail).forEach(function (l) {
			var m = /stage ([1-5])(?:\/([1-5]))?:/.exec(String(l));
			if (m) n = Math.max(n, parseInt(m[2] || m[1], 10));
		});
		return n;
	}

	function whitelistOf(data) {
		var nz = data && data.intent && data.intent.nezha;
		return arr(nz && nz.vps_whitelist).filter(function (x) { return typeof x === 'number' && x > 0 && Math.floor(x) === x; });
	}

	function deployEntry(c, data) {
		var h = c.h;
		var box = h('div', { 'class': 'hn-deploy-entry' });
		box.appendChild(h('h4', { text: '一键部署 VPS 节点（管理员）' }));
		box.appendChild(h('p', { 'class': 'hn-hint', text: '部署完成后只写入本地缓存（可选导入配置），不会自动同步或应用；需到「线路与分流」手动预检与应用。' }));
		c.writeButton(box, 'vps_deploy', '一键部署 VPS 节点', 'task_start_vps_deploy', {}, function () { return deployDialog(c, data); });
		return box;
	}

	function deployDialog(c, data) {
		var h = c.h;
		var wl = whitelistOf(data);
		var regions = arr(c.enums && c.enums.regions).filter(function (r) { return typeof r === 'string' && r; });
		var bar = null;
		var m = HN.openModal(c.doc, c.host, { id: 'vps-deploy', className: 'hn-deploy', title: '一键部署 VPS 节点', closeText: '关闭', onClose: function () {
			if (bar) bar.stop();
			bar = null;
		} });
		var form = h('div', { 'class': 'hn-form hn-deploy-form' });
		var msg = h('div', { 'class': 'hn-deploy-msg', 'aria-live': 'polite' });
		function field(label, input, hint) {
			return h('div', { 'class': 'cbi-value' }, [ h('label', { 'class': 'cbi-value-title', text: label }),
				h('div', { 'class': 'cbi-value-field' }, [ input, hint ? h('span', { 'class': 'hn-hint', text: ' ' + hint }) : null ]) ]);
		}
		function text(label) {
			return h('input', { type: 'text', 'class': 'cbi-input-text', autocomplete: 'off', spellcheck: 'false', 'aria-label': label });
		}
		var vps = h('select', { 'class': 'cbi-input-select', 'aria-label': DEPLOY_LABEL.vps_id }, wl.map(function (id) { return h('option', { value: String(id), text: '服务器 ' + id }); }));
		var port = text(DEPLOY_LABEL.port), sni = text(DEPLOY_LABEL.sni), dest = text(DEPLOY_LABEL.dest), name = text(DEPLOY_LABEL.node_name);
		var region = h('select', { 'class': 'cbi-input-select', 'aria-label': DEPLOY_LABEL.region }, regions.map(function (r) { return h('option', { value: r, text: r }); }));
		vps.value = wl.length ? String(wl[0]) : '';
		region.value = regions.length ? regions[0] : '';
		var auto = h('input', { type: 'checkbox', 'aria-label': DEPLOY_LABEL.auto_import });
		auto.checked = false;
		var pat = h('input', { type: 'password', 'class': 'cbi-input-password', autocomplete: 'new-password', spellcheck: 'false', 'aria-label': DEPLOY_LABEL.deploy_pat });
		var patRow = field(DEPLOY_LABEL.deploy_pat, pat, '一次性部署令牌，用完即焚，零落盘');
		var proto = h('select', { 'class': 'cbi-input-select', 'aria-label': DEPLOY_LABEL.protocol, onchange: onProto },
			DEPLOY_PROTOCOLS.map(function (p) { return h('option', { value: p, text: p }); }));
		var fw = h('p', { 'class': 'hn-hint hn-deploy-fw', text: DEPLOY_FW });
		var sniRow = field(DEPLOY_LABEL.sni, sni, null), destRow = field(DEPLOY_LABEL.dest, dest, '主机:端口');
		// U1 S6 (Contract v2): optional hysteria2 SNI, same rule as the script
		// (hy2Errors); a set SNI warns that the certificate and pin change.
		var v2 = c.v2 === true, sniMsg = h('div', { 'class': 'hn-sni-msg', 'aria-live': 'polite' });
		var sniHint = h('span', { 'class': 'hn-hint', text: ' 域名，3–128 位字母数字点横线' });
		var sniHy = h('div', { 'class': 'hn-hint hn-sni-hy', hidden: true, text: '可选：留空则沿用已有名称或自动生成 *.internal；须为小写域名，至少两段。' });
		var sniWarn = h('p', { 'class': 'alert-message warning hn-sni-warn', hidden: true, text: '修改 SNI 会重新生成证书与 pin：所有客户端（含路由器侧已导入的节点）都必须重新导入，旧 pin 立即失效。' });
		[ sniHint, sniHy, sniWarn, sniMsg ].forEach(function (n) { sni.parentNode.appendChild(n); });
		function sniErrs() {
			var hy = proto.value === DEPLOY_PROTOCOLS[1], v = sni.value.trim();
			return hy && v2 && v ? hy2Errors(v) : [];
		}
		function sniCheck() {
			var hy = proto.value === DEPLOY_PROTOCOLS[1], errs = sniErrs();
			HN.clear(sniMsg);
			sniWarn.hidden = !(hy && v2 && sni.value.trim() && !errs.length);
			errs.forEach(function (t) { sniMsg.appendChild(h('div', { 'class': 'hn-err-code', text: '× ' + t })); });
		}
		sni.addEventListener('input', sniCheck);
		function onProto() {
			var hy = destRow.hidden = proto.value === DEPLOY_PROTOCOLS[1];
			sniRow.hidden = hy && !v2;
			sniHint.hidden = hy;
			sniHy.hidden = !(hy && v2);
			fw.hidden = !hy;
			if (hy) dest.value = '';
			if (hy && !v2) sni.value = '';
			sniCheck();
		}
		[ field(DEPLOY_LABEL.vps_id, vps, '只能从服务器白名单中选择'), field(DEPLOY_LABEL.protocol, proto, null), fw,
			field(DEPLOY_LABEL.port, port, '443 或 1024–65535'), sniRow, destRow, field(DEPLOY_LABEL.node_name, name, '小写字母、数字、下划线，至多 24 位'),
			field(DEPLOY_LABEL.region, region, null), field(DEPLOY_LABEL.auto_import, auto, '默认不勾选：只写入本地缓存，不改配置'),
			patRow ].forEach(function (r) { form.appendChild(r); });
		onProto();
		m.body.appendChild(form);
		m.body.appendChild(msg);
		var go = h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-apply', text: '开始部署', 'data-action': 'deploy' });
		var blockers = [];
		if (!wl.length) blockers.push('服务器白名单为空：请先在下方「哪吒面板、只读令牌、服务器白名单与全局选项」中配置白名单并完成检查与生效。');
		if (!regions.length) blockers.push('后端未提供地区列表（enums.regions），无法部署。');
		// Registered with the write guard: also held back while a transaction
		// is pending; "denied" keeps it disabled for the blockers above.
		var guard = c.guard.register(go, { denied: blockers.length > 0 });
		if (blockers.length) {
			go.setAttribute('aria-disabled', 'true');
			vps.disabled = !wl.length;
			blockers.forEach(function (t) { msg.appendChild(c.notice(t, 'warning')); });
		}
		m.foot.appendChild(go);

		function showErrs(list) {
			HN.clear(msg);
			msg.appendChild(c.notice('校验未通过（E_VALIDATION）：' + list.map(function (k) { return DEPLOY_LABEL[k] + ' pattern'; }).join('，'), 'warning'));
		}

		go.addEventListener('click', function () {
			if (go.disabled || !pat.parentNode) return null;
			var bad = [];
			var id = parseInt(vps.value, 10);
			if (!(wl.indexOf(id) >= 0)) bad.push('vps_id');
			var p = /^[0-9]{1,5}$/.test(port.value.trim()) ? parseInt(port.value.trim(), 10) : -1;
			if (!(p === 443 || (p >= 1024 && p <= 65535))) bad.push('port');
			var hy = proto.value === DEPLOY_PROTOCOLS[1], dv = dest.value.trim();
			if (hy ? sniErrs().length > 0 : !validHost(sni.value.trim())) bad.push('sni');
			if (!hy && !validDest(dv)) bad.push('dest');
			if (!DEPLOY_RE.node_name.test(name.value.trim())) bad.push('node_name');
			if (regions.indexOf(region.value) < 0) bad.push('region');
			if (!DEPLOY_RE.deploy_pat.test(pat.value)) bad.push('deploy_pat');
			if (bad.length) { showErrs(bad); return null; }
			// Submit instant: token into the local params only, then the input
			// is emptied and removed from the DOM before anything is sent.
			var params = { vps_id: id, protocol: DEPLOY_PROTOCOLS[+hy], port: p, sni: hy && !v2 ? '' : sni.value.trim(), dest: hy ? '' : dv,
				node_name: name.value.trim(), region: region.value, auto_import: auto.checked === true, deploy_pat: pat.value };
			pat.value = '';
			if (pat.parentNode) pat.parentNode.removeChild(pat);
			if (patRow.parentNode) patRow.parentNode.removeChild(patRow);
			HN.clear(patRow);
			pat = patRow = null;
			HN.clear(msg);
			[ vps, proto, port, sni, dest, name, region, auto ].forEach(function (x) { x.disabled = true; });
			guard.busy(true);
			if (go.parentNode) go.parentNode.removeChild(go);
			msg.appendChild(h('p', { 'class': 'hn-step', text: '正在提交部署请求…' }));
			// The adapter serialises params when the request goes out; once the
			// reply (or a transport failure) is in, the token is dropped.
			return c.api.startVpsDeploy(params).then(function (r) {
				params.deploy_pat = null;
				delete params.deploy_pat;
				params = null;
				if (m.closed()) return null;
				HN.clear(msg);
				if (!r.ok || typeof r.data.task_id !== 'string') {
					// Code and Chinese field labels only; no detail, no value.
					var code = r.ok ? 'UI_BAD_RESPONSE' : r.code;
					msg.appendChild(c.notice('无法启动部署：' + HN.errText({ code: code }) + (r.ok ? '' : HN.validationText(r, DEPLOY_LABEL)), 'danger'));
					return null;
				}
				return track(r.data.task_id, hy);
			});
		});

		function track(id, hy) {
			bar = HN.createTaskBar(c.doc, c.api, c.timers);
			var stage = h('p', { 'class': 'hn-deploy-stage', text: '阶段进度：等待开始（共 5 个阶段）' });
			var polls = 0, max = Math.ceil(DEPLOY_DEADLINE_S * 1000 / HN.TASK_POLL_MS);
			var capped = false;
			msg.appendChild(stage);
			msg.appendChild(bar.node);
			bar.onUpdate(function (res, phase) {
				polls++;
				var d = res && res.ok ? res.data : null;
				var n = d ? deployStage(d.log_tail) : 0;
				if (n) stage.textContent = '阶段进度：' + n + ' / 5';
				// Client-side cap at the task deadline: stop polling, outcome unknown.
				if (phase === 'poll' && polls >= max && bar) { capped = true; bar.stop(); }
			});
			return bar.track(id).then(function (end) {
				if (m.closed()) return null;
				var d = end.res && end.res.ok ? end.res.data : null;
				var out = h('div', { 'class': 'hn-deploy-result' });
				msg.appendChild(out);
				if (capped || end.phase === 'timeout' || end.phase === 'stale' || end.phase === 'cancelled') {
					out.setAttribute('data-result', 'unknown');
					out.appendChild(HN.say(c.notice('', 'notice'), '部署状态未知：已超出时限或无法继续观察，实际结果无法确认，请稍后在本页拉取状态确认。', d && d.result_code));
				} else if (end.phase === 'final' && d && DEPLOY_DONE[d.result_code]) {
					out.setAttribute('data-result', d.result_code);
					out.appendChild(h('p', { 'class': 'alert-message success', text: DEPLOY_DONE[d.result_code] }));
					var fwm = /firewall: action_required udp\/(\d{1,5})\b/.exec(arr(d.log_tail).join('\n'));
					if (hy || fwm) out.appendChild(c.notice(DEPLOY_FW + (fwm && fwm[1] <= 65535 ? '：udp/' + fwm[1] : ''), 'warning'));
					if (v2 && (d.sni_changed === true || (d.result && d.result.sni_changed === true))) out.appendChild(c.notice('SNI 已变更：证书与 pin 已重新生成，所有客户端（含路由器侧已导入的节点）须重新导入。', 'warning'));
					out.appendChild(h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-action', text: '前往「线路与分流」', 'data-action': 'goto-routing', onclick: function () {
						m.close();
						return c.go ? c.go('routing') : null;
					} }));
				} else if (end.phase === 'final' && d && d.result_code === 'VPS_DEPLOY_FAILED') {
					out.setAttribute('data-result', 'failed');
					out.appendChild(c.notice('部署失败：' + deployReason(d.reason), 'danger'));
				} else {
					out.setAttribute('data-result', 'other');
					out.appendChild(HN.say(c.notice('', 'warning'), '部署结束：' + (d ? HN.STATE_TEXT[d.state] || c.val(d.state) : HN.errText({ code: end.res ? end.res.code : 'UI_UNKNOWN_ERROR' })), d && d.result_code));
				}
				return null;
			});
		}
		return m;
	}

	// ---- U1 S6: VPS cleanup (Contract v2 task_start_vps_cleanup, admin) ----
	// deploy-node.sh --remove <protocol> | --uninstall on one whitelisted VPS.
	// Typed confirmation = the VPS id (the backend re-checks confirm, E_CONFIRM).
	// The one-time deploy token is handled exactly like the deploy dialog.
	var CLEAN_LABEL = { vps_id: '目标服务器', mode: '操作', protocol: '协议', confirm: '确认编号', deploy_pat: '一次性部署令牌' };
	var CLEAN_NOTES = [ '不会自动应用：路由器当前运行的配置不变。', '路由器侧已导入的节点需在 LuCI 手动删除：清理只作用于 VPS。', '不修改防火墙：VPS 上已放行的端口需自行关闭。' ];

	function cleanupEntry(c, data, st) {
		var box = c.h('div', { 'class': 'hn-cleanup-entry' });
		box.appendChild(c.h('h4', { text: 'VPS 清理（管理员）' }));
		box.appendChild(c.h('p', { 'class': 'hn-hint', text: '移除 VPS 上的单个协议或完全卸载部署；不会自动应用，也不修改防火墙。' }));
		c.writeButton(box, 'vps_cleanup', 'VPS 清理…', 'task_start_vps_cleanup', { cls: 'cbi-button-remove' }, function () { return cleanupDialog(c, data, st); });
		return box;
	}

	function cleanupDialog(c, data, st) {
		var h = c.h, wl = whitelistOf(data), bar = null;
		var m = HN.openModal(c.doc, c.host, { id: 'vps-cleanup', className: 'hn-deploy', title: 'VPS 清理', closeText: '关闭', onClose: function () {
			if (bar) bar.stop();
			bar = null;
		} });
		var form = h('div', { 'class': 'hn-form hn-deploy-form' }), msg = h('div', { 'class': 'hn-deploy-msg', 'aria-live': 'polite' });
		function field(label, input, hint) {
			return h('div', { 'class': 'cbi-value' }, [ h('label', { 'class': 'cbi-value-title', text: label }),
				h('div', { 'class': 'cbi-value-field' }, [ input, hint ]) ]);
		}
		function nodesOf(id) {
			var v = arr(st && st.vps).filter(function (x) { return x && x.vps_id === id; })[0];
			return arr(v && v.export && v.export.nodes).map(function (n) { return n.name + '（' + c.val(n.protocol) + '）'; });
		}
		var vps = h('select', { 'class': 'cbi-input-select', 'aria-label': CLEAN_LABEL.vps_id, onchange: sync }, wl.map(function (id) { return h('option', { value: String(id), text: '服务器 ' + id }); }));
		var nodes = h('span', { 'class': 'hn-hint' });
		var modes = [ [ 'remove', '移除单个协议（--remove）' ], [ 'uninstall', '完全卸载（--uninstall）' ] ].map(function (x, i) {
			var r = h('input', { type: 'radio', name: 'hn-clean-mode', value: x[0], onchange: sync });
			r.checked = i === 0;
			return h('label', { 'class': 'hn-radio' }, [ r, ' ' + x[1] ]);
		});
		var proto = h('select', { 'class': 'cbi-input-select', 'aria-label': CLEAN_LABEL.protocol }, DEPLOY_PROTOCOLS.map(function (p) { return h('option', { value: p, text: p }); }));
		var protoRow = field(CLEAN_LABEL.protocol, proto, h('span', { 'class': 'hn-hint', text: ' --remove 仅支持 vless-reality 或 hysteria2' }));
		var confirmIn = h('input', { type: 'text', 'class': 'cbi-input-text', autocomplete: 'off', spellcheck: 'false', 'aria-label': CLEAN_LABEL.confirm, oninput: sync });
		var confirmLabel = h('label', { 'class': 'cbi-value-title' });
		var pat = h('input', { type: 'password', 'class': 'cbi-input-password', autocomplete: 'new-password', spellcheck: 'false', 'aria-label': CLEAN_LABEL.deploy_pat });
		var patRow = field(CLEAN_LABEL.deploy_pat, pat, h('span', { 'class': 'hn-hint', text: ' 一次性部署令牌，用完即焚，零落盘' }));
		var go = h('button', { type: 'button', 'class': 'btn cbi-button cbi-button-remove', text: '执行清理', 'data-action': 'cleanup' });
		var mode = function () { return modes[1].firstChild.checked ? 'uninstall' : 'remove'; };
		[ field(CLEAN_LABEL.vps_id, vps, nodes), h('div', { 'class': 'cbi-value' }, [ h('label', { 'class': 'cbi-value-title', text: CLEAN_LABEL.mode }),
			h('div', { 'class': 'cbi-value-field hn-radios' }, modes) ]), protoRow,
		h('div', { 'class': 'alert-message warning hn-clean-notes' }, [ h('ul', {}, CLEAN_NOTES.map(function (t) { return h('li', { text: t }); })) ]),
		h('div', { 'class': 'cbi-value' }, [ confirmLabel, h('div', { 'class': 'cbi-value-field' }, [ confirmIn ]) ]), patRow ].forEach(function (r) { form.appendChild(r); });
		vps.value = wl.length ? String(wl[0]) : '';
		m.body.appendChild(form);
		m.body.appendChild(msg);
		// Held off until the typed confirmation matches, so a later write-guard
		// update (pending transaction cleared) never re-enables it on its own.
		var guard = c.guard.register(go, { denied: !wl.length, off: true });
		if (!wl.length) msg.appendChild(c.notice('服务器白名单为空，无法清理。', 'warning'));
		m.foot.appendChild(go);
		function sync() {
			var id = vps.value, ns = nodesOf(parseInt(id, 10));
			protoRow.hidden = mode() !== 'remove';
			nodes.textContent = ns.length ? ' 已知节点：' + ns.join('，') : '';
			confirmLabel.textContent = id ? '输入 VPS 编号 ' + id + ' 以确认' : CLEAN_LABEL.confirm;
			var ok = !!id && confirmIn.value.trim() === id;
			// Typed confirmation on top of the write guard (pending transaction).
			guard.off(!ok);
		}
		sync();

		go.addEventListener('click', function () {
			var id = parseInt(vps.value, 10);
			if (go.disabled || !pat || wl.indexOf(id) < 0 || confirmIn.value.trim() !== String(id)) return null;
			if (!DEPLOY_RE.deploy_pat.test(pat.value)) {
				HN.clear(msg);
				msg.appendChild(c.notice('校验未通过（E_VALIDATION）：' + CLEAN_LABEL.deploy_pat + ' pattern', 'warning'));
				return null;
			}
			var params = { vps_id: id, mode: mode(), confirm: String(id), deploy_pat: pat.value };
			if (params.mode === 'remove') params.protocol = proto.value;
			pat.value = '';
			if (patRow.parentNode) patRow.parentNode.removeChild(patRow);
			HN.clear(patRow);
			pat = patRow = null;
			HN.clear(msg);
			[ vps, proto, confirmIn ].concat(modes.map(function (l) { return l.firstChild; })).forEach(function (x) { x.disabled = true; });
			guard.busy(true);
			if (go.parentNode) go.parentNode.removeChild(go);
			msg.appendChild(h('p', { 'class': 'hn-step', text: '正在提交清理请求…' }));
			return c.api.startVpsCleanup(params).then(function (r) {
				params.deploy_pat = null;
				delete params.deploy_pat;
				params = null;
				if (m.closed()) return null;
				HN.clear(msg);
				if (!r.ok || typeof r.data.task_id !== 'string') {
					var code = r.ok ? 'UI_BAD_RESPONSE' : r.code;
					msg.appendChild(c.notice('无法启动清理：' + HN.errText({ code: code }) + (r.ok ? '' : HN.validationText(r, CLEAN_LABEL)), 'danger'));
					return null;
				}
				bar = HN.createTaskBar(c.doc, c.api, c.timers);
				msg.appendChild(bar.node);
				return bar.track(r.data.task_id).then(function (end) {
					if (m.closed()) return null;
					var d = end.res && end.res.ok ? end.res.data : null, res = d && d.result && typeof d.result === 'object' ? d.result : d || {};
					var out = h('div', { 'class': 'hn-deploy-result', 'data-result': end.phase === 'final' && d ? d.state : 'unknown' });
					msg.appendChild(out);
					if (end.phase !== 'final' || !d) {
						out.appendChild(HN.say(c.notice('', 'notice'), '清理状态未知：无法继续观察，请稍后拉取哪吒状态确认。', d && d.result_code));
					} else if (d.state === 'succeeded') {
						out.appendChild(h('p', { 'class': 'alert-message success', text: '清理完成：' + (res.mode === 'uninstall' ? '已完全卸载' : '已移除 ' + c.val(res.protocol)) +
							(typeof res.export_nodes_left === 'number' ? '；VPS 导出剩余 ' + res.export_nodes_left + ' 个节点' : '') + '。' }));
						var left = typeof res.router_nodes_left === 'number' ? res.router_nodes_left : null;
						out.appendChild(c.notice('路由器侧' + (left === null ? '' : '仍有 ' + left + ' 个') + '已导入的节点未被删除：请在「线路与分流」手动删除后检查并应用。防火墙未修改。', 'warning'));
					} else {
						out.appendChild(HN.say(c.notice('', 'danger'), '清理未成功：' + (HN.STATE_TEXT[d.state] || c.val(d.state)) + (d.reason ? '（' + deployReason(d.reason) + '）' : ''), d.result_code));
					}
					return null;
				});
			});
		});
		return m;
	}

	function settings(c, ig) {
		var h = c.h;
		var fold = h('details', { 'class': 'hn-fold' }, [ h('summary', { text: '哪吒面板、只读令牌、服务器白名单与全局选项' }) ]);
		if (!ig.ok) {
			fold.appendChild(c.notice('无法读取配置：' + c.errText(ig)));
			return { fold: fold, canWrite: false, data: null };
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
		return { fold: fold, canWrite: dr.canWrite === true, data: data };
	}

	HN.pages = HN.pages || {};
	HN.pages.nezha = render;
	HN.nezhaReasonWarnings = reasonWarnings;
	HN.nezhaDeployReason = deployReason;
	HN.nezhaDeployStage = deployStage;
	HN.nezhaValidHost = validHost;
	HN.nezhaValidDest = validDest;
	HN.nezhaHy2Errors = hy2Errors;
}));
