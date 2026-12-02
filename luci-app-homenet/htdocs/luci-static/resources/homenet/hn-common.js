/*
 * HomeNet UI shared components: transaction blocking banner, task_status
 * poller, write-only credential input and field, modal dialogs, tabs, copy /
 * download helpers and the QR view.
 * Plain ES6, DOM built with createElement/textContent only.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (root, factory) {
	var HN = root.HomeNet = root.HomeNet || {};
	factory(HN, root);
	if (typeof module === 'object' && module.exports)
		module.exports = HN;
}(typeof window !== 'undefined' ? window : globalThis, function (HN, root) {
	'use strict';

	function h(doc, tag, attrs, kids) {
		var n = doc.createElement(tag);
		Object.keys(attrs || {}).forEach(function (k) {
			var v = attrs[k];
			if (k === 'class') n.className = v;
			else if (k === 'text') n.textContent = v;
			else if (k.slice(0, 2) === 'on') n.addEventListener(k.slice(2), v);
			else if (v !== null && v !== undefined && v !== false) n.setAttribute(k, v === true ? '' : String(v));
		});
		(kids || []).forEach(function (c) {
			if (c === null || c === undefined || c === '') return;
			n.appendChild(typeof c === 'object' ? c : doc.createTextNode(String(c)));
		});
		return n;
	}

	function clear(n) {
		while (n.firstChild) n.removeChild(n.firstChild);
	}

	// Write buttons register here. While a transaction is pending
	// (status.tx.pending_present === true) every button not marked as a
	// rollback is disabled; the backend refuses them with E_PENDING_TX anyway.
	function createWriteGuard() {
		var items = [];
		var blocked = false;

		function apply(it) {
			var off = it.busy || it.denied || it.off || (blocked && !it.rollback);
			it.btn.disabled = off;
			if ((blocked && !it.rollback) || it.off) it.btn.setAttribute('aria-disabled', 'true');
			else it.btn.removeAttribute('aria-disabled');
		}

		return {
			register: function (btn, opts) {
				var it = { btn: btn, rollback: !!(opts && opts.rollback), denied: !!(opts && opts.denied), off: !!(opts && opts.off), busy: false };
				items.push(it);
				apply(it);
				return {
					busy: function (b) { it.busy = !!b; apply(it); },
					// Held off by configuration (e.g. Nezha not configured).
					off: function (b) { it.off = !!b; apply(it); }
				};
			},
			setBlocked: function (b) {
				blocked = b === true;
				items.forEach(apply);
			},
			blocked: function () { return blocked; },
			reset: function () { items = []; }
		};
	}

	// Banner pinned at the top while status.tx.pending_present is true. When
	// status cannot be read the transaction state is unknown: the banner says
	// so and non-rollback writes are held back as well (conservative; the
	// backend still refuses them with E_PENDING_TX when a transaction exists).
	function createTxBanner(doc, guard) {
		var node = h(doc, 'div', { 'class': 'hn-txbar alert-message warning', role: 'alert', hidden: true });
		var mode = 'none';

		function fill(title, text) {
			clear(node);
			node.appendChild(h(doc, 'strong', { text: title }));
			node.appendChild(doc.createTextNode(text));
		}

		return {
			node: node,
			// Returns true (pending), false (none) or null (unknown).
			update: function (res) {
				var tx = res && res.ok && res.data && res.data.tx;
				var on;
				if (!res || !res.ok || !tx || typeof tx.pending_present !== 'boolean') {
					mode = 'unknown';
					on = null;
					fill('事务状态未知', ' 无法读取运行状态，除回滚外的写操作已暂时禁用。');
				} else if (tx.pending_present === true) {
					mode = 'pending';
					on = true;
					fill('存在未完成的事务', ' 在其完成或回滚之前，除回滚外的写操作均已禁用。');
				} else {
					mode = 'none';
					on = false;
				}
				node.hidden = mode === 'none';
				node.setAttribute('data-mode', mode);
				guard.setBlocked(mode !== 'none');
				return on;
			},
			mode: function () { return mode; }
		};
	}

	var STATE_TEXT = {
		queued: '排队中', running: '运行中', succeeded: '成功', failed: '失败',
		recovered: '已恢复（变更未生效）', recovery_failed: '恢复失败', timed_out: '超时'
	};
	var ACTION_TEXT = { probe: '连通性探测', sync: '同步', apply: '应用', rollback: '回滚', nezha_pull: '哪吒拉取', vps_deploy: '一键部署' };

	// Outcome of a final task: the colour follows result_code where an action
	// maps it (closed table), never state alone. nezha_pull ends "succeeded"
	// for every outcome, so NEZHA_UNKNOWN is shown amber, never as success.
	var OUTCOME = {
		nezha_pull: {
			NEZHA_OK: [ 'ok', '全部成功', 'ok' ], NEZHA_PARTIAL: [ 'warn', '部分成功', 'partial' ],
			NEZHA_UNKNOWN: [ 'warn', '状态未知', 'unknown' ]
		}
	};
	var STATE_OUTCOME = { succeeded: 'ok', failed: 'bad', recovery_failed: 'bad', timed_out: 'bad', recovered: 'warn' };
	var NOT_CONFIGURED_RE = /(?:^|;)not_configured(?:;|$)/;
	// 重试 only where a re-run is safe; apply / rollback / sync never.
	var RETRY = { probe: 1, nezha_pull: 1 };

	// -> [ tone, label, id ]; tone ok / warn / bad / unknown; id is the
	// outcome key (unknown, not_configured, ok, partial or the state).
	function taskOutcome(d, phase) {
		if (phase === 'stale' || phase === 'timeout') return [ 'unknown', '状态未知', 'unknown' ];
		var map = OUTCOME[d.action];
		if (map && d.state === 'succeeded') {
			if (d.result_code === 'NEZHA_UNKNOWN' && NOT_CONFIGURED_RE.test(String(d.reason || '')))
				return [ 'warn', '未配置（跳过）', 'not_configured' ];
			return map[d.result_code] || [ 'warn', '状态未知', 'unknown' ];
		}
		return [ STATE_OUTCOME[d.state] || 'unknown', STATE_TEXT[d.state] || d.state, d.state ];
	}

	// Status micro badge: dot (CSS) + short text; tone ok / warn / bad / muted.
	function badge(doc, tone, text, attrs) {
		return h(doc, 'span', Object.assign({ 'class': 'hn-badge', 'data-tone': tone || 'muted', text: text }, attrs));
	}

	// Overview metric tile: label over a tabular value.
	function metric(doc, label, value, tone) {
		return h(doc, 'div', { 'class': 'hn-metric', 'data-tone': tone || 'muted' }, [
			h(doc, 'span', { 'class': 'hn-metric-label', text: label }), h(doc, 'b', { text: value })
		]);
	}

	// Raw codes, reason and log tail: collapsed fold, text only; null if empty.
	function techFold(doc, code, reason, tail) {
		var t = Array.isArray(tail) ? tail.join('\n') : '';
		if (!code && !reason && !t) return null;
		return h(doc, 'details', { 'class': 'hn-fold hn-tech' }, [ h(doc, 'summary', { text: '查看技术日志' }),
			code ? h(doc, 'code', { text: code }) : null, reason ? h(doc, 'span', { text: ' ' + reason }) : null,
			t ? h(doc, 'pre', { 'class': 'hn-task-log', text: t }) : null ]);
	}

	// Chinese sentence in n; the raw code goes into the collapsed fold.
	function say(n, text, code) {
		n.textContent = text;
		var f = code && techFold(n.ownerDocument, code);
		if (f) n.appendChild(f);
		return n;
	}

	// task_status poller, one query every HN.TASK_POLL_MS (2 s). stale=true is
	// shown as "status unknown": the runner can no longer be observed, which
	// is neither a failure nor offline.
	function createTaskBar(doc, api, timers) {
		var T = timers || { set: function (f, ms) { return setTimeout(f, ms); }, clear: function (t) { clearTimeout(t); } };
		var node = h(doc, 'div', { 'class': 'hn-taskbar', hidden: true, 'aria-live': 'polite' });
		var timer = null;
		var current = null;
		var last = null;
		var listeners = [];
		var waiter = null;
		var act = null;

		function settle(v) {
			var w = waiter;
			waiter = null;
			if (w) w(v);
		}

		function render(res, phase) {
			clear(node);
			node.hidden = false;
			node.setAttribute('data-phase', phase);
			node.removeAttribute('data-outcome');
			if (!res.ok) {
				node.appendChild(h(doc, 'span', { 'class': 'hn-task-state', text: phase === 'stop' ? '无法查询任务' : '查询中断，正在重试' }));
				node.appendChild(techFold(doc, res.code || '—'));
				return;
			}
			var d = res.data, oc = null;
			var label = STATE_TEXT[d.state] || d.state;
			if (phase === 'final' || phase === 'stale' || phase === 'timeout') {
				oc = taskOutcome(d, phase);
				label = oc[1];
				node.setAttribute('data-outcome', oc[0]);
			}
			node.appendChild(h(doc, 'span', { 'class': 'hn-task-action', text: (ACTION_TEXT[d.action] || d.action) + '：' }));
			node.appendChild(h(doc, 'span', { 'class': 'hn-task-state', text: label }));
			if (phase === 'stale')
				node.appendChild(h(doc, 'span', { 'class': 'hn-hint', text: ' 执行进程已不可观察，结果无法确认；请以概览页与快照为准。' }));
			if (phase === 'timeout')
				node.appendChild(h(doc, 'span', { 'class': 'hn-hint', text: ' 任务已超出时限，实际结果无法确认；请以概览页与快照为准。' }));
			var s = (Date.parse(d.finished_at) - Date.parse(d.started_at)) / 1000;
			if (s >= 0)
				node.appendChild(h(doc, 'span', { 'class': 'hn-time', text: ' · 用时 ' + (s < 60 ? '' : Math.floor(s / 60) + ' 分 ') + Math.round(s % 60) + ' 秒' }));
			if (typeof d.generation_id === 'string' && d.generation_id)
				node.appendChild(h(doc, 'span', { 'class': 'hn-task-gen', text: ' 代际 ' + d.generation_id }));
			// Contextual action by outcome id: 去配置 (not_configured) or 重试
			// (unknown, probe / nezha_pull only).
			var a = act && oc && act(oc[2] === 'not_configured' ? 'cfg' : oc[2] === 'unknown' && RETRY[d.action] ? 'retry' : '', d);
			if (a)
				node.appendChild(h(doc, 'button', { type: 'button', 'class': 'btn cbi-button hn-task-act', text: a[0], onclick: a[1] }));
			var f = techFold(doc, d.result_code, d.reason, d.log_tail);
			if (f) node.appendChild(f);
		}

		function tick(id) {
			timer = null;
			api.taskStatus(id).then(function (res) {
				if (current !== id) return;
				var phase = HN.taskPhase(res);
				last = { res: res, phase: phase };
				render(res, phase);
				listeners.forEach(function (f) { f(res, phase); });
				// A listener may stop() the poller (e.g. a client-side cap).
				if (phase === 'poll' && current === id) {
					timer = T.set(function () { tick(id); }, HN.TASK_POLL_MS);
				} else {
					current = null;
					settle({ res: res, phase: phase });
				}
			});
		}

		return {
			node: node,
			// Resolves { res, phase } once the task leaves "poll"; a stop()
			// (page switch) resolves phase "cancelled".
			track: function (id) {
				this.stop();
				current = id;
				var p = new Promise(function (ok) { waiter = ok; });
				tick(id);
				return p;
			},
			stop: function () {
				if (timer !== null) T.clear(timer);
				timer = null;
				current = null;
				settle({ res: null, phase: 'cancelled' });
			},
			active: function () { return current !== null; },
			last: function () { return last; },
			onUpdate: function (f) { listeners.push(f); },
			// f(kind 'cfg' | 'retry' | '', data) -> [ label, onclick ] | null
			onAction: function (f) { act = f; }
		};
	}

	// Write-only credential input. The value is never echoed: it is read once
	// on submit, the field is emptied before the handler runs, and the local
	// reference is dropped afterwards. Cancel empties the field as well.
	function createSecretInput(doc, opts) {
		var input = h(doc, 'input', {
			type: 'password', 'class': 'cbi-input-password', autocomplete: opts.autocomplete || 'off',
			spellcheck: 'false', 'aria-label': opts.label || '凭据'
		});
		function wipe() {
			input.value = '';
		}
		var ok = h(doc, 'button', { type: 'button', 'class': 'btn cbi-button cbi-button-apply', text: opts.submitText || '提交', onclick: function () {
			var v = input.value;
			wipe();
			if (!v) return;
			try { opts.onSubmit(v); } finally { v = null; }
		} });
		var cancel = h(doc, 'button', { type: 'button', 'class': 'btn cbi-button', text: '取消', onclick: function () {
			wipe();
			if (opts.onCancel) opts.onCancel();
		} });
		return { node: h(doc, 'span', { 'class': 'hn-secret' }, [ input, ' ', ok, ' ', cancel ]), input: input, wipe: wipe };
	}

	// QR as inline SVG: fixed white background and black modules on every
	// theme, 4-module quiet zone (see hn-qr.js).
	function createQr(doc, text, px) {
		var q = HN.qr && HN.qr.svg(text);
		if (!q) return h(doc, 'span', { 'class': 'hn-hint', text: '内容过长，无法生成二维码' });
		var NS = 'http://www.w3.org/2000/svg';
		var svg = doc.createElementNS(NS, 'svg');
		svg.setAttribute('viewBox', '0 0 ' + q.size + ' ' + q.size);
		svg.setAttribute('width', String(px || q.size * 4));
		svg.setAttribute('height', String(px || q.size * 4));
		svg.setAttribute('shape-rendering', 'crispEdges');
		svg.setAttribute('class', 'hn-qr');
		var bg = doc.createElementNS(NS, 'rect');
		bg.setAttribute('width', '100%');
		bg.setAttribute('height', '100%');
		bg.setAttribute('fill', HN.qr.BG);
		var fg = doc.createElementNS(NS, 'path');
		fg.setAttribute('d', q.path);
		fg.setAttribute('fill', HN.qr.FG);
		svg.appendChild(bg);
		svg.appendChild(fg);
		return svg;
	}

	// Modal dialog. Every close path (button, overlay click, Escape, page
	// switch through closeModals) runs the same close(): the dialog DOM is
	// detached and emptied, then onClose runs so the caller can drop its
	// own references to anything shown inside.
	var openModals = [];

	function openModal(doc, host, opts) {
		var body = h(doc, 'div', { 'class': 'hn-modal-body' });
		var foot = h(doc, 'div', { 'class': 'hn-modal-foot' });
		var box = h(doc, 'div', { 'class': 'hn-modal' + (opts.className ? ' ' + opts.className : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': opts.title },
			[ h(doc, 'h3', { text: opts.title }), body, foot ]);
		var overlay = h(doc, 'div', { 'class': 'hn-overlay', 'data-modal': opts.id || 'dialog' }, [ box ]);
		var closed = false;
		var m = { node: overlay, body: body, foot: foot, close: close, closed: function () { return closed; } };

		function onKey(ev) {
			if (ev && ev.key === 'Escape') close();
		}

		function wipe(n) {
			(n.childNodes ? Array.prototype.slice.call(n.childNodes) : []).forEach(wipe);
			if (n.tagName === 'INPUT' || n.tagName === 'TEXTAREA' || n.tagName === 'input' || n.tagName === 'textarea') n.value = '';
			clear(n);
		}

		function close() {
			if (closed) return;
			closed = true;
			var i = openModals.indexOf(m);
			if (i >= 0) openModals.splice(i, 1);
			if (doc.removeEventListener) doc.removeEventListener('keydown', onKey);
			if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
			wipe(overlay);
			m.body = m.foot = body = foot = box = null;
			var f = opts.onClose;
			opts = null;
			if (f) f();
		}

		overlay.addEventListener('click', function (ev) { if (ev && ev.target === overlay) close(); });
		if (doc.addEventListener) doc.addEventListener('keydown', onKey);
		if (opts.closeText !== false)
			foot.appendChild(h(doc, 'button', { type: 'button', 'class': 'btn cbi-button hn-modal-close', text: opts.closeText || '关闭', onclick: close }));
		host.appendChild(overlay);
		openModals.push(m);
		return m;
	}

	function closeModals() {
		openModals.slice().forEach(function (m) { m.close(); });
	}

	// Simple tab strip; only the active panel is in the DOM.
	function createTabs(doc, items) {
		var bar = h(doc, 'div', { 'class': 'hn-subtabs', role: 'tablist' });
		var panel = h(doc, 'div', { 'class': 'hn-subpanel', role: 'tabpanel' });
		var btns = items.map(function (it, i) {
			return h(doc, 'button', { type: 'button', role: 'tab', 'class': 'btn cbi-button', 'data-tab': it.id, text: it.title, onclick: function () { select(i); } });
		});
		function select(i) {
			btns.forEach(function (b, j) { b.setAttribute('aria-selected', i === j ? 'true' : 'false'); });
			clear(panel);
			panel.setAttribute('data-tab', items[i].id);
			panel.appendChild(items[i].render());
		}
		btns.forEach(function (b) { bar.appendChild(b); });
		select(0);
		return { node: h(doc, 'div', { 'class': 'hn-tabset' }, [ bar, panel ]), select: select };
	}

	function copyText(text) {
		var nav = root.navigator;
		var c = nav && nav.clipboard;
		if (!c || typeof c.writeText !== 'function') return Promise.resolve(false);
		return Promise.resolve().then(function () { return c.writeText(text); }).then(function () { return true; }, function () { return false; });
	}

	// In-memory download: Blob -> object URL -> click -> revoke at once.
	function downloadText(doc, name, text, deps) {
		var U = (deps && deps.URL) || root.URL;
		var B = (deps && deps.Blob) || root.Blob;
		if (!U || !B || typeof U.createObjectURL !== 'function') return false;
		var url = U.createObjectURL(new B([ text ], { type: 'text/plain;charset=utf-8' }));
		var a = h(doc, 'a', { href: url, download: name, hidden: true });
		var parent = doc.body || null;
		if (parent) parent.appendChild(a);
		try { a.click(); } finally {
			if (parent) parent.removeChild(a);
			U.revokeObjectURL(url);
			a = url = null;
		}
		return true;
	}

	// F10: .hn-dark iff the first opaque background above n has L < .35 (none: light).
	// .35 splits hosts (>= .9, <= .03); dark tokens paint #09090b, light need L >= ~.725
	function syncTheme(n, w) {
		var d = n.ownerDocument, r = 0, q, o;
		function L(v) { v /= 255; return v > .03928 ? Math.pow((v + .055) / 1.055, 2.4) : v / 12.92; }
		function m(a) { q.addEventListener ? q[a + 'EventListener']('change', g) : q[a + 'Listener'](g); }
		function x() { o.disconnect(); m('remove'); }
		function f() {
			r = 0;
			if (!n.isConnected) return x();
			for (var e = n, l = 1, c; (e = e.parentElement);)
				if ((c = w.getComputedStyle(e).backgroundColor.match(/[\d.]+/g) || [])[2] && +c[3] !== 0) {
					l = .2126 * L(c[0]) + .7152 * L(c[1]) + .0722 * L(c[2]);
					break;
				}
			n.classList.toggle('hn-dark', l < .35);
		}
		function g() { r = r || w.requestAnimationFrame(f); }
		if (!(w = w || d.defaultView)) return;
		if (n.hnOff) n.hnOff();
		n.hnOff = x;
		q = w.matchMedia('(prefers-color-scheme: dark)');
		o = new w.MutationObserver(g);
		[ d.documentElement, d.body ].forEach(function (e) { o.observe(e, { attributeFilter: [ 'class', 'data-theme', 'data-darkmode', 'data-argon-mode', 'style' ] }); });
		m('add');
		f();
	}

	var REF_RE = /^[a-z][a-z0-9_]{0,31}$/;

	// Display form of an intent data path (errors[].path, in_use_by,
	// findings): the data-layer key names are replaced by their Chinese
	// labels, so no raw key name reaches the page.
	var PATH_TEXT = {
		self_nodes: '自建节点', self_pools: '自建池', custom_rules: '自定义规则', tunnels: '隧道', general: '全局',
		sensitive: '高风险业务', inbound: '外部回连', listeners: '入站', nezha: '哪吒', personal_ref: '个人直连域名'
	};

	function showPath(p) {
		return String(p).split('.').map(function (seg) {
			var m = /^([^[]*)(.*)$/.exec(seg);
			var k = m[1];
			if (k === HN.SUB_KEY || k === HN.VIA_SUB_KEY) k = '订阅';
			else if (PATH_TEXT[k]) k = PATH_TEXT[k];
			return k + m[2];
		}).join('.');
	}

	// UI-F17: E_VALIDATION errors ({path, code}) as "：<label> <code>, ...".
	// The label comes from a closed map (the caller's, else the credential
	// one); "fields.<key>" looks up <key>. A path outside the map is shown as
	// 「字段」, never as the raw path.
	var CRED_PATH_TEXT = {
		value: '凭据内容', ref: '引用名', type: '凭据类型', fields: '凭据字段', secrets: '凭据库',
		protocol: '协议', server: '服务器', port: '端口', sni: 'SNI', uuid: 'UUID', public_key: '公钥',
		short_id: 'short_id', password: '密码', fingerprint: '证书指纹', up: '上行', down: '下行'
	};

	function pathLabel(p, labels) {
		var map = labels || CRED_PATH_TEXT;
		var s = String(p);
		var has = function (k) { return Object.prototype.hasOwnProperty.call(map, k); };
		if (has(s)) return map[s];
		var m = /^fields\.([a-z0-9_]{1,32})$/.exec(s);
		return m && has(m[1]) ? map[m[1]] : '字段';
	}

	function validationText(r, labels) {
		var errs = r && Array.isArray(r.errors) ? r.errors : [];
		return errs.length ? '：' + errs.map(function (e) { return pathLabel(e.path, labels) + ' ' + e.code; }).join('，') : '';
	}

	// Write-only credential field bound to one reference name.
	// States: unset -> configured (host_masked, fingerprint prefix,
	// updated_at) -> editing (blank password inputs, no reveal button) ->
	// back to configured / unset. Submit reads the inputs once, empties them
	// and removes the editing DOM before secret_set is sent; cancel empties
	// them as well. A credential referenced by the intent cannot be deleted
	// and shows the referencing paths.
	//   o: { api, ref() -> string, type, meta, fields?: [{key, label, options?, multiline?}],
	//        canWrite, label, showPath(p) -> string, onChange(meta) }
	function createCredField(doc, o) {
		var node = h(doc, 'div', { 'class': 'hn-cred' });
		var meta = o.meta && o.meta.configured ? o.meta : null;
		var state = meta ? 'configured' : 'unset';
		var msg = '';
		var showPath = o.showPath || HN.showPath;

		function btn(text, f, cls) {
			return h(doc, 'button', { type: 'button', 'class': 'btn cbi-button ' + (cls || ''), text: text, onclick: f });
		}

		function render() {
			clear(node);
			node.setAttribute('data-state', state);
			node.appendChild(h(doc, 'span', { 'class': 'hn-cred-label', text: (o.label || '凭据') + '：' }));
			if (state === 'editing') return renderEdit();
			if (state === 'unset') {
				node.appendChild(h(doc, 'span', { 'class': 'hn-hint', text: '未配置' }));
				if (o.canWrite !== false) node.appendChild(btn('设置', edit));
			} else {
				node.appendChild(h(doc, 'span', { 'class': 'hn-cred-meta' }, [
					meta.host_masked ? h(doc, 'code', { text: meta.host_masked }) : null,
					' #' + String(meta.fingerprint || '').slice(0, 8),
					h(doc, 'span', { 'class': 'hn-time', text: ' 更新于 ' + (meta.updated_at || '—') })
				]));
				var used = Array.isArray(meta.in_use_by) ? meta.in_use_by : [];
				if (o.canWrite !== false) {
					node.appendChild(btn('更换', edit));
					var del = btn('删除', remove, 'cbi-button-remove');
					if (used.length) del.disabled = true;
					node.appendChild(del);
				}
				if (used.length)
					node.appendChild(h(doc, 'span', { 'class': 'hn-hint hn-cred-used', text: ' 被引用：' + used.map(showPath).join('，') }));
			}
			if (msg) node.appendChild(h(doc, 'span', { 'class': 'hn-cred-msg', text: ' ' + msg }));
		}

		function edit() {
			msg = '';
			state = 'editing';
			render();
		}

		function inputFor(f) {
			if (f.options)
				return h(doc, 'select', { 'class': 'cbi-input-select', 'aria-label': f.label }, f.options.map(function (v) { return h(doc, 'option', { value: v, text: v }); }));
			if (f.multiline)
				return h(doc, 'textarea', { 'class': 'cbi-input-textarea', rows: 4, autocomplete: 'off', spellcheck: 'false', 'aria-label': f.label });
			return h(doc, 'input', { type: 'password', 'class': 'cbi-input-password', autocomplete: 'new-password', spellcheck: 'false', 'aria-label': f.label });
		}

		function renderEdit() {
			var fields = o.fields || [ { key: '', label: o.label || '凭据', multiline: !!o.multiline } ];
			var inputs = fields.map(function (f) { return { f: f, n: inputFor(f) }; });
			var form = h(doc, 'span', { 'class': 'hn-cred-edit' });
			// V6: f.p = protocols (field 0) showing f; hidden = emptied, unsent.
			var pr = inputs[0];
			function sync() {
				inputs.forEach(function (x) {
					if ((x.l.hidden = !!(x.f.p && x.f.p.indexOf(pr.n.value) < 0))) x.n.value = '';
				});
			}
			inputs.forEach(function (x) {
				form.appendChild(x.l = h(doc, 'label', { 'class': 'hn-cred-input' }, [ x.f.key ? x.f.label + ' ' : null, x.n ]));
			});
			pr.n.addEventListener('change', sync);
			sync();
			function wipe() {
				inputs.forEach(function (x) { if (!x.f.options) x.n.value = ''; });
			}
			form.appendChild(btn('保存', function () {
				var values = {}, bad = [];
				inputs.forEach(function (x) {
					if (x.l.hidden) return;
					values[x.f.key] = x.n.value;
					if (x.f.ok && x.n.value && !x.f.ok(x.n.value)) bad.push(x.f.label + ' pattern');
				});
				wipe();
				inputs = null;
				state = meta ? 'configured' : 'unset';
				if (bad.length) { msg = '校验未通过（E_VALIDATION）：' + bad.join('，'); values = null; }
				render();
				if (values) submit(values);
				values = null;
			}, 'cbi-button-apply'));
			form.appendChild(btn('取消', function () {
				wipe();
				inputs = null;
				state = meta ? 'configured' : 'unset';
				msg = '';
				render();
			}));
			node.appendChild(form);
		}

		function submit(values) {
			var ref = String(o.ref() || '');
			if (!REF_RE.test(ref)) {
				msg = '引用名无效（小写字母开头，字母数字下划线，至多 32 位）';
				render();
				return null;
			}
			var p = { ref: ref, type: o.type };
			if (o.fields) {
				p.fields = {};
				Object.keys(values).forEach(function (k) { if (values[k] !== '') p.fields[k] = values[k]; });
			} else {
				p.value = values[''];
			}
			values = null;
			msg = '正在保存…';
			render();
			return o.api.call('secret_set', p).then(function (r) {
				p = null;
				if (r.ok && r.data.secret) {
					meta = r.data.secret;
					msg = '已保存（不回显）';
					if (o.onChange) o.onChange(meta);
				} else {
					msg = HN.errText(r) + validationText(r, CRED_PATH_TEXT);
				}
				state = meta ? 'configured' : 'unset';
				render();
			});
		}

		function remove() {
			if (!meta) return null;
			if (o.confirm && !o.confirm('删除凭据 ' + meta.ref + '？')) return null;
			return o.api.call('secret_delete', { ref: meta.ref }).then(function (r) {
				if (r.ok) {
					meta = null;
					msg = '已删除';
					if (o.onChange) o.onChange(null);
				} else {
					msg = HN.errText(r) + (r.in_use_by && r.in_use_by.length ? '：' + r.in_use_by.map(showPath).join('，') : '');
				}
				state = meta ? 'configured' : 'unset';
				render();
			});
		}

		render();
		return { node: node, state: function () { return state; }, meta: function () { return meta; } };
	}

	HN.h = h;
	HN.clear = clear;
	HN.openModal = openModal;
	HN.closeModals = closeModals;
	HN.createTabs = createTabs;
	HN.copyText = copyText;
	HN.downloadText = downloadText;
	HN.createCredField = createCredField;
	HN.REF_RE = REF_RE;
	HN.showPath = showPath;
	HN.pathLabel = pathLabel;
	HN.validationText = validationText;
	HN.createWriteGuard = createWriteGuard;
	HN.createTxBanner = createTxBanner;
	HN.createTaskBar = createTaskBar;
	HN.createSecretInput = createSecretInput;
	HN.createQr = createQr;
	HN.STATE_TEXT = STATE_TEXT;
	HN.taskOutcome = taskOutcome;
	HN.badge = badge;
	HN.techFold = techFold;
	HN.say = say;
	HN.metric = metric;
	HN.syncTheme = syncTheme;
}));
