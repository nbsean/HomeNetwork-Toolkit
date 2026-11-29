/*
 * HomeNet UI shared components: transaction blocking banner, task_status
 * poller, write-only credential input and the QR view.
 * Plain ES6, DOM built with createElement/textContent only.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (root, factory) {
	var HN = root.HomeNet = root.HomeNet || {};
	factory(HN);
	if (typeof module === 'object' && module.exports)
		module.exports = HN;
}(typeof window !== 'undefined' ? window : globalThis, function (HN) {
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
			var off = it.busy || it.denied || (blocked && !it.rollback);
			it.btn.disabled = off;
			if (blocked && !it.rollback) it.btn.setAttribute('aria-disabled', 'true');
			else it.btn.removeAttribute('aria-disabled');
		}

		return {
			register: function (btn, opts) {
				var it = { btn: btn, rollback: !!(opts && opts.rollback), denied: !!(opts && opts.denied), busy: false };
				items.push(it);
				apply(it);
				return {
					busy: function (b) { it.busy = !!b; apply(it); }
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
	var ACTION_TEXT = { probe: '连通性探测', sync: '同步', apply: '应用', rollback: '回滚' };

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

		function render(res, phase) {
			clear(node);
			node.hidden = false;
			node.setAttribute('data-phase', phase);
			if (!res.ok) {
				node.appendChild(h(doc, 'span', { 'class': 'hn-task-state', text: phase === 'stop' ? '无法查询任务' : '查询中断，正在重试' }));
				node.appendChild(h(doc, 'code', { text: res.code }));
				return;
			}
			var d = res.data;
			var label = phase === 'stale' ? '状态未知' : (STATE_TEXT[d.state] || d.state);
			node.appendChild(h(doc, 'span', { 'class': 'hn-task-action', text: (ACTION_TEXT[d.action] || d.action) + '：' }));
			node.appendChild(h(doc, 'span', { 'class': 'hn-task-state', text: label }));
			if (phase === 'stale')
				node.appendChild(h(doc, 'span', { 'class': 'hn-hint', text: ' 执行进程已不可观察，结果无法确认；请以概览页与快照为准。' }));
			if (d.result_code)
				node.appendChild(h(doc, 'code', { text: d.result_code }));
			if (typeof d.generation_id === 'string' && d.generation_id)
				node.appendChild(h(doc, 'span', { 'class': 'hn-task-gen', text: ' 代际 ' + d.generation_id }));
			if (Array.isArray(d.log_tail) && d.log_tail.length)
				node.appendChild(h(doc, 'pre', { 'class': 'hn-task-log', text: d.log_tail.join('\n') }));
		}

		function tick(id) {
			timer = null;
			api.taskStatus(id).then(function (res) {
				if (current !== id) return;
				var phase = HN.taskPhase(res);
				last = { res: res, phase: phase };
				render(res, phase);
				listeners.forEach(function (f) { f(res, phase); });
				if (phase === 'poll')
					timer = T.set(function () { tick(id); }, HN.TASK_POLL_MS);
				else
					current = null;
			});
		}

		return {
			node: node,
			track: function (id) {
				this.stop();
				current = id;
				tick(id);
			},
			stop: function () {
				if (timer !== null) T.clear(timer);
				timer = null;
				current = null;
			},
			active: function () { return current !== null; },
			last: function () { return last; },
			onUpdate: function (f) { listeners.push(f); }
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

	HN.h = h;
	HN.clear = clear;
	HN.createWriteGuard = createWriteGuard;
	HN.createTxBanner = createTxBanner;
	HN.createTaskBar = createTaskBar;
	HN.createSecretInput = createSecretInput;
	HN.createQr = createQr;
	HN.STATE_TEXT = STATE_TEXT;
}));
