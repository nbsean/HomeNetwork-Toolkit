'use strict';
'require view';
'require rpc';
// SPDX-License-Identifier: GPL-3.0-or-later
//
// HomeNet status card (LuCI 2). Read-only: runtime state, current generation,
// mode and audit summary from the existing homenet `status` / `audit_v4`
// methods, plus a launcher for the standalone homenet-web console. The
// launcher port comes from UCI homenet_web.main.port (default 8090) and the
// host is the address this page was opened with, so any LAN address works.
// Without homenet-web the card keeps the basic status and shows an install
// hint (or a no-permission hint when the config read is denied). Every
// value is rendered as a text node; nothing is stored.

var DEFAULT_PORT = 8090;
var RESERVED_PORTS = [ 80, 443, 9090 ];
var INSTALL_CMD = 'opkg install ./homenet-web_*_all.ipk';

var MODES = {
	v4: 'v4（意图编排）',
	v3: 'v3（模板配置）',
	invalid: '无效（已保存的策略未生效）'
};

var callStatus = rpc.declare({
	object: 'homenet',
	method: 'status',
	expect: { }
});

var callAuditV4 = rpc.declare({
	object: 'homenet',
	method: 'audit_v4',
	expect: { }
});

// The read needs the uci grant for homenet_web in the luci-app-homenet ACL.
// reject: true (this call only) makes LuCI rpc reject a non-zero ubus status
// ("RPC call to uci/get failed with ubus code N: ...") instead of resolving
// it to the expect default, so the card can tell the cases apart: rpcd uci
// answers NOT_FOUND (4) for an absent /etc/config/homenet_web or section
// (homenet-web not installed) and PERMISSION_DENIED (6) when the session may
// not read it; a JSON-RPC -32002 (Access denied) is a denial too. Since v1.4
// a denial shows a no-permission hint instead of the install hint.
var callWebConfig = rpc.declare({
	object: 'uci',
	method: 'get',
	params: [ 'config', 'section' ],
	expect: { values: { } },
	reject: true
});

function settle(p) {
	return Promise.resolve(p).then(function(v) {
		return { ok: true, value: v };
	}, function(e) {
		return { ok: false, value: null, denied: isDenied(e) };
	});
}

// rpcCode: the ubus status (or JSON-RPC error code) in a LuCI rpc rejection
// message, or null.
function rpcCode(e) {
	var m = (e && typeof e.message === 'string') ? e.message : '';
	var r = /failed with ubus code (\d+)/.exec(m) || /failed with error (-?\d+)/.exec(m);
	return r ? Number(r[1]) : null;
}

// Denied: ubus PERMISSION_DENIED (6) or JSON-RPC -32002. NOT_FOUND (4) and
// any other failure keep the existing handling (install hint).
function isDenied(e) {
	var c = rpcCode(e);
	return c === 6 || c === -32002;
}
function isObj(v) {
	return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function text(v) {
	if (v === null || v === undefined || v === '')
		return '—';
	return String(v);
}

function count(v) {
	return (typeof v === 'number' && isFinite(v) && v >= 0 && Math.floor(v) === v) ? v : null;
}

// web console state from the UCI section values: absent | disabled |
// invalid | ready (+ port). Mirrors the homenet-web init script checks.
function webState(values) {
	if (!isObj(values) || !Object.keys(values).length)
		return { state: 'absent' };
	if (values.enabled === '0')
		return { state: 'disabled' };
	var raw = (values.port === undefined || values.port === '') ? String(DEFAULT_PORT) : values.port;
	if (typeof raw !== 'string' || !/^[1-9][0-9]{3,4}$/.test(raw))
		return { state: 'invalid' };
	var port = Number(raw);
	if (port < 1024 || port > 65535 || RESERVED_PORTS.indexOf(port) >= 0)
		return { state: 'invalid' };
	return { state: 'ready', port: port };
}

// Host part for the launcher: the hostname of the current page (name, IPv4
// or bracketed IPv6). Anything else yields null and the card shows a hint.
function launchHost(loc) {
	var h = (loc && typeof loc.hostname === 'string') ? loc.hostname : '';
	if (/^[A-Za-z0-9.-]{1,253}$/.test(h) || /^\[[0-9A-Fa-f:.]{2,45}\]$/.test(h))
		return h;
	if (/^[0-9A-Fa-f:.]{2,45}$/.test(h) && h.indexOf(':') >= 0)
		return '[' + h + ']';
	return null;
}

function launchUrl(loc, port) {
	var h = launchHost(loc);
	return h ? 'http://' + h + ':' + port + '/' : null;
}

function badge(cls, value, id) {
	return E('span', { 'class': 'label ' + cls, 'id': id }, [ text(value) ]);
}

function runtimeBadge(st) {
	// LuCI rpc resolves a non-zero ubus status to the expect default {}, so
	// only an explicit ok: true counts as a status reply.
	if (!st.ok || !isObj(st.value) || (st.value.ok !== true && st.value.ok !== false))
		return badge('label-danger', '状态不可用', 'hn-runtime');
	if (st.value.ok === false)
		return badge('label-danger', '状态不可用（' + text(st.value.error) + '）', 'hn-runtime');
	var state = isObj(st.value.runtime) ? st.value.runtime.state : null;
	var good = { '运行中': 1 };
	var bad = { '失败': 1 };
	return badge(good[state] ? 'label-success' : (bad[state] ? 'label-danger' : 'label-warning'), state, 'hn-runtime');
}

function auditOk(au) {
	return au.ok && isObj(au.value) && au.value.ok === true && isObj(au.value.summary) &&
		count(au.value.summary.fail) !== null && count(au.value.summary.warn) !== null;
}

// Fail closed: an error or a malformed report is never shown as passing.
function auditCell(au) {
	if (!auditOk(au))
		return badge('label-danger', '审计不可用', 'hn-audit');
	var fail = au.value.summary.fail;
	var warn = au.value.summary.warn;
	var cls = fail ? 'label-danger' : (warn ? 'label-warning' : 'label-success');
	var head = fail ? '存在失败项' : (warn ? '存在告警' : '全部通过');
	return E('span', {}, [
		badge(cls, head, 'hn-audit'),
		' ',
		E('span', { 'id': 'hn-audit-counts' }, [
			'失败 ', E('strong', { 'id': 'hn-audit-fail' }, [ String(fail) ]),
			' · 告警 ', E('strong', { 'id': 'hn-audit-warn' }, [ String(warn) ])
		])
	]);
}

function modeText(au) {
	if (!auditOk(au))
		return '未知';
	var m = au.value.mode;
	return MODES[m] || text(m);
}

function generationText(st, au) {
	var g = auditOk(au) ? au.value.generation_id : null;
	if (typeof g !== 'string' || g === '') {
		var tx = (st.ok && isObj(st.value) && isObj(st.value.tx)) ? st.value.tx : {};
		g = tx.generation_id;
	}
	return (typeof g === 'string' && g !== '') ? g : '尚未生成';
}

function row(label, content) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', 'width': '34%' }, [ label ]),
		E('td', { 'class': 'td left' }, [ content ])
	]);
}

function installHint() {
	return E('div', { 'id': 'hn-web-hint' }, [
		E('p', {}, [ '安装 homenet-web 以使用完整控制台：' ]),
		E('p', {}, [ E('code', {}, [ INSTALL_CMD ]) ])
	]);
}

function launcher(web, loc) {
	if (web.state === 'denied')
		return E('p', { 'id': 'hn-web-hint' }, [ '当前账号无权读取 homenet_web 配置（需要 luci-app-homenet 读权限），无法显示控制台入口。' ]);
	if (web.state === 'absent')
		return installHint();
	if (web.state === 'disabled')
		return E('p', { 'id': 'hn-web-hint' }, [ 'homenet-web 已安装但未启用（/etc/config/homenet_web 中 enabled 为 0）。' ]);
	if (web.state === 'invalid')
		return E('p', { 'id': 'hn-web-hint' }, [ 'homenet-web 的端口配置无效，服务不会启动；请检查 /etc/config/homenet_web 中的 port。' ]);
	var url = launchUrl(loc, web.port);
	if (!url)
		return E('p', { 'id': 'hn-web-hint' }, [
			'无法从当前地址生成链接，请在浏览器中打开 ',
			E('code', {}, [ 'http://<路由器 LAN 地址>:' + web.port + '/' ])
		]);
	return E('div', {}, [
		E('p', {}, [
			E('a', {
				'class': 'btn cbi-button cbi-button-action',
				'id': 'hn-launch',
				'href': url,
				'target': '_blank',
				'rel': 'noopener noreferrer'
			}, [ '打开 HomeNet 控制台' ])
		]),
		E('p', { 'class': 'cbi-section-note' }, [
			'地址：', E('code', { 'id': 'hn-launch-url' }, [ url ]),
			' · 控制台只监听路由器的 LAN 地址，需要用路由器账户登录。'
		])
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			settle(callStatus()),
			settle(callAuditV4()),
			settle(callWebConfig('homenet_web', 'main'))
		]);
	},

	render: function(data) {
		var st = data[0];
		var au = data[1];
		var web = data[2].denied ? { state: 'denied' } : webState(data[2].ok ? data[2].value : null);
		var warnings = (st.ok && isObj(st.value) && Array.isArray(st.value.warnings)) ? st.value.warnings : [];

		return E('div', { 'id': 'hn-card' }, [
			E('h2', {}, [ 'HomeNet' ]),
			E('div', { 'class': 'cbi-section', 'id': 'hn-status' }, [
				E('h3', {}, [ '运行状态' ]),
				E('table', { 'class': 'table' }, [ E('tbody', {}, [
					row('服务状态', runtimeBadge(st)),
					row('当前代际', E('code', { 'id': 'hn-generation' }, [ generationText(st, au) ])),
					row('配置模式', E('span', { 'id': 'hn-mode' }, [ modeText(au) ])),
					row('安全审计', auditCell(au))
				]) ]),
				warnings.length
					? E('p', { 'class': 'alert-message warning', 'id': 'hn-warnings' }, [ '告警：' + warnings.map(text).join('，') ])
					: '',
				E('p', { 'class': 'cbi-section-note' }, [ '本页只读；修改配置请使用 HomeNet 控制台。' ])
			]),
			E('div', { 'class': 'cbi-section', 'id': 'hn-console' }, [
				E('h3', {}, [ 'HomeNet 控制台' ]),
				launcher(web, window.location)
			]),
			E('p', {}, [
				E('button', {
					'class': 'btn cbi-button',
					'type': 'button',
					'click': function() { window.location.reload(); }
				}, [ '刷新' ])
			])
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
