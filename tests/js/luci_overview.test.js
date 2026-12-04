// SPDX-License-Identifier: GPL-3.0-or-later
// node --test: the slim LuCI 2 status card (view/homenet/overview.js) loaded
// the way LuCI's class loader does (function body with view/rpc arguments)
// against a fake DOM and fake rpc. No dependencies.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createDocument } = require('./fake-dom.js');

const VIEW = path.join(__dirname, '..', '..', 'luci-app-homenet', 'htdocs', 'luci-static', 'resources', 'view', 'homenet', 'overview.js');
const SRC = fs.readFileSync(VIEW, 'utf8');

const STATUS = { ok: true, runtime: { state: '运行中' }, tx: { generation_id: 'gen-tx-1' }, warnings: [] };
const AUDIT = { ok: true, mode: 'v4', generation_id: 'gen-20260101-000000', summary: { fail: 1, warn: 2, info: 0 }, findings: [] };
const WEB = { enabled: '1', port: '8091' };

// LuCI rpc getStatusText subset; status(n) models a ubus reply [n] (non-zero).
const STATUS_TEXT = { 4: 'Resource not found', 6: 'Permission denied', 7: 'Request timeout' };
function status(n) { return { ubusStatus: n }; }

// replies: method -> value | Error (JSON-RPC error, rejects) | status(n).
// Like LuCI rpc: a status reply rejects with 'failed with ubus code N' when the
// declaration has reject: true, else resolves to the expect default. Returns
// { view, calls }.
function load(replies, hostname) {
	const doc = createDocument();
	const calls = [];
	globalThis.document = doc;
	globalThis.window = { location: { hostname: hostname === undefined ? '192.168.8.1' : hostname, reload() {} } };
	globalThis.E = function (tag, attrs, kids) {
		const n = doc.createElement(tag);
		Object.keys(attrs || {}).forEach((k) => {
			const v = attrs[k];
			if (typeof v === 'function') n.addEventListener(k, v);
			else if (v != null) n.setAttribute(k, v);
		});
		[].concat(kids || []).forEach((c) => n.appendChild(typeof c === 'string' ? doc.createTextNode(c) : c));
		return n;
	};
	const rpc = {
		declare(d) {
			return function () {
				const args = Array.from(arguments);
				calls.push({ object: d.object, method: d.method, args, params: d.params || [], reject: d.reject === true });
				const r = replies[d.object + '.' + d.method];
				if (r instanceof Error) return Promise.reject(r);
				if (r && typeof r.ubusStatus === 'number') {
					if (d.reject)
						return Promise.reject(new Error('RPC call to ' + d.object + '/' + d.method + ' failed with ubus code ' + r.ubusStatus + ': ' + (STATUS_TEXT[r.ubusStatus] || 'Unknown error code')));
					const k = Object.keys(d.expect || {})[0];
					return Promise.resolve(k === undefined ? r.ubusStatus : d.expect[k]);
				}
				return Promise.resolve(r === undefined ? {} : r);
			};
		}
	};
	const view = { extend: (o) => o };
	const v = (new Function('view', 'rpc', SRC))(view, rpc);
	return { v, calls };
}

async function render(replies, hostname) {
	const { v, calls } = load(replies, hostname);
	const node = v.render(await v.load());
	return { node, calls, byId: (id) => node.find((n) => n.getAttribute && n.getAttribute('id') === id)[0] || null };
}

function base(over) {
	return Object.assign({ 'homenet.status': STATUS, 'homenet.audit_v4': AUDIT, 'uci.get': WEB }, over || {});
}

test('status fields render from status / audit_v4', async () => {
	const r = await render(base());
	assert.equal(r.byId('hn-runtime').textContent, '运行中');
	assert.equal(r.byId('hn-generation').textContent, 'gen-20260101-000000');
	assert.match(r.byId('hn-mode').textContent, /^v4/);
	assert.equal(r.byId('hn-audit-fail').textContent, '1');
	assert.equal(r.byId('hn-audit-warn').textContent, '2');
	assert.equal(r.byId('hn-audit').textContent, '存在失败项');
});

test('only read methods are called; the uci read targets homenet_web.main', async () => {
	const r = await render(base());
	const sig = r.calls.map((c) => c.object + '.' + c.method).sort();
	assert.deepEqual(sig, ['homenet.audit_v4', 'homenet.status', 'uci.get']);
	const u = r.calls.find((c) => c.object === 'uci');
	assert.deepEqual(u.params, ['config', 'section']);
	assert.deepEqual(u.args, ['homenet_web', 'main']);
});

test('generation falls back to status.tx, then to a placeholder', async () => {
	let r = await render(base({ 'homenet.audit_v4': Object.assign({}, AUDIT, { generation_id: null }) }));
	assert.equal(r.byId('hn-generation').textContent, 'gen-tx-1');
	r = await render(base({ 'homenet.audit_v4': Object.assign({}, AUDIT, { generation_id: null }), 'homenet.status': { ok: true, runtime: {} } }));
	assert.equal(r.byId('hn-generation').textContent, '尚未生成');
});

test('audit fails closed: error, ok:false or malformed summary is never green', async () => {
	for (const a of [new Error('denied'), { ok: false, error: 'E_X' }, { ok: true, summary: { fail: '0', warn: 0 } }, { ok: true }]) {
		const r = await render(base({ 'homenet.audit_v4': a }));
		assert.equal(r.byId('hn-audit').textContent, '审计不可用');
		assert.match(r.byId('hn-audit').getAttribute('class'), /label-danger/);
		assert.equal(r.byId('hn-mode').textContent, '未知');
	}
	const ok = await render(base({ 'homenet.audit_v4': Object.assign({}, AUDIT, { summary: { fail: 0, warn: 0 } }) }));
	assert.equal(ok.byId('hn-audit').textContent, '全部通过');
});

test('status failure keeps the card and says so', async () => {
	const r = await render(base({ 'homenet.status': new Error('x') }));
	assert.equal(r.byId('hn-runtime').textContent, '状态不可用');
	const r2 = await render(base({ 'homenet.status': { ok: false, error: 'E_UNAVAILABLE' } }));
	assert.match(r2.byId('hn-runtime').textContent, /E_UNAVAILABLE/);
});

test('launcher href uses the UCI port and the current hostname', async () => {
	const r = await render(base(), '10.0.0.1');
	const a = r.byId('hn-launch');
	assert.ok(a);
	assert.equal(a.getAttribute('href'), 'http://10.0.0.1:8091/');
	assert.equal(a.textContent, '打开 HomeNet 控制台');
	assert.equal(a.getAttribute('rel'), 'noopener noreferrer');
	assert.equal(r.byId('hn-web-hint'), null);
	const h = await render(base(), 'router.lan');
	assert.equal(h.byId('hn-launch').getAttribute('href'), 'http://router.lan:8091/');
});

test('launcher defaults to port 8090 and brackets IPv6 hosts', async () => {
	const r = await render(base({ 'uci.get': { enabled: '1' } }), 'fd00::1');
	assert.equal(r.byId('hn-launch').getAttribute('href'), 'http://[fd00::1]:8090/');
	const b = await render(base({ 'uci.get': { enabled: '1', port: '' } }), '[fd00::2]');
	assert.equal(b.byId('hn-launch').getAttribute('href'), 'http://[fd00::2]:8090/');
});

test('hint with the opkg command when homenet-web is absent', async () => {
	// T-C v1.4 P1: ubus NOT_FOUND [4] (no /etc/config/homenet_web or no main
	// section), an empty section and any failure that is not a denial mean
	// "not installed"; a denial (ubus 6 / -32002) has its own hint (below).
	const absent = [status(4), {}, null, status(7), new Error('RPC call to uci/get failed with HTTP error 500: x')];
	for (const w of absent) {
		const r = await render(base({ 'uci.get': w }));
		assert.equal(r.byId('hn-launch'), null);
		const hint = r.byId('hn-web-hint');
		assert.ok(hint, JSON.stringify(w));
		assert.match(hint.textContent, /安装 homenet-web 以使用完整控制台/);
		assert.match(hint.textContent, /opkg install \.\/homenet-web_\*_all\.ipk/);
		// basic status still shows
		assert.equal(r.byId('hn-runtime').textContent, '运行中');
	}
});

test('a denied homenet_web read shows the no-permission hint, not the install hint', async () => {
	// rpcd uci answers PERMISSION_DENIED [6] when the session may not read
	// homenet_web; a JSON-RPC -32002 (Access denied) is a denial too.
	const denials = [status(6), new Error('RPC call to uci/get failed with error -32002: Access denied')];
	for (const w of denials) {
		const r = await render(base({ 'uci.get': w }));
		assert.equal(r.byId('hn-launch'), null, JSON.stringify(w));
		const hint = r.byId('hn-web-hint');
		assert.ok(hint, JSON.stringify(w));
		assert.equal(hint.textContent, '当前账号无权读取 homenet_web 配置（需要 luci-app-homenet 读权限），无法显示控制台入口。');
		assert.doesNotMatch(hint.textContent, /安装 homenet-web|opkg/);
		// basic status still shows
		assert.equal(r.byId('hn-runtime').textContent, '运行中');
		assert.equal(r.byId('hn-audit-fail').textContent, '1');
	}
});

test('only the homenet_web read rejects on a non-zero ubus status', async () => {
	const r = await render(base());
	for (const c of r.calls)
		assert.equal(c.reject, c.object === 'uci', c.object + '.' + c.method);
	// without reject: true a [6] would resolve to {} and read as "not installed"
	assert.match(SRC, /expect: \{ values: \{ \} \},\n\treject: true\n\}\);/);
	assert.equal((SRC.match(/^\s*reject: true\s*$/gm) || []).length, 1);
	// status / audit_v4 keep LuCI's default: a non-zero status is the expect default
	const s = await render(base({ 'homenet.status': status(7) }));
	assert.equal(s.byId('hn-runtime').textContent, '状态不可用');
});
test('disabled or invalid homenet-web shows no launcher', async () => {
	const cases = [
		[{ enabled: '0', port: '8090' }, /未启用/],
		[{ enabled: '1', port: '80' }, /端口配置无效/],
		[{ enabled: '1', port: '9090' }, /端口配置无效/],
		[{ enabled: '1', port: '1023' }, /端口配置无效/],
		[{ enabled: '1', port: '65536' }, /端口配置无效/],
		[{ enabled: '1', port: '08090' }, /端口配置无效/],
		[{ enabled: '1', port: '8090/evil' }, /端口配置无效/],
		[{ enabled: '1', port: ['8090'] }, /端口配置无效/]
	];
	for (const [w, re] of cases) {
		const r = await render(base({ 'uci.get': w }));
		assert.equal(r.byId('hn-launch'), null, JSON.stringify(w));
		assert.match(r.byId('hn-web-hint').textContent, re);
	}
});

test('an unusable hostname yields no link', async () => {
	for (const h of ['', 'a b', 'x"onmouseover=1', 'evil.com/path', 'host:1']) {
		const r = await render(base(), h);
		assert.equal(r.byId('hn-launch'), null, h);
		assert.match(r.byId('hn-web-hint').textContent, /路由器 LAN 地址/);
	}
});

test('values are text nodes, never markup', async () => {
	const evil = '<img src=x onerror=alert(1)>';
	const r = await render(base({
		'homenet.status': { ok: true, runtime: { state: evil }, warnings: [evil] },
		'homenet.audit_v4': Object.assign({}, AUDIT, { mode: evil, generation_id: evil })
	}));
	assert.equal(r.byId('hn-runtime').textContent, evil);
	assert.equal(r.byId('hn-generation').textContent, evil);
	assert.equal(r.byId('hn-mode').textContent, evil);
	assert.ok(r.byId('hn-warnings').textContent.includes(evil));
	// no element was created from data
	assert.equal(r.node.find((n) => n.tagName === 'img').length, 0);
});

test('source: no storage, cookies, eval, markup sinks or external URLs', () => {
	const code = SRC.split('\n').filter((l) => !/^\s*\/\//.test(l)).join('\n');
	for (const re of [/localStorage/, /sessionStorage/, /indexedDB/i, /cookie/i, /\beval\s*\(/, /new\s+Function/,
		/innerHTML|outerHTML|insertAdjacentHTML|document\.write/, /\bconsole\./, /\bimport\s*\(/, /\bfetch\s*\(/, /XMLHttpRequest/]) {
		assert.doesNotMatch(code, re, String(re));
	}
	// no absolute URL to any named host: the launcher host is the page's own
	assert.doesNotMatch(code, /(?:https?:)?\/\/[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
	assert.doesNotMatch(code, /https:/);
	assert.match(SRC.split('\n')[3], /SPDX-License-Identifier: GPL-3\.0-or-later/);
});
