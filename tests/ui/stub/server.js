'use strict';
// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated QA stub for the luci-app-homenet status card (LuCI 2 view
// view/homenet/overview.js). Test-only: it lives under tests/ui/ and is never
// part of any package. The full HomeNet console is the homenet-web package
// (tests/homenet-web/ui); this stub covers only the slim LuCI view.
//
// - Serves the repository's real luci-app-homenet/htdocs/luci-static/resources
//   files unmodified (read straight from disk, no copy, no rewrite).
// - /luci2.html runs the real overview.js with a minimal LuCI 2 stub.
// - Answers /ubus JSON-RPC: session.login, homenet.status, homenet.audit_v4
//   and uci.get homenet_web.main, with switchable scenarios; records calls.
// Listens on 127.0.0.1 only. Node standard library only.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = Number(process.env.QA_PORT || 18790);
const HOST = '127.0.0.1';
const REPO = path.resolve(__dirname, '..', '..', '..');
const RES_DIR = path.join(REPO, 'luci-app-homenet', 'htdocs', 'luci-static', 'resources');
const STUB_DIR = __dirname;

const USER = 'root';
const PASS = 'qa-fixture-pw';
const HOSTILE = '<img src=x onerror="window.__hnXss=1">';

function defaults() {
	return {
		// homenet-web UCI: 'ready' (port 8091) | 'default' (no port) |
		// 'absent' (ubus NOT_FOUND [4]) | 'denied' (rpcd uci PERMISSION_DENIED [6],
		// what a session without the homenet_web read grant gets) |
		// 'denied-jsonrpc' (JSON-RPC -32002) | 'disabled' | 'invalid'
		web: 'ready',
		// audit_v4: 'fail' (1 fail, 2 warn) | 'clean' | 'warn' | 'error' | 'v3'
		audit: 'fail',
		status: 'ok',   // 'ok' | 'error' (ubus status 7)
		hostile: false  // inject markup into every string the card renders
	};
}

let scn = defaults();
let sessions = new Set();
let log = [];

function reset(over) {
	scn = Object.assign(defaults(), over || {});
	sessions = new Set();
	log = [];
}

function statusBody() {
	const s = {
		ok: true, schema_version: 1, method: 'status', source: 'ubus:homenet', collected_at: '2026-01-01T00:00:00Z',
		runtime: { state: '运行中', pid: 4242, uptime_seconds: 3600, source: '/proc' },
		tx: { state: '已加载', phase: 'committed', generation_id: 'gen-20251231-235959' },
		warnings: []
	};
	if (scn.hostile) {
		s.runtime.state = HOSTILE;
		s.warnings = [ HOSTILE ];
	}
	return s;
}

function auditBody() {
	const sum = { fail: { fail: 1, warn: 2, info: 0 }, clean: { fail: 0, warn: 0, info: 1 }, warn: { fail: 0, warn: 3, info: 0 }, v3: { fail: 0, warn: 0, info: 0 } }[scn.audit];
	const a = { ok: true, mode: scn.audit === 'v3' ? 'v3' : 'v4', pass: !sum.fail, intent_drift: false,
		generation_id: scn.audit === 'v3' ? null : 'gen-20260101-000000', findings: [], summary: sum };
	if (scn.hostile) {
		a.mode = HOSTILE;
		a.generation_id = HOSTILE;
	}
	return a;
}

function webValues() {
	return {
		ready: { '.name': 'main', '.type': 'homenet_web', enabled: '1', port: '8091' },
		default: { '.name': 'main', '.type': 'homenet_web', enabled: '1' },
		disabled: { '.name': 'main', '.type': 'homenet_web', enabled: '0', port: '8090' },
		invalid: { '.name': 'main', '.type': 'homenet_web', enabled: '1', port: '443' }
	}[scn.web];
}

function rpcCall(sid, object, method, params) {
	if (object === 'session' && method === 'login') {
		if (params.username !== USER || params.password !== PASS)
			return { result: [ 6 ] };
		const id = crypto.randomBytes(16).toString('hex');
		sessions.add(id);
		return { result: [ 0, { ubus_rpc_session: id, timeout: 300 } ] };
	}
	if (!sessions.has(sid))
		return { error: { code: -32002, message: 'Access denied' } };
	if (object === 'homenet' && method === 'status')
		return scn.status === 'error' ? { result: [ 7 ] } : { result: [ 0, statusBody() ] };
	if (object === 'homenet' && method === 'audit_v4')
		return scn.audit === 'error' ? { result: [ 7 ] } : { result: [ 0, auditBody() ] };
	if (object === 'uci' && method === 'get' && params.config === 'homenet_web') {
		if (scn.web === 'denied') return { result: [ 6 ] };
		if (scn.web === 'denied-jsonrpc') return { error: { code: -32002, message: 'Access denied' } };
		const v = webValues();
		return v ? { result: [ 0, { values: v } ] } : { result: [ 4 ] };
	}
	return { result: [ 3 ] };
}

function send(res, code, type, body) {
	res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store' });
	res.end(body);
}

function json(res, obj) {
	send(res, 200, 'application/json', JSON.stringify(obj));
}

function readBody(req) {
	return new Promise((ok) => {
		const chunks = [];
		req.on('data', (c) => chunks.push(c));
		req.on('end', () => ok(Buffer.concat(chunks).toString('utf8')));
	});
}

function theme(url) {
	const t = url.searchParams.get('theme');
	return t === 'dark' || t === 'bootstrap' ? t : 'light';
}

// A minimal LuCI-like frame: the page theme sets the colours, and the view
// only uses stock LuCI classes, so it follows the theme without its own CSS.
const BASE_CSS = [
	'*,*::before,*::after{box-sizing:border-box}',
	'body{margin:0;padding:12px;font:14px/1.5 sans-serif;background:#ffffff;color:#222222}',
	'[data-theme="dark"] body{background:#1e1e1e;color:#dddddd}',
	'a{color:#1a5fb4}',
	'[data-theme="dark"] a{color:#8ab4f8}',
	'.table{width:100%;border-collapse:collapse}',
	'.td{padding:4px 6px;border-bottom:1px solid #8888;overflow-wrap:anywhere}',
	'code{overflow-wrap:anywhere}',
	'.label{display:inline-block;padding:1px 6px;border-radius:3px;color:#ffffff;background:#555555}',
	'.label-success{background:#1e6b2e}.label-warning{background:#8a5300}.label-danger{background:#a51d2d}',
	'.btn{display:inline-block;padding:6px 12px;border:1px solid #888888;border-radius:3px;text-decoration:none;color:inherit;background:transparent;font:inherit}',
	'.cbi-button-action{background:#1a5fb4;color:#ffffff;border-color:#1a5fb4}',
	'[data-theme="dark"] .cbi-button-action{background:#8ab4f8;color:#111111;border-color:#8ab4f8}',
	'.alert-message{padding:6px 8px;border:1px solid #999999}',
	// Bootstrap-like host (stock luci-theme-bootstrap palette)
	'[data-theme="bootstrap"] body{background:#f5f5f5;color:#404040;font-family:"Helvetica Neue",Helvetica,Arial,sans-serif}',
	'[data-theme="bootstrap"] a{color:#0069d6}',
	'[data-theme="bootstrap"] .cbi-section{background:#ffffff;border:1px solid #dddddd;border-radius:4px;padding:8px 14px;margin-bottom:14px}',
	'[data-theme="bootstrap"] .cbi-button-action{background:#0069d6;color:#ffffff;border-color:#0054ad}'
].join('\n');

function luci2Page(url) {
	return '<!doctype html>\n<html lang="zh-CN" data-theme="' + theme(url) + '"><head><meta charset="utf-8">' +
		'<meta name="viewport" content="width=device-width, initial-scale=1">' +
		'<title>QA host (LuCI 2)</title><link rel="icon" href="data:,"><style>' + BASE_CSS + '</style></head><body><main id="maincontent">\n' +
		'<div id="view"><p>loading</p></div>\n<script src="/__qa/luci2-stub.js"></script>\n</main></body></html>\n';
}

const TYPES = { '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

function serveFile(res, base, rel) {
	const file = path.resolve(base, rel);
	if (file !== base && !file.startsWith(base + path.sep))
		return send(res, 404, 'text/plain', 'not found');
	fs.readFile(file, (err, data) => {
		if (err) return send(res, 404, 'text/plain', 'not found');
		send(res, 200, TYPES[path.extname(file)] || 'application/octet-stream', data);
	});
}

async function ubus(req, res) {
	let msg;
	try {
		msg = JSON.parse(await readBody(req));
	} catch (e) {
		return json(res, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
	}
	const p = Array.isArray(msg.params) ? msg.params : [];
	const sid = p[0], object = p[1], method = p[2], params = p[3] || {};
	const entry = { t: Date.now(), object: object, method: method, sid: sid, params: Object.assign({}, params) };
	if (entry.params.password !== undefined) entry.params.password = '<redacted>';
	log.push(entry);
	const r = rpcCall(sid, object, method, params);
	entry.reply = r.error ? 'error ' + r.error.code : 'status ' + r.result[0];
	json(res, Object.assign({ jsonrpc: '2.0', id: msg.id }, r));
}

async function control(req, res, url) {
	const what = url.pathname.slice('/__ctl/'.length);
	if (what === 'health') return json(res, { ok: true });
	if (what === 'reset') {
		const body = await readBody(req);
		reset(body ? JSON.parse(body) : {});
		return json(res, { ok: true });
	}
	if (what === 'log')
		return json(res, { log: log });
	send(res, 404, 'text/plain', 'not found');
}

const server = http.createServer((req, res) => {
	const url = new URL(req.url, 'http://' + HOST);
	const p = url.pathname;
	if (p === '/ubus' && req.method === 'POST') return ubus(req, res);
	if (p.startsWith('/__ctl/')) return control(req, res, url);
	if (p === '/luci2.html') return send(res, 200, 'text/html; charset=utf-8', luci2Page(url));
	if (p === '/__qa/luci2-stub.js') return serveFile(res, STUB_DIR, 'luci2-stub.js');
	if (p.startsWith('/luci-static/resources/')) return serveFile(res, RES_DIR, decodeURIComponent(p.slice('/luci-static/resources/'.length)));
	send(res, 404, 'text/plain', 'not found');
});

reset();
server.listen(PORT, HOST, () => {
	process.stdout.write('[qa-stub] listening on http://' + HOST + ':' + PORT + '\n');
});
