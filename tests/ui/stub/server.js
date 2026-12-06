'use strict';
// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated QA stub for the luci-app-homenet LuCI 2 view (v1.5.0 PR L:
// view/homenet/console.js, the embedded homenet-web console). Test-only: it
// lives under tests/ui/ and is never part of any package.
//
// - Serves the repository's real luci-app-homenet/htdocs/luci-static/resources
//   files unmodified, and /luci-static/resources/homenet-web/ from
//   homenet-web/www (what the package symlink points at) unless scn.web is
//   'absent'.
// - /luci2.html is a LuCI-like host page (theme, header, L.env.sessionid /
//   ubuspath) that runs the real console.js with a minimal LuCI 2 stub.
// - Answers /ubus/ JSON-RPC for the framed console: session.access and a
//   compact homenet fixture; every session is the host page's session (the
//   console never logs in). Records calls. 127.0.0.1 only, stdlib only.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.QA_PORT || 18790);
const HOST = '127.0.0.1';
const REPO = path.resolve(__dirname, '..', '..', '..');
const RES_DIR = path.join(REPO, 'luci-app-homenet', 'htdocs', 'luci-static', 'resources');
const WEB_DIR = path.join(REPO, 'homenet-web', 'www');
const STUB_DIR = __dirname;
const SID = '0a1b2c3d4e5f60718293a4b5c6d7e8f9';

function defaults() {
	return {
		web: 'present',   // 'present' | 'absent' (homenet-web not installed: dangling link -> 404)
		frameDenyHtml: false, // v1.5.0: GL-style web server adding X-Frame-Options: DENY to every .html
		session: 'valid'  // 'valid' | 'expired' (every call -32002)
	};
}

let scn = defaults();
let log = [];

function reset(over) {
	scn = Object.assign(defaults(), over || {});
	log = [];
}

const ENV = (method, body) => Object.assign({ ok: true, method: method, envelope: { v: 1, ok: true, code: 'ok' } }, body);
const CAPS = { acme: true, ca_fingerprint: true, ca_fingerprint_protocols: ['vless-ws-tls'], network_preset: true,
	probe_scope: true, smart_toggle: true, vps_cleanup: true, web_config: true, vps_protocols: ['hysteria2', 'vless-reality'] };

function homenet(method) {
	switch (method) {
	case 'status':
		return ENV('status', { contract: 3, contract_max: 3, capabilities: CAPS, running: true, schema_version: 1,
			config: { state: 'configured', loaded_state: 'loaded' }, runtime: { state: 'running', pid: 4242 }, memory: { state: 'loaded' },
			oom: { state: 'loaded', count: '0' }, tx: { state: 'loaded', phase: 'committed', generation_id: 'g4-20260101T000000Z-0000000a' }, warnings: [] });
	case 'intent_get':
		return ENV('intent_get', { present: true, valid: true, revision: 3, capabilities: CAPS, enums: {}, secrets_meta: [], errors: [],
			intent: { schema_version: 1, revision: 3, airports: [{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'sub_a' }],
				self_nodes: [], self_pools: [], custom_rules: [], tunnels: [], personal_ref: null,
				general: { ipv6: true, geodata_loader: 'memconservative', find_process_mode: 'off', health_interval_s: 300, rule_profile: 'standard' },
				sensitive: { ai: { fail_closed: true, pools: [] }, hq_ip: { fail_closed: true, pools: [] } },
				inbound: { enabled: false, lan_allow: [], listeners: [] }, nezha: { enabled: false, tools: [], vps_whitelist: [] } } });
	case 'audit_v4':
		return ENV('audit_v4', { mode: 'v4', pass: true, intent_drift: false, generation_id: 'g4-20260101T000000Z-0000000a', findings: [], summary: { fail: 0, warn: 0, info: 0 } });
	case 'snapshots': return ENV('snapshots', { total: 0, snapshots: [] });
	case 'secret_list': return ENV('secret_list', { secrets: [] });
	case 'nezha_status': return ENV('nezha_status', { enabled: false, configured: false, vps: [] });
	case 'web_config': return ENV('web_config', { present: true, enabled: true, running: true, port: 8090, reserved_ports: [80, 443, 9090] });
	}
	return null;
}

function rpcCall(sid, object, method) {
	if (object === 'session' && method === 'login') return { result: [ 6 ] }; // the embedded console must never log in
	if (sid !== SID || scn.session === 'expired') return { error: { code: -32002, message: 'Access denied' } };
	if (object === 'session' && method === 'access') return { result: [ 0, { access: true } ] };
	if (object === 'homenet') {
		const r = homenet(method);
		return r ? { result: [ 0, r ] } : { result: [ 3 ] };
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

// A LuCI-like host frame: its own fonts / colours / header; the framed console
// must look identical in every host theme (no style crosses the frame).
const BASE_CSS = [
	'*,*::before,*::after{box-sizing:border-box}',
	'body{margin:0;font:14px/1.5 serif;background:#ffffff;color:#222222}',
	'[data-theme="dark"] body{background:#1e1e1e;color:#dddddd}',
	'header{height:56px;padding:14px 20px;background:#333;color:#fff}',
	'#maincontent{padding:12px 10px}',
	'button,input,select{font:16px serif;color:red}',
	'.cbi-section{border:1px solid #999;padding:8px}',
	'[data-theme="bootstrap"] body{background:#f5f5f5;color:#404040;font-family:"Helvetica Neue",Helvetica,Arial,sans-serif}'
].join('\n');

/* LuCI 2 luci.js path(): parts not matching the segment pattern (e.g. a trailing slash) are dropped */
function LUCI_RESOURCE() {
	var u = ['/luci-static/resources'];
	for (var i = 0; i < arguments.length; i++) if (/^(?:[a-zA-Z0-9_.%,;-]+\/)*[a-zA-Z0-9_.%,;-]+$/.test(arguments[i])) u.push('/', arguments[i]);
	if (u.length === 1) u.push('/');
	return u.join('');
}

function luci2Page(url) {
	return '<!doctype html>\n<html lang="zh-CN" data-theme="' + theme(url) + '"><head><meta charset="utf-8">' +
		'<meta name="viewport" content="width=device-width, initial-scale=1">' +
		'<title>QA host (LuCI 2)</title><link rel="icon" href="data:,"><style>' + BASE_CSS + '</style>' +
		'<script>window.L = { env: { sessionid: ' + JSON.stringify(SID) + ', ubuspath: "/ubus/" }, resource: ' + LUCI_RESOURCE.toString() + ' }; /* LuCI L.path() semantics */</script>' +
		'</head><body><header>LuCI</header><main id="maincontent">\n' +
		'<div id="view"><p>loading</p></div>\n<script src="/__qa/luci2-stub.js"></script>\n</main></body></html>\n';
}

const TYPES = { '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.html': 'text/html; charset=utf-8' };

function serveFile(req, res, base, rel) {
	const file = path.resolve(base, rel);
	if (file !== base && !file.startsWith(base + path.sep))
		return send(res, 404, 'text/plain', 'not found');
	fs.readFile(file, (err, data) => {
		if (err) return send(res, 404, 'text/plain', 'not found');
		const h = { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' };
		if (scn.frameDenyHtml && path.extname(file) === '.html') h['X-Frame-Options'] = 'DENY';
		res.writeHead(200, h);
		res.end(req.method === 'HEAD' ? undefined : data);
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
	const sid = p[0], object = p[1], method = p[2];
	const entry = { t: Date.now(), path: new URL(req.url, 'http://' + HOST).pathname, object: object, method: method, sidOk: sid === SID };
	log.push(entry);
	const r = rpcCall(sid, object, method);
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
	if (what === 'log') return json(res, { log: log, sid: SID });
	send(res, 404, 'text/plain', 'not found');
}

const WEB_PREFIX = '/luci-static/resources/homenet-web/';
const server = http.createServer((req, res) => {
	const url = new URL(req.url, 'http://' + HOST);
	const p = url.pathname;
	if ((p === '/ubus' || p === '/ubus/') && req.method === 'POST') return ubus(req, res);
	if (p.startsWith('/__ctl/')) return control(req, res, url);
	if (p === '/luci2.html') return send(res, 200, 'text/html; charset=utf-8', luci2Page(url));
	if (p === '/__qa/luci2-stub.js') return serveFile(req, res, STUB_DIR, 'luci2-stub.js');
	if (p.startsWith(WEB_PREFIX)) {
		if (scn.web === 'absent') return send(res, 404, 'text/plain', 'not found');
		return serveFile(req, res, WEB_DIR, decodeURIComponent(p.slice(WEB_PREFIX.length)));
	}
	if (p.startsWith('/luci-static/resources/')) return serveFile(req, res, RES_DIR, decodeURIComponent(p.slice('/luci-static/resources/'.length)));
	send(res, 404, 'text/plain', 'not found');
});

reset();
server.listen(PORT, HOST, () => {
	process.stdout.write('[qa-stub] listening on http://' + HOST + ':' + PORT + '\n');
});
