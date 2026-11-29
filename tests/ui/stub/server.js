'use strict';
// Isolated QA stub for the HomeNet console UI. Test-only: it lives under
// tests/ui/ and is never part of any package.
//
// - Serves the repository's real luci-app-homenet/htdocs/luci-static/resources
//   files unmodified (read straight from disk, no copy, no rewrite).
// - Serves host pages in release mode (no development transport is ever
//   injected): /qwrt.html is built from the real console.htm shell, and
//   /luci2.html runs the real LuCI 2 console.js view with a minimal L stub.
// - Answers /ubus JSON-RPC (session.login, session.access, homenet.<8 methods>)
//   with switchable fault scenarios and records every call.
// Listens on 127.0.0.1 only. Node standard library only.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = Number(process.env.QA_PORT || 18790);
const HOST = '127.0.0.1';
const REPO = path.resolve(__dirname, '..', '..', '..');
const RES_DIR = path.join(REPO, 'luci-app-homenet', 'htdocs', 'luci-static', 'resources');
const QWRT_SHELL = path.join(REPO, 'luci-app-homenet', 'root', 'usr', 'lib', 'lua', 'luci', 'view', 'homenet', 'console.htm');
const STUB_DIR = __dirname;

const USER = 'root';
const PASS = 'qa-fixture-pw';
const NOW = '2026-01-01T00:00:00Z';
const SNAPS = [
	{ name: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', size: 20480, mtime: '2026-01-01 00:00:00.000000000 +0000' },
	{ name: 'openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz', size: 3145728, mtime: '2026-01-02 00:00:00.000000000 +0000' }
];
const WRITE = /^task_start_/;

function defaults() {
	return {
		pending: false,        // status.tx.pending_present
		stale: false,          // task_status.stale on a running task
		aclDeny: [],           // homenet methods denied by ACL (-32002 with a valid session)
		accessInvalid: false,  // session.access answers -32002 (session gone)
		faults: {},            // method -> { kind: 'hang'|'drop'|'ubus'|'delay', ms, status }
		taskPolls: 2           // task_status polls until succeeded
	};
}

let scn = defaults();
let sessions = new Set();
let issued = [];
let log = [];
let tasks = {};
let seq = 0;

function reset(over) {
	scn = Object.assign(defaults(), over || {});
	sessions = new Set();
	issued = [];
	log = [];
	tasks = {};
	seq = 0;
}

function env(method, extra) {
	return Object.assign({ ok: true, schema_version: 1, method: method, source: 'ubus:homenet', collected_at: NOW }, extra);
}

function bizErr(method, code, detail) {
	return { ok: false, schema_version: 1, method: method, error: code, detail: detail };
}

function homenet(method, p) {
	switch (method) {
	case 'status':
		return env('status', {
			config: { openclash_dir: '/etc/openclash', present: true, state: '已配置', config_path: '/etc/openclash/config/qa.yaml',
				loaded_config: '/etc/openclash/config/qa.yaml', loaded_state: '已加载', secrets_present: true, secrets_mode: '600', source: 'uci+filesystem+proc' },
			runtime: { state: '运行中', pid: '1234', uptime_seconds: '3600', source: 'proc' },
			memory: { state: '已加载', total_kb: '1000000', available_kb: '400000', source: '/proc/meminfo' },
			oom: { state: '已加载', count: '0', source: 'dmesg' },
			uci: { enable: '1', smart_enable: '0', core_type: 'Meta', operation_mode: 'fake-ip', mixed_port: '7890' },
			tx: { state_present: scn.pending, pending_present: scn.pending, state: scn.pending ? '已加载' : '未知',
				phase: scn.pending ? 'staged' : null, generation_id: null, updated_at_utc: null, history_proven: false, source: '/etc/homenet/tx-state.json' },
			warnings: []
		});
	case 'audit':
		return env('audit', {
			pools: { direct: { name: 'POOL-A', type: 'select', filter: 'expected', state: '已配置' }, relay: { name: 'POOL-B', type: 'select', filter: 'expected', state: '已配置' } },
			sensitive_groups: { paypal: { name: 'G1', isolated: true }, risk: { name: 'G2', isolated: true }, ai: { name: 'G3', isolated: null } },
			rule_sets: { in_config: 3, on_disk: 3, state: '已加载' },
			ports: { mixed_port: '7890', listening: '未知', note: 'P1' },
			findings: [ { id: 'runtime', status: 'pass', detail: 'qa' }, { id: 'rule_sets', status: 'warn', detail: 'qa' } ],
			summary: { pass: 1, warn: 1, fail: 0, unknown: 0 }
		});
	case 'snapshots':
		return env('snapshots', { dir: '/root/openclash_backups', total: SNAPS.length, truncated: false, latest_epoch: 1767312000, latest_mtime: SNAPS[1].mtime, snapshots: SNAPS });
	case 'task_status': {
		const keys = Object.keys(p).filter((k) => k !== 'ubus_rpc_session');
		if (keys.length !== 1 || typeof p.task_id !== 'string' || !/^t-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$/.test(p.task_id))
			return bizErr(method, 'E_INVALID_PARAM', 'task_id is required and must match the task id format');
		const t = tasks[p.task_id];
		if (!t) return bizErr(method, 'E_NOT_FOUND', 'task not found');
		t.polls++;
		const done = !scn.stale && t.polls >= scn.taskPolls;
		return env('task_status', {
			task_id: p.task_id, action: t.action, state: done ? 'succeeded' : 'running', stale: scn.stale && !done,
			accepted_at: NOW, started_at: NOW, finished_at: done ? NOW : null, deadline_seconds: 60,
			exit_code: done ? 0 : null, result_code: done ? (t.action === 'probe' ? 'PROBE_OK' : 'OK') : null, reason: null,
			generation_id: null, log_tail: [ 'qa step ' + t.polls ]
		});
	}
	case 'task_start_probe':
	case 'task_start_sync':
	case 'task_start_apply':
	case 'task_start_rollback': {
		const action = method.slice('task_start_'.length);
		const allowed = action === 'rollback' ? [ 'snapshot' ] : [];
		const extra = Object.keys(p).filter((k) => k !== 'ubus_rpc_session' && allowed.indexOf(k) < 0);
		if (extra.length) return bizErr(method, 'E_INVALID_PARAM', 'unknown parameter');
		if (action === 'rollback' && p.snapshot !== undefined && !/^openclash-backup-[^/]+\.tar\.gz$/.test(String(p.snapshot)))
			return bizErr(method, 'E_INVALID_PARAM', 'invalid snapshot name');
		if (scn.pending && action !== 'rollback')
			return bizErr(method, 'E_PENDING_TX', 'an unfinished transaction exists; only task_start_rollback is allowed');
		const id = 't-20260101T000000Z-' + ('0000000' + (++seq).toString(16)).slice(-8);
		tasks[id] = { action: action, polls: 0 };
		return { ok: true, schema_version: 1, method: method, task_id: id, action: action, state: 'queued', accepted_at: NOW };
	}
	default:
		return { ok: false, schema_version: 1, method: 'unknown', error: 'E_USAGE', detail: 'unsupported method' };
	}
}

const DENIED = { code: -32002, message: 'Access denied' };

// Returns { error } or { result } for one JSON-RPC "call".
function rpcCall(sid, object, method, params) {
	if (object === 'session' && method === 'login') {
		if (params && params.username === USER && params.password === PASS) {
			const s = crypto.randomBytes(16).toString('hex');
			sessions.add(s);
			issued.push(s);
			return { result: [ 0, { ubus_rpc_session: s, timeout: 300, expires: 300, acls: {}, data: { username: USER } } ] };
		}
		return { result: [ 6 ] };
	}
	if (!sessions.has(sid))
		return { error: DENIED };
	if (object === 'session' && method === 'access') {
		if (scn.accessInvalid) return { error: DENIED };
		const fn = params && params['function'];
		return { result: [ 0, { access: scn.aclDeny.indexOf(fn) < 0 } ] };
	}
	if (object !== 'homenet')
		return { result: [ 4 ] };
	if (scn.aclDeny.indexOf(method) >= 0)
		return { error: DENIED };
	return { result: [ 0, homenet(method, params || {}) ] };
}

function send(res, status, type, body) {
	res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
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
	return url.searchParams.get('theme') === 'dark' ? 'dark' : 'light';
}

const BASE_CSS = [
	'*,*::before,*::after{box-sizing:border-box}',
	'body{margin:0;padding:12px;font:14px/1.5 sans-serif;background:#ffffff;color:#222222}',
	'[data-theme="dark"] body{background:#1e1e1e;color:#dddddd}',
	'.cbi-tabmenu{list-style:none;padding:0;display:flex;flex-wrap:wrap;gap:4px}',
	'.cbi-tabmenu li{padding:4px 8px;border:1px solid #888888}',
	'.cbi-tabmenu li.cbi-tab{font-weight:bold}',
	'[data-theme="dark"] a{color:#8ab4f8}',
	'.table{width:100%;border-collapse:collapse}',
	'.alert-message{padding:6px 8px;border:1px solid #999999}'
].join('\n');

function header(t, title) {
	return '<!doctype html>\n<html lang="zh-CN" data-theme="' + t + '"><head><meta charset="utf-8">' +
		'<meta name="viewport" content="width=device-width, initial-scale=1">' +
		'<title>' + title + '</title><link rel="icon" href="data:,"><style>' + BASE_CSS + '</style></head><body><main id="maincontent">\n';
}

const FOOTER = '\n</main></body></html>\n';

// QWRT / LuCI 1 host: the real console.htm with its two LuCI includes
// replaced by a minimal page frame. Nothing else is added.
function qwrtPage(url) {
	const shell = fs.readFileSync(QWRT_SHELL, 'utf8');
	return shell.replace('<%+header%>', header(theme(url), 'QA host (QWRT)')).replace('<%+footer%>', FOOTER);
}

function luci2Page(url) {
	return header(theme(url), 'QA host (LuCI 2)') +
		'<div id="view"><p>loading</p></div>\n<script src="/__qa/luci2-stub.js"></script>' + FOOTER;
}

// Component harness for the QR and the write-only credential input; loads
// only the shipped files.
function harnessPage(url) {
	return header(theme(url), 'QA component harness') +
		'<link rel="stylesheet" href="/luci-static/resources/homenet/hn.css">\n' +
		'<div class="hn-root"><div id="box"></div></div>\n' +
		'<script src="/luci-static/resources/homenet/hn-core.js"></script>\n' +
		'<script src="/luci-static/resources/homenet/hn-qr.js"></script>\n' +
		'<script src="/luci-static/resources/homenet/hn-common.js"></script>' + FOOTER;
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
	const fault = object === 'homenet' && scn.faults[method];
	if (fault && fault.kind === 'hang')
		return; // never answer
	if (fault && fault.kind === 'drop') {
		// Connection lost mid-response: headers and part of the body, then a
		// reset. (Closing before any byte makes Chromium silently resend the
		// POST on a reused socket, which would hide the app's own behaviour.)
		res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': '4096' });
		res.write('{"jsonrpc":"2.0","id":' + JSON.stringify(msg.id) + ',"res');
		return setTimeout(() => req.socket.destroy(), 50);
	}
	const answer = () => {
		if (fault && fault.kind === 'ubus' && sessions.has(sid))
			return json(res, { jsonrpc: '2.0', id: msg.id, result: [ fault.status || 7 ] });
		const r = rpcCall(sid, object, method, params);
		entry.reply = r.error ? 'error ' + r.error.code : 'status ' + r.result[0];
		json(res, Object.assign({ jsonrpc: '2.0', id: msg.id }, r));
	};
	if (fault && (fault.kind === 'delay' || fault.kind === 'ubus') && fault.ms)
		setTimeout(answer, fault.ms);
	else
		answer();
}

async function control(req, res, url) {
	const what = url.pathname.slice('/__ctl/'.length);
	if (what === 'health') return json(res, { ok: true });
	if (what === 'reset') {
		const body = await readBody(req);
		reset(body ? JSON.parse(body) : {});
		return json(res, { ok: true });
	}
	if (what === 'set') {
		Object.assign(scn, JSON.parse(await readBody(req)));
		return json(res, { ok: true });
	}
	if (what === 'expire') {
		sessions = new Set();
		return json(res, { ok: true });
	}
	if (what === 'log')
		return json(res, { log: log, issued: issued, writes: log.filter((e) => e.object === 'homenet' && WRITE.test(e.method)).length });
	send(res, 404, 'text/plain', 'not found');
}

const server = http.createServer((req, res) => {
	const url = new URL(req.url, 'http://' + HOST);
	const p = url.pathname;
	if (p === '/ubus' && req.method === 'POST') return ubus(req, res);
	if (p.startsWith('/__ctl/')) return control(req, res, url);
	if (p === '/qwrt.html') return send(res, 200, 'text/html; charset=utf-8', qwrtPage(url));
	if (p === '/luci2.html') return send(res, 200, 'text/html; charset=utf-8', luci2Page(url));
	if (p === '/__qa/harness.html') return send(res, 200, 'text/html; charset=utf-8', harnessPage(url));
	if (p === '/__qa/luci2-stub.js') return serveFile(res, STUB_DIR, 'luci2-stub.js');
	if (p.startsWith('/luci-static/resources/')) return serveFile(res, RES_DIR, decodeURIComponent(p.slice('/luci-static/resources/'.length)));
	send(res, 404, 'text/plain', 'not found');
});

reset();
server.listen(PORT, HOST, () => {
	process.stdout.write('[qa-stub] listening on http://' + HOST + ':' + PORT + '\n');
});
