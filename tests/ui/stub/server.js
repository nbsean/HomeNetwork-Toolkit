'use strict';
// Isolated QA stub for the HomeNet console UI. Test-only: it lives under
// tests/ui/ and is never part of any package.
//
// - Serves the repository's real luci-app-homenet/htdocs/luci-static/resources
//   files unmodified (read straight from disk, no copy, no rewrite).
// - Serves host pages in release mode (no development transport is ever
//   injected): /qwrt.html is built from the real console.htm shell, and
//   /luci2.html runs the real LuCI 2 console.js view with a minimal L stub.
// - Answers /ubus JSON-RPC (session.login, session.access and the 21 registered
//   homenet methods) with switchable fault scenarios and records every call.
//   Every value is synthetic; canary strings mark credentials so tests can
//   prove they leave the DOM. The one-time deploy_pat is never stored or
//   echoed: the call log keeps only a fixed redaction marker for it.
// Listens on 127.0.0.1 only. Node standard library only.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = Number(process.env.QA_PORT || 18790);
const HOST = '127.0.0.1';
const REPO = path.resolve(__dirname, '..', '..', '..');
const RES_DIR = path.join(REPO, 'luci-app-homenet', 'htdocs', 'luci-static', 'resources');
const LUCI1_SHELL = path.join(REPO, 'luci-app-homenet', 'root', 'usr', 'lib', 'lua', 'luci', 'view', 'homenet', 'console.htm');
const STUB_DIR = __dirname;

const USER = 'root';
const PASS = 'qa-fixture-pw';
const NOW = '2026-01-01T00:00:00Z';
const FINISHED = '2026-01-01T00:01:05Z'; // 65 s after NOW: task bar shows 用时 1 分 5 秒
// Device-local mtimes with a +0800 offset (platform.go ModTime format), so
// the UI must fold the zone into UTC: 2026-01-01 03:04 +0800 is the previous
// UTC day (2025-12-31 19:04); 08:30:59.999999999 +0800 is 00:30 UTC
// (truncated, never rounded up). latest_epoch = 2026-01-02T00:30:59Z.
const SNAPS = [
	{ name: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', size: 20480, mtime: '2026-01-01 03:04:05.000000000 +0800' },
	{ name: 'openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz', size: 3145728, mtime: '2026-01-02 08:30:59.999999999 +0800' }
];
const SNAPS_LATEST_EPOCH = 1767313859;
const WRITE = /^task_start_/;

function defaults() {
	return {
		pending: false,        // status.tx.pending_present
		stale: false,          // task_status.stale on a running task
		aclDeny: [],           // homenet methods denied by ACL (-32002 with a valid session)
		accessInvalid: false,  // session.access answers -32002 (session gone)
		faults: {},            // method -> { kind: 'hang'|'drop'|'ubus'|'delay', ms, status }
		taskPolls: 2,          // task_status polls until succeeded
		missing: [],           // homenet methods answered with ubus status 3 (method not found)
		bizFail: {},           // method -> business error code (ok:false)
		intentSet: 'ok',       // 'ok' | 'conflict' | 'validation'
		report: 'clean',       // render_report: 'clean' | 'warn' | 'fail' | 'stale'
		applyStale: false,     // task_start_apply{generation_id} answers E_STALE
		// task_start_nezha_pull result: 'ok' | 'timeout' | 'not_configured'
		// (succeeded, NEZHA_UNKNOWN, reason not_configured) | 'unknown'
		// (succeeded, NEZHA_UNKNOWN, reason pull_budget)
		nezhaPull: 'ok',
		// false: nezha_status.configured=false (enabled false, NEZHA_UNKNOWN
		// reason not_configured, no VPS); a started pull then ends not_configured
		nezhaConfigured: true,
		// task_status times of non-deploy tasks: 'both' (started NOW, finished
		// 65 s later) | 'no_start' (started_at null) | 'no_finish' (finished_at null)
		taskTimes: 'both',
		// non-deploy actions whose task ends timed_out / E_TIMEOUT (e.g. [ 'apply' ])
		timeoutActions: [],
		// task_start_vps_deploy: 'ok' | 'imported' | 'failed' | 'timeout' |
		// 'running' (never ends) | 'pending_tx' (start answers E_PENDING_TX) |
		// 'validation' (start answers E_VALIDATION with deployErrors)
		deploy: 'ok',
		deployReason: 'pat_scope_insufficient', // reason of VPS_DEPLOY_FAILED
		deployPatReject: false, // a well-formed deploy_pat is rejected (E_VALIDATION path=deploy_pat)
		deployErrors: [ { path: 'vps_id', code: 'enum' }, { path: 'odd.path[0]', code: 'pattern' } ],
		noNodeModes: false,    // intent_get.enums without node_modes (older backend)
		emptyWhitelist: false, // intent.nezha.vps_whitelist = [] (applied by reset)
		reportNoGen: false,    // render_report.generation_id = ''
		// status.env: 'ok' | 'warn' | 'bad' | 'not_checked' | 'corrupt' (PR-ENV-CHECK E6),
		// or a whole env object sent verbatim (QA cases: probe_state, codes, unknown code)
		env: 'warn',
		// U1: Contract v2 backend (intent_get / status carry contract: 2; probe scope +
		// cooldown, hy2 sni, task_start_vps_cleanup, apply attribution). 1 = v1 backend.
		contract: 1,
		probeCooldown: 0,     // > 0: a v2 scoped probe answers E_RATE_LIMIT retry_after_s=<n>
		applyRestored: false  // apply ends recovered / APPLY_FAILED_RESTORED (with attribution on v2)
	};
}

let scn = defaults();
let sessions = new Set();
let issued = [];
let log = [];
let tasks = {};
let seq = 0;
let rev = 3;
let secrets = {};
let intentDoc = null;

function reset(over) {
	scn = Object.assign(defaults(), over || {});
	sessions = new Set();
	issued = [];
	log = [];
	tasks = {};
	seq = 0;
	rev = 3;
	secrets = fixtureSecrets();
	intentDoc = fixtureIntent();
	if (scn.emptyWhitelist) intentDoc.nezha.vps_whitelist = [];
}

// status.env fixture (frozen schema_version 1); not_checked is the constant
// cache-missing shape.
function envFixture(state) {
	const u = 'unknown';
	const checks = { ok: [], warn: [ { code: 'mem_low', level: 'warn' }, { code: 'dep_unzip_missing', level: 'info' } ],
		bad: [ { code: 'core_missing', level: 'fatal' }, { code: 'dns_ipv6_uci_mismatch', level: 'warn' } ] }[state];
	if (state && typeof state === 'object') return state;
	if (!checks) return { schema_version: 1, state: 'not_checked', cache_state: state === 'corrupt' ? 'corrupt' : 'missing', stale: false, source: null, probe_state: 'not_run',
		checked_at: null, mem_available_kib: null, core: { version: null, flavor: u }, capabilities: { smart: u, anytls_out: u, anytls_in: u,
		trojan_in: u, hysteria2: u, direct_nameserver: u }, firewall: u, counts: { fatal: 0, warn: 0, info: 0 }, checks: [] };
	const n = (l) => checks.filter((c) => c.level === l).length;
	return { schema_version: 1, state, cache_state: 'present', stale: false, source: 'doctor_env', probe_state: 'skipped_low_mem',
		checked_at: NOW, mem_available_kib: 41000, core: { version: 'v1.19.34', flavor: 'meta' }, capabilities: { smart: 'unsupported',
		anytls_out: 'supported', anytls_in: 'supported', trojan_in: 'supported', hysteria2: 'supported', direct_nameserver: 'supported' },
		firewall: 'fw4', counts: { fatal: n('fatal'), warn: n('warn'), info: n('info') }, checks };
}

function env(method, extra) {
	return Object.assign({ ok: true, schema_version: 1, method: method, source: 'ubus:homenet', collected_at: NOW }, extra);
}

function bizErr(method, code, detail) {
	return { ok: false, schema_version: 1, method: method, error: code, detail: detail };
}

// ---- v2 fixtures (synthetic). Canaries mark credential material: tests
// assert they never stay in the DOM once a dialog is closed.
const CANARY_OTC = 'qa-canary-otc-5d1e';
const CANARY_EXPORT = 'qa-canary-export-9b2c';
const GEN = 'g4-20260101T000000Z-0000000a';
const SUB = 'airports'; // intent.json data-layer key (v2.1 schema)
// Regions are deliberately non-standard: the page must take every choice
// from intent_get.enums and never from a list of its own.
const ENUMS = {
	error_codes: [ 'required', 'unknown_key', 'type', 'range', 'count', 'pattern', 'enum', 'duplicate', 'ref_missing', 'ref_type', 'sensitive', 'conflict' ],
	find_process_mode: [ 'off', 'strict', 'always' ], geodata_loader: [ 'memconservative', 'standard' ],
	listener_modes: [ 'local', 'public' ], listener_protocols: [ 'ss2022', 'anytls', 'socks' ],
	nezha_tools: [ 'meta.whoami', 'server.list', 'server.get', 'fs.read' ], node_protocols: [ 'vless-reality', 'anytls', 'hysteria2' ],
	pool_strategies: [ 'fallback', 'url-test' ], regions: [ 'QA-RA', 'QA-RB', 'QA-RC' ],
	roles: [ 'standard', 'low_cost', 'fallback' ], route_modes: [ 'split_isolated', 'home_direct' ],
	rule_profile: [ 'standard', 'minimal' ], rule_targets: [ 'DIRECT', 'REJECT', 'PROXY', 'pool:<id>' ],
	rule_types: [ 'DOMAIN-SUFFIX', 'IP-CIDR' ], secret_types: [ 'url', 'token', 'node', 'domain_list', 'pem_pair', 'endpoint', 'inbound_cred' ],
	sensitive_fallback: [ 'REJECT', 'PROXY' ], node_modes: [ 'direct', 'relay' ]
};

function enums() {
	const e = Object.assign({}, ENUMS);
	if (scn.noNodeModes) delete e.node_modes;
	return e;
}

// ---- task_start_vps_deploy: closed typed whitelist (rpcd_task_vps_deploy.go
// vpsDeployParams) and the value rules of nezha.DeployRequest.Validate.
const CANARY_PAT = 'nzp_qa-canary-deploy-7f3a0c'; // synthetic, matches the PAT pattern
const DEPLOY_SPEC = { vps_id: 'int', protocol: 'string', port: 'int', sni: 'string', dest: 'string', node_name: 'string',
	region: 'string', auto_import: 'bool', deploy_pat: 'string' };
const DEPLOY_OPTIONAL = [ 'auto_import' ];
const RE_HOST = /^[a-zA-Z0-9.-]{3,128}$/;
const RE_PAT = /^nzp_[A-Za-z0-9_-]{16,256}$/;
const RE_NODE = /^[a-z0-9_]{1,24}$/;

// The only form in which a deploy_pat ever reaches the call log.
function redactPat(v) {
	if (typeof v !== 'string') return '<redacted:' + typeof v + '>';
	return v === CANARY_PAT ? '<redacted:canary>' : RE_PAT.test(v) ? '<redacted:valid>' : '<redacted:invalid>';
}

function typeOk(kind, v) {
	return kind === 'int' ? Number.isInteger(v) : kind === 'bool' ? typeof v === 'boolean' : typeof v === 'string';
}

// Same as nezha.validHost (deploy.go:118): RE_HOST and vault.ValidDomain
// (types.go:71-87): 1-253 bytes, '.'-separated labels of 1-63 [A-Za-z0-9-],
// no leading or trailing '-', no empty label (so no '..' or trailing dot).
function validHost(s) {
	if (!RE_HOST.test(s) || s.length > 253) return false;
	return s.split('.').every((l) => l.length >= 1 && l.length <= 63 && /^[A-Za-z0-9-]+$/.test(l) && l[0] !== '-' && l[l.length - 1] !== '-');
}

function deployField(p) {
	const cut = p.dest.indexOf(':');
	const host = cut < 0 ? '' : p.dest.slice(0, cut), dp = cut < 0 ? '' : p.dest.slice(cut + 1);
	if (p.vps_id < 1 || p.vps_id > 2147483647) return 'vps_id';
	if (p.protocol !== 'vless-reality' && p.protocol !== 'hysteria2') return 'protocol';
	if (p.port !== 443 && (p.port < 1024 || p.port > 65535)) return 'port';
	// V6 (PR-C contract): hysteria2 requires sni and dest to be "" (the script picks the SNI).
	if (p.protocol === 'hysteria2') {
		if (p.sni !== '' && !(scn.contract === 2 && /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(p.sni))) return 'sni';
		if (p.dest !== '') return 'dest';
	} else {
		if (!validHost(p.sni)) return 'sni';
		if (!validHost(host) || !/^[1-9][0-9]{0,4}$/.test(dp) || Number(dp) > 65535) return 'dest';
	}
	if (!RE_NODE.test(p.node_name)) return 'node_name';
	if (ENUMS.regions.indexOf(p.region) < 0) return 'region';
	return '';
}

function startDeploy(method, p) {
	const vErr = (errors) => Object.assign(bizErr(method, 'E_VALIDATION'), { code: 'E_VALIDATION', errors: errors });
	const keys = Object.keys(p).filter((k) => k !== 'ubus_rpc_session');
	const bad = keys.some((k) => !DEPLOY_SPEC[k] || !typeOk(DEPLOY_SPEC[k], p[k])) ||
		Object.keys(DEPLOY_SPEC).some((k) => DEPLOY_OPTIONAL.indexOf(k) < 0 && !keys.includes(k));
	if (bad) return bizErr(method, 'E_INVALID_PARAM', 'invalid parameters');
	const f = deployField(p);
	if (f) return vErr([ { path: f, code: 'pattern' } ]);
	if (!RE_PAT.test(p.deploy_pat) || scn.deployPatReject) return vErr([ { path: 'deploy_pat', code: 'pattern' } ]);
	if (intentDoc.nezha.vps_whitelist.indexOf(p.vps_id) < 0) return vErr([ { path: 'vps_id', code: 'enum' } ]);
	if (scn.pending || scn.deploy === 'pending_tx')
		return bizErr(method, 'E_PENDING_TX', 'an unfinished transaction exists; only task_start_rollback is allowed');
	if (scn.deploy === 'validation') return vErr(scn.deployErrors);
	const id = 't-20260101T000000Z-' + ('0000000' + (++seq).toString(16)).slice(-8);
	tasks[id] = { action: 'vps_deploy', polls: 0, udp: p.protocol === 'hysteria2' ? p.port : 0 };
	return { ok: true, schema_version: 1, method: method, task_id: id, action: 'vps_deploy', state: 'queued', accepted_at: NOW };
}

// task_status of a vps_deploy task: stage lines in log_tail ("stage N:"),
// deadline 300 s, poll number in the tail so tests can follow each poll.
function deployStatus(id, t) {
	const mode = scn.deploy;
	const done = mode !== 'running' && !scn.stale && t.polls >= scn.taskPolls;
	const tail = [];
	for (let i = 1; i <= Math.min(t.polls, 3); i++) tail.push('[homenet] vps deploy: stage ' + (i === 3 ? '3/4' : i) + ': qa');
	let state = 'running', rc = null, reason = null, exit = null;
	if (done) {
		if (mode === 'timeout') { state = 'timed_out'; rc = 'E_TIMEOUT'; reason = 'deadline_exceeded'; exit = 124; }
		else if (mode === 'failed') { state = 'failed'; rc = 'VPS_DEPLOY_FAILED'; reason = scn.deployReason; exit = 1; }
		else { state = 'succeeded'; rc = mode === 'imported' ? 'VPS_DEPLOY_IMPORTED' : 'VPS_DEPLOY_OK'; exit = 0; tail.push('[homenet] vps deploy: stage 5: qa'); }
		if (t.udp) tail.push('firewall: action_required udp/' + t.udp);
	}
	tail.push('[homenet] qa poll ' + t.polls);
	return env('task_status', {
		task_id: id, action: 'vps_deploy', state: state, stale: scn.stale && !done, accepted_at: NOW, started_at: NOW,
		finished_at: done ? NOW : null, deadline_seconds: 300, exit_code: exit, result_code: rc, reason: reason,
		generation_id: null, log_tail: tail
	});
}

function fixtureIntent() {
	const d = { schema_version: 1 };
	d[SUB] = [
		{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'sub_main', label: 'QA 订阅 A' },
		{ id: 's2', role: 'fallback', priority: 2, subscription_ref: 'sub_spare', label: 'QA 订阅 B' }
	];
	Object.assign(d, {
		self_nodes: [ { id: 'n1', region: 'QA-RA', node_ref: 'node_n1', mode: 'direct', label: 'QA 节点 1' } ],
		self_pools: [ { id: 'p1', members: [ 'n1' ], strategy: 'fallback' } ],
		general: { default_landing_pool: 'p1', low_cost_pool: null, ipv6: false, geodata_loader: 'memconservative', health_interval_s: 300 },
		sensitive: { ai: { pools: [ 'p1' ], fail_closed: true }, hq_ip: { pools: [ 'p1' ], fail_closed: true } },
		custom_rules: [], tunnels: [],
		inbound: { enabled: true, lan_allow: [ '192.168.1.0/24' ], listeners: [
			{ id: 'l1', mode: 'public', protocol: 'ss2022', listen: '0.0.0.0', port: 24443, route_mode: 'split_isolated', cred_ref: 'in_l1' },
			{ id: 'l2', mode: 'local', protocol: 'socks', listen: '192.168.1.1', port: 1080, route_mode: 'home_direct' }
		] },
		nezha: { enabled: true, panel_ref: 'nz_panel', pat_ref: 'nz_pat', vps_whitelist: [ 1, 2, 3 ] }
	});
	return d;
}

function fixtureSecrets() {
	const m = (ref, type, host, fp) => ({ ref: ref, type: type, configured: true, host_masked: host, fingerprint: fp, updated_at: NOW });
	return {
		sub_main: m('sub_main', 'url', 'q***.invalid', '1a2b3c4d5e6f7a8b'),
		node_n1: m('node_n1', 'node', 'n***.invalid', '2b3c4d5e6f7a8b9c'),
		nz_panel: m('nz_panel', 'url', 'p***.invalid', '3c4d5e6f7a8b9c0d'),
		nz_pat: m('nz_pat', 'token', null, '4d5e6f7a8b9c0d1e'),
		in_l1: m('in_l1', 'inbound_cred', null, '5e6f7a8b9c0d1e2f')
	};
}


// in_use_by: every intent path whose value names the reference.
function refsOf(doc) {
	const out = {};
	(function walk(v, p) {
		if (Array.isArray(v)) return v.forEach((x, i) => walk(x, p + '[' + i + ']'));
		if (!v || typeof v !== 'object') return;
		Object.keys(v).forEach((k) => {
			const q = p ? p + '.' + k : k;
			if (/_ref$/.test(k) && typeof v[k] === 'string') (out[v[k]] = out[v[k]] || []).push(q);
			else walk(v[k], q);
		});
	}(doc, ''));
	return out;
}

function metas() {
	const used = refsOf(intentDoc);
	return Object.keys(secrets).sort().map((r) => Object.assign({}, secrets[r], { in_use_by: used[r] || [] }));
}

function reportBody() {
	const fs = { clean: [], warn: [ { code: 'rule_order_shadow', severity: 'warn', path: 'custom_rules' } ], spof: [ { code: 'relay_spof', severity: 'warn', path: 'groups.QA S-qa1' } ],
		fail: [ { code: 'i1_cycle', severity: 'fail', path: 'self_nodes[0].via' }, { code: 'rule_order_shadow', severity: 'warn', path: 'custom_rules' } ] }[scn.report] || [];
	return env('render_report', {
		mode: 'v4', generation_id: scn.reportNoGen ? '' : GEN, intent_sha256: '0'.repeat(64), secrets_sha256: '1'.repeat(64), compiler_version: 'qa',
		diff: { groups: { added: [ 'QA-G-NEW' ], removed: [], modified: [ 'QA-G-MAIN' ] }, proxies: { before: 3, after: 4, delta: 1 },
			rules: [ 'C1', 'C2', 'C3' ].map((n, i) => ({ segment: n, before: i, after: i + 1, delta: 1 })) },
		findings: fs, can_apply: !fs.some((f) => f.severity === 'fail'), report_sha256: '2'.repeat(64)
	});
}

function nezhaStatus() {
	if (scn.nezhaConfigured === false)
		return env('nezha_status', {
			enabled: false, configured: false, export_path: '/etc/homenet/export/nezha', cache_readable: true,
			pulled_at: null, result_code: 'NEZHA_UNKNOWN', reason: 'not_configured', warnings: [], vps: []
		});
	return env('nezha_status', {
		enabled: true, configured: true, export_path: '/etc/homenet/export/nezha', cache_readable: true,
		pulled_at: NOW, result_code: 'NEZHA_PARTIAL', reason: null,
		warnings: [ { code: 'pat_scope_excessive' }, { code: 'pat_scope_unbounded' }, { code: 'vps_not_visible', vps_id: 3 } ],
		vps: [
			{ vps_id: 1, status: 'online', reason: null, last_pull_at: NOW, last_ok_at: NOW, export_available: true, export_reject: null,
				export: { nodes_sha256_prefix: '0a1b2c3d', generated_at: NOW, fetched_at: NOW, nodes: [
					{ name: 'qa-nz-a', region: 'QA-RA', protocol: 'anytls' }, { name: 'qa-nz-b', region: 'QA-RB', protocol: 'anytls' },
					{ name: 'qa-nz-c', region: 'QA-RC', protocol: 'vless-reality' } ] } },
			{ vps_id: 2, status: 'offline', reason: 'unreachable', last_pull_at: NOW, last_ok_at: null, export_available: false, export_reject: null, export: null },
			{ vps_id: 3, status: 'unknown', reason: 'not_visible', last_pull_at: null, last_ok_at: null, export_available: false, export_reject: null, export: null }
		]
	});
}

function exportBundle(id) {
	return {
		uri: 'hnqa://export/' + id + '?k=' + CANARY_EXPORT,
		clash_node_yaml: 'name: ' + id + '\npassword: ' + CANARY_EXPORT + '\n',
		clash_portable_yaml: 'proxies:\n  - name: ' + id + '\n    password: ' + CANARY_EXPORT + '\n',
		client_json: { name: id, password: CANARY_EXPORT },
		notice: '国内直连为精简规则；本工具不修改防火墙。'
	};
}

function v2(method, p) {
	switch (method) {
	case 'intent_get':
		return env('intent_get', { contract: scn.contract === 2 ? 2 : undefined, present: true, valid: true, revision: rev, sha256_prefix: 'abcd1234', intent: JSON.parse(JSON.stringify(intentDoc)),
			errors: [], enums: enums(), secrets_meta: metas(),
			capabilities: { features: { inbound_export: true, nezha_pull: true, v4_compiler: true, vps_deploy: true }, limits: { listeners: 4 } } });
	case 'secret_list':
		return env('secret_list', { secrets: metas() });
	case 'intent_set':
		if (scn.intentSet === 'conflict' || p.base_revision !== rev) return bizErr(method, 'E_CONFLICT');
		if (scn.intentSet === 'validation')
			return Object.assign(bizErr(method, 'E_VALIDATION'), { code: 'E_VALIDATION', errors: [ { path: 'general.health_interval_s', code: 'range' } ] });
		intentDoc = JSON.parse(JSON.stringify(p.intent));
		rev++;
		return env('intent_set', { revision: rev });
	case 'secret_set': {
		if (!/^[a-z][a-z0-9_]{0,31}$/.test(String(p.ref))) return Object.assign(bizErr(method, 'E_VALIDATION'), { errors: [ { path: 'ref', code: 'pattern' } ] });
		secrets[p.ref] = { ref: p.ref, type: p.type, configured: true, host_masked: p.type === 'url' ? 'x***.invalid' : null, fingerprint: '9f8e7d6c5b4a3f2e', updated_at: NOW };
		return env('secret_set', { secret: metas().filter((m) => m.ref === p.ref)[0] });
	}
	case 'secret_delete': {
		const used = refsOf(intentDoc)[p.ref] || [];
		if (used.length) return Object.assign(bizErr(method, 'E_IN_USE'), { in_use_by: used });
		if (!secrets[p.ref]) return bizErr(method, 'E_NOT_FOUND');
		delete secrets[p.ref];
		return env('secret_delete', { ref: p.ref });
	}
	case 'audit_v4':
		return env('audit_v4', { mode: 'v4', pass: true, intent_drift: false, generation_id: GEN,
			findings: [ { code: 'not_applied', severity: 'info', path: 'generation' } ], summary: { fail: 0, warn: 0, info: 1 } });
	case 'render_report': {
		if (typeof p.task_id !== 'string' || !tasks[p.task_id]) return bizErr(method, 'E_NOT_FOUND');
		if (scn.report === 'stale') return Object.assign(bizErr(method, 'E_STALE'), { reason: 'stale_generation' });
		return reportBody();
	}
	case 'inbound_rotate':
		return env('inbound_rotate', { one_time_client: { type: 'ss2022', port: 24443, cipher: '2022-blake3-aes-128-gcm', password: CANARY_OTC },
			export_path: '/etc/homenet/export/inbound-' + p.ref + '.client.json' });
	case 'inbound_export':
		return env('inbound_export', { export_bundle: exportBundle(String(p.listener_id)) });
	case 'nezha_status':
		return nezhaStatus();
	case 'nezha_import':
		rev++;
		return env('nezha_import', { revision: rev, vps_id: p.vps_id, imported: (p.nodes || []).map((n) => 'nz_' + String(n).replace(/[^a-z0-9]/g, '_')) });
	}
	return null;
}
function homenet(method, p) {
	if (scn.bizFail[method]) return bizErr(method, scn.bizFail[method], 'qa injected');
	const r2 = v2(method, p);
	if (r2) return r2;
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
			warnings: [],
			contract: scn.contract === 2 ? 2 : undefined,
			env: envFixture(scn.env)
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
		return env('snapshots', { dir: '/root/openclash_backups', total: SNAPS.length, truncated: false, latest_epoch: SNAPS_LATEST_EPOCH, latest_mtime: SNAPS[1].mtime, snapshots: SNAPS });
	case 'task_status': {
		const keys = Object.keys(p).filter((k) => k !== 'ubus_rpc_session');
		if (keys.length !== 1 || typeof p.task_id !== 'string' || !/^t-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$/.test(p.task_id))
			return bizErr(method, 'E_INVALID_PARAM', 'task_id is required and must match the task id format');
		const t = tasks[p.task_id];
		if (!t) return bizErr(method, 'E_NOT_FOUND', 'task not found');
		t.polls++;
		if (t.action === 'vps_deploy') return deployStatus(p.task_id, t);
		if (t.action === 'vps_cleanup') return env('task_status', { task_id: p.task_id, action: 'vps_cleanup', state: t.polls >= scn.taskPolls ? 'succeeded' : 'running', stale: false,
			result_code: t.polls >= scn.taskPolls ? 'OK' : null, mode: t.mode, protocol: t.protocol || null, export_nodes_left: 0, router_nodes_left: 1, log_tail: [] });
		if (scn.applyRestored && t.action === 'apply' && t.polls >= scn.taskPolls)
			return env('task_status', { task_id: p.task_id, action: 'apply', state: 'recovered', stale: false, accepted_at: NOW, started_at: NOW, finished_at: FINISHED,
				exit_code: 2, result_code: 'APPLY_FAILED_RESTORED', generation_id: GEN, log_tail: [ '[homenet] qa restored' ],
				attribution: scn.contract === 2 ? { egress_chain: [ 'Proxies', 'QA-G-MAIN', 'qa-node-1' ], providers: [ { name: 'sub_qa1', nodes: 0, status: 'HTTP 403' } ], restored_snapshot: SNAPS[0].name } : undefined });
		const done = !scn.stale && t.polls >= scn.taskPolls;
		const nz = t.action === 'nezha_pull' ? (scn.nezhaConfigured === false ? 'not_configured' : scn.nezhaPull) : '';
		const timeout = done && (nz === 'timeout' || scn.timeoutActions.indexOf(t.action) >= 0);
		const nzUnknown = nz === 'not_configured' || nz === 'unknown';
		const rc = !done ? null : timeout ? 'E_TIMEOUT' : t.action === 'probe' ? 'PROBE_OK' : nzUnknown ? 'NEZHA_UNKNOWN' : nz ? 'NEZHA_OK' : 'OK';
		// taskrun_nezha_pull.go:30 (not_configured), nezha/pull.go:90,102 (pull_budget)
		const nzReason = nz === 'not_configured' ? 'not_configured' : nz === 'unknown' ? 'pull_budget' : 'warnings=pat_scope_unbounded';
		return env('task_status', {
			task_id: p.task_id, action: t.action, state: !done ? 'running' : timeout ? 'timed_out' : 'succeeded', stale: scn.stale && !done,
			accepted_at: NOW, started_at: scn.taskTimes === 'no_start' ? null : NOW,
			finished_at: done && scn.taskTimes !== 'no_finish' ? FINISHED : null, deadline_seconds: t.action === 'nezha_pull' ? 90 : 60,
			exit_code: done ? (timeout ? 124 : 0) : null, result_code: rc,
			reason: done && nz && !timeout ? nzReason : null,
			generation_id: t.action === 'apply' || t.action === 'sync' ? GEN : null, log_tail: [ '[homenet] qa step ' + t.polls, '[WARN] qa-canary-log-line' ]
		});
	}
	case 'task_start_probe':
	case 'task_start_sync':
	case 'task_start_apply':
	case 'task_start_rollback':
	case 'task_start_nezha_pull': {
		const action = method.slice('task_start_'.length);
		const allowed = action === 'rollback' ? [ 'snapshot' ] : action === 'apply' ? [ 'generation_id' ] : action === 'probe' && scn.contract === 2 ? [ 'scope', 'groups' ] : [];
		const extra = Object.keys(p).filter((k) => k !== 'ubus_rpc_session' && allowed.indexOf(k) < 0);
		if (extra.length) return bizErr(method, 'E_INVALID_PARAM', 'unknown parameter');
		if (action === 'rollback' && p.snapshot !== undefined && !/^openclash-backup-[^/]+\.tar\.gz$/.test(String(p.snapshot)))
			return bizErr(method, 'E_INVALID_PARAM', 'invalid snapshot name');
		if (action === 'probe' && p.scope === 'active' && scn.probeCooldown > 0)
			return Object.assign(bizErr(method, 'E_RATE_LIMIT', 'cooldown'), { retry_after_s: scn.probeCooldown });
		if (scn.pending && action !== 'rollback')
			return bizErr(method, 'E_PENDING_TX', 'an unfinished transaction exists; only task_start_rollback is allowed');
		if (action === 'apply' && p.generation_id !== undefined && scn.applyStale)
			return Object.assign(bizErr(method, 'E_STALE', 'generation is no longer active'), { reason: 'stale_generation' });
		const id = 't-20260101T000000Z-' + ('0000000' + (++seq).toString(16)).slice(-8);
		tasks[id] = { action: action, polls: 0 };
		return { ok: true, schema_version: 1, method: method, task_id: id, action: action, state: 'queued', accepted_at: NOW };
	}
	case 'task_start_vps_deploy':
		return startDeploy(method, p);
	case 'task_start_vps_cleanup': {
		const k = Object.keys(p).filter((x) => x !== 'ubus_rpc_session').sort().join(',');
		const want = p.mode === 'remove' ? 'confirm,deploy_pat,mode,protocol,vps_id' : 'confirm,deploy_pat,mode,vps_id';
		if (k !== want || !RE_PAT.test(p.deploy_pat)) return bizErr(method, 'E_INVALID_PARAM', 'invalid parameters');
		if (p.confirm !== String(p.vps_id)) return bizErr(method, 'E_CONFIRM');
		const id = 't-20260101T000000Z-' + ('0000000' + (++seq).toString(16)).slice(-8);
		tasks[id] = { action: 'vps_cleanup', polls: 0, mode: p.mode, protocol: p.protocol };
		return { ok: true, schema_version: 1, method: method, task_id: id, action: 'vps_cleanup', state: 'queued', accepted_at: NOW };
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
	// U1: a v1 backend has no task_start_vps_cleanup (ubus method not found).
	if (scn.missing.indexOf(method) >= 0 || (method === 'task_start_vps_cleanup' && scn.contract !== 2))
		return { result: [ 3 ] };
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

// OpenWrt 21.02 (LuCI 1 / fw3) host: the real console.htm with its two LuCI includes
// replaced by a minimal page frame. Nothing else is added.
function qwrtPage(url) {
	const shell = fs.readFileSync(LUCI1_SHELL, 'utf8');
	return shell.replace('<%+header%>', header(theme(url), 'QA host (OpenWrt 21.02 / LuCI 1)')).replace('<%+footer%>', FOOTER);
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
	if (entry.params.deploy_pat !== undefined) entry.params.deploy_pat = redactPat(entry.params.deploy_pat);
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
