// SPDX-License-Identifier: GPL-3.0-or-later
// homenet-web QA stub: serves the shipped SPA (homenet-web/www) and a
// same-origin /ubus JSON-RPC endpoint that plays rpcd + the homenet object
// with synthetic data (TEST-NET / *.invalid / example names only).
// Control plane (test only): POST /__ctl/reset {contract_max, caps},
// POST /__ctl/expire (kill every session), GET /__ctl/state.
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.QA_PORT || 18791);
const HOST = '127.0.0.1';
const WWW = path.resolve(__dirname, '..', '..', '..', '..', 'homenet-web', 'www');
const USER = 'root';
const PASS = 'qa-fixture-pw';
const NOW = '2026-01-01T00:00:00Z';
const GEN = 'g4-20260101T000000Z-0000000a';
const SUB = 'airports'; // intent.json data-layer key (v2.1 schema)
const CAPS = { acme: true, ca_fingerprint: true, ca_fingerprint_protocols: ['anytls', 'vless-ws-tls'], network_preset: true,
  probe_scope: true, vps_cleanup: true, vps_protocols: ['hysteria2', 'vless-reality', 'vless-ws-tls'] };

let scn, sessions, tasks, seq, counts, rev, intentDoc;

function fixtureIntent() {
  const d = { schema_version: 1 };
  d[SUB] = [
    { id: 's1', role: 'standard', priority: 1, subscription_ref: 'sub_main', label: 'QA 订阅 A' },
    { id: 's2', role: 'fallback', priority: 2, subscription_ref: 'sub_spare', label: 'QA 订阅 B' }
  ];
  Object.assign(d, {
    self_nodes: [
      { id: 'n1', region: 'HK', node_ref: 'node_n1', mode: 'direct', via: null, label: 'QA 节点 1' },
      { id: 'n2', region: 'JP', node_ref: 'node_n2', mode: 'relay', via: { airport: 's1' }, label: 'QA 节点 2' }
    ],
    self_pools: [{ id: 'p1', members: ['n1'], strategy: 'fallback', label: 'QA 直连池' }, { id: 'p2', members: ['n2'], strategy: 'fallback', label: 'QA 中转池' }],
    general: { default_landing_pool: 'p1', low_cost_pool: 'p2', ipv6: false, geodata_loader: 'memconservative', health_interval_s: 300 },
    sensitive: {}, custom_rules: [], tunnels: [],
    inbound: { enabled: true, lan_allow: ['192.0.2.0/24'], listeners: [
      { id: 'l1', mode: 'public', protocol: 'ss2022', listen: '0.0.0.0', port: 24443, route_mode: 'split_isolated', cred_ref: 'in_l1' }
    ] },
    nezha: { enabled: true, panel_ref: 'nz_panel', pat_ref: 'nz_pat', vps_whitelist: [7, 8] }
  });
  return d;
}

function reset(over) {
  scn = Object.assign({ contract_max: 3, caps: true, taskPolls: 2, renewReason: 'action_busy' }, over || {});
  sessions = new Set();
  tasks = {};
  seq = 0;
  counts = {};
  rev = 1;
  intentDoc = fixtureIntent();
}
reset();

const env = (method, extra) => Object.assign({ ok: true, schema_version: 1, method: method, source: 'qa', collected_at: NOW }, extra);
const biz = (method, code, extra) => Object.assign({ ok: false, schema_version: 1, method: method, error: code, detail: 'qa' }, extra || {});

function statusBody() {
  const s = env('status', {
    config: { present: true, state: '已配置' }, runtime: { state: '运行中', pid: '1234', uptime_seconds: '93600', source: 'proc' },
    memory: { state: '已加载', total_kb: '262144', available_kb: '131072', source: '/proc/meminfo' },
    oom: { state: '已加载', count: '0', source: 'dmesg' }, uci: { core_type: 'Meta' },
    tx: { state_present: false, pending_present: false, state: '未知', phase: null, generation_id: GEN }, warnings: [], contract: 2
  });
  if (scn.contract_max) s.contract_max = scn.contract_max;
  if (scn.caps) s.capabilities = JSON.parse(JSON.stringify(CAPS));
  return s;
}

function secrets() {
  const m = (ref, type, host) => ({ ref: ref, type: type, configured: true, host_masked: host, fingerprint: '1a2b3c4d5e6f7a8b', updated_at: NOW, in_use_by: [] });
  return [m('sub_main', 'url', 'q***.invalid'), m('sub_spare', 'url', 'r***.invalid'), m('node_n1', 'node', null), m('node_n2', 'node', null),
    m('nz_panel', 'url', 'p***.invalid'), m('nz_pat', 'token', null), m('in_l1', 'inbound_cred', null)];
}

function nezhaStatus() {
  return env('nezha_status', {
    enabled: true, configured: true, pulled_at: NOW, result_code: 'NEZHA_OK', reason: null, warnings: [],
    vps: [
      { vps_id: 7, status: 'online', reason: null, last_pull_at: NOW, last_ok_at: NOW, export_available: true,
        export: { nodes: [{ name: 'jp3', region: 'JP', protocol: 'vless-ws-tls', host: 'edge.example.invalid' }, { name: 'jp2', region: 'JP', protocol: 'hysteria2' }] } },
      { vps_id: 8, status: 'offline', reason: 'unreachable', last_pull_at: NOW, last_ok_at: null, export_available: false, export: null }
    ]
  });
}

function newTask(action, extra) {
  const id = 't-20260101T000000Z-' + ('0000000' + (++seq).toString(16)).slice(-8);
  tasks[id] = Object.assign({ action: action, polls: 0 }, extra || {});
  return { ok: true, schema_version: 1, task_id: id, action: action, state: 'queued', accepted_at: NOW };
}

function taskStatus(p) {
  const t = tasks[p.task_id];
  if (!t) return biz('task_status', 'E_NOT_FOUND');
  t.polls++;
  const done = t.polls >= scn.taskPolls;
  const base = { task_id: p.task_id, action: t.action, stale: false, accepted_at: NOW, deadline_seconds: 120, log_tail: ['[homenet] qa step ' + t.polls] };
  if (!done) return env('task_status', Object.assign(base, { state: 'running', result_code: null, reason: null }));
  if (t.action === 'vps_renew' && scn.renewReason)
    return env('task_status', Object.assign(base, { state: 'failed', exit_code: 1, result_code: 'VPS_RENEW_FAILED', reason: scn.renewReason }));
  return env('task_status', Object.assign(base, { state: 'succeeded', exit_code: 0, result_code: 'OK', reason: null,
    generation_id: t.action === 'sync' || t.action === 'apply' ? GEN : null }));
}

function homenet(method, p) {
  counts[method] = (counts[method] || 0) + 1;
  switch (method) {
    case 'status': return statusBody();
    case 'intent_get': {
      const r = env('intent_get', { present: true, valid: true, revision: rev, intent: JSON.parse(JSON.stringify(intentDoc)), errors: [], enums: {}, secrets_meta: [], contract: 2 });
      if (scn.contract_max) r.contract_max = scn.contract_max;
      return r;
    }
    case 'secret_list': return env('secret_list', { secrets: secrets() });
    case 'audit_v4': return env('audit_v4', { mode: 'v4', pass: true, generation_id: GEN, findings: [{ code: 'not_applied', severity: 'info', path: 'generation' }] });
    case 'snapshots': return env('snapshots', { total: 1, snapshots: [{ name: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', size: 2048, mtime: '2026-01-01 03:04:05' }] });
    case 'nezha_status': return nezhaStatus();
    case 'intent_set':
      if (p.base_revision !== rev) return biz(method, 'E_CONFLICT');
      intentDoc = p.intent; rev++;
      return env(method, { revision: rev });
    case 'render_report':
      return env(method, { mode: 'v4', generation_id: GEN, findings: [], can_apply: true, diff: {} });
    case 'task_status': return taskStatus(p);
    case 'task_start_probe': return newTask('probe');
    case 'task_start_sync': return newTask('sync');
    case 'task_start_apply': return newTask('apply');
    case 'task_start_nezha_pull': return newTask('nezha_pull');
    case 'task_start_acme_renew':
      if (!scn.caps) return null;
      if (!/^nzp_[A-Za-z0-9_-]{16,256}$/.test(String(p.deploy_pat))) return biz(method, 'E_INVALID_PARAM');
      return newTask('vps_renew', { host: p.host });
    default: return null;
  }
}

const DENIED = { error: { code: -32002, message: 'Access denied' } };
function rpcCall(sid, obj, method, params) {
  if (obj === 'session' && method === 'login') {
    if (params && params.username === USER && params.password === PASS) {
      const s = crypto.randomBytes(16).toString('hex');
      sessions.add(s);
      counts.login = (counts.login || 0) + 1;
      return { result: [0, { ubus_rpc_session: s, timeout: 300, expires: 300, acls: {}, data: { username: USER } }] };
    }
    return { result: [6] };
  }
  if (!sessions.has(sid)) return DENIED;
  if (obj === 'session' && method === 'access') return { result: [0, { access: true }] };
  if (obj === 'session' && method === 'destroy') { sessions.delete(sid); counts.destroy = (counts.destroy || 0) + 1; return { result: [0] }; }
  if (obj !== 'homenet') return { result: [4] };
  const r = homenet(method, params || {});
  return r ? { result: [0, r] } : { result: [3] };
}

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
function readBody(req) {
  return new Promise((resolve) => { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => resolve(b)); });
}
function json(res, obj) {
  res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://' + HOST);
  if (url.pathname === '/__ctl/health') return json(res, { ok: true });
  if (url.pathname === '/__ctl/state') return json(res, { counts: counts, sessions: sessions.size });
  if (url.pathname === '/__ctl/reset' && req.method === 'POST') { const b = await readBody(req); reset(b ? JSON.parse(b) : {}); return json(res, { ok: true }); }
  if (url.pathname === '/__ctl/expire' && req.method === 'POST') { sessions.clear(); return json(res, { ok: true }); }
  if (url.pathname === '/ubus' && req.method === 'POST') {
    const b = JSON.parse(await readBody(req) || '{}');
    const [sid, obj, method, params] = (b.params || []);
    return json(res, Object.assign({ jsonrpc: '2.0', id: b.id }, rpcCall(sid, obj, method, params)));
  }
  const rel = url.pathname === '/' ? 'index.html' : url.pathname.replace(/^\/+/, '');
  if (!/^[a-z]+\.(html|js|css)$/.test(rel) || !fs.existsSync(path.join(WWW, rel))) { res.writeHead(404); return res.end('not found'); }
  res.writeHead(200, { 'Content-Type': TYPES[path.extname(rel)], 'Cache-Control': 'no-store' });
  res.end(fs.readFileSync(path.join(WWW, rel)));
}).listen(PORT, HOST);
