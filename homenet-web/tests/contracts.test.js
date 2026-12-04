// SPDX-License-Identifier: GPL-3.0-or-later
// homenet-web against contracts/ (node --test, no npm dependencies).
//  1. The QA stub (ui/stub/server.js) is started and driven over /ubus, and
//     every reply that has a contract schema is validated against it. This
//     covers all audit scenarios, a backend with and without the Contract v3
//     keys, a full task life cycle and the error envelopes.
//  2. The test-only mock transport is a view-level prototype, so only its
//     wire-shaped parts are checked: the audit_v4 reply, its error codes and
//     its capability key names.
//  3. The api.js adapter expectations: every wire field the adapter reads
//     is declared in the matching schema, it covers the whole task-state
//     set, and schema-valid stub replies map to the expected view.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { spawn } = require('node:child_process');
const P = require('./paths.js');
const { contracts } = require('./schema-lite.js');

const C = contracts(P.CONTRACTS);
const SRC = fs.readFileSync(path.join(P.WWW, 'api.js'), 'utf8');
// transport-side codes api.js raises itself (never sent by the backend)
const CLIENT_CODES = ['E_AUTH', 'E_DENIED', 'E_TRANSPORT', 'E_MALFORMED', 'E_UNKNOWN'];

function loadApi() {
  const ctx = { console, setTimeout, clearTimeout, JSON, Promise, Date, Math };
  ctx.globalThis = ctx;
  ctx.window = ctx;
  vm.createContext(ctx);
  vm.runInContext(SRC, ctx, { filename: 'api.js' });
  return ctx.HomeNetApi;
}

function schemaFor(method, body) {
  if (body && body.ok === false) return 'error.schema.json';
  if (['status', 'intent_get', 'audit_v4', 'render_report', 'task_status'].includes(method)) return method + '.schema.json';
  if (/^task_start_/.test(method)) return 'task_accepted.schema.json';
  return '';
}

test('contracts: dialect, version and the validator rejects bad bodies', () => {
  for (const [f, doc] of Object.entries(C.set)) assert.strictEqual(doc['x-contract-version'], 3, f);
  assert.match(C.check('audit_v4.schema.json', { ok: true, method: 'audit_v4', mode: 'v4', pass: true, intent_drift: false,
    generation_id: null, findings: [{ code: 'x', severity: 'odd', path: '' }], summary: { fail: 0, warn: 0, info: 0 } }), /not in enum/);
  assert.match(C.check('error.schema.json', { ok: false, error: 'E_NEW_UNLISTED' }), /not in enum/);
  assert.match(C.check('status.schema.json', { ok: true, method: 'status' }), /missing required/);
});

/* ---------------------------------------------------------------- 1. QA stub over HTTP */
const PORT = 18000 + (process.pid % 900);
let child;
let sid = null;
const BASE = 'http://127.0.0.1:' + PORT;

async function ubus(obj, method, params) {
  const r = await fetch(BASE + '/ubus', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'call', params: [sid || '00000000000000000000000000000000', obj, method, params || {}] }) });
  return r.json();
}
async function login() {
  sid = null;
  const j = await ubus('session', 'login', { username: 'root', password: 'qa-fixture-pw' });
  sid = j.result[1].ubus_rpc_session;
}
// a stub reset drops every session: log in again
async function reset(over) { await fetch(BASE + '/__ctl/reset', { method: 'POST', body: JSON.stringify(over || {}) }); await login(); }
async function call(method, params) {
  const j = await ubus('homenet', method, params);
  assert.ok(Array.isArray(j.result) && j.result[0] === 0, method + ': ubus status ' + JSON.stringify(j.result || j.error));
  return j.result[1];
}
const seen = new Set();
async function checked(method, params) {
  const body = await call(method, params);
  const sch = schemaFor(method, body);
  if (sch) {
    assert.strictEqual(C.check(sch, body), '', method + ' vs ' + sch);
    seen.add(sch);
  }
  return body;
}

test.before(async () => {
  child = spawn(process.execPath, [path.join(P.TESTS, 'ui', 'stub', 'server.js')], { env: Object.assign({}, process.env, { QA_PORT: String(PORT) }), stdio: 'ignore' });
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(BASE + '/__ctl/health')).ok) break; } catch (_) { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 50));
  }
  await login();
});
test.after(() => { if (child) child.kill(); });

test('stub: status / intent_get with the Contract v3 keys and without them', async () => {
  await reset();
  const st = await checked('status');
  assert.strictEqual(C.check('capabilities.schema.json', st.capabilities), '');
  const ig = await checked('intent_get');
  assert.strictEqual(C.check('capabilities.schema.json', ig.capabilities), '');
  await reset({ contract_max: 0, caps: false });
  const old = await checked('status');
  assert.ok(!('contract_max' in old) && !('capabilities' in old));
  await checked('intent_get');
});

test('stub: every audit scenario; the malformed one is outside the contract', async () => {
  for (const audit of ['live', 'pass', 'fail', 'failwarn', 'compile', 'livefail', 'v3', 'error']) {
    await reset({ audit: audit });
    await checked('audit_v4');
  }
  await reset({ audit: 'live', applied: false });
  await checked('audit_v4');
  await reset({ audit: 'malformed' });
  assert.match(C.check('audit_v4.schema.json', await call('audit_v4')), /missing required/);
});

test('stub: render_report, task life cycle and error envelopes', async () => {
  await reset({ taskPolls: 2 });
  await checked('render_report', { task_id: 't-20260101T000000Z-00000001' });
  for (const m of ['task_start_sync', 'task_start_apply', 'task_start_probe', 'task_start_nezha_pull']) {
    const acc = await checked(m, {});
    let s;
    do { s = await checked('task_status', { task_id: acc.task_id }); } while (s.state === 'running' || s.state === 'queued');
    assert.strictEqual(s.state, 'succeeded');
  }
  const renew = await checked('task_start_acme_renew', { vps_id: 7, host: 'edge.example.invalid', deploy_pat: 'nzp_' + 'QAFIXTURE000000000' });
  let s;
  do { s = await checked('task_status', { task_id: renew.task_id }); } while (s.state === 'running');
  assert.strictEqual(s.state, 'failed');
  await checked('task_status', { task_id: 't-20260101T000000Z-ffffffff' }); // E_NOT_FOUND
  await checked('intent_set', { base_revision: 999, intent: {} }); // E_CONFLICT
  await checked('task_start_acme_renew', { deploy_pat: 'short' }); // E_INVALID_PARAM
  for (const f of ['status.schema.json', 'intent_get.schema.json', 'audit_v4.schema.json', 'render_report.schema.json',
    'task_status.schema.json', 'task_accepted.schema.json', 'error.schema.json']) assert.ok(seen.has(f), 'not exercised: ' + f);
});

/* ---------------------------------------------------------------- 2. mock transport (view-level) */
test('mock transport: wire-shaped audit_v4, error codes and capability names', async () => {
  const Api = loadApi();
  const t = require('./mock-transport.js')(Api.ApiError).createMockTransport();
  t.setLatency(0);
  await t.login('root', 'pw');
  const a = await t.invoke('audit_v4');
  assert.strictEqual(C.check('audit_v4.schema.json', Object.assign({ ok: true, method: 'audit_v4' }, a)), '');
  const codes = C.set['error.schema.json'].$defs.code.enum;
  for (const f of ['E_BUSY', 'E_PENDING_TX', 'E_RATE_LIMIT', 'E_VALIDATION', 'E_INVALID_PARAM', 'E_NOT_FOUND', 'E_CONFIRM', 'E_AUTH']) {
    t.setFault(f);
    if (f === 'E_AUTH') await t.login('root', 'pw');
    const e = await t.invoke('status').then(() => null, (x) => x);
    assert.ok(e && e.code === f, f);
    assert.ok(codes.includes(e.code) || CLIENT_CODES.includes(e.code), 'mock code outside the contract: ' + e.code);
    if (f === 'E_AUTH') await t.login('root', 'pw');
  }
  const st = await t.invoke('status');
  const capKeys = Object.keys(C.set['capabilities.schema.json'].properties);
  for (const k of Object.keys(st.capabilities)) assert.ok(capKeys.includes(k), 'mock capability not in the contract: ' + k);
  assert.ok(st.contract_max >= 3);
});

/* ---------------------------------------------------------------- 3. api.js adapter expectations */
// Wire fields the adapter reads (homenet-web/www/api.js viewStatus,
// getIntent, viewAudit, READ.render_report, viewTask, rpc error mapping).
const READS = {
  'status.schema.json': ['contract', 'contract_max', 'capabilities', 'runtime.state', 'runtime.uptime_seconds', 'memory.total_kb',
    'memory.available_kb', 'oom.count', 'tx.pending_present', 'tx.generation_id', 'uci.core_type'],
  'intent_get.schema.json': ['intent', 'revision', 'enums', 'contract_max'],
  'audit_v4.schema.json': ['mode', 'generation_id', 'pass', 'intent_drift', 'summary', 'findings[].code', 'findings[].severity', 'findings[].path'],
  'render_report.schema.json': ['generation_id', 'can_apply', 'diff', 'findings[].code', 'findings[].severity'],
  'task_status.schema.json': ['task_id', 'action', 'state', 'log_tail', 'deadline_seconds', 'result_code', 'reason', 'generation_id', 'result',
    'attribution.egress_chain', 'attribution.providers[].name', 'attribution.providers[].status', 'attribution.restored_snapshot'],
  'error.schema.json': ['ok', 'error', 'code', 'errors[].path', 'detail', 'retry_after_s', 'reason', 'in_use_by'],
  'capabilities.schema.json': ['probe_scope', 'network_preset', 'vps_protocols']
};

test('api.js: every wire field the adapter reads is declared in the contract', () => {
  for (const [file, fields] of Object.entries(READS)) {
    for (const f of fields) assert.ok(C.declared(file, f), file + ': ' + f + ' is read by api.js but not declared');
  }
  for (const f of ['runtime.uptime_seconds', 'memory.total_kb', 'oom.count']) assert.ok(SRC.includes(f.split('.')[1]), f);
});

test('api.js: the task-state view covers the contract state set', () => {
  const states = C.set['task_status.schema.json'].properties.state.enum;
  const m = SRC.match(/const STATE_ZH = \{([^}]*)\}/);
  assert.ok(m, 'STATE_ZH table not found');
  const known = Array.from(m[1].matchAll(/(\w+):/g), (x) => x[1]);
  assert.deepStrictEqual(known.slice().sort(), states.slice().sort());
});

test('api.js: schema-valid stub replies map to the expected view', async () => {
  const A = loadApi()._adapter;
  await reset({ audit: 'failwarn' });
  const st = A.viewStatus(await checked('status'));
  assert.strictEqual(st.contract_max, 3);
  assert.deepStrictEqual(Array.from(st.capabilities.vps_protocols), ['hy2', 'vless-reality', 'vless-ws-cdn', 'vless-xhttp-cdn']);
  assert.strictEqual(st.running, true);
  const au = A.viewAudit(await checked('audit_v4'));
  assert.deepStrictEqual(JSON.parse(JSON.stringify(au.summary)), { fail: 1, warn: 1, pass: 1 });
  const acc = await checked('task_start_sync', {});
  const t = A.viewTask(await checked('task_status', { task_id: acc.task_id }), Date.now());
  assert.strictEqual(t.state, 'running');
});
