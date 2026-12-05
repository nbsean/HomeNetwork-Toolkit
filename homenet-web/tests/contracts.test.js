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
let envChecked = 0;
// strict envelope check, by method (contracts/envelope.schema.json $defs)
function envDef(method, body) {
  if (body.ok === false) return 'plain_envelope';
  return method === 'status' ? 'status_envelope' : method === 'audit' ? 'audit_envelope' : 'plain_envelope';
}
function checkEnvelope(method, body) {
  if (!('envelope' in body)) return;
  const e = body.envelope;
  const msg = C.checkNode('envelope.schema.json', { $ref: '#/$defs/' + envDef(method, body) }, e);
  assert.strictEqual(msg, '', method + ' envelope');
  assert.strictEqual(e.ok, body.ok !== false, method + ' envelope.ok');
  assert.strictEqual(e.code, body.ok === false ? (body.code || body.error) : 'ok', method + ' envelope.code');
  envChecked++;
}
async function checked(method, params) {
  const body = await call(method, params);
  const sch = schemaFor(method, body);
  if (sch) {
    assert.strictEqual(C.check(sch, body), '', method + ' vs ' + sch);
    seen.add(sch);
  }
  checkEnvelope(method, body);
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
  'audit_v4.schema.json': ['mode', 'generation_id', 'pass', 'intent_drift', 'summary', 'summary.fail', 'summary.warn', 'findings[].code',
    'findings[].severity', 'findings[].path'],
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

/* READS is enforced, not curated: wireReads() derives the wire fields from the
   adapter source. Heuristic (documented): inside each adapter function, the
   reply parameter is VAR; a read is `VAR.key` (or `VAR && VAR.key`), and one
   level of nesting through a local alias `const a = VAR.key || {}` makes
   `a.sub` a read of `key.sub`. Arrays read with `VAR.key.map(x => x.sub)` or
   `(VAR.key || []).map/filter(x => ... x.sub ...)` give `key[].sub`.
   JS members (map, filter, length, some, slice, join ...) are ignored. */
const ADAPTERS = [
  // [schema, function header regex, reply variable]
  ['status.schema.json', /function viewStatus\(r\) \{/, 'r'],
  ['audit_v4.schema.json', /function viewAudit\(r\) \{/, 'r'],
  ['task_status.schema.json', /function viewTask\(t, startedAt\) \{/, 't'],
  ['capabilities.schema.json', /function viewCaps\(c\) \{/, 'c'],
  ['intent_get.schema.json', /async function getIntent\(\) \{/, 'ig'],
  ['render_report.schema.json', /render_report: \(r\) => \{/, 'r'],
  ['error.schema.json', /if \(data\.ok === false\) \{/, 'data']
];
const JS_MEMBERS = new Set(['map', 'filter', 'some', 'length', 'slice', 'join', 'forEach', 'includes', 'replace', 'push', 'find', 'sort']);
// fields read only to choose between legacy and §20 paths or held opaquely (declared via $ref elsewhere)
const READ_ALLOW = { 'status.schema.json': ['envelope', 'ok'], 'error.schema.json': ['envelope'] };

function block(src, header) {
  const m = header.exec(src);
  if (!m) return null;
  let i = m.index + m[0].length, depth = 1;
  for (; i < src.length && depth > 0; i++) { if (src[i] === '{') depth++; else if (src[i] === '}') depth--; }
  return src.slice(m.index, i);
}
function wireReads(src) {
  const out = {};
  for (const [file, header, v] of ADAPTERS) {
    const body = block(src, header);
    assert.ok(body, 'adapter not found: ' + header);
    const reads = new Set();
    const top = new RegExp('\\b' + v + '\\.([a-z_][a-z0-9_]*)', 'g');
    for (const m of body.matchAll(top)) if (!JS_MEMBERS.has(m[1])) reads.add(m[1]);
    // aliases: `const a = VAR.key || {}` (also `, a = ...` in one declaration).
    // The alias stands for the key of the LAST `VAR.key` on its right-hand side
    // (up to `,` `;` or end of line): `at = (t.result && t.result.attribution) || t.attribution` -> attribution.
    const alias = new RegExp('(?:const|let|,)\\s*([a-z][a-zA-Z0-9]*)\\s*=\\s*([^,;\\n]*\\b' + v + '\\.[a-z_][^,;\\n]*)', 'g');
    const aliases = {};
    for (const m of body.matchAll(alias)) {
      const keys = Array.from(m[2].matchAll(new RegExp('\\b' + v + '\\.([a-z_][a-z0-9_]*)', 'g')), (x) => x[1]);
      if (keys.length) aliases[m[1]] = keys[keys.length - 1];
    }
    for (const [a, key] of Object.entries(aliases)) {
      for (const s of body.matchAll(new RegExp('\\b' + a + '\\.([a-z_][a-z0-9_]*)', 'g'))) if (!JS_MEMBERS.has(s[1])) reads.add(key + '.' + s[1]);
    }
    // arrays: VAR.key.map(x => x.sub) / (VAR.key || []).map(x => ... x.sub), also through an alias
    const roots = [[v, '']].concat(Object.entries(aliases).map(([a, key]) => [a, key + '.']));
    for (const [name, prefix] of roots) {
      const arr = new RegExp('\\b' + name + '\\.([a-z_][a-z0-9_]*)(?:\\s*\\|\\|\\s*\\[\\]\\))?\\.(?:map|filter|some|forEach)\\((\\w+)\\s*=>([^;]*)', 'g');
      for (const m of body.matchAll(arr)) {
        for (const s of m[3].matchAll(new RegExp('\\b' + m[2] + '\\.([a-z_][a-z0-9_]*)', 'g'))) if (!JS_MEMBERS.has(s[1])) reads.add(prefix + m[1] + '[].' + s[1]);
      }
    }
    out[file] = reads;
  }
  return out;
}

// uncovered -> every derived read that READS / READ_ALLOW does not list or the
// contract does not declare. A read is listed when it is in READS exactly, or
// when it is only a path prefix (an alias root such as `runtime` from
// `rt = r.runtime`, or the array `attribution.providers`) of a listed
// sub-read; an object listed opaquely never covers new sub-reads.
function uncovered(derived) {
  const bad = [];
  for (const [file, reads] of Object.entries(derived)) {
    const listed = (READS[file] || []).concat(READ_ALLOW[file] || []);
    for (const r of reads) {
      const isRoot = listed.some((l) => l.startsWith(r + '.') || l.startsWith(r + '[]'));
      if (!listed.includes(r) && !isRoot) bad.push(file + ': api.js reads ' + r + ' but READS does not list it');
      else if (!C.declared(file, r) && !(READ_ALLOW[file] || []).includes(r)) bad.push(file + ': ' + r + ' is read by api.js but not declared');
    }
  }
  return bad;
}

test('api.js: READS covers every wire read derived from the adapter source (enforced)', () => {
  const derived = wireReads(SRC);
  assert.deepStrictEqual(uncovered(derived), []);
  assert.ok(derived['status.schema.json'].has('runtime.state') && derived['task_status.schema.json'].has('state'), 'derivation found nothing');
});

test('api.js: the READS derivation catches a planted new read', () => {
  const planted = SRC.replace('const rt = r.runtime || {},', 'const rt = r.runtime || {}, zz = rt.pid,');
  assert.notStrictEqual(planted, SRC, 'plant anchor moved');
  const bad = uncovered(wireReads(planted));
  assert.ok(bad.some((m) => m.includes('reads runtime.pid')), 'planted read not caught: ' + JSON.stringify(bad));
});

test('api.js: §20 envelope use is gated and falls back to the legacy fields', async () => {
  const A = loadApi()._adapter;
  await reset();
  const on = await checked('status');
  assert.strictEqual(on.capabilities.envelope_v3, true);
  assert.strictEqual(A.envStates(on).runtime, 'running');
  assert.strictEqual(A.viewStatus(on).running, true);
  await reset({ envelope: 'flip' }); // envelope says stopped while the legacy field says running: the envelope wins when gated
  assert.strictEqual(A.viewStatus(await call('status')).running, false);
  await reset({ envelope: 'off' }); // old backend: no envelope
  const off = await checked('status');
  assert.ok(!('envelope' in off));
  assert.strictEqual(A.envStates(off), null);
  assert.strictEqual(A.viewStatus(off).running, true);
  await reset({ envelope: 'bad' }); // malformed envelope: ignored
  const bad = await call('status');
  assert.strictEqual(A.envelopeOf(bad), null);
  assert.strictEqual(A.viewStatus(bad).running, true);
  await reset({ envelope: 'flip', caps: false }); // envelope present but not announced: ignored
  assert.strictEqual(A.viewStatus(await call('status')).running, true);
  assert.ok(envChecked > 10, 'few envelopes validated: ' + envChecked);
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
