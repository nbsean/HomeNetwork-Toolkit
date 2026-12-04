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
    'memory.available_kb', 'oom.count', 'tx.pending_present', 'tx.generation_id', 'uci.core_type',
    'envelope.ok', 'envelope.data.states.runtime'],
  'intent_get.schema.json': ['intent', 'revision', 'enums', 'contract_max'],
  'audit_v4.schema.json': ['mode', 'generation_id', 'pass', 'intent_drift', 'summary', 'findings[].code', 'findings[].severity', 'findings[].path'],
  'render_report.schema.json': ['generation_id', 'can_apply', 'diff', 'findings[].code', 'findings[].severity'],
  'task_status.schema.json': ['task_id', 'action', 'state', 'log_tail', 'deadline_seconds', 'result_code', 'reason', 'generation_id', 'result',
    'attribution.egress_chain', 'attribution.providers[].name', 'attribution.providers[].status', 'attribution.restored_snapshot',
    'envelope.ok', 'envelope.data.state_code', 'envelope.data.reason_code'],
  'error.schema.json': ['ok', 'error', 'code', 'errors[].path', 'detail', 'retry_after_s', 'reason', 'in_use_by'],
  'capabilities.schema.json': ['probe_scope', 'network_preset', 'vps_protocols', 'envelope_v3']
};

test('api.js: every wire field the adapter reads is declared in the contract', () => {
  for (const [file, fields] of Object.entries(READS)) {
    for (const f of fields) assert.ok(C.declared(file, f), file + ': ' + f + ' is read by api.js but not declared');
  }
  for (const f of ['runtime.uptime_seconds', 'memory.total_kb', 'oom.count']) assert.ok(SRC.includes(f.split('.')[1]), f);
});

/* ---------------------------------------------------------------- 3b. derived READS guard */
// READS above is a curated list, so nothing forced it to grow when the
// adapter started reading another field. This derivation does:
//
// Heuristic (documented, deliberately simple):
//  - Only the adapter functions that take a *wire reply* as their argument
//    are scanned (ADAPTER_FOR). viewIntent is excluded: its argument is the
//    intent document, which is backend-validated and only loosely typed in
//    the contract; the wrap/unwrap helpers take client state, not wire.
//  - Inside such a function, `<arg>.p` and `<arg>.p.q` are wire reads.
//  - A local alias `x = <expr>` inherits the wire paths mentioned in
//    `<expr>`: the explicit `<arg>.p[.q]` chains it contains, or the whole
//    argument when it only mentions `<arg>` (e.g. `clone(c)`); `x.p` then
//    reads that path. This follows the `rt = r.runtime || {}` /
//    `v = clone(c)` style used throughout the adapter.
//  - Reads through callback parameters (`list.map(f => f.code)`) and
//    bracket keys are not derived; the `declared()` test and the fixtures
//    keep covering those.
// A derived path counts as covered when READS (or DYNAMIC_READS) lists it
// or a dot-prefix of it.
const ADAPTER_FOR = {
  viewStatus: 'status.schema.json',
  viewCaps: 'capabilities.schema.json',
  viewTask: 'task_status.schema.json',
  viewAudit: 'audit_v4.schema.json'
};
// EXPRESSLY ALLOWED dynamic reads: none today. A key read through a
// computed path belongs here with a comment naming the path shape.
const DYNAMIC_READS = {};

// blankLiterals keeps the source length (so offsets line up) but blanks the
// contents of strings, template strings and line/block comments, so brace
// matching cannot be confused by them.
function blankLiterals(src) {
  let out = '', i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') {
      const j = src.indexOf('\n', i);
      const end = j < 0 ? n : j;
      out += ' '.repeat(end - i); i = end;
    } else if (c === '/' && src[i + 1] === '*') {
      const j = src.indexOf('*/', i + 2);
      const end = j < 0 ? n : j + 2;
      out += src.slice(i, end).replace(/[^\n]/g, ' '); i = end;
    } else if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < n && src[j] !== c) j += src[j] === '\\' ? 2 : 1;
      out += c + ' '.repeat(Math.max(0, j - i - 1)) + (j < n ? c : '');
      i = j + 1;
    } else {
      out += c; i += 1;
    }
  }
  return out;
}

// functionBody returns the body text of `function <name>(...) {...}`.
function functionBody(src, name) {
  const blank = blankLiterals(src);
  const at = blank.indexOf('function ' + name + '(');
  assert.ok(at >= 0, 'adapter function not found: ' + name);
  let open = blank.indexOf('{', blank.indexOf(')', at));
  let depth = 0;
  for (let i = open; i < blank.length; i += 1) {
    if (blank[i] === '{') depth += 1;
    else if (blank[i] === '}') {
      depth -= 1;
      if (depth === 0) return src.slice(open + 1, i);
    }
  }
  throw new Error('unbalanced body: ' + name);
}

const CHAIN = /\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)(?:\s*\.\s*([A-Za-z_$][\w$]*))?/g;
// JS collection / string members: never wire fields, so a chain ending in one
// is truncated to its object (`r.findings.map` reads `findings`).
const JS_MEMBER = new Set(['map', 'filter', 'some', 'every', 'forEach', 'find', 'findIndex', 'reduce', 'concat',
  'slice', 'splice', 'sort', 'length', 'indexOf', 'includes', 'join', 'keys', 'values', 'entries', 'push', 'pop',
  'shift', 'unshift', 'split', 'replace', 'trim', 'toString', 'toLowerCase', 'toUpperCase', 'then', 'catch',
  'startsWith', 'endsWith', 'padStart', 'test', 'exec']);

// aliasPath maps an alias right-hand side to the wire path it holds:
//  - `f(<arg>)` (a wrapper such as clone) aliases the whole reply -> '';
//  - the last `<arg>.p[.q]` chain that ends the expression (`... || {}`,
//    `? x : y`) aliases that path; a chain ending in a JS member is not an
//    object alias, so it yields no alias (null).
function aliasPath(rhs, root) {
  if (new RegExp('^\\s*[A-Za-z_$][\\w$]*\\s*\\(\\s*' + root + '\\s*\\)\\s*$').test(rhs)) return '';
  let best = null;
  const rx = new RegExp('\\b' + root + '\\s*\\.\\s*([A-Za-z_$][\\w$]*)(?:\\s*\\.\\s*([A-Za-z_$][\\w$]*))?', 'g');
  for (const m of rhs.matchAll(rx)) {
    const tail = rhs.slice(m.index + m[0].length);
    if (!/^\s*(?:\|\||\?\?|\)|,|;|$)/.test(tail)) continue;
    if (m[2] && JS_MEMBER.has(m[2])) continue;
    best = m[2] ? m[1] + '.' + m[2] : m[1];
  }
  return best;
}

// rhsEnd returns the end index of the right-hand side starting at `from`,
// stopping at a top-level `,`, `;` or newline so one declarator cannot
// swallow the next (`const a = r.x || {}, b = r.y || {}`).
function rhsEnd(body, from) {
  let depth = 0;
  for (let i = from; i < body.length; i += 1) {
    const c = body[i];
    if ('({['.includes(c)) depth += 1;
    else if (')}]'.includes(c)) depth = Math.max(0, depth - 1);
    else if (depth === 0 && (c === ',' || c === ';' || c === '\n')) return i;
  }
  return body.length;
}

function deriveReads(src) {
  const derived = {};
  for (const [fn, file] of Object.entries(ADAPTER_FOR)) {
    const body = functionBody(src, fn);
    const params = new RegExp('function\\s+' + fn + '\\s*\\(\\s*([A-Za-z_$][\\w$]*)').exec(src);
    assert.ok(params, 'no first parameter: ' + fn);
    const root = params[1];
    const alias = {};
    for (const m of body.matchAll(/(?:^|[\s,;(])(?:const\s+|let\s+|var\s+)?([A-Za-z_$][\w$]*)\s*=\s*/gm)) {
      const name = m[1];
      if (name === root) continue;
      const from = m.index + m[0].length;
      const path = aliasPath(body.slice(from, rhsEnd(body, from)), root);
      if (path !== null) alias[name] = path;
    }
    const paths = new Set();
    for (const m of body.matchAll(CHAIN)) {
      const [name, p, q] = [m[1], m[2], m[3]];
      const next = q && JS_MEMBER.has(q) ? p : (q ? p + '.' + q : p);
      if (name === root) paths.add(next);
      else if (name in alias) paths.add(alias[name] ? alias[name] + '.' + next : next);
    }
    paths.delete('');
    derived[file] = paths;
  }
  return derived;
}

// normalise a READS entry: `findings[].code` -> `findings.code`
const normRead = (e) => e.replace(/\[\]/g, '');
const coveredBy = (path, list) => list.some((entry) => {
  const e = normRead(entry);
  return path === e || path.startsWith(e + '.') || e.startsWith(path + '.');
});

function missingReads(derived) {
  const miss = [];
  for (const [file, paths] of Object.entries(derived)) {
    const list = (READS[file] || []).concat(DYNAMIC_READS[file] || []);
    for (const p of paths) if (!coveredBy(p, list)) miss.push(file + ': ' + p);
  }
  return miss;
}

test('api.js: READS is enforced by a derivation, not only curated', () => {
  const derived = deriveReads(SRC);
  for (const f of Object.keys(ADAPTER_FOR)) void f;
  for (const file of Object.values(ADAPTER_FOR)) assert.ok(derived[file].size >= 3, 'derivation is empty for ' + file);
  // the derivation really sees the fields the curated list claims
  for (const f of ['runtime.state', 'memory.total_kb', 'tx.generation_id', 'uci.core_type']) assert.ok(derived['status.schema.json'].has(f), f);
  for (const f of ['state', 'log_tail', 'result_code', 'reason']) assert.ok(derived['task_status.schema.json'].has(f), f);
  assert.deepStrictEqual(missingReads(derived), [], 'wire reads missing from READS');
});

test('api.js: a newly added wire read fails the READS guard', () => {
  const marker = 'const rt = r.runtime || {}';
  assert.ok(SRC.includes(marker), 'anchor moved');
  const patched = SRC.replace(marker, marker + ';\n    const hnPid = r.runtime.pid');
  const derived = deriveReads(patched);
  assert.ok(derived['status.schema.json'].has('runtime.pid'), 'the new read was not derived');
  assert.ok(!coveredBy('runtime.pid', READS['status.schema.json']));
  assert.deepStrictEqual(missingReads(derived), ['status.schema.json: runtime.pid']);
});

test('api.js: the task-state view covers the contract state set', () => {
  const states = C.set['task_status.schema.json'].properties.state.enum;
  const m = SRC.match(/const STATE_ZH = \{([^}]*)\}/);
  assert.ok(m, 'STATE_ZH table not found');
  const known = Array.from(m[1].matchAll(/(\w+):/g), (x) => x[1]);
  assert.deepStrictEqual(known.slice().sort(), states.slice().sort());
});

test('app.js: the S20 copy tables are complete and escaped', () => {
  const APP = fs.readFileSync(path.join(P.WWW, 'app.js'), 'utf8');
  const rt = APP.match(/const RUNTIME_ZH = \{([^}]*)\}/);
  assert.ok(rt, 'RUNTIME_ZH table missing');
  const rtKeys = Array.from(rt[1].matchAll(/(\w+):/g), (x) => x[1]);
  const states = C.set['envelope.schema.json'].$defs.state.enum;
  for (const k of rtKeys) assert.ok(states.includes(k), 'RUNTIME_ZH key outside the contract: ' + k);
  for (const k of ['running', 'not_running', 'failed', 'unknown']) assert.ok(rtKeys.includes(k), k);
  const rn = APP.match(/const REASON_ZH = \{([^}]*)\}/);
  assert.ok(rn, 'REASON_ZH table missing');
  const rnKeys = Array.from(rn[1].matchAll(/(\w+):/g), (x) => x[1]);
  for (const k of rnKeys) assert.match(k, /^[a-z][a-z0-9_]*$/, 'REASON_ZH key not a machine code: ' + k);
  for (const k of ['action_busy', 'not_configured', 'stale_generation', 'deploy_budget', 'deadline_exceeded']) {
    assert.ok(rnKeys.includes(k), k);
  }
  // the rendered value is escaped, and the legacy Chinese string stays the fallback
  assert.match(APP, /esc\(runtimeText\(st\)\)/);
  assert.match(APP, /return st\.runtime_state \|\| '未运行';/);
  assert.match(APP, /return REASON_ZH\[key\] \|\| r \|\| key;/);
});

test('api.js: the S20 envelope is preferred and the legacy path is the fallback', () => {
  const A = loadApi()._adapter;
  const legacy = { ok: true, contract: 2, contract_max: 2,
    runtime: { state: '失败' }, memory: { total_kb: '1', available_kb: '1' }, oom: { count: '0' }, tx: {}, uci: {} };
  const old = A.viewStatus(legacy);
  assert.strictEqual(old.envelope_v3, false);
  assert.strictEqual(old.runtime_code, null);
  assert.strictEqual(old.runtime_state, '失败'); // exact legacy string, never translated
  const current = Object.assign({}, legacy, {
    contract_max: 3, capabilities: { envelope_v3: true },
    envelope: { ok: true, code: 'status_ok', data: { states: { runtime: 'not_running' } } }
  });
  const now = A.viewStatus(current);
  assert.strictEqual(now.envelope_v3, true);
  assert.strictEqual(now.runtime_code, 'not_running');
  assert.strictEqual(now.runtime_state, '失败'); // legacy field unchanged
  // a malformed / unknown envelope is ignored, never thrown on
  const bad = A.viewStatus(Object.assign({}, current, { envelope: { ok: false, code: 'E_INTERNAL' } }));
  assert.strictEqual(bad.envelope_v3, false);
  assert.strictEqual(bad.runtime_code, null);
  const t = A.viewTask(Object.assign({ ok: true, task_id: 't', action: 'vps_deploy', state: 'failed', log_tail: [],
    deadline_seconds: 1, reason: 'deploy_budget' }, { envelope: { ok: true, code: 'task_status_ok',
    data: { state_code: 'failed', reason_code: 'deploy_budget', result_code: 'VPS_DEPLOY_FAILED' } } }), Date.now());
  assert.strictEqual(t.reason_code, 'deploy_budget');
  assert.strictEqual(t.state_code, 'failed');
  assert.strictEqual(t.reason, 'deploy_budget'); // legacy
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
