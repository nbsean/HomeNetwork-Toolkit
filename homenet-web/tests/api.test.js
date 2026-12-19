// SPDX-License-Identifier: GPL-3.0-or-later
// homenet-web apiClient unit test (node --test, no npm dependencies).
// Loads the shipped homenet-web/www/api.js in a vm context with a fake
// fetch that plays rpcd's /ubus JSON-RPC, and pins: memory-only session,
// login/destroy, -32002 -> re-login hook -> exactly one retry, ACL refusal
// without re-login, business error mapping, the view <-> wire adapter and
// the test-only mock transport staying out of the shipped file.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const P = require('./paths.js');
const API = path.join(P.WWW, 'api.js');
const SRC = fs.readFileSync(API, 'utf8');

function load(globals = {}) {
  const ctx = { console, setTimeout, clearTimeout, JSON, Promise, Date, Math, ...globals };
  ctx.globalThis = ctx;
  ctx.window = ctx;
  vm.createContext(ctx);
  vm.runInContext(SRC, ctx, { filename: 'api.js' });
  return ctx.HomeNetApi;
}

function fakeUbus(handler) {
  const calls = [];
  const fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, init, body });
    const [sid, obj, method, params] = body.params;
    const out = handler(sid, obj, method, params, calls.length);
    return { json: async () => Object.assign({ jsonrpc: '2.0', id: body.id }, out) };
  };
  return { fetch, calls };
}

const OK = (data) => ({ result: [0, data] });
/* a homenet reply: contract 3 adds the envelope derived from the body */
const H = (data) => {
  const e = { v: 1, ok: data.ok !== false, code: data.ok === false ? data.code : 'ok' };
  if (data.ok === false && data.detail_code) e.detail_code = data.detail_code;
  return OK(Object.assign({}, data, { envelope: e }));
};
const DENIED = { error: { code: -32002, message: 'Access denied' } };

test('shipped api.js has no mock transport and no storage', () => {
  assert.ok(!/createMockTransport|mock=1|localStorage|sessionStorage|document\.cookie/.test(SRC));
  const Api = load();
  assert.strictEqual(typeof Api.createRpcTransport, 'function');
  assert.strictEqual(Api.createMockTransport, undefined);
});

test('login keeps the session in memory and logout destroys it', async () => {
  const Api = load();
  const u = fakeUbus((sid, obj, m, p) => {
    if (obj === 'session' && m === 'login') return p.password === 'pw' ? OK({ ubus_rpc_session: 'S1', expires: 300 }) : { result: [6] };
    if (obj === 'session' && m === 'destroy') return OK({});
    if (obj === 'homenet' && m === 'status') return sid === 'S1' ? H({ ok: true, contract: 3, contract_max: 3, capabilities: { acme: true } }) : DENIED;
    return { result: [3] };
  });
  const t = Api.createRpcTransport({ fetch: u.fetch });
  const api = Api.createApiClient(t, {});
  await assert.rejects(api.login('root', 'bad'), (e) => e.code === 'E_AUTH');
  assert.strictEqual(api.isAuthed(), false);
  await api.login('root', 'pw');
  assert.strictEqual(api.isAuthed(), true);
  const st = await api.getStatus();
  assert.strictEqual(st.contract_max, 3);
  assert.deepStrictEqual(Object.keys(t).sort(), ['embedded', 'invoke', 'isAuthed', 'kind', 'login', 'logout']);
  assert.strictEqual(t.embedded, false);
  const login = u.calls.find((c) => c.body.params[2] === 'login');
  assert.strictEqual(login.body.params[0], '00000000000000000000000000000000');
  assert.strictEqual(login.init.credentials, 'same-origin');
  assert.strictEqual(login.url, '/ubus');
  await api.logout();
  assert.strictEqual(api.isAuthed(), false);
  assert.ok(u.calls.some((c) => c.body.params[1] === 'session' && c.body.params[2] === 'destroy' && c.body.params[0] === 'S1'));
});

test('-32002 with a dead session asks for re-login and retries exactly once', async () => {
  const Api = load();
  let valid = 'S1';
  let statusCalls = 0;
  const u = fakeUbus((sid, obj, m) => {
    if (obj === 'session' && m === 'login') { valid = valid === 'S1' && statusCalls ? 'S2' : valid; return OK({ ubus_rpc_session: valid }); }
    if (obj === 'session' && m === 'access') return sid === valid ? OK({ access: false }) : DENIED;
    if (m === 'status') { statusCalls++; return sid === valid ? H({ ok: true, contract: 3 }) : DENIED; }
    return { result: [3] };
  });
  const t = Api.createRpcTransport({ fetch: u.fetch });
  let prompts = 0;
  const api = Api.createApiClient(t, { onAuthRequired: async () => { prompts++; await t.login('root', 'pw'); } });
  await t.login('root', 'pw');
  valid = 'EXPIRED';
  statusCalls = 1;
  const st = await api.getStatus();
  assert.strictEqual(st.contract, 3);
  assert.strictEqual(prompts, 1);
  assert.strictEqual(statusCalls, 3); // first (denied) + retry, counter started at 1
});

test('silent query on a dead session rejects with E_AUTH without prompting or clearing isAuthed', async () => {
  const Api = load();
  let valid = 'S1';
  const u = fakeUbus((sid, obj, m) => {
    if (obj === 'session' && m === 'login') return OK({ ubus_rpc_session: valid });
    if (obj === 'session' && m === 'access') return sid === valid ? OK({ access: true }) : DENIED;
    if (m === 'sub_status') return sid === valid ? H({ ok: true, available: true, subs: [] }) : DENIED;
    return { result: [3] };
  });
  const t = Api.createRpcTransport({ fetch: u.fetch });
  let prompts = 0;
  const api = Api.createApiClient(t, { onAuthRequired: async () => { prompts++; valid = 'S2'; await t.login('root', 'pw'); } });
  await api.login('root', 'pw');
  valid = 'EXPIRED';
  await assert.rejects(api.query('sub_status', null, { silent: true }), (e) => e.code === 'E_AUTH');
  assert.strictEqual(prompts, 0, 'silent background poll must never open the login dialog');
  assert.strictEqual(api.isAuthed(), true, 'keeps session state intact so draft rendering stays visible');
  const r = await api.query('sub_status');
  assert.strictEqual(r.available, true);
  assert.strictEqual(prompts, 1, 'an explicit call still prompts once and retries');
});

test('a stale in-flight call from an old session rejects with E_AUTH without wiping a newer session', async () => {
  const Api = load();
  let releaseOld;
  const oldGate = new Promise((r) => { releaseOld = r; });
  const live = new Set(['S1']);
  let nextLogin = 'S2';
  const calls = [];
  const fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const [sid, obj, m] = body.params;
    calls.push([sid, obj, m]);
    if (obj === 'homenet' && m === 'sub_status' && sid === 'S1') await oldGate;
    let out = { result: [3] };
    if (obj === 'session' && m === 'login') { live.add(nextLogin); out = OK({ ubus_rpc_session: nextLogin }); }
    else if (obj === 'session' && m === 'destroy') { live.delete(sid); out = OK({}); }
    else if (obj === 'session' && m === 'access') out = live.has(sid) ? OK({ access: true }) : DENIED;
    else if (obj === 'homenet' && m === 'sub_status') out = live.has(sid) ? H({ ok: true, available: true, subs: [] }) : DENIED;
    return { json: async () => Object.assign({ jsonrpc: '2.0', id: body.id }, out) };
  };
  const t = Api.createRpcTransport({ fetch });
  nextLogin = 'S1';
  await t.login('root', 'pw');
  const stale = t.invoke('sub_status', {});
  await t.logout();
  nextLogin = 'S2';
  await t.login('root', 'pw');
  releaseOld();
  await assert.rejects(stale, (e) => e.code === 'E_AUTH');
  assert.strictEqual(t.isAuthed(), true, 'new session S2 must not be cleared by stale S1 failure');
  const fresh = await t.invoke('sub_status', {});
  assert.strictEqual(fresh.available, true);
});

test('-32002 with a live session is an ACL refusal: no re-login', async () => {
  const Api = load();
  const u = fakeUbus((sid, obj, m) => {
    if (obj === 'session' && m === 'login') return OK({ ubus_rpc_session: 'S1' });
    if (obj === 'session' && m === 'access') return OK({ access: false });
    return DENIED;
  });
  const t = Api.createRpcTransport({ fetch: u.fetch });
  let prompts = 0;
  const api = Api.createApiClient(t, { onAuthRequired: () => { prompts++; } });
  await api.login('root', 'pw');
  await assert.rejects(api.startTask('task_start_sync', {}), (e) => e.code === 'E_DENIED');
  assert.strictEqual(prompts, 0);
  assert.strictEqual(api.isAuthed(), true);
});

test('business errors map to ApiError codes', async () => {
  const Api = load();
  const u = fakeUbus((sid, obj, m) => {
    if (obj === 'session') return OK({ ubus_rpc_session: 'S1' });
    if (m === 'task_start_probe') return H({ ok: false, code: 'E_RATE_LIMIT', retry_after_s: 41.2 });
    if (m === 'intent_set') return H({ ok: false, code: 'E_VALIDATION', errors: [{ path: 'general.health_interval_s', code: 'range' }] });
    return { result: [3] };
  });
  const api = Api.createApiClient(Api.createRpcTransport({ fetch: u.fetch }), {});
  await api.login('root', 'pw');
  await assert.rejects(api.startTask('task_start_probe', { scope: 'all' }), (e) => e.code === 'E_RATE_LIMIT' && e.retry_after_s === 42);
  await assert.rejects(api.query('task_start_cleanup_missing'), (e) => e.code === 'E_NOT_FOUND');
  await assert.rejects(api.startTask('status'), (e) => e.code === 'E_INVALID_PARAM');
});

test('contract 3: a reply without a valid envelope is E_MALFORMED (no legacy fallback)', async () => {
  const Api = load();
  const u = fakeUbus((sid, obj, m) => {
    if (obj === 'session') return OK({ ubus_rpc_session: 'S1' });
    if (m === 'status') return OK({ ok: true, contract: 3 });                                  // no envelope
    if (m === 'intent_get') return OK({ ok: false, error: 'E_BUSY', detail: 'another task is active' }); // contract-2 shape
    return { result: [3] };
  });
  const api = Api.createApiClient(Api.createRpcTransport({ fetch: u.fetch }), {});
  await api.login('root', 'pw');
  await assert.rejects(api.getStatus(), (e) => e.code === 'E_MALFORMED');
  await assert.rejects(api.query('intent_get'), (e) => e.code === 'E_MALFORMED');
});

test('quick VPN IDs share the backend namespace and survive repeat saves', () => {
  const api = load(), a = api._adapter;
  const raw = {
    airports: [{id: 'vpn1'}], self_nodes: [{id: 'vpn2', mode: 'direct'}],
    self_pools: [{id: 'vpn3', members: ['vpn2']}],
    exit_groups: [{id: 'vpn4'}], front_groups: [{id: 'vpn5'}],
    tunnels: [{id: 'vpn6', cidrs: ['192.0.2.1/32']}],
    inbound: {enabled: true, lan_allow: [], listeners: []}
  };
  const view = a.viewIntent(raw, []);
  for (const cidr of ['100.100.100.5/32', 'fd00::1/128', '100.100.100.5/32']) {
    const id = api.freeID(api.intentIDs(view), 'vpn');
    const l = api.listenerView({id, mode: 'local', listen: cidr.split('/')[0]});
    l.quickCIDR = cidr;
    view.inbound.listeners.push(l);
  }
  const doc = a.wireIntent(view, raw, a.viewIntent(raw, []));
  assert.strictEqual(doc.inbound.listeners[0].id, 'vpn7');
  assert.strictEqual(doc.tunnels.length, 3);
  assert.strictEqual(doc.tunnels[1].id, 'vpn10');
  assert.strictEqual(doc.tunnels[2].id, 'vpn11');
  assert.strictEqual(doc.tunnels[2].cidrs[0], 'fd00::1/128');
  assert.strictEqual(api.intentIDs(a.viewIntent(doc, [])).size, 11);
  assert.strictEqual(JSON.stringify(a.wireIntent(view, doc, view).tunnels), JSON.stringify(doc.tunnels));
  const saved = a.viewIntent(doc, []);
  const id = api.freeID(api.intentIDs(view, saved.tunnelIDs), 'vpn');
  assert.strictEqual(id, 'vpn12');
  const extra = api.listenerView({id, mode: 'local', listen: 'fd00::2'});
  extra.quickCIDR = 'fd00::2/128';
  view.inbound.listeners.push(extra);
  assert.strictEqual(a.wireIntent(view, doc, saved).tunnels[3].id, 'vpn13');
});

test('adapter: capabilities and the intent round trip', () => {
  const Api = load();
  const A = Api._adapter;
  const caps = A.viewCaps({ acme: true, probe_scope: true, network_preset: true, vps_protocols: ['hysteria2', 'vless-reality', 'vless-ws-tls'] });
  assert.deepStrictEqual(Array.from(caps.vps_protocols), ['hysteria2', 'vless-reality', 'vless-ws-tls']); /* v2.3.0: passed through (the old deploy form is gone) */
  assert.deepStrictEqual(Array.from(caps.network_preset), ['standard', 'weak']);
  const raw = { schema_version: 1, airports: [{ id: 's2', role: 'fallback', priority: 2, subscription_ref: 'u2' }, { id: 's1', role: 'standard', priority: 1, subscription_ref: 'u1' }],
    self_nodes: [{ id: 'n1', region: 'HK', node_ref: 'r1', mode: 'relay', via: { airport: 's1' } }, { id: 'n2', region: 'JP', node_ref: 'r2', mode: 'direct', via: null }],
    self_pools: [{ id: 'p1', members: ['n1'] }, { id: 'p2', members: ['n2'] }], general: { health_interval_s: 300 }, inbound: { enabled: false, lan_allow: [], listeners: [] } };
  const v = A.viewIntent(raw, []);
  assert.strictEqual(v.sub_primary, 's1');
  assert.strictEqual(v.self_pools[0].mode, 'relay');
  assert.strictEqual(v.self_pools[0].via, 's1');
  const edited = JSON.parse(JSON.stringify(v));
  edited.self_pools[1].mode = 'relay'; edited.self_pools[1].via = 's2';
  edited.general.network_preset = 'weak';
  const w = A.wireIntent(edited, raw, v);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(w.self_nodes[1].via)), { airport: 's2' });
  assert.strictEqual(w.self_nodes[1].mode, 'relay');
  assert.deepStrictEqual(JSON.parse(JSON.stringify(w.self_nodes[0])), raw.self_nodes[0]);
  assert.strictEqual(w.general.network_preset, 'weak');
  assert.deepStrictEqual(Array.from(w.airports, (a) => a.id), ['s1', 's2']);
  assert.strictEqual(w.self_nodes[0].node_ref, 'r1');
});

test('adapter: an upstream change keeps via.region and reports the pins (A3)', () => {
  const A = load()._adapter;
  const raw = { schema_version: 1, airports: [{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'u1' }, { id: 's2', role: 'fallback', priority: 2, subscription_ref: 'u2' }],
    self_nodes: [{ id: 'n1', region: 'HK', node_ref: 'r1', mode: 'relay', via: { airport: 's1', region: 'JP' } },
      { id: 'n2', region: 'US', node_ref: 'r2', mode: 'relay', via: { airport: 's1', region: 'SG' } },
      { id: 'n3', region: 'JP', node_ref: 'r3', mode: 'relay', via: { role: 'low_cost' } },
      { id: 'n4', region: 'KR', node_ref: 'r4', mode: 'direct', via: null }],
    self_pools: [{ id: 'p1', members: ['n1', 'n2'] }, { id: 'p2', members: ['n3'] }, { id: 'p3', members: ['n4'] }], general: {} };
  const v = A.viewIntent(raw, []);
  const e = JSON.parse(JSON.stringify(v));
  e.self_pools[0].via = 's2';
  e.self_pools[1].via = 's2';
  e.self_pools[2].mode = 'relay'; e.self_pools[2].via = 's1';
  const w = JSON.parse(JSON.stringify(A.wireIntent(e, raw, v)));
  assert.deepStrictEqual(w.self_nodes.map((n) => n.via), [{ airport: 's2', region: 'JP' }, { airport: 's2', region: 'SG' }, { airport: 's2' }, { airport: 's1' }]);
  assert.deepStrictEqual(raw.self_nodes[0].via, { airport: 's1', region: 'JP' }, 'raw doc untouched');
  const r = A.viaRisks(e, raw, v);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(r.map((x) => [x.node, x.region, x.role]))), [['n1', 'JP', ''], ['n2', 'SG', ''], ['n3', '', 'low_cost']]);
  assert.strictEqual(A.viaRisks(v, raw, v).length, 0);
});

test('adapter: audit view fails closed and keeps drift fields (A1/A2)', () => {
  const A = load()._adapter;
  const a = A.viewAudit({ mode: 'v4', pass: false, intent_drift: true, generation_id: 'g4-x',
    findings: [{ code: 'x', severity: 'fail', path: 'a' }, { code: 'y', severity: 'warn' }, { code: 'z', severity: 'odd' }, { code: 'not_applied', severity: 'info' }] });
  assert.deepStrictEqual(JSON.parse(JSON.stringify(a.summary)), { fail: 2, warn: 1, pass: 1 });
  assert.strictEqual(a.intent_drift, true);
  assert.strictEqual(a.not_applied, true);
  assert.strictEqual(a.mode, 'v4');
  assert.strictEqual(A.viewAudit({ ok: true }).error, 'E_MALFORMED');
  assert.strictEqual(A.viewAudit({ mode: 'unmanaged', pass: false, findings: [{ code: 'unmanaged', severity: 'info', path: 'intent' }] }).mode, 'unmanaged');
});

test('adapter: task status, failure reason and restored apply', () => {
  const A = load()._adapter;
  const busy = A.viewTask({ task_id: 't', action: 'vps_renew', state: 'failed', result_code: 'VPS_RENEW_FAILED', reason: 'action_busy', log_tail: [] }, Date.now());
  assert.strictEqual(busy.state, 'failed');
  assert.strictEqual(busy.reason, 'action_busy');
  const run = A.viewTask({ task_id: 't', action: 'sync', state: 'running', deadline_seconds: 180, log_tail: ['[homenet] step 1'] }, Date.now());
  assert.strictEqual(run.state, 'running');
  assert.strictEqual(run.phase, 'step 1');
  const rec = A.viewTask({ task_id: 't', action: 'apply', state: 'recovered', result_code: 'APPLY_FAILED_RESTORED', generation_id: 'g4-x',
    result: { attribution: { egress_chain: ['A', 'B'], providers: [{ name: 's', status: 'empty' }], restored_snapshot: 'snap.tar.gz' } }, log_tail: [] }, Date.now());
  assert.strictEqual(rec.result.code, 'APPLY_FAILED_RESTORED');
  assert.strictEqual(rec.result.restored_generation, 'snap.tar.gz');
  assert.strictEqual(rec.result.network_state, 'unverified');
  const hot = A.viewTask({action:'apply', state:'recovered',reason:'hot_reload_reverted', result:{network_issue:'rule_provider',network_state:'restricted',source_issue:'订阅 2 更新失败（HTTP 404）'}},Date.now());
  assert.strictEqual(hot.result.network_state, 'restricted');
  assert.strictEqual(hot.result.attribution.check, '规则集加载不完整');
  assert.strictEqual(hot.result.attribution.detail, '订阅 2 更新失败（HTTP 404）');
});

test('adapter: viewStatus distinguishes loaded OOM count from unknown / unreadable', () => {
  const A = load()._adapter;
  const loaded0 = A.viewStatus({ contract: 3, oom: { state: 'loaded', count: '0' } });
  assert.strictEqual(loaded0.oom_known, true);
  assert.strictEqual(loaded0.oom_count, 0);
  const loaded2 = A.viewStatus({ contract: 3, oom: { state: 'loaded', count: '2' } });
  assert.strictEqual(loaded2.oom_known, true);
  assert.strictEqual(loaded2.oom_count, 2);
  const unk = A.viewStatus({ contract: 3, oom: { state: 'unknown', count: '' } });
  assert.strictEqual(unk.oom_known, false);
  assert.strictEqual(unk.oom_count, null);
  const emptyLoaded = A.viewStatus({ contract: 3, oom: { state: 'loaded', count: '' } });
  assert.strictEqual(emptyLoaded.oom_known, false);
  assert.strictEqual(emptyLoaded.oom_count, null);
});

test('the test-only mock transport stays loadable for UI tests', () => {
  const Api = load();
  const mk = require('./mock-transport.js')(Api.ApiError);
  const t = mk.createMockTransport();
  assert.strictEqual(t.kind, 'mock');
});

test('v1.5.0 embedded transport: host session read per call, host ubus path, logout never destroys it', async () => {
  const Api = load();
  let host = 'H1';
  const u = fakeUbus((sid, obj, m) => {
    if (obj === 'homenet' && m === 'status') return sid === host && sid ? H({ ok: true, contract: 3, contract_max: 3 }) : DENIED;
    if (obj === 'session' && m === 'access') return DENIED;
    if (obj === 'session' && m === 'destroy') return OK({});
    return { result: [3] };
  });
  const t = Api.createRpcTransport({ fetch: u.fetch, endpoint: '/ubus/', session: () => host });
  assert.strictEqual(t.embedded, true);
  assert.strictEqual(t.isAuthed(), true);
  await t.invoke('status', {});
  host = 'H2';                             /* the host page renewed its session: the next call follows it */
  await t.invoke('status', {});
  assert.deepStrictEqual(u.calls.filter((c) => c.body.params[1] === 'homenet').map((c) => c.body.params[0]), ['H1', 'H2']);
  assert.ok(u.calls.every((c) => c.url === '/ubus/'));
  await t.logout();
  assert.ok(!u.calls.some((c) => c.body.params[2] === 'destroy'), 'the host page owns the session');
  host = '';
  await assert.rejects(t.invoke('status', {}), (e) => e.code === 'E_AUTH');
});
test('adapter v1.5.0 E: untouched pools / nodes round-trip; edits write only what changed', () => {
  const A = load()._adapter;
  const raw = { schema_version: 1, airports: [{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'u1' }],
    self_nodes: [{ id: 'n1', region: 'HK', node_ref: 'r1', mode: 'direct', via: null, label: 'A' }, { id: 'n2', region: 'JP', node_ref: 'r2', mode: 'relay', via: { role: 'standard' } }],
    self_pools: [{ id: 'p1', members: ['n1'], strategy: 'fallback', label: 'P' }, { id: 'p2', members: ['n2'] }, { id: 'p4', label: 'p4', members: ['n1'] }], general: { default_landing_pool: 'p1' } };
  const v = A.viewIntent(raw, []);
  const same = JSON.parse(JSON.stringify(A.wireIntent(JSON.parse(JSON.stringify(v)), raw, v)));
  assert.deepStrictEqual(same.self_pools, raw.self_pools, 'pools byte-identical when untouched');
  assert.deepStrictEqual(same.self_nodes, raw.self_nodes, 'nodes untouched (role via kept)');
  const e = JSON.parse(JSON.stringify(v));
  e.self_pools.push({ id: 'p3', label: 'p3', mode: 'direct', nodes: ['n1', 'n2'], strategy: 'url-test' });
  e.self_pools[1].label = 'Two';
  e.self_nodes[0].region = 'SG';
  e.subs[0].role = 'low_cost';
  const w = JSON.parse(JSON.stringify(A.wireIntent(e, raw, v)));
  assert.deepStrictEqual(w.self_pools, [{ id: 'p1', members: ['n1'], strategy: 'fallback', label: 'P' }, { id: 'p2', members: ['n2'], label: 'Two' }, { id: 'p4', members: ['n1'] }, { id: 'p3', members: ['n1', 'n2'], strategy: 'url-test' }]);
  assert.deepStrictEqual(w.self_nodes[0], { id: 'n1', region: 'SG', node_ref: 'r1', mode: 'direct', via: null, label: 'A' });
  assert.deepStrictEqual(w.self_nodes[1], raw.self_nodes[1], 'other node untouched');
  assert.strictEqual(w.airports[0].role, 'low_cost');
});
test('adapter: a relay pool reached by front role carries viaRole (v1.6.0 adoption shape)', () => {
  const A = load()._adapter;
  const raw = { schema_version: 1, airports: [{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'u1' }],
    self_nodes: [{ id: 'a', region: 'HK', node_ref: 'r', mode: 'relay', via: { role: 'standard' } },
      { id: 'b', region: 'US', node_ref: 'r2', mode: 'relay', via: { role: 'standard' } },
      { id: 'c', region: 'HK', node_ref: 'r', mode: 'relay', via: { role: 'low_cost' } },
      { id: 'd', region: 'JP', node_ref: 'r3', mode: 'relay', via: { airport: 's1' } }],
    self_pools: [{ id: 'land', members: ['a', 'b'] }, { id: 'land_low', members: ['c'] }, { id: 'mix', members: ['a', 'c'] }, { id: 'up', members: ['d'] }], general: {} };
  const v = A.viewIntent(raw, []);
  assert.deepStrictEqual(v.self_pools.map((p) => [p.id, p.via, p.viaRole || '']), [['land', 'role:standard', 'standard'], ['land_low', 'role:low_cost', 'low_cost'], ['mix', '', ''], ['up', 's1', '']]);
});

test('v2.0.0 fresh setup: createIntent atomically initializes with one standard subscription', async () => {
  const Api = load();
  let sent = null;
  const u = fakeUbus((sid, obj, m, params) => {
    if (obj === 'session') return OK({ ubus_rpc_session: 'S1' });
    if (m === 'secret_batch') { sent = params; return H({ ok: true, revision: 1 }); }
    return { result: [3] };
  });
  const api = Api.createApiClient(Api.createRpcTransport({ fetch: u.fetch }), {});
  await api.login('root', 'pw');
  const r = await api.createIntent({ id: 'sub_a', ref: 'sub_a_url', label: 'Home', url: 'https://test.example.invalid/sub' });
  assert.strictEqual(r.revision, 1);
  assert.deepStrictEqual(sent.items, [{ref:'sub_a_url',type:'url',value:'https://test.example.invalid/sub'}]);
  assert.strictEqual(sent.initial.schema_version, 1);
  const subs = Object.keys(sent.initial).filter(k => k !== 'schema_version');
  assert.strictEqual(subs.length, 1);
  const list = sent.initial[subs[0]];
  assert.strictEqual(list.length, 1);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(list[0])), { id: 'sub_a', role: 'standard', priority: 1, subscription_ref: 'sub_a_url', label: 'Home' });
  assert.ok(!JSON.stringify(sent.initial).includes('https://'), 'the URL never enters the intent document');
});

test('v2.1.0 adapter: rule sets round-trip (inline url or vault ref) and relay via auto / region', () => {
  const A = load()._adapter;
  const raw = { schema_version: 1, airports: [{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'u1' }, { id: 's2', role: 'low_cost', priority: 2, subscription_ref: 'u2' }],
    self_nodes: [{ id: 'a', region: 'HK', node_ref: 'r', mode: 'relay', via: { airport: 's1' } }],
    self_pools: [{ id: 'land', members: ['a'] }], general: {},
    rule_sets: [{ id: 'ads', behavior: 'domain', format: 'text', url: 'https://rules.example.invalid/ads.txt' }, { id: 'priv', behavior: 'classical', format: 'yaml', url_ref: 'rs_priv' }],
    custom_rules: [{ type: 'RULE-SET', value: 'ads', target: 'REJECT', late: true }] };
  const v = A.viewIntent(raw, [{ ref: 'rs_priv', host_masked: 'p***.invalid' }]);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(v.rule_sets.map((s) => [s.id, s.host, !!s.url, s.url_ref]))), [['ads', 'rules.example.invalid', true, ''], ['priv', 'p***.invalid', false, 'rs_priv']]);
  const orig = A.viewIntent(raw, []);
  const nv = JSON.parse(JSON.stringify(orig));
  nv.rule_sets.push({ id: 'dl', label: '', behavior: 'classical', format: 'text', url: 'https://rules.example.invalid/dl.list', url_ref: '', interval_s: 0, host: '' });
  nv.self_pools[0].via = 'role:standard';
  let w = A.wireIntent(nv, raw, orig);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(w.rule_sets[2])), { id: 'dl', behavior: 'classical', format: 'text', url: 'https://rules.example.invalid/dl.list' });
  assert.deepStrictEqual(JSON.parse(JSON.stringify(w.rule_sets[1])), { id: 'priv', behavior: 'classical', format: 'yaml', url_ref: 'rs_priv' });
  assert.deepStrictEqual(JSON.parse(JSON.stringify(w.self_nodes[0].via)), { role: 'standard' });
  const nv2 = JSON.parse(JSON.stringify(orig));
  nv2.self_nodes[0].via = { region: 'HK' };
  w = A.wireIntent(nv2, raw, orig);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(w.self_nodes[0].via)), { region: 'HK' });
  assert.strictEqual(JSON.stringify(w.rule_sets), JSON.stringify(raw.rule_sets), 'untouched rule sets keep the raw document');
});

test('v2.1.1 adapter: AI / high-quality IP split view and write-back (fail_closed pairs with REJECT, relaxed with PROXY)', () => {
  const A = load()._adapter;
  const raw = { schema_version: 1, airports: [{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'u1' }],
    self_nodes: [{ id: 'a', region: 'US', node_ref: 'r', mode: 'direct', via: null }], self_pools: [{ id: 'p1', members: ['a'] }, { id: 'p2', members: ['a'] }],
    general: {}, sensitive: { ai: { pools: ['p1'], fail_closed: false, fallback: 'PROXY' }, hq_ip: { pools: ['p1'], fail_closed: false, fallback: 'PROXY' } } };
  const v = A.viewIntent(raw, []);
  assert.strictEqual(JSON.stringify(v.sensitive), JSON.stringify({ ai: { pools: ['p1'], fail_closed: false }, hq_ip: { pools: ['p1'], fail_closed: false } }));
  assert.strictEqual(JSON.stringify(A.wireIntent(JSON.parse(JSON.stringify(v)), raw, v).sensitive), JSON.stringify(raw.sensitive), 'untouched: raw kept');
  const e = JSON.parse(JSON.stringify(v));
  e.sensitive.ai.fail_closed = true; e.sensitive.ai.pools = ['p1', 'p2'];
  const w = JSON.parse(JSON.stringify(A.wireIntent(e, raw, v)));
  assert.deepStrictEqual(w.sensitive.ai, { pools: ['p1', 'p2'], fail_closed: true, fallback: 'REJECT' });
  assert.deepStrictEqual(w.sensitive.hq_ip, { pools: ['p1'], fail_closed: false, fallback: 'PROXY' }, 'only the edited group changes');
  const none = A.viewIntent({ schema_version: 1, airports: [], self_nodes: [], self_pools: [], general: {} }, []);
  assert.strictEqual(JSON.stringify(none.sensitive), JSON.stringify({ ai: { pools: [], fail_closed: true }, hq_ip: { pools: [], fail_closed: true } }), 'absent = backend default (fail closed)');
});

test('task polling follows visibility, recovers after disconnect and releases listeners', async () => {
  const timers = new Map();
  const listeners = new Set();
  const document = {
    hidden: false,
    addEventListener: (_, fn) => listeners.add(fn),
    removeEventListener: (_, fn) => listeners.delete(fn)
  };
  let id = 0;
  const Api = load({
    document,
    setTimeout(fn, delay) { timers.set(++id, { fn, delay }); return id; },
    clearTimeout(key) { timers.delete(key); }
  });
  const pending = [];
  const updates = [];
  let streams = 0;
  const api = Api.createApiClient({
    invoke: () => new Promise((resolve, reject) => pending.push({ resolve, reject })),
    subscribe() { streams++; return () => { streams--; }; }
  });
  const closeStream = api.subscribeTask('ordinary', () => {});
  assert.equal(streams, 1);
  closeStream();
  const settle = () => new Promise(resolve => setImmediate(resolve));
  function visibility(hidden) { document.hidden = hidden; for (const fn of listeners) fn(); }
  function delay() {
    assert.equal(timers.size, 1);
    return [...timers.values()][0].delay;
  }
  function fire() {
    const [key, timer] = [...timers][0];
    timers.delete(key);
    timer.fn();
  }
  let stages;
  const stop = api.subscribeTask('fixture', (s, e) => {
    updates.push(e ? e.code : s.state);
    if (s) stages = Array.from(s.list_stage_ms);
  }, { poll: true });
  assert.equal(streams, 0);
  pending.shift().resolve({ task_id: 'fixture', state: 'running', list_stage_ms: [110, 20] });
  await settle();
  assert.equal(delay(), 1000);
  visibility(true);
  assert.equal(delay(), 2000);
  visibility(false);
  assert.equal(timers.size, 0);
  visibility(true);
  visibility(false);
  assert.equal(pending.length, 1);
  pending.shift().reject(Object.assign(new Error('offline'), { code: 'E_TRANSPORT' }));
  await settle();
  assert.equal(delay(), 1000);
  assert.deepEqual(stages, [110, 20]);
  fire();
  pending.shift().resolve({ task_id: 'fixture', state: 'succeeded', list_stage_ms: [110, 75, 410, 255] });
  await settle();
  assert.deepEqual(stages, [110, 75, 410, 255]);
  assert.deepEqual(updates, ['running', 'E_TRANSPORT', 'ok']);
  assert.equal(updates[1], 'E_TRANSPORT');
  assert.equal(timers.size, 0);
  assert.equal(listeners.size, 0);
  stop();
  const cancel = api.subscribeTask('other', () => assert.fail('late response'), { poll: true });
  cancel();
  pending.shift().resolve({ state: 'running' });
  await settle();
  assert.equal(timers.size, 0);
  assert.equal(listeners.size, 0);
});

test('All client modes keep authorized LAN traffic on the home link across fallback choices', () => {
  const ctx = { window: {} };
  vm.runInNewContext(fs.readFileSync(path.join(P.WWW, 'qr.js'), 'utf8'), ctx);
  const profile = { name: 'HomeOnly', node: '', probe: 'https://example.org' };
  for (const mode of ['smart', 'all', 'pick']) {
    for (const fallback of [false, true]) {
      const yaml = ctx.window.portableProfile(profile, mode, fallback, new Set(['telegram']), ['192.168.50.10/32', 'fd00::1/128']);
      const rules = yaml.split('rules:\n')[1].trim().split('\n').map(s => JSON.parse(s.trim().slice(2)));
      const home = fallback ? 'HomeNet' : 'HomeOnly';
      assert.deepStrictEqual(rules.slice(0, 2), [
        'IP-CIDR,192.168.50.10/32,HomeOnly,no-resolve', 'IP-CIDR6,fd00::1/128,HomeOnly,no-resolve'
      ]);
      assert.strictEqual(yaml.includes('"proxies":["HomeOnly","DIRECT"]'), fallback);
      assert.strictEqual(rules.at(-1), 'MATCH,' + (mode === 'pick' ? 'DIRECT' : home));
      if (mode === 'pick') assert.ok(rules.includes('GEOSITE,telegram,' + home));
      if (mode === 'smart') assert.ok(rules.includes('GEOIP,CN,DIRECT'));
    }
  }
});

test('Concurrent status reads share a request without retaining a stale response', async () => {
  let count=0;
  const api=load().createApiClient({invoke:async m=>{assert.strictEqual(m,'status');count++;return {ok:true,capabilities:{}};}},{});
  await Promise.all([api.getStatus(),api.getStatus()]);
  assert.strictEqual(count,1);
  await api.getStatus();
  assert.strictEqual(count,2);
});

test('getIntent reuses metadata from the same snapshot; only absent metadata needs another read', async () => {
  const Api = load();
  let extra = 0;
  const items = [{ ref: 'sub_main', type: 'url', configured: true, fingerprint: '11112222' }];
  let meta = items;
  const u = fakeUbus((sid, obj, m) => {
    if (obj === 'session') return OK({ ubus_rpc_session: 'S1' });
    if (m === 'intent_get') return H({ ok: true, revision: 3, intent: {}, secrets_meta: meta });
    if (m === 'secret_list') { extra++; return H({ ok: true, secrets: items }); }
    return { result: [3] };
  });
  const api = Api.createApiClient(Api.createRpcTransport({ fetch: u.fetch }), {});
  await api.login('root', 'pw');
  assert.strictEqual((await api.getIntent()).secrets.items[0].fp, '11112222');
  meta = [];
  assert.strictEqual((await api.getIntent()).secrets.items.length, 0);
  assert.strictEqual(extra, 0);
  meta = undefined;
  assert.strictEqual((await api.getIntent()).secrets.items[0].ref, 'sub_main');
  assert.strictEqual(extra, 1);
});

test('Single-hop paths: automatic members and mixed paths survive draft round trips', () => {
  const {viewIntent,wireIntent}=load()._adapter;
  const raw={airports:[],general:{default_landing_pool:'both'},self_nodes:[
    {id:'one',region:'HK',mode:'direct',via:null},
    {id:'two',region:'JP',mode:'relay',via:{front_group:'home'}}],
    front_groups:[{id:'home',members:['node:one'],fallback:'reject'}],
    self_pools:[{id:'both',members:['one','two']},{id:'jp',members:[],auto:{region:'JP'}}],
    exit_groups:[{id:'music',members:['pool:jp'],fail_closed:true}]};
  const v=viewIntent(raw,[]),d=JSON.parse(JSON.stringify(v));
  assert.equal(d.self_pools[0].mode,'mixed');
  assert.deepStrictEqual(d.self_pools[1].nodes,['two']);
  d.self_pools[0].label='New';
  d.exit_groups[0].fail_closed=false;
  const doc=JSON.parse(JSON.stringify(wireIntent(d,raw,v)));
  assert.deepStrictEqual(doc.self_nodes,raw.self_nodes);
  assert.deepStrictEqual(doc.self_pools[1],raw.self_pools[1]);
  assert.deepStrictEqual(doc.front_groups,raw.front_groups);
  assert.equal(doc.exit_groups[0].fail_closed,false);
});
