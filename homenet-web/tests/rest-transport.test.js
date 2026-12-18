// SPDX-License-Identifier: GPL-3.0-or-later
// Route B transport (createRestTransport / detectRoute) against an in-memory fetch (node --test, no deps).
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const P = require('./paths.js');

const SHIPPED = fs.readFileSync(path.join(P.WWW, 'api.js'), 'utf8');
// Static analysis depends on readable function names. Runtime tests use the built adapter.
const SRC = fs.readFileSync(path.join(P.PKG, 'assets', 'api.js'), 'utf8');
function load() {
  const ctx = { console, setTimeout, clearTimeout, JSON, Promise, Date, Math, TextDecoder, AbortController };
  ctx.globalThis = ctx; ctx.window = ctx;
  vm.createContext(ctx);
  vm.runInContext(SHIPPED, ctx, { filename: 'api.js' });
  return ctx.HomeNetApi;
}
const TOKEN = 'a'.repeat(64);

function fakeFetch(handler) {
  const calls = [];
  const f = async (url, init) => {
    calls.push({ url, init });
    const r = handler(url, init || {});
    return {
      status: r.status || 200, ok: (r.status || 200) < 300,
      json: async () => r.json, body: r.chunks ? stream(r.chunks) : null
    };
  };
  f.calls = calls;
  return f;
}
function stream(chunks) {
  let i = 0;
  const enc = new TextEncoder();
  return { getReader: () => ({ read: async () => (i < chunks.length ? { value: enc.encode(chunks[i++]), done: false } : { value: undefined, done: true }) }) };
}

test('rest: login checks the token with status; token only in the Authorization header', async () => {
  const Api = load();
  const f = fakeFetch((url, init) => (init.headers && init.headers.Authorization === 'Bearer ' + TOKEN
    ? { json: { ok: true, method: 'status', envelope: { v: 1, ok: true, code: 'ok' } } } : { status: 401, json: { ok: false, code: 'E_AUTH', envelope: { v: 1, ok: false, code: 'E_AUTH' } } }));
  const t = Api.createRestTransport({ fetch: f });
  await assert.rejects(t.login('', 'short'), (e) => e.code === 'E_AUTH');
  assert.strictEqual(f.calls.length, 0, 'a short token is refused locally');
  await assert.rejects(t.login('', 'b'.repeat(64)), (e) => e.code === 'E_AUTH');
  assert.strictEqual(t.isAuthed(), false);
  await t.login('', TOKEN);
  assert.strictEqual(t.isAuthed(), true);
  const last = f.calls[f.calls.length - 1];
  assert.strictEqual(last.url, 'api/v1/call/status');
  assert.ok(!last.url.includes(TOKEN) && !last.init.body.includes(TOKEN), 'token never in URL or body');
  assert.strictEqual(last.init.credentials, 'omit');
  await t.logout();
  assert.strictEqual(t.isAuthed(), false);
  await assert.rejects(t.invoke('status', {}), (e) => e.code === 'E_AUTH');
});

test('rest: a 401 mid-session drops the token and maps to E_AUTH; business errors keep their code and envelope', async () => {
  const Api = load();
  let deny = false;
  const f = fakeFetch((url) => {
    if (deny) return { status: 401, json: { ok: false, code: 'E_AUTH', envelope: { v: 1, ok: false, code: 'E_AUTH' } } };
    if (url.endsWith('/task_start_sync')) return { json: { ok: false, code: 'E_BUSY', detail_code: 'task_busy', envelope: { v: 1, ok: false, code: 'E_BUSY', detail_code: 'task_busy' } } };
    return { json: { ok: true, envelope: { v: 1, ok: true, code: 'ok' } } };
  });
  const t = Api.createRestTransport({ fetch: f });
  await t.login('', TOKEN);
  await assert.rejects(t.invoke('task_start_sync', {}), (e) => e.code === 'E_BUSY' && e.detail_code === 'task_busy');
  deny = true;
  await assert.rejects(t.invoke('status', {}), (e) => e.code === 'E_AUTH');
  assert.strictEqual(t.isAuthed(), false);
});

test('rest: SSE events split across chunks are parsed in order and stop at a terminal state', async () => {
  const Api = load();
  const ev = (state) => 'event: status\ndata: {"ok":true,"task_id":"t-1","action":"sync","state":"' + state + '","log_tail":[]}\n\n';
  const all = ev('running') + ev('running') + ev('succeeded');
  const chunks = [all.slice(0, 17), all.slice(17, 120), all.slice(120)];
  const f = fakeFetch((url) => (url.includes('/events') ? { chunks } : { json: { ok: true, envelope: { v: 1, ok: true, code: 'ok' } } }));
  const t = Api.createRestTransport({ fetch: f });
  await t.login('', TOKEN);
  const seen = await new Promise((resolve) => {
    const out = [];
    t.subscribe('t-1', (s, e) => { out.push(e ? 'ERR' : s.state); if (s && s.state !== 'running') resolve(out); });
  });
  assert.deepStrictEqual(Array.from(seen), ['running', 'running', 'ok']);
  const sse = f.calls.find((c) => c.url.includes('/events'));
  assert.strictEqual(sse.url, 'api/v1/tasks/t-1/events');
  assert.strictEqual(sse.init.headers.Authorization, 'Bearer ' + TOKEN);
});

test('route detection: only {ok:true, route:"b"} selects Route B; 404, errors and other JSON stay on /ubus', async () => {
  const Api = load();
  assert.strictEqual(await Api.detectRoute(fakeFetch(() => ({ json: { ok: true, route: 'b' } }))), 'b');
  assert.strictEqual(await Api.detectRoute(fakeFetch(() => ({ status: 404, json: null }))), 'a');
  assert.strictEqual(await Api.detectRoute(fakeFetch(() => ({ json: { ok: true } }))), 'a');
  assert.strictEqual(await Api.detectRoute(async () => { throw new Error('offline'); }), 'a');
});

test('rest transport source never touches storage, cookies or the URL with the token', () => {
  const m = SRC.match(/function createRestTransport[\s\S]*?\n  \}\n/);
  assert.ok(m, 'createRestTransport not found');
  assert.doesNotMatch(m[0], /localStorage|sessionStorage|document\.cookie|EventSource|\?token=|location\./);
});

test('early SSE EOF reads only the accepted task and stops on stale, completion or expiry', async () => {
  for (const end of ['done','stale','expired']) {
    const Api=load(),id='t-20260101T000000Z-00000012';
    const reply={ok:true,envelope:{v:1,ok:true,code:'ok'}};
    const record={...reply,task_id:id,action:'apply',state:'queued',log_tail:[]};
    const f=fakeFetch((url,init)=>{
      if(url.endsWith('/events')) return {chunks:['data: '+JSON.stringify(record)+'\n\n']};
      if(url.endsWith('/task_status')) {
        assert.deepEqual(JSON.parse(init.body),{task_id:id});
        return {json:end==='expired'?{ok:false,code:'E_NOT_FOUND',envelope:{v:1,ok:false,code:'E_NOT_FOUND'}}:{...record,state:end==='done'?'succeeded':'running',stale:end==='stale'}};
      }
      assert.ok(url.endsWith('/status'));
      return {json:reply};
    });
    const api=Api.createApiClient(Api.createRestTransport({fetch:f}));
    await api.login('',TOKEN);
    const seen=[];
    await new Promise(resolve=>api.subscribeTask(id,(s,e)=>{
      seen.push(e?.code||s.state);
      if(e?e.code!=='E_TRANSPORT':s.state!=='running')resolve();
    },{interval_ms:1}));
    assert.deepEqual(seen,['running','E_TRANSPORT',end==='expired'?'E_NOT_FOUND':end==='stale'?'failed':'ok']);
    assert.equal(f.calls.length,3);
  }
});
