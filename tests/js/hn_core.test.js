'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { load, loadMock, fakeUbus } = require('./load.js');

const SID_A = 'a'.repeat(32);
const SID_B = 'b'.repeat(32);
const NULL_SID = '0'.repeat(32);

function loginOk(sids) {
	let i = 0;
	return () => ({ result: [0, { ubus_rpc_session: sids[Math.min(i++, sids.length - 1)] }] });
}

test('session id lives only in the client closure', async () => {
	const HN = load();
	const login = loginOk([SID_A]);
	const ub = fakeUbus((o, m) => (o === 'session' ? login() : { result: [0, { ok: true, schema_version: 1, method: m }] }));
	let asked = 0;
	const c = HN.createQwrtClient({ fetch: ub.fetch, onAuthRequired: () => { asked++; return { username: 'root', password: 'pw-canary' }; } });
	const api = HN.createApi(c);
	const r = await api.status();
	assert.equal(r.ok, true);
	assert.equal(asked, 1);
	assert.equal(ub.log[0].sid, NULL_SID);
	assert.equal(ub.log[1].sid, SID_A);
	// Not reachable from the client or the adapter objects.
	const seen = JSON.stringify([c, api, Object.keys(c), Object.keys(api)]);
	assert.ok(!seen.includes(SID_A));
	for (const v of Object.values(c)) if (typeof v === 'function' && v.length === 0 && v !== c.signOut) assert.notEqual(v(), SID_A);
	// Never placed in the URL; login password not sent again afterwards.
	assert.ok(ub.log.every((e) => e.url === '/ubus' && !e.url.includes(SID_A)));
	assert.ok(!JSON.stringify(ub.log.slice(1).map((e) => e.params)).includes('pw-canary'));
	assert.equal(c.state(), 'active');
});

// rpcd-like fake: live sessions, per-method ACL denial, session.access.
function rpcdLike(opts) {
	const o = Object.assign({ deny: [], accessBroken: false }, opts);
	const live = new Set();
	let n = 0;
	const ub = fakeUbus((object, method, params, sid) => {
		if (object === 'session' && method === 'login') {
			const s = [SID_A, SID_B, 'c'.repeat(32)][n++];
			live.add(s);
			return { result: [0, { ubus_rpc_session: s }] };
		}
		if (!live.has(sid)) return { error: { code: -32002, message: 'Access denied' } };
		if (object === 'session' && method === 'access') {
			if (o.accessBroken) return { error: { code: -32002, message: 'Access denied' } };
			return { result: [0, { access: o.deny.indexOf(params.function) < 0 }] };
		}
		if (o.deny.indexOf(method) >= 0) return { error: { code: -32002, message: 'Access denied' } };
		return { result: [0, { ok: true, schema_version: 1, method }] };
	});
	return { ub, live, o };
}

function client(HN, ub, prompts) {
	return HN.createQwrtClient({ fetch: ub.fetch, onAuthRequired: (retry) => { prompts.push(retry); return { username: 'root', password: 'x' }; } });
}

test('expired session: session.access also -32002 -> one re-login, one retry, old sid dropped', async () => {
	const HN = load();
	const { ub, live } = rpcdLike();
	const prompts = [];
	const c = client(HN, ub, prompts);
	const api = HN.createApi(c);
	assert.equal((await api.status()).ok, true);
	live.clear(); // server-side session timeout
	const r = await api.status();
	assert.equal(r.ok, true);
	assert.equal(c.state(), 'active');
	assert.deepEqual(ub.log.map((e) => [e.object, e.method, e.sid]), [
		['session', 'login', NULL_SID], ['homenet', 'status', SID_A],
		['homenet', 'status', SID_A], ['session', 'access', SID_A],
		['session', 'login', NULL_SID], ['homenet', 'status', SID_B]
	]);
	assert.deepEqual(ub.log[3].params, { scope: 'ubus', object: 'homenet', function: 'status' });
	assert.deepEqual(prompts, [false, false]);
});

test('ACL denial with a valid session: UI_DENIED, session kept, no login prompt', async () => {
	const HN = load();
	const { ub } = rpcdLike({ deny: ['task_start_apply'] });
	const prompts = [];
	const c = client(HN, ub, prompts);
	const api = HN.createApi(c);
	assert.equal((await api.status()).ok, true);
	for (let i = 0; i < 3; i++)
		assert.deepEqual(await api.startApply(), { ok: false, code: 'UI_DENIED', detail: null });
	assert.equal((await api.status()).ok, true);
	assert.deepEqual(prompts, [false], 'only the initial login');
	assert.equal(c.state(), 'active');
	assert.ok(ub.log.slice(1).every((e) => e.sid === SID_A), 'every call keeps the original session');
	assert.equal(ub.log.filter((e) => e.method === 'login').length, 1);
});

test('ACL denial on the very first call (fresh session) never loops', async () => {
	const HN = load();
	const { ub } = rpcdLike({ deny: ['audit'] });
	const prompts = [];
	const api = HN.createApi(client(HN, ub, prompts));
	assert.equal((await api.audit()).code, 'UI_DENIED');
	assert.equal((await api.audit()).code, 'UI_DENIED');
	assert.deepEqual(prompts, [false]);
});

test('denied again with a fresh session after expiry: UI_DENIED, no second re-login', async () => {
	const HN = load();
	const { ub, live, o } = rpcdLike();
	const prompts = [];
	const api = HN.createApi(client(HN, ub, prompts));
	assert.equal((await api.status()).ok, true);
	live.clear();
	o.deny.push('task_start_sync');
	assert.equal((await api.startSync()).code, 'UI_DENIED');
	assert.deepEqual(prompts, [false, false]);
	assert.equal((await api.startSync()).code, 'UI_DENIED');
	assert.deepEqual(prompts, [false, false]);
});

test('client-side timeout aborts a hung request and never re-sends it', async () => {
	const HN = load();
	const seen = [];
	const fetch = (url, init) => {
		const msg = JSON.parse(init.body);
		seen.push(msg.params[2]);
		if (msg.params[2] === 'login')
			return Promise.resolve({ json: async () => ({ result: [0, { ubus_rpc_session: SID_A }] }) });
		return new Promise((_ok, no) => init.signal.addEventListener('abort', () => { seen.push('aborted'); no(new Error('abort')); }));
	};
	const c = HN.createQwrtClient({ fetch, timeoutMs: 50, onAuthRequired: () => ({ username: 'u', password: 'p' }) });
	const r = await HN.createApi(c).startProbe();
	assert.equal(r.code, 'UI_TIMEOUT');
	await new Promise((ok) => setTimeout(ok, 120));
	assert.deepEqual(seen, ['login', 'task_start_probe', 'aborted']);

	const rpc = { declare: () => () => new Promise(() => {}) };
	const r2 = await HN.createApi(HN.createLuci2Client({ rpc, timeoutMs: 50 })).status();
	assert.equal(r2.code, 'UI_TIMEOUT');
});

test('concurrent calls share one login; cancelled login gives UI_AUTH_REQUIRED', async () => {
	const HN = load();
	const login = loginOk([SID_A]);
	const ub = fakeUbus((o, m) => (o === 'session' ? login() : { result: [0, { ok: true, schema_version: 1, method: m }] }));
	let asked = 0;
	const c = HN.createQwrtClient({ fetch: ub.fetch, onAuthRequired: () => { asked++; return { username: 'u', password: 'p' }; } });
	const api = HN.createApi(c);
	const rs = await Promise.all([api.status(), api.audit(), api.snapshots()]);
	assert.ok(rs.every((r) => r.ok));
	assert.equal(asked, 1);

	const c2 = HN.createQwrtClient({ fetch: ub.fetch, onAuthRequired: () => null });
	assert.equal((await HN.createApi(c2).status()).code, 'UI_AUTH_REQUIRED');
	assert.equal(c2.state(), 'signed_out');
});

test('failed login is retried at most three times', async () => {
	const HN = load();
	const ub = fakeUbus(() => ({ result: [6] }));
	const flags = [];
	const c = HN.createQwrtClient({ fetch: ub.fetch, onAuthRequired: (retry) => { flags.push(retry); return { username: 'u', password: 'p' }; } });
	assert.equal((await HN.createApi(c).status()).code, 'UI_AUTH_REQUIRED');
	assert.deepEqual(flags, [false, true, true]);
});

test('parseReply prefers code, falls back to error, maps ubus status', () => {
	const HN = load();
	assert.deepEqual(HN.parseReply({ ok: false, code: 'E_BUSY', error: 'E_OTHER', detail: 'd' }), { ok: false, code: 'E_BUSY', detail: 'd' });
	assert.deepEqual(HN.parseReply({ ok: false, error: 'E_PENDING_TX', detail: 'x' }), { ok: false, code: 'E_PENDING_TX', detail: 'x' });
	assert.equal(HN.parseReply({ ok: false }).code, 'UI_UNKNOWN_ERROR');
	assert.equal(HN.parseReply({ ok: true, schema_version: 2 }).code, 'UI_SCHEMA_MISMATCH');
	assert.equal(HN.parseReply({ ok: true, schema_version: 1, x: 1 }).data.x, 1);
	assert.equal(HN.parseReply({ ok: true, code: 'E_X' }).ok, true);
	assert.equal(HN.parseReply(6).code, 'UI_DENIED');
	assert.equal(HN.parseReply(3).code, 'UI_NOT_INTEGRATED');
	assert.equal(HN.parseReply(null).code, 'UI_BAD_RESPONSE');
	assert.equal(HN.parseReply([1]).code, 'UI_BAD_RESPONSE');
});

test('adapter validates task_id and limits rollback to listed snapshots', async () => {
	const HN = load();
	const calls = [];
	const t = { call: async (o, m, p) => { calls.push([m, p]); return { ok: true, schema_version: 1 }; } };
	const api = HN.createApi(t);
	assert.equal((await api.taskStatus('bad')).code, 'UI_INVALID_TASK_ID');
	assert.equal((await api.taskStatus('t-20260101T000000Z-0000000a')).ok, true);
	const listing = { snapshots: [{ name: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', size: 1 }] };
	assert.equal((await api.startRollback('openclash-backup-../../x.tar.gz', listing)).code, 'UI_INVALID_SNAPSHOT');
	assert.equal((await api.startRollback(listing.snapshots[0].name, null)).code, 'UI_INVALID_SNAPSHOT');
	assert.equal((await api.startRollback(listing.snapshots[0].name, listing)).ok, true);
	assert.deepEqual(calls, [
		['task_status', { task_id: 't-20260101T000000Z-0000000a' }],
		['task_start_rollback', { snapshot: listing.snapshots[0].name }]
	]);
	// Planned methods never reach the real transport; call() only reaches
	// registered non-task methods.
	assert.equal((await api.pending('task_start_vps_deploy')).code, 'UI_NOT_INTEGRATED');
	assert.equal((await api.pending('status')).code, 'UI_NOT_INTEGRATED');
	assert.equal((await api.call('task_start_vps_deploy')).code, 'UI_NOT_INTEGRATED');
	assert.equal((await api.call('task_start_apply')).code, 'UI_NOT_INTEGRATED');
	assert.equal((await api.call('bogus')).code, 'UI_NOT_INTEGRATED');
	assert.equal(calls.length, 2);
});

test('single switch point: real by default, development transport only when loaded', async () => {
	const HN = load();
	const ub = fakeUbus(() => ({ result: [0, { ok: true, schema_version: 1 }] }));
	const real = HN.pickTransport({ kind: 'qwrt', fetch: ub.fetch, onAuthRequired: () => null });
	assert.equal(real.kind, 'qwrt');
	assert.equal(HN.pickTransport({ kind: 'luci2', rpc: { declare: () => () => ({}) } }).kind, 'luci2');
	// A look-alike without dev === true is ignored.
	globalThis.HN_DEV_TRANSPORT = { call: async () => ({ ok: true }) };
	assert.equal(HN.pickTransport({ kind: 'qwrt', fetch: ub.fetch }).kind, 'qwrt');
	const mock = loadMock();
	const t = HN.pickTransport({ kind: 'qwrt', fetch: ub.fetch });
	assert.equal(t, mock);
	const api = HN.createApi(t);
	assert.equal(api.dev, true);
	assert.equal((await api.call('intent_get')).ok, true);
	assert.equal((await api.pending('task_start_vps_deploy')).code, 'UI_NOT_INTEGRATED', 'mock has no handler: ubus 3');
	// Same adapter surface for real and mock.
	const realApi = HN.createApi(real);
	assert.deepEqual(Object.keys(realApi).sort(), Object.keys(api).sort());
	// Without the mock, planned methods report "not integrated", never success.
	delete globalThis.HN_DEV_TRANSPORT;
	const back = HN.createApi(HN.pickTransport({ kind: 'qwrt', fetch: ub.fetch, onAuthRequired: () => null }));
	assert.equal(back.dev, false);
	assert.equal((await back.pending('task_start_vps_deploy')).code, 'UI_NOT_INTEGRATED');
	// PR-UI-3: task_start_vps_deploy moved from PENDING to REAL (admin); the
	// PENDING mechanism stays (empty list, still answers UI_NOT_INTEGRATED).
	assert.deepEqual(HN.PENDING_METHODS, []);
	assert.equal(HN.REAL_METHODS.length, 22); // T-C U1: + task_start_vps_cleanup (Contract v2, admin)
	assert.ok(HN.REAL_METHODS.includes('task_start_vps_deploy'));
	assert.ok(HN.REAL_METHODS.includes('task_start_vps_cleanup'));
	assert.equal(new Set(HN.REAL_METHODS).size, 22);
	assert.equal(HN.NODE_MODES, undefined, 'no hard-coded node mode list (R4=A)');
});

test('PR-UI-3: startVpsDeploy sends exactly the given params to task_start_vps_deploy; call() still refuses task_*', async () => {
	const HN = load();
	const calls = [];
	const api = HN.createApi({ call: async (o, m, p) => { calls.push([o, m, p]); return { ok: true, schema_version: 1, task_id: 't-20260101T000000Z-0000000b', state: 'queued' }; } });
	const params = { vps_id: 3, protocol: 'vless-reality', port: 443, sni: 'a.example.test', dest: 'a.example.test:443', node_name: 'n1', region: 'R1', auto_import: false, deploy_pat: 'nzp_' + 'a'.repeat(20) };
	const r = await api.startVpsDeploy(params);
	assert.equal(r.ok, true);
	assert.deepEqual(calls, [['homenet', 'task_start_vps_deploy', params]]);
	assert.equal((await api.call('task_start_vps_deploy', params)).code, 'UI_NOT_INTEGRATED');
	assert.equal((await api.pending('task_start_vps_deploy', params)).code, 'UI_NOT_INTEGRATED');
	assert.equal(calls.length, 1);
});

test('LuCI 2 client goes through rpc.declare with sorted params', async () => {
	const HN = load();
	const decl = [];
	const rpc = { declare: (d) => { decl.push(d); return (...a) => (d.method === 'task_start_apply' ? 6 : { ok: true, schema_version: 1, args: a }); } };
	const api = HN.createApi(HN.createLuci2Client({ rpc }));
	const r = await api.taskStatus('t-20260101T000000Z-0000000a');
	assert.deepEqual(r.data.args, ['t-20260101T000000Z-0000000a']);
	assert.deepEqual(decl[0], { object: 'homenet', method: 'task_status', params: ['task_id'] });
	assert.equal((await api.startApply()).code, 'UI_DENIED');
	await api.taskStatus('t-20260101T000000Z-0000000b');
	assert.equal(decl.length, 2);
});

test('can() reports access for visibility only and tolerates failure', async () => {
	const HN = load();
	const api = HN.createApi({ call: async (o, m, p) => (o === 'session' ? { access: p.function !== 'task_start_apply' } : {}) });
	assert.equal(await api.can('task_start_probe'), true);
	assert.equal(await api.can('task_start_apply'), false);
	const broken = HN.createApi({ call: async () => { throw new Error('x'); } });
	assert.equal(await broken.can('task_start_apply'), null);
	assert.equal((await broken.status()).code, 'UI_TRANSPORT');
});

test('taskPhase and byte formatting', () => {
	const HN = load();
	const ok = (d) => ({ ok: true, data: d });
	assert.equal(HN.taskPhase(ok({ state: 'running', stale: false })), 'poll');
	assert.equal(HN.taskPhase(ok({ state: 'queued', stale: true })), 'stale');
	assert.equal(HN.taskPhase(ok({ state: 'failed', stale: false })), 'final');
	// M2: a task ended by its deadline has an unknown outcome.
	assert.equal(HN.taskPhase(ok({ state: 'timed_out', stale: false, result_code: 'E_TIMEOUT' })), 'timeout');
	assert.equal(HN.taskPhase({ ok: false, code: 'E_NOT_FOUND' }), 'stop');
	assert.equal(HN.taskPhase({ ok: false, code: 'UI_TRANSPORT' }), 'poll');
	assert.equal(HN.TASK_POLL_MS, 2000);
	assert.equal(HN.fmtBytes(512), '512 B');
	assert.equal(HN.fmtBytes(20480), '20.0 KiB');
	assert.equal(HN.fmtBytes('20480'), '—');
});
