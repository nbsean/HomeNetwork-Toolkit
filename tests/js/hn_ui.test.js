'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { load, loadMock, manualTimers, flush, DIR } = require('./load.js');
const { createDocument } = require('./fake-dom.js');

const ID = 't-20260101T000000Z-0000000a';

function statusReply(pending) {
	return { ok: true, data: { tx: { pending_present: pending } } };
}

test('transaction banner disables every write button except rollback', () => {
	const HN = load();
	const doc = createDocument();
	const guard = HN.createWriteGuard();
	const banner = HN.createTxBanner(doc, guard);
	const sync = doc.createElement('button');
	const apply = doc.createElement('button');
	const rollback = doc.createElement('button');
	guard.register(sync);
	guard.register(apply);
	guard.register(rollback, { rollback: true });
	assert.equal(banner.update(statusReply(true)), true);
	assert.equal(banner.node.hidden, false);
	assert.deepEqual([sync.disabled, apply.disabled, rollback.disabled], [true, true, false]);
	assert.equal(sync.getAttribute('aria-disabled'), 'true');
	assert.equal(banner.update(statusReply(false)), false);
	assert.equal(banner.node.hidden, true);
	assert.deepEqual([sync.disabled, apply.disabled, rollback.disabled], [false, false, false]);
	// Unreadable status: state unknown, shown as such, non-rollback writes held back.
	assert.equal(banner.update({ ok: false, code: 'UI_UBUS_TIMEOUT' }), null);
	assert.equal(banner.mode(), 'unknown');
	assert.equal(banner.node.hidden, false);
	assert.match(banner.node.textContent, /事务状态未知/);
	assert.deepEqual([sync.disabled, apply.disabled, rollback.disabled], [true, true, false]);
	banner.update({ ok: true, data: {} });
	assert.equal(banner.mode(), 'unknown');
	banner.update(statusReply(false));
	assert.equal(guard.blocked(), false);
	assert.equal(banner.node.hidden, true);
	// A button denied by ACL stays disabled when the block lifts.
	const denied = doc.createElement('button');
	guard.register(denied, { denied: true });
	assert.equal(denied.disabled, true);
});

test('task bar polls every 2 s until final and shows stale as unknown', async () => {
	const HN = load();
	const doc = createDocument();
	const replies = [
		{ ok: true, schema_version: 1, task_id: ID, action: 'sync', state: 'queued', stale: false, log_tail: [] },
		{ ok: true, schema_version: 1, task_id: ID, action: 'sync', state: 'running', stale: false, log_tail: ['step'] },
		{ ok: true, schema_version: 1, task_id: ID, action: 'sync', state: 'succeeded', stale: false, result_code: 'OK', generation_id: null, log_tail: [] }
	];
	let n = 0;
	const api = HN.createApi({ call: async () => replies[n++] });
	const timers = manualTimers();
	const bar = HN.createTaskBar(doc, api, timers);
	bar.track(ID);
	await flush();
	assert.equal(bar.node.getAttribute('data-phase'), 'poll');
	assert.equal(timers.pending[0].ms, 2000);
	assert.equal(await timers.runNext(), 2000);
	assert.match(bar.node.textContent, /运行中/);
	await timers.runNext();
	assert.equal(bar.node.getAttribute('data-phase'), 'final');
	assert.match(bar.node.textContent, /成功/);
	assert.doesNotMatch(bar.node.textContent, /代际/);
	assert.equal(timers.pending.length, 0);
	assert.equal(bar.active(), false);

	n = 0;
	const staleApi = HN.createApi({ call: async () => ({ ok: true, schema_version: 1, task_id: ID, action: 'apply', state: 'running', stale: true, log_tail: [] }) });
	const bar2 = HN.createTaskBar(doc, staleApi, manualTimers());
	bar2.track(ID);
	await flush();
	assert.equal(bar2.node.getAttribute('data-phase'), 'stale');
	assert.match(bar2.node.textContent, /状态未知/);
	assert.doesNotMatch(bar2.node.textContent, /失败|离线/);
});

test('generation_id is shown only when returned', async () => {
	const HN = load();
	const doc = createDocument();
	const api = HN.createApi({ call: async () => ({ ok: true, schema_version: 1, task_id: ID, action: 'apply', state: 'succeeded', stale: false, generation_id: 'gen-1', log_tail: [] }) });
	const bar = HN.createTaskBar(doc, api, manualTimers());
	bar.track(ID);
	await flush();
	assert.match(bar.node.textContent, /代际 gen-1/);
});

test('secret input clears the field on submit and cancel', () => {
	const HN = load();
	const doc = createDocument();
	const got = [];
	let cancelled = 0;
	const s = HN.createSecretInput(doc, { onSubmit: (v) => got.push(v), onCancel: () => cancelled++ });
	const [ok, cancel] = s.node.find((n) => n.tagName === 'button');
	assert.equal(s.input.attrs.type, 'password');
	s.input.value = 'canary-secret';
	ok.click();
	assert.deepEqual(got, ['canary-secret']);
	assert.equal(s.input.value, '');
	assert.ok(!JSON.stringify(s.node.all().map((n) => n.attrs)).includes('canary-secret'));
	s.input.value = 'canary-2';
	cancel.click();
	assert.equal(s.input.value, '');
	assert.equal(cancelled, 1);
	assert.equal(got.length, 1);
	// Handler throwing still leaves the field empty.
	const s2 = HN.createSecretInput(doc, { onSubmit: () => { throw new Error('x'); } });
	s2.input.value = 'canary-3';
	assert.throws(() => s2.node.find((n) => n.tagName === 'button')[0].click());
	assert.equal(s2.input.value, '');
});

function realBackend(opts) {
	const o = Object.assign({ pending: false, deny: {}, statusFail: 0, hang: {} }, opts);
	const calls = [];
	return {
		calls,
		call: async (object, method, p) => {
			calls.push([object, method, p]);
			if (object === 'session') return { access: !o.deny[p.function] };
			if (o.hang[method]) return new Promise(() => {});
			if (method === 'status' && o.statusFail) return o.statusFail;
			const env = { ok: true, schema_version: 1, method };
			if (method === 'status') return Object.assign(env, { tx: { pending_present: o.pending, generation_id: null }, warnings: ['dmesg_unavailable'] });
			if (method === 'audit') return Object.assign(env, { summary: { pass: 1, warn: 0, fail: 0, unknown: 0 }, findings: [] });
			if (method === 'snapshots') return Object.assign(env, { total: 1, truncated: false, snapshots: [{ name: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', size: 2048, mtime: 'm' }] });
			if (method.startsWith('task_start_')) return o.pending && method !== 'task_start_rollback' ? { ok: false, schema_version: 1, error: 'E_PENDING_TX', detail: 'd' } : Object.assign(env, { task_id: ID, state: 'queued' });
			if (method === 'task_status') return Object.assign(env, { task_id: ID, action: 'rollback', state: 'succeeded', stale: false, log_tail: [] });
			return 3;
		}
	};
}

async function app(HN, backend, page) {
	const doc = createDocument();
	const mount = doc.createElement('div');
	const a = HN.createApp(mount, { api: HN.createApi(backend), page, confirm: () => true, timers: manualTimers() });
	await a.ready;
	await flush();
	return { a, mount };
}

function btn(mount, text) {
	return mount.find((n) => n.tagName === 'button' && n.textContent.includes(text))[0];
}

test('maintenance page: pending transaction leaves only rollback enabled', async () => {
	const HN = load();
	const be = realBackend({ pending: true });
	const { a, mount } = await app(HN, be, 'maint');
	assert.equal(a.banner.node.hidden, false);
	assert.equal(btn(mount, '连通性探测').disabled, true);
	assert.equal(btn(mount, '同步').disabled, true);
	assert.equal(btn(mount, '应用到现网').disabled, true);
	const rb = btn(mount, '回滚');
	assert.equal(rb.disabled, false);
	const select = mount.find((n) => n.tagName === 'select')[0];
	assert.deepEqual(select.childNodes.map((o) => o.attrs.value === undefined ? o.value : o.attrs.value).slice(1), ['openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz']);
	assert.match(mount.textContent, /2\.0 KiB/);
	select.value = 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz';
	await rb.click();
	await flush();
	assert.deepEqual(be.calls.filter((c) => c[1] === 'task_start_rollback').map((c) => c[2]), [{ snapshot: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz' }]);
	assert.ok(be.calls.some((c) => c[1] === 'task_status'));
});

test('overview renders status and audit; tabs switch without reload', async () => {
	const HN = load();
	const be = realBackend({});
	const { a, mount } = await app(HN, be);
	assert.equal(a.state.page, 'overview');
	assert.match(mount.textContent, /内核日志不可读/);
	assert.doesNotMatch(mount.textContent, /代际/);
	const tabs = mount.find((n) => n.tagName === 'a').map((n) => n.textContent);
	assert.deepEqual(tabs, ['概览', '线路与分流', '外部回连', '维护与同步']);
	// This backend does not implement intent_get (ubus 3): shown as an error,
	// never as fabricated data. inbound_export is only sent on user action.
	await a.show('routing');
	assert.match(mount.textContent, /无法读取配置/);
	await a.show('inbound');
	assert.match(mount.textContent, /绝不修改防火墙/);
	assert.ok(!be.calls.some((c) => ['inbound_export', 'inbound_rotate', 'intent_set'].includes(c[1])));
});

test('inbound tab hidden without admin access; rpcd ACL still decides calls', async () => {
	const HN = load();
	const be = realBackend({ deny: { task_start_apply: true, task_start_sync: true, task_start_rollback: true } });
	const { a, mount } = await app(HN, be, 'maint');
	const tabs = mount.find((n) => n.tagName === 'a').map((n) => n.textContent);
	assert.deepEqual(tabs, ['概览', '线路与分流', '维护与同步']);
	assert.equal(btn(mount, '应用到现网').disabled, true);
	assert.equal(btn(mount, '连通性探测').disabled, false);
	// Visibility is not the boundary: the adapter still sends the request and
	// relies on rpcd's answer.
	const denyingApi = HN.createApi({ call: async () => 6 });
	assert.equal((await denyingApi.startApply()).code, 'UI_DENIED');
	assert.ok(a);
});

test('mock transport drives the planned pages only in development', async () => {
	const HN = load();
	const mock = loadMock();
	const { a, mount } = await app(HN, mock, 'routing');
	assert.match(mount.textContent, /开发预览/);
	assert.match(mount.textContent, /pool_a/);
	await a.show('inbound');
	assert.match(mount.textContent, /l1/);
});

test('QR component: size, fixed colours, quiet zone, valid structure', () => {
	const HN = load();
	const size = fs.statSync(path.join(DIR, 'hn-qr.js')).size;
	assert.ok(size <= 5120, 'hn-qr.js is ' + size + ' B');
	assert.equal(HN.qr.BG, '#ffffff');
	assert.equal(HN.qr.FG, '#000000');
	assert.equal(HN.qr.QUIET, 4);
	// Reed-Solomon against the ISO/IEC 18004 Annex I example (1-M "01234567").
	assert.deepEqual(HN.qr.rs([32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17], 10),
		[196, 35, 39, 119, 235, 215, 231, 226, 93, 23]);
	for (const [text, ver] of [['a', 1], ['x'.repeat(17), 1], ['x'.repeat(18), 2], ['x'.repeat(100), 5], ['x'.repeat(520), 15]]) {
		const m = HN.qr.encode(text);
		assert.equal(m.length, ver * 4 + 17, text.length + ' bytes');
		// Finder pattern corners and the always-dark module.
		const n = m.length;
		for (const [x, y] of [[0, 0], [n - 1, 0], [0, n - 1], [6, 6], [8, n - 8]]) assert.equal(m[y][x], true);
		assert.equal(m[7][7], false);
	}
	assert.equal(HN.qr.encode('x'.repeat(600)), null);
	// Format bits for ECC L / mask 0 (0x77C4) read back from the top-left copy.
	const m = HN.qr.encode('hello');
	const bits = [0, 1, 2, 3, 4, 5].map((i) => m[i][8]).concat([m[7][8], m[8][8], m[8][7]], [5, 4, 3, 2, 1, 0].map((x) => m[8][x]));
	assert.equal(bits.reduce((a, b, i) => a | ((b ? 1 : 0) << i), 0), 0x77C4);
	const doc = createDocument();
	const svg = HN.createQr(doc, 'hello', 200);
	const [rect, p] = svg.childNodes;
	assert.equal(rect.attrs.fill, '#ffffff');
	assert.equal(p.attrs.fill, '#000000');
	assert.equal(svg.attrs.viewBox, '0 0 29 29');
	assert.ok(!/M[0-3] |M\d+ [0-3]h/.test(p.attrs.d), 'quiet zone stays empty');
});

test('maintenance page: unreadable status reports unknown state and keeps only rollback', async () => {
	const HN = load();
	const be = realBackend({ pending: true, statusFail: 7 });
	const { a, mount } = await app(HN, be, 'maint');
	assert.equal(a.banner.mode(), 'unknown');
	assert.match(mount.textContent, /事务状态未知/);
	assert.match(mount.textContent, /UI_UBUS_TIMEOUT/);
	assert.equal(btn(mount, '连通性探测').disabled, true);
	assert.equal(btn(mount, '同步').disabled, true);
	assert.equal(btn(mount, '应用到现网').disabled, true);
	assert.equal(btn(mount, '回滚').disabled, false);
	assert.ok(!be.calls.some((c) => /^task_start_/.test(c[1])));
});

test('hung write: timeout error in the task bar, buttons restored, single request', async () => {
	const HN = load();
	const be = realBackend({ hang: { task_start_probe: true } });
	const doc = createDocument();
	const mount = doc.createElement('div');
	const tr = { call: (o, m, p) => {
		const v = be.call(o, m, p);
		return m === 'task_start_probe' ? new Promise((ok) => setTimeout(() => ok({ ok: false, code: 'UI_TIMEOUT', detail: 'no answer' }), 30)) : v;
	} };
	const a = HN.createApp(mount, { api: HN.createApi(tr), page: 'maint', confirm: () => true, timers: manualTimers() });
	await a.ready;
	await flush();
	const probe = btn(mount, '连通性探测');
	probe.click();
	await flush();
	assert.equal(probe.disabled, true, 'busy while the request is open');
	await new Promise((ok) => setTimeout(ok, 60));
	await flush();
	assert.match(a.taskbar.node.textContent, /请求超时/);
	assert.match(a.taskbar.node.textContent, /UI_TIMEOUT/);
	assert.equal(probe.disabled, false);
	assert.equal(btn(mount, '同步').disabled, false);
	assert.equal(be.calls.filter((c) => c[1] === 'task_start_probe').length, 1);
});
