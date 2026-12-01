'use strict';
// PR-UI-4 developer tests: snapshot time formatter (UTC), NEZHA_UNKNOWN
// outcome mapping, pull button gating, snapshot cards, metric strip.
const test = require('node:test');
const assert = require('node:assert/strict');
const { load, manualTimers, flush } = require('./load.js');
const { createDocument } = require('./fake-dom.js');

const ID = 't-20260101T000000Z-0000000a';

test('fmtTime: backend, RFC3339 and epoch inputs, offsets folded into UTC', () => {
	const HN = load();
	const f = HN.fmtTime;
	assert.equal(f('2026-01-02 00:00:00.000000000 +0000'), '2026-01-02 00:00');
	assert.equal(f('2026-01-02 08:30:59.123456789 +0800'), '2026-01-02 00:30');
	assert.equal(f('2026-01-01 23:15:00.000000000 -0700'), '2026-01-02 06:15');
	assert.equal(f('2026-01-02 00:05:00 +0530'), '2026-01-01 18:35');
	assert.equal(f('2026-03-04T05:06:07Z'), '2026-03-04 05:06');
	assert.equal(f('2026-03-04T05:06:07.5+02:00'), '2026-03-04 03:06');
	assert.equal(f('2026-12-31T23:59:59-01:00'), '2027-01-01 00:59');
	assert.equal(f(1767312000), '2026-01-02 00:00');
	assert.equal(f('1767312000'), '2026-01-02 00:00');
	for (const x of ['2026-01-02 00:00:00.000000000 +0000', '2026-03-04T05:06:07.5+02:00', 1767312000])
		assert.match(f(x), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/);
	assert.doesNotMatch(f('2026-01-02 00:00:00.000000000 +0000'), /000000000|\+0000/);
});

test('fmtTime: empty and invalid input', () => {
	const HN = load();
	const f = HN.fmtTime;
	assert.equal(f(null), '—');
	assert.equal(f(undefined), '—');
	assert.equal(f(''), '—');
	assert.equal(f('m'), 'm', 'unparseable input is returned unchanged');
	assert.equal(f('2026-13-01 00:00:00 +0000'), '2026-13-01 00:00:00 +0000');
	assert.equal(f('2026-02-30T00:00:00Z'), '2026-02-30T00:00:00Z');
	assert.equal(f('2026-01-01 24:00:00 +0000'), '2026-01-01 24:00:00 +0000');
	assert.equal(f('yesterday'), 'yesterday');
	assert.equal(f(NaN), 'NaN');
});

const final = (o) => Object.assign({ task_id: ID, stale: false, state: 'succeeded', log_tail: [] }, o);

test('taskOutcome: NEZHA_UNKNOWN never green, not_configured skipped, others unchanged', () => {
	const HN = load();
	const o = HN.taskOutcome;
	assert.deepEqual(o(final({ action: 'nezha_pull', result_code: 'NEZHA_UNKNOWN', reason: 'not_configured' }), 'final'), ['warn', '未配置（跳过）', 'not_configured']);
	assert.deepEqual(o(final({ action: 'nezha_pull', result_code: 'NEZHA_UNKNOWN', reason: 'pull_budget' }), 'final'), ['warn', '状态未知', 'unknown']);
	assert.deepEqual(o(final({ action: 'nezha_pull', result_code: 'NEZHA_UNKNOWN', reason: null }), 'final'), ['warn', '状态未知', 'unknown']);
	assert.deepEqual(o(final({ action: 'nezha_pull', result_code: 'NEZHA_UNKNOWN', reason: 'not_configured_x' }), 'final'), ['warn', '状态未知', 'unknown']);
	assert.deepEqual(o(final({ action: 'nezha_pull', result_code: 'NEZHA_OK' }), 'final'), ['ok', '全部成功', 'ok']);
	assert.deepEqual(o(final({ action: 'nezha_pull', result_code: 'NEZHA_PARTIAL' }), 'final'), ['warn', '部分成功', 'partial']);
	assert.deepEqual(o(final({ action: 'nezha_pull', result_code: 'WHATEVER' }), 'final'), ['warn', '状态未知', 'unknown']);
	assert.deepEqual(o(final({ action: 'probe', result_code: 'PROBE_OK' }), 'final'), ['ok', '成功', 'succeeded']);
	assert.deepEqual(o(final({ action: 'sync', state: 'failed', result_code: 'E_X' }), 'final'), ['bad', '失败', 'failed']);
	assert.deepEqual(o(final({ action: 'nezha_pull', state: 'timed_out', result_code: 'E_TIMEOUT' }), 'timeout'), ['unknown', '状态未知', 'unknown']);
});

async function barFor(d) {
	const HN = load();
	const doc = createDocument();
	const api = HN.createApi({ call: async () => Object.assign({ ok: true, schema_version: 1 }, final(d)) });
	const bar = HN.createTaskBar(doc, api, manualTimers());
	bar.track(ID);
	await flush();
	return bar.node;
}

test('task bar: data-outcome from result_code; NEZHA_UNKNOWN is warn, never 成功', async () => {
	for (const reason of ['not_configured', 'pull_budget']) {
		const n = await barFor({ action: 'nezha_pull', result_code: 'NEZHA_UNKNOWN', reason });
		assert.equal(n.getAttribute('data-phase'), 'final');
		assert.equal(n.getAttribute('data-outcome'), 'warn');
		const st = n.find((x) => x.className === 'hn-task-state')[0];
		assert.equal(st.textContent, reason === 'not_configured' ? '未配置（跳过）' : '状态未知');
		assert.doesNotMatch(n.textContent, /成功/);
	}
	const ok = await barFor({ action: 'nezha_pull', result_code: 'NEZHA_OK' });
	assert.equal(ok.getAttribute('data-outcome'), 'ok');
	assert.equal(ok.find((x) => x.className === 'hn-task-state')[0].textContent, '全部成功');
	const probe = await barFor({ action: 'probe', result_code: 'PROBE_OK' });
	assert.equal(probe.getAttribute('data-outcome'), 'ok');
	assert.equal(probe.find((x) => x.className === 'hn-task-state')[0].textContent, '成功');
	assert.match(probe.textContent, /PROBE_OK/);
});

function backend(o) {
	o = Object.assign({ configured: true, statusOk: true, pullReason: 'pull_budget', pullCode: 'NEZHA_UNKNOWN', configuredAfter: undefined }, o);
	const calls = [];
	let nz = 0;
	return {
		calls,
		call: async (object, method, p) => {
			calls.push([method, p]);
			if (object === 'session') return { access: true };
			const env = { ok: true, schema_version: 1, method };
			switch (method) {
			case 'status': return Object.assign(env, { runtime: { state: 'running' }, memory: { available_kb: 50, total_kb: 200 }, oom: { count: 0 }, tx: { pending_present: false } });
			case 'audit': return Object.assign(env, { summary: {}, findings: [] });
			case 'audit_v4': return Object.assign(env, { mode: 'v4', pass: true, findings: [], summary: {} });
			case 'snapshots': return Object.assign(env, { total: 2, truncated: false, snapshots: [
				{ name: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', size: 20480, mtime: '2026-01-01 08:00:00.000000000 +0800' },
				{ name: 'openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz', size: 3145728, mtime: '2026-01-02 00:00:00.000000000 +0000' }] });
			case 'intent_get': return Object.assign(env, { present: false, valid: false, revision: 0, intent: null, enums: {}, errors: [], secrets_meta: [] });
			case 'nezha_status':
				nz++;
				if (!o.statusOk) return { ok: false, schema_version: 1, error: 'E_INTERNAL' };
				return Object.assign(env, { enabled: true, configured: nz > 1 && o.configuredAfter !== undefined ? o.configuredAfter : o.configured, warnings: [], vps: [] });
			case 'task_start_nezha_pull': return Object.assign(env, { task_id: ID, state: 'queued' });
			case 'task_status': return Object.assign(env, final({ action: 'nezha_pull', result_code: o.pullCode, reason: o.pullReason }));
			}
			return 3;
		}
	};
}

async function open(HN, be, page) {
	const doc = createDocument();
	const mount = doc.createElement('div');
	const a = HN.createApp(mount, { api: HN.createApi(be), page, confirm: () => true, timers: manualTimers() });
	await a.ready;
	await flush();
	return { a, mount };
}

const btn = (root, text) => root.find((n) => n.tagName === 'button' && n.textContent === text)[0];
const cls = (root, c) => root.find((n) => typeof n.className === 'string' && n.className.split(' ').includes(c));

test('nezha: configured=false disables the pull with an amber 未配置（跳过） badge and sends nothing', async () => {
	const HN = load();
	const be = backend({ configured: false });
	const { mount } = await open(HN, be, 'maint');
	const pull = btn(mount, '立即拉取');
	assert.equal(pull.disabled, true);
	assert.equal(pull.attrs['aria-disabled'], 'true');
	const nz = cls(mount, 'hn-nezha-host')[0];
	const badge = cls(nz, 'hn-badge')[0];
	assert.equal(badge.attrs['data-tone'], 'warn');
	assert.equal(badge.textContent, '未配置（跳过）');
	assert.doesNotMatch(nz.textContent, /成功/);
	// Empty state is a body-size hint, not an alert box.
	const emp = cls(nz, 'hn-empty');
	assert.equal(emp.length, 2);
	for (const e of emp) assert.ok(!e.className.includes('alert-message'));
	await pull.click();
	await flush();
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_nezha_pull'));
});

test('nezha: unreadable status or configured=true keeps the pull enabled', async () => {
	for (const o of [{ statusOk: false }, { configured: true }]) {
		const HN = load();
		const { mount } = await open(HN, backend(o), 'maint');
		const pull = btn(mount, '立即拉取');
		assert.equal(pull.disabled, false);
		assert.equal(pull.attrs['aria-disabled'], undefined);
		assert.equal(cls(cls(mount, 'hn-nezha-host')[0], 'hn-badge').length, 0);
	}
});

test('nezha: pull ending NEZHA_UNKNOWN shows amber state, never 成功; other reasons keep the button for retry', async () => {
	const HN = load();
	const be = backend({ pullReason: 'pull_budget' });
	const { mount } = await open(HN, be, 'maint');
	await btn(mount, '立即拉取').click();
	await flush();
	const nz = cls(mount, 'hn-nezha-host')[0];
	const res = cls(nz, 'hn-nezha-result')[0];
	// Chinese sentence first; the reason code only inside the collapsed fold.
	assert.match(res.textContent, /^拉取状态未知；已缓存的状态保持不变。查看技术日志pull_budget$/);
	const fold = res.find((n) => n.tagName === 'details')[0];
	assert.equal(fold.attrs.open, undefined);
	assert.equal(fold.find((n) => n.tagName === 'code')[0].textContent, 'pull_budget');
	assert.doesNotMatch(res.textContent, /成功|失败/);
	const badge = cls(nz, 'hn-badge')[0];
	assert.deepEqual([badge.attrs['data-tone'], badge.textContent], ['warn', '状态未知']);
	const bar = cls(mount, 'hn-taskbar')[0];
	assert.equal(bar.attrs['data-outcome'], 'warn');
	assert.doesNotMatch(bar.textContent, /成功/);
	assert.equal(btn(mount, '立即拉取').disabled, false);
});

test('nezha: pull skipped as not_configured re-reads status; disabled only when configured=false', async () => {
	for (const after of [false, true]) {
		const HN = load();
		const be = backend({ pullReason: 'not_configured', configured: true, configuredAfter: after });
		const { mount } = await open(HN, be, 'maint');
		await btn(mount, '立即拉取').click();
		await flush();
		const nz = cls(mount, 'hn-nezha-host')[0];
		assert.equal(cls(nz, 'hn-nezha-result')[0].textContent, '拉取跳过：哪吒未配置');
		assert.equal(cls(nz, 'hn-badge')[0].textContent, '未配置（跳过）');
		assert.doesNotMatch(nz.textContent, /成功/);
		assert.equal(be.calls.filter((c) => c[0] === 'nezha_status').length, 2);
		assert.equal(btn(mount, '立即拉取').disabled, !after);
	}
});

test('nezha: NEZHA_OK still ends with 全部成功 and no warn badge', async () => {
	const HN = load();
	const { mount } = await open(HN, backend({ pullCode: 'NEZHA_OK', pullReason: null }), 'maint');
	await btn(mount, '立即拉取').click();
	await flush();
	const nz = cls(mount, 'hn-nezha-host')[0];
	assert.equal(cls(nz, 'hn-nezha-result')[0].textContent, '拉取结束：全部成功');
	assert.equal(cls(nz, 'hn-badge').length, 0);
	assert.equal(cls(mount, 'hn-taskbar')[0].attrs['data-outcome'], 'ok');
});

test('snapshots: ul/li.hn-snap cards with UTC time, size badge and aria-label; no table', async () => {
	const HN = load();
	const { mount } = await open(HN, backend({}), 'maint');
	const sec = mount.find((n) => n.className === 'cbi-section' && n.childNodes[0].textContent === '快照与回滚')[0];
	assert.equal(sec.find((n) => n.tagName === 'table').length, 0);
	const ul = cls(sec, 'hn-snaps')[0];
	assert.equal(ul.tagName, 'ul');
	const cards = cls(ul, 'hn-snap');
	assert.equal(cards.length, 2);
	assert.ok(cards.every((c) => c.tagName === 'li'));
	const [a, b] = cards;
	assert.equal(a.attrs['data-snapshot'], 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz');
	assert.equal(cls(a, 'hn-time')[0].textContent, '2026-01-01 00:00');
	assert.equal(cls(b, 'hn-time')[0].textContent, '2026-01-02 00:00');
	const size = cls(b, 'hn-badge')[0];
	assert.equal(size.textContent, '3.0 MiB');
	assert.match(cls(a, 'hn-badge')[0].textContent, /KiB$/);
	assert.equal(b.attrs['aria-label'], '快照 openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz，2026-01-02 00:00（UTC），3.0 MiB');
	assert.doesNotMatch(sec.textContent, /000000000|\+0000/);
	assert.match(sec.textContent, /（UTC）/);
	// Rollback select is unchanged.
	assert.deepEqual(sec.find((n) => n.tagName === 'select')[0].childNodes.slice(1).map((o) => o.value || o.attrs.value),
		cards.map((c) => c.attrs['data-snapshot']));
	// The task actions sit in one card.
	const card = cls(mount, 'hn-taskcard')[0];
	assert.deepEqual(card.find((n) => n.tagName === 'button').map((n) => n.textContent), ['连通性探测', '同步（生成新配置）', '应用到现网']);
});

test('overview metric strip: 4 tiles, tabular values, never 成功', async () => {
	const HN = load();
	const { mount } = await open(HN, backend({}), 'overview');
	const strip = cls(mount, 'hn-metrics');
	assert.equal(strip.length, 1);
	const tiles = cls(strip[0], 'hn-metric');
	assert.equal(tiles.length, 4);
	assert.deepEqual(tiles.map((t) => t.childNodes[1].textContent), ['running', '25%', '0', '通过']);
	assert.deepEqual(tiles.map((t) => t.attrs['data-tone']), ['ok', 'muted', 'ok', 'ok']);
	assert.doesNotMatch(strip[0].textContent, /成功/);
	// Failing backend: placeholders only, still no 成功.
	const HN2 = load();
	const bad = { call: async (o, m) => (o === 'session' ? { access: true } : { ok: false, schema_version: 1, error: 'E_INTERNAL' }) };
	const r = await open(HN2, bad, 'overview');
	const s2 = cls(r.mount, 'hn-metrics')[0];
	assert.deepEqual(cls(s2, 'hn-metric').map((t) => t.childNodes[1].textContent), ['—', '—', '—', '—']);
	assert.doesNotMatch(s2.textContent, /成功/);
	// Tabs carry aria-selected; the active one is true.
	assert.deepEqual(r.mount.find((n) => n.tagName === 'a').map((n) => n.attrs['aria-selected']), ['true', 'false', 'false', 'false']);
});

test('badge helper: tone attribute and text only', () => {
	const HN = load();
	const doc = createDocument();
	const b = HN.badge(doc, 'warn', '未配置（跳过）');
	assert.equal(b.className, 'hn-badge');
	assert.equal(b.attrs['data-tone'], 'warn');
	assert.equal(b.textContent, '未配置（跳过）');
	assert.equal(HN.badge(doc, null, 'x').attrs['data-tone'], 'muted');
});

// ---- polish round: UI-F23, readable task status, per-card rollback ----

function statusBackend(status) {
	return { call: async (object, method) => {
		if (object === 'session') return { access: true };
		const env = { ok: true, schema_version: 1, method };
		if (method === 'status') return Object.assign(env, status);
		if (method === 'audit') return Object.assign(env, { summary: {}, findings: [] });
		if (method === 'audit_v4') return Object.assign(env, { mode: 'v4', pass: true, findings: [], summary: {} });
		return 3;
	} };
}

const tilesOf = async (status) => {
	const { mount } = await open(load(), statusBackend(status), 'overview');
	const t = cls(cls(mount, 'hn-metrics')[0], 'hn-metric');
	return [t.map((x) => x.childNodes[1].textContent), t.map((x) => x.attrs['data-tone'])];
};

test('UI-F23 metrics: real backend shape (string counters, 运行中) and number shape', async () => {
	// internal/runtime/runtime.go: strOrNull counters, state 运行中.
	assert.deepEqual(await tilesOf({ runtime: { state: '运行中' }, memory: { available_kb: '400000', total_kb: '1000000' }, oom: { count: '0' }, tx: { pending_present: false } }),
		[['运行中', '40%', '0', '通过'], ['ok', 'muted', 'ok', 'ok']]);
	assert.deepEqual(await tilesOf({ runtime: { state: 'running' }, memory: { available_kb: 400000, total_kb: 1000000 }, oom: { count: 3 }, tx: { pending_present: false } }),
		[['running', '40%', '3', '通过'], ['ok', 'muted', 'warn', 'ok']]);
	assert.deepEqual((await tilesOf({ runtime: { state: '运行中' }, memory: { available_kb: ' 2 ', total_kb: '8' }, oom: { count: '2' } }))[0], ['运行中', '25%', '2', '通过']);
	// Unparseable or missing values are 「—」, never NaN; a stopped service is amber.
	for (const [mem, oom] of [[{ available_kb: 'n/a', total_kb: '1000' }, { count: 'x' }], [{ available_kb: '5', total_kb: '0' }, { count: '-1' }],
		[{ available_kb: null, total_kb: '' }, { count: null }], [{ available_kb: '1e3', total_kb: '2000' }, { count: 1.5 }]]) {
		const [v, tone] = await tilesOf({ runtime: { state: '已停止' }, memory: mem, oom });
		assert.deepEqual(v.slice(1, 3), ['—', '—']);
		assert.deepEqual(tone.slice(0, 3), ['warn', 'muted', 'muted']);
		assert.doesNotMatch(v.join(), /NaN|成功/);
	}
});

const fold = (n) => n.find((x) => x.tagName === 'details')[0];

test('task bar: Chinese summary, elapsed time, raw code/reason/log only in a collapsed fold', async () => {
	const n = await barFor({ action: 'nezha_pull', result_code: 'NEZHA_UNKNOWN', reason: 'pull_budget', log_tail: ['[homenet] a', '[WARN] b'],
		started_at: '2026-01-01T00:00:00Z', finished_at: '2026-01-01T00:01:05Z' });
	const main = n.childNodes.filter((c) => c.tagName !== 'details').map((c) => c.textContent).join('');
	assert.equal(main, '哪吒拉取：状态未知 · 用时 1 分 5 秒');
	assert.equal(cls(n, 'hn-time')[0].textContent, ' · 用时 1 分 5 秒');
	const f = fold(n);
	assert.equal(f.className, 'hn-fold hn-tech');
	assert.equal(f.attrs.open, undefined, 'collapsed by default');
	assert.equal(f.childNodes[0].tagName, 'summary');
	assert.equal(f.childNodes[0].textContent, '查看技术日志');
	assert.equal(f.find((x) => x.tagName === 'code')[0].textContent, 'NEZHA_UNKNOWN');
	assert.match(f.textContent, /pull_budget/);
	assert.equal(f.find((x) => x.tagName === 'pre')[0].textContent, '[homenet] a\n[WARN] b');
	// Elapsed omitted when either stamp is missing or unparseable.
	for (const o of [{ started_at: '2026-01-01T00:00:00Z' }, { finished_at: '2026-01-01T00:00:09Z' }, { started_at: 'x', finished_at: 'y' }]) {
		const b = await barFor(Object.assign({ action: 'probe', result_code: 'PROBE_OK' }, o));
		assert.doesNotMatch(b.textContent, /用时/);
	}
	const s = await barFor({ action: 'probe', result_code: 'PROBE_OK', started_at: '2026-01-01T00:00:00Z', finished_at: '2026-01-01T00:00:09Z' });
	assert.match(s.textContent, /用时 9 秒/);
	// Nothing to show: no fold at all.
	assert.equal(fold(await barFor({ action: 'probe' })), undefined);
});

function liveBackend(o) {
	const be = backend(o);
	const inner = be.call;
	be.call = async (object, method, p) => {
		if (method === 'task_start_rollback' || method === 'task_start_probe') {
			be.calls.push([method, p]);
			return o.pending && method !== 'task_start_rollback' ? { ok: false, schema_version: 1, error: 'E_PENDING_TX' } : { ok: true, schema_version: 1, task_id: ID, state: 'queued' };
		}
		if (method === 'status' && o.pending) { be.calls.push([method, p]); return { ok: true, schema_version: 1, tx: { pending_present: true } }; }
		if (method === 'task_status' && o.task) { be.calls.push([method, p]); return Object.assign({ ok: true, schema_version: 1 }, final(o.task)); }
		return inner(object, method, p);
	};
	return be;
}

test('task bar 去配置: not_configured opens the Nezha settings fold and sends nothing', async () => {
	const HN = load();
	const be = backend({ pullReason: 'not_configured' });
	const { mount } = await open(HN, be, 'maint');
	await btn(mount, '立即拉取').click();
	await flush();
	const bar = cls(mount, 'hn-taskbar')[0];
	const go = btn(bar, '去配置');
	assert.ok(go, '去配置 shown');
	assert.equal(btn(bar, '重试'), undefined);
	const settings = mount.find((n) => n.tagName === 'details' && n.childNodes[0].textContent.startsWith('哪吒面板'))[0];
	assert.ok(!settings.open);
	const before = be.calls.length;
	go.click();
	await flush();
	assert.equal(settings.open, true);
	assert.equal(be.calls.length, before, 'no ubus call');
});

test('task bar 重试: unknown re-clicks the same write button (confirm + gating kept); final success has no action', async () => {
	const HN = load();
	const be = backend({ pullReason: 'pull_budget' });
	let asked = 0;
	const doc = createDocument();
	const mount = doc.createElement('div');
	const a = HN.createApp(mount, { api: HN.createApi(be), page: 'maint', confirm: () => { asked++; return true; }, timers: manualTimers() });
	await a.ready;
	await flush();
	await btn(mount, '立即拉取').click();
	await flush();
	const bar = cls(mount, 'hn-taskbar')[0];
	assert.equal(btn(bar, '去配置'), undefined);
	btn(bar, '重试').click();
	await flush();
	assert.equal(be.calls.filter((c) => c[0] === 'task_start_nezha_pull').length, 2);
	// Rollback timeout: no 重试 (P2-1), nothing re-sent.
	const be2 = liveBackend({ task: { action: 'rollback', state: 'timed_out', result_code: 'E_TIMEOUT' } });
	const m2 = doc.createElement('div');
	const a2 = HN.createApp(m2, { api: HN.createApi(be2), page: 'maint', confirm: () => { asked++; return true; }, timers: manualTimers() });
	await a2.ready;
	await flush();
	asked = 0;
	m2.find((n) => n.tagName === 'button' && n.attrs['aria-label'] === '回滚到快照 openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz')[0].click();
	await flush();
	const bar2 = cls(m2, 'hn-taskbar')[0];
	assert.equal(bar2.attrs['data-phase'], 'timeout');
	assert.equal(btn(bar2, '重试'), undefined, 'no 重试 for rollback');
	assert.equal(asked, 1);
	assert.equal(be2.calls.filter((c) => c[0] === 'task_start_rollback').length, 1);
	// Retry kind by outcome id + action: only probe / nezha_pull get 'retry'.
	for (const [action, phase, want] of [['probe', 'timed_out', 'retry'], ['nezha_pull', 'timed_out', 'retry'], ['apply', 'timed_out', ''],
		['rollback', 'timed_out', ''], ['sync', 'timed_out', ''], ['vps_deploy', 'timed_out', ''], ['probe', 'failed', '']]) {
		const tb = HN.createTaskBar(doc, HN.createApi({ call: async () => Object.assign({ ok: true, schema_version: 1 }, final({ action, state: phase, result_code: phase === 'failed' ? 'E_X' : 'E_TIMEOUT' })) }), manualTimers());
		const kinds = [];
		tb.onAction((k) => { kinds.push(k); return null; });
		tb.track(ID);
		await flush();
		assert.deepEqual(kinds, [want], action + '/' + phase);
	}
	// A not_configured label match alone no longer drives the action: the id does.
	const cfgKinds = [];
	const tb2 = HN.createTaskBar(doc, HN.createApi({ call: async () => Object.assign({ ok: true, schema_version: 1 }, final({ action: 'nezha_pull', result_code: 'NEZHA_UNKNOWN', reason: 'not_configured' })) }), manualTimers());
	tb2.onAction((k) => { cfgKinds.push(k); return null; });
	tb2.track(ID);
	await flush();
	assert.deepEqual(cfgKinds, ['cfg']);
	// A final success shows no action button.
	const ok = await barFor({ action: 'probe', result_code: 'PROBE_OK' });
	assert.equal(ok.find((n) => n.tagName === 'button').length, 0);
});

test('snapshot cards: two rows, per-card rollback shares confirm, contract and E_PENDING_TX gating with the select', async () => {
	const HN = load();
	const be = liveBackend({ pending: true });
	const msgs = [];
	const doc = createDocument();
	const mount = doc.createElement('div');
	const a = HN.createApp(mount, { api: HN.createApi(be), page: 'maint', confirm: (m) => { msgs.push(m); return msgs.length !== 1; }, timers: manualTimers() });
	await a.ready;
	await flush();
	const cards = cls(mount, 'hn-snap');
	assert.equal(cards.length, 2);
	for (const c of cards) {
		const rows = c.childNodes;
		assert.deepEqual(rows.map((r) => r.className), ['hn-snap-row', 'hn-snap-row']);
		assert.deepEqual(rows[0].childNodes.map((x) => x.className), ['hn-snap-name', 'hn-badge']);
		assert.equal(rows[1].childNodes[0].className, 'hn-time');
		const b = rows[1].find((x) => x.tagName === 'button');
		assert.equal(b.length, 1);
		assert.equal(b[0].textContent, '回滚');
		assert.equal(b[0].attrs['aria-label'], '回滚到快照 ' + c.attrs['data-snapshot']);
		// Rollback stays enabled while a transaction is pending; probe does not.
		assert.equal(b[0].disabled, false);
		assert.match(c.attrs['aria-label'], /（UTC）/);
	}
	assert.equal(btn(mount, '连通性探测').disabled, true);
	const name = cards[0].attrs['data-snapshot'];
	const cardBtn = cards[0].find((x) => x.tagName === 'button')[0];
	cardBtn.click(); // declined
	await flush();
	assert.equal(be.calls.filter((c) => c[0] === 'task_start_rollback').length, 0);
	cardBtn.click();
	await flush();
	// Fallback select: same confirm text and same contract.
	const sel = mount.find((n) => n.tagName === 'select')[0];
	sel.value = name;
	btn(mount, '回滚到所选快照').click();
	await flush();
	assert.deepEqual(msgs, ['将回滚到 ' + name + '，确定继续？', '将回滚到 ' + name + '，确定继续？', '将回滚到 ' + name + '，确定继续？']);
	assert.deepEqual(be.calls.filter((c) => c[0] === 'task_start_rollback').map((c) => c[1]), [{ snapshot: name }, { snapshot: name }]);
});

test('apply loop: E_STALE step text is Chinese only, the code sits in a collapsed fold', async () => {
	const HN = load();
	const doc = createDocument();
	const p = HN.say(doc.createElement('p'), '预检结果已过期，请重新预检。', 'E_STALE');
	assert.equal(p.textContent, '预检结果已过期，请重新预检。查看技术日志E_STALE');
	const f = fold(p);
	assert.equal(f.attrs.open, undefined);
	assert.equal(f.find((x) => x.tagName === 'code')[0].textContent, 'E_STALE');
	assert.equal(HN.say(doc.createElement('p'), 'x', '').childNodes.length, 0);
	assert.equal(HN.say(doc.createElement('p'), 'x', '').textContent, 'x');
});