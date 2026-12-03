'use strict';
// U2 (v1.2.0, luci-app-homenet 1.0.0-18) developer tests: PR #37 review P2s.
// - the probe countdown only mirrors a server value, never a client 60 s;
// - the cleanup button follows the typed confirmation across write-guard updates;
// - the APPLY_FAILED_RESTORED panel needs Contract v2.
// Synthetic data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const { load, manualTimers, flush } = require('./load.js');
const { createDocument } = require('./fake-dom.js');

const ID = 't-20260101T000000Z-0000000b';
const GEN = 'g-20260101T000000Z-bbbbbbbb';
const ENUMS = { roles: ['standard'], regions: ['R1'], pool_strategies: ['fallback'], rule_types: ['DOMAIN'], rule_targets: ['DIRECT'],
	geodata_loader: ['standard'], find_process_mode: ['off'], rule_profile: ['standard'], sensitive_fallback: ['REJECT'],
	node_protocols: ['vless-reality', 'hysteria2'], node_modes: ['direct', 'relay'], nezha_tools: ['meta.whoami'] };

function backend(HN, o) {
	o = Object.assign({ contract: 2, pending: false }, o);
	const calls = [];
	return {
		calls, o,
		call: async (object, method, p) => {
			calls.push([method, JSON.parse(JSON.stringify(p || {}))]);
			if (object === 'session') return { access: true };
			if (o[method]) return typeof o[method] === 'function' ? o[method](p, calls) : o[method];
			const env = { ok: true, schema_version: 1, method };
			if (o.contract !== null) env.contract = o.contract;
			switch (method) {
			case 'status': return Object.assign(env, { tx: { pending_present: o.pending } });
			case 'audit': return Object.assign(env, { summary: {}, findings: [] });
			case 'audit_v4': return Object.assign(env, { mode: 'v4', pass: true, findings: [], summary: {} });
			case 'snapshots': return Object.assign(env, { total: 0, snapshots: [] });
			case 'intent_get': {
				const d = { self_nodes: [{ id: 'n1', region: 'R1', node_ref: 'node_a', mode: 'direct' }], self_pools: [{ id: 'p1', members: ['n1'] }],
					general: { default_landing_pool: 'p1', health_interval_s: 300 }, sensitive: { ai: { fail_closed: true } },
					nezha: { enabled: true, panel_ref: 'panel', pat_ref: 'pat', vps_whitelist: [7] } };
				d[HN.SUB_KEY] = [{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'sub_a' }];
				return Object.assign(env, { present: true, valid: true, revision: 3, intent: d, enums: ENUMS, errors: [], secrets_meta: [] });
			}
			case 'intent_set': return Object.assign(env, { revision: p.base_revision + 1 });
			case 'task_start_sync': case 'task_start_apply': case 'task_start_probe':
				o.last = method;
				return Object.assign(env, { task_id: ID, state: 'queued' });
			case 'task_status': return Object.assign(env, { task_id: ID, action: 'sync', state: 'succeeded', stale: false, result_code: 'OK', log_tail: [] },
				o.last === 'task_start_sync' ? {} : o.taskEnd || {});
			case 'render_report': return Object.assign(env, { mode: 'v4', generation_id: GEN, can_apply: true, findings: [], diff: { groups: {}, proxies: {} } });
			case 'nezha_status': return Object.assign(env, { enabled: true, configured: true, warnings: [], vps: [{ vps_id: 7, status: 'online' }] });
			}
			return 3;
		}
	};
}

async function open(HN, be, page) {
	const doc = createDocument();
	const mount = doc.createElement('div');
	const timers = manualTimers();
	const a = HN.createApp(mount, { api: HN.createApi(be), page, confirm: () => true, timers });
	await a.ready;
	await flush();
	return { a, mount, timers };
}

const btn = (root, text) => root.find((n) => n.tagName === 'button' && n.textContent === text)[0];
const modal = (mount, id) => mount.find((n) => n.attrs && n.attrs['data-modal'] === id)[0];
const cls = (root, c) => root.find((n) => typeof n.className === 'string' && n.className.split(' ').includes(c));
const byLabel = (root, l) => root.find((n) => n.attrs && n.attrs['aria-label'] === l)[0];
async function drain(timers, n) {
	for (let i = 0; i < (n || 10) && timers.pending.length; i++) await timers.runNext();
	await flush();
}

test('U2 P2-1: a successful probe starts no client-invented countdown', async () => {
	const HN = load();
	const be = backend(HN);
	const r = await open(HN, be, 'overview');
	const b = btn(r.mount, '探测当前出口');
	await b.click();
	await drain(r.timers);
	assert.equal(cls(r.mount, 'hn-cool')[0].textContent, '', 'no countdown after success');
	assert.equal(b.disabled, false, 'button usable again once the task ended');
});

test('U2 P2-1: a success reply with a server retry_after_s hint mirrors that hint', async () => {
	const HN = load();
	const be = backend(HN, { task_start_probe: () => ({ ok: true, schema_version: 1, contract: 2, task_id: ID, state: 'queued', retry_after_s: 2 }) });
	const r = await open(HN, be, 'overview');
	const b = btn(r.mount, '探测当前出口');
	await b.click();
	await flush();
	const cd = cls(r.mount, 'hn-cool')[0];
	assert.match(cd.textContent, /2 秒后/);
	assert.equal(b.disabled, true);
});

test('U2 P2-1: E_RATE_LIMIT without a usable retry_after_s starts no countdown', async () => {
	const HN = load();
	const be = backend(HN, { task_start_probe: { ok: false, code: 'E_RATE_LIMIT' } });
	const r = await open(HN, be, 'overview');
	const b = btn(r.mount, '探测当前出口');
	await b.click();
	await flush();
	assert.equal(cls(r.mount, 'hn-cool')[0].textContent, '');
	assert.equal(b.disabled, false);
});

test('U2 P2-2: cleanup stays disabled until the confirm matches, also after write-guard updates', async () => {
	const HN = load();
	const be = backend(HN);
	const r = await open(HN, be, 'maint');
	btn(r.mount, 'VPS 清理…').click();
	const dlg = modal(r.mount, 'vps-cleanup');
	const go = btn(dlg, '执行清理');
	assert.equal(go.disabled, true);
	// A pending-transaction guard update re-applies every registered button.
	r.a.guard.setBlocked(true);
	r.a.guard.setBlocked(false);
	assert.equal(go.disabled, true, 'guard update must not re-enable without the confirm');
	const conf = byLabel(dlg, '确认编号');
	conf.value = '7';
	conf.dispatch('input');
	assert.equal(go.disabled, false);
	r.a.guard.setBlocked(true);
	assert.equal(go.disabled, true, 'pending transaction blocks it');
	r.a.guard.setBlocked(false);
	assert.equal(go.disabled, false);
	conf.value = '8';
	conf.dispatch('input');
	assert.equal(go.disabled, true);
	assert.equal(go.attrs['aria-disabled'], 'true');
});

test('U2 P2-3: a v1 backend shows no APPLY_FAILED_RESTORED panel', async () => {
	const HN = load();
	const be = backend(HN, { contract: null, taskEnd: { state: 'recovered', result_code: 'APPLY_FAILED_RESTORED' } });
	const r = await open(HN, be, 'routing');
	assert.equal(cls(r.mount, 'hn-preset').length, 0, 'v1 page');
	const row = r.mount.find((n) => n.attrs && n.attrs['data-path'] === 'general' && n.tagName === 'li')[0];
	btn(row, '编辑').click();
	const ed = modal(r.mount, 'edit');
	ed.find((n) => n.tagName === 'input' && n.attrs['aria-label'] === 'IPv6')[0].checked = false;
	btn(ed, '保存到草稿').click();
	await flush();
	await btn(r.mount, '检查并生效').click();
	await drain(r.timers);
	const loop = modal(r.mount, 'apply-loop');
	btn(loop, '应用').click();
	await btn(modal(r.mount, 'apply-confirm'), '确认应用').click();
	await drain(r.timers);
	assert.match(loop.textContent, /应用结束/);
	assert.equal(cls(r.mount, 'hn-restored').length, 0, 'no attribution panel on v1');
	assert.doesNotMatch(loop.textContent, /已自动恢复（APPLY_FAILED_RESTORED）/);
});

test('U2 P2-3: the v2 panel still renders on Contract v2', async () => {
	const HN = load();
	const be = backend(HN, { taskEnd: { state: 'recovered', result_code: 'APPLY_FAILED_RESTORED' } });
	const r = await open(HN, be, 'routing');
	const radio = r.mount.find((n) => n.tagName === 'input' && n.attrs.type === 'radio' && n.value === 'weak')[0];
	radio.checked = true;
	radio.dispatch('change');
	await btn(r.mount, '检查并生效').click();
	await drain(r.timers);
	const loop = modal(r.mount, 'apply-loop');
	btn(loop, '应用').click();
	await btn(modal(r.mount, 'apply-confirm'), '确认应用').click();
	await drain(r.timers);
	assert.equal(cls(loop, 'hn-restored').length, 1);
});
