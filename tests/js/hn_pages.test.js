'use strict';
// PR-UI-2 developer tests: routing four-step loop, write-only credential
// field, inbound rotate / export dialogs, Nezha page, E_TIMEOUT mapping.
const test = require('node:test');
const assert = require('node:assert/strict');
const { load, manualTimers, flush } = require('./load.js');
const { createDocument } = require('./fake-dom.js');

const ID = 't-20260101T000000Z-0000000a';
const GEN = 'g-20260101T000000Z-aaaaaaaa';
const CANARY = 'CANARY-SECRET-77';

const ENUMS = {
	roles: ['standard', 'low_cost', 'fallback'], regions: ['R1', 'R2'], pool_strategies: ['fallback', 'url-test'],
	rule_types: ['DOMAIN'], rule_targets: ['DIRECT', 'pool:<id>'], geodata_loader: ['memconservative', 'standard'],
	find_process_mode: ['off'], rule_profile: ['standard'], sensitive_fallback: ['REJECT', 'PROXY'], node_protocols: ['vless-reality'],
	listener_modes: ['local', 'public'], listener_protocols: ['ss2022', 'trojan'], route_modes: ['split_isolated'], nezha_tools: ['meta.whoami'],
	node_modes: ['direct', 'relay']
};

function intentDoc(HN) {
	const d = { self_nodes: [{ id: 'n1', region: 'R1', node_ref: 'node_a', mode: 'relay', via: { role: 'standard' } }], self_pools: [{ id: 'p1', members: ['n1'] }],
		general: { ipv6: true }, inbound: { enabled: true, lan_allow: [], listeners: [{ id: 'l1', mode: 'public', protocol: 'ss2022', listen: '0.0.0.0', port: 24443, cred_ref: 'in_l1' }] },
		nezha: { enabled: true, panel_ref: 'panel', pat_ref: 'pat', vps_whitelist: [3, 4, 5] } };
	d[HN.SUB_KEY] = [{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'sub_a' }];
	return d;
}

// v4 backend fake; o overrides individual replies.
function v4Backend(HN, o) {
	o = Object.assign({ deny: {} }, o);
	const calls = [];
	let polls = 0;
	return {
		calls,
		call: async (object, method, p) => {
			calls.push([method, p]);
			if (object === 'session') return { access: !o.deny[p.function] };
			if (o[method]) return typeof o[method] === 'function' ? o[method](p, calls) : o[method];
			const env = { ok: true, schema_version: 1, method };
			switch (method) {
			case 'status': return Object.assign(env, { tx: { pending_present: false } });
			case 'audit': return Object.assign(env, { summary: {}, findings: [] });
			case 'snapshots': return Object.assign(env, { total: 0, snapshots: [] });
			case 'intent_get': return Object.assign(env, { present: true, valid: true, revision: 3, intent: intentDoc(HN), enums: ENUMS, errors: [],
				secrets_meta: [{ ref: 'sub_a', type: 'url', configured: true, host_masked: '*.example.test', fingerprint: 'abcdef0123', updated_at: '2026-01-01T00:00:00Z', in_use_by: ['x.subscription_ref'] }],
				capabilities: { limits: { listeners: 4 } } });
			case 'intent_set': return Object.assign(env, { revision: p.base_revision + 1 });
			case 'task_start_sync': case 'task_start_apply': case 'task_start_nezha_pull': return Object.assign(env, { task_id: ID, state: 'queued' });
			case 'task_status': polls++; return Object.assign(env, { task_id: ID, action: 'sync', state: 'succeeded', stale: false, result_code: 'OK', log_tail: [] });
			case 'render_report': return Object.assign(env, { mode: 'v4', generation_id: GEN, can_apply: true, findings: [], diff: { groups: { added: ['A'], removed: [], modified: [] }, proxies: { before: 1, after: 2, delta: 1 }, rules: [{ segment: 'ops_custom', before: 0, after: 1, delta: 1 }] } });
			case 'audit_v4': return Object.assign(env, { mode: 'v4', pass: true, intent_drift: false, generation_id: GEN, findings: [], summary: { fail: 0, warn: 0, info: 0 } });
			case 'nezha_status': return Object.assign(env, { enabled: true, configured: true, warnings: [], vps: [] });
			}
			return 3;
		},
		polls: () => polls
	};
}

async function open(HN, be, page, extra) {
	const doc = createDocument();
	const mount = doc.createElement('div');
	const timers = manualTimers();
	const a = HN.createApp(mount, Object.assign({ api: HN.createApi(be), page, confirm: () => true, timers }, extra));
	await a.ready;
	await flush();
	return { a, mount, doc, timers };
}

const btn = (root, text) => root.find((n) => n.tagName === 'button' && n.textContent === text)[0];
const modal = (mount, id) => mount.find((n) => n.attrs && n.attrs['data-modal'] === id)[0];

async function drain(timers) {
	for (let i = 0; i < 10 && timers.pending.length; i++) await timers.runNext();
	await flush();
}

// Make the draft dirty by editing the general options (ipv6 toggled).
async function dirty(mount) {
	const row = mount.find((n) => n.attrs && n.attrs['data-path'] === 'general' && n.tagName === 'li')[0];
	btn(row, '编辑').click();
	const dlg = modal(mount, 'edit');
	const cb = dlg.find((n) => n.tagName === 'input' && n.attrs['aria-label'] === 'IPv6')[0];
	cb.checked = false;
	btn(dlg, '保存到草稿').click();
	await flush();
}

test('routing: four summary cards, enums only, no raw data-layer key rendered', async () => {
	const HN = load();
	const be = v4Backend(HN);
	const { mount } = await open(HN, be, 'routing');
	const titles = mount.find((n) => n.tagName === 'h4').map((n) => n.textContent);
	assert.deepEqual(titles, ['订阅', '自建节点与池', '高风险业务', '自定义与隧道']);
	assert.match(mount.textContent, /前置：标准/);
	assert.doesNotMatch(mount.textContent, /airport|机场/i);
	// The relay front list is built from enums.roles and the subscription ids only.
	const row = mount.find((n) => n.attrs && n.attrs['data-path'] === 'self_nodes[0]')[0];
	btn(row, '编辑').click();
	const dlg = modal(mount, 'edit');
	const via = dlg.find((n) => n.tagName === 'select' && n.attrs['aria-label'] === '中转前置')[0];
	assert.deepEqual(via.childNodes.map((o) => o.textContent), ['直连（无前置）', '按角色：标准', '按角色：低成本', '按角色：兜底', '订阅 s1']);
	const region = dlg.find((n) => n.tagName === 'select' && n.attrs['aria-label'] === '地区')[0];
	assert.deepEqual(region.childNodes.slice(1).map((o) => o.textContent), ['R1', 'R2']);
	via.value = 'sub:s1';
	btn(dlg, '保存到草稿').click();
	await flush();
	assert.match(mount.textContent, /前置：订阅 s1/);
	assert.doesNotMatch(mount.textContent, /airport/i);
	assert.ok(!mount.find((n) => n.attrs && n.attrs['data-modal']).length, 'dialog closed');
});

test('four-step loop: success path applies with the reviewed generation_id', async () => {
	const HN = load();
	const be = v4Backend(HN);
	const { mount, timers } = await open(HN, be, 'routing');
	assert.equal(btn(mount, '检查并生效'), undefined, 'no bar without a draft');
	await dirty(mount);
	await btn(mount, '检查并生效').click();
	await drain(timers);
	const set = be.calls.find((c) => c[0] === 'intent_set')[1];
	assert.equal(set.base_revision, 3);
	assert.equal(set.intent.general.ipv6, false);
	const report = be.calls.find((c) => c[0] === 'render_report');
	assert.deepEqual(report[1], { task_id: ID });
	const loop = modal(mount, 'apply-loop');
	const apply = btn(loop, '应用');
	assert.equal(apply.disabled, false);
	apply.click();
	const cm = modal(mount, 'apply-confirm');
	assert.match(cm.textContent, new RegExp(GEN));
	btn(cm, '确认应用').click();
	await drain(timers);
	assert.deepEqual(be.calls.filter((c) => c[0] === 'task_start_apply').map((c) => c[1]), [{ generation_id: GEN }]);
	assert.match(loop.textContent, /应用结束：成功/);
});

test('four-step loop: E_CONFLICT asks for a refresh and stops', async () => {
	const HN = load();
	const be = v4Backend(HN, { intent_set: { ok: false, code: 'E_CONFLICT', error: 'E_CONFLICT' } });
	const { mount, timers } = await open(HN, be, 'routing');
	await dirty(mount);
	await btn(mount, '检查并生效').click();
	await drain(timers);
	const loop = modal(mount, 'apply-loop');
	assert.match(loop.textContent, /E_CONFLICT/);
	assert.ok(btn(loop, '刷新'));
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_sync'));
});

test('four-step loop: E_VALIDATION marks errors[].path and shows only the codes', async () => {
	const HN = load();
	const be = v4Backend(HN, { intent_set: { ok: false, code: 'E_VALIDATION', errors: [
		{ path: HN.SUB_KEY + '[0].filter', code: 'sensitive', value: CANARY }, { path: 'self_nodes[0].via', code: 'ref_missing' }] } });
	const { mount, timers } = await open(HN, be, 'routing');
	await dirty(mount);
	await btn(mount, '检查并生效').click();
	await drain(timers);
	assert.doesNotMatch(mount.textContent, new RegExp(CANARY));
	const marked = mount.find((n) => n.className && n.className.includes('hn-field-error')).map((n) => n.attrs['data-path']);
	assert.ok(marked.includes(HN.SUB_KEY + '[0]'));
	assert.ok(marked.includes('self_nodes[0]'));
	const items = mount.find((n) => n.tagName === 'li' && n.attrs['data-path'] === 'self_nodes[0].via')[0];
	assert.match(items.textContent, /ref_missing/);
	assert.match(mount.textContent, /订阅\[0\]\.filter sensitive/);
	assert.doesNotMatch(mount.textContent, /airport/i);
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_sync'));
	// The edit form highlights the offending field with the code only.
	btn(mount.find((n) => n.tagName === 'li' && n.attrs['data-path'] === HN.SUB_KEY + '[0]')[0], '编辑').click();
	const f = modal(mount, 'edit').find((n) => n.attrs && n.attrs['data-path'] === HN.SUB_KEY + '[0].filter')[0];
	assert.match(f.className, /hn-field-error/);
	assert.match(f.textContent, /sensitive/);
});

test('four-step loop: any fail disables apply; warn requires the acknowledgement', async () => {
	const HN = load();
	const rep = (fs, can) => ({ ok: true, schema_version: 1, generation_id: GEN, can_apply: can, findings: fs, diff: {} });
	let be = v4Backend(HN, { render_report: rep([{ code: 'i1_cycle', severity: 'fail', path: 'groups.x' }, { code: 'w', severity: 'warn', path: 'p' }], false) });
	let r = await open(HN, be, 'routing');
	await dirty(r.mount);
	await btn(r.mount, '检查并生效').click();
	await drain(r.timers);
	let loop = modal(r.mount, 'apply-loop');
	assert.equal(btn(loop, '应用').disabled, true);
	assert.equal(loop.find((n) => n.tagName === 'input' && n.attrs.type === 'checkbox').length, 0, 'no acknowledgement can unlock a fail');
	btn(loop, '应用').click();
	assert.equal(modal(r.mount, 'apply-confirm'), undefined);
	// can_apply=false alone also blocks.
	be = v4Backend(HN, { render_report: rep([], false) });
	r = await open(HN, be, 'routing');
	await dirty(r.mount);
	await btn(r.mount, '检查并生效').click();
	await drain(r.timers);
	assert.equal(btn(modal(r.mount, 'apply-loop'), '应用').disabled, true);
	// warn only: locked until acknowledged.
	be = v4Backend(HN, { render_report: rep([{ code: 'sensitive_ai_relaxed', severity: 'warn', path: 'groups.g' }], true) });
	r = await open(HN, be, 'routing');
	await dirty(r.mount);
	await btn(r.mount, '检查并生效').click();
	await drain(r.timers);
	loop = modal(r.mount, 'apply-loop');
	const apply = btn(loop, '应用');
	assert.equal(apply.disabled, true);
	const ack = loop.find((n) => n.tagName === 'input' && n.attrs['aria-label'] === '我已知晓上述告警项')[0];
	ack.checked = true;
	ack.dispatch('change');
	assert.equal(apply.disabled, false);
	loop.find((n) => n.attrs && n.attrs['data-tab'] === 'findings' && n.tagName === 'button')[0].click();
	assert.match(loop.textContent, /sensitive_ai_relaxed/);
});

test('four-step loop: E_STALE on apply asks for a new precheck and never retries without generation_id', async () => {
	const HN = load();
	const be = v4Backend(HN, { task_start_apply: { ok: false, schema_version: 1, error: 'E_STALE', detail: 'stale_generation' } });
	const { mount, timers } = await open(HN, be, 'routing');
	await dirty(mount);
	await btn(mount, '检查并生效').click();
	await drain(timers);
	btn(modal(mount, 'apply-loop'), '应用').click();
	btn(modal(mount, 'apply-confirm'), '确认应用').click();
	await drain(timers);
	const applies = be.calls.filter((c) => c[0] === 'task_start_apply');
	assert.deepEqual(applies.map((c) => c[1]), [{ generation_id: GEN }]);
	const loop = modal(mount, 'apply-loop');
	assert.match(loop.textContent, /E_STALE/);
	assert.match(loop.textContent, /重新预检/);
	const syncs = be.calls.filter((c) => c[0] === 'task_start_sync').length;
	await btn(loop, '重新预检').click();
	await drain(timers);
	assert.equal(be.calls.filter((c) => c[0] === 'task_start_sync').length, syncs + 1);
	assert.ok(be.calls.filter((c) => c[0] === 'task_start_apply').every((c) => c[1].generation_id === GEN));
	// render_report E_STALE is handled the same way.
	const be2 = v4Backend(HN, { render_report: { ok: false, code: 'E_STALE', reason: 'stale_generation' } });
	const r2 = await open(HN, be2, 'routing');
	await dirty(r2.mount);
	await btn(r2.mount, '检查并生效').click();
	await drain(r2.timers);
	assert.match(modal(r2.mount, 'apply-loop').textContent, /E_STALE/);
	assert.ok(!be2.calls.some((c) => c[0] === 'task_start_apply'));
});

test('credential field: unset -> editing -> configured, DOM cleared on submit and cancel, delete guarded', async () => {
	const HN = load();
	const doc = createDocument();
	const sent = [];
	const api = HN.createApi({ call: async (o, m, p) => {
		sent.push([m, JSON.parse(JSON.stringify(p))]);
		if (m === 'secret_set') return { ok: true, schema_version: 1, secret: { ref: p.ref, type: p.type, configured: true, host_masked: '*.example.test', fingerprint: '12345678ff', updated_at: 't1', in_use_by: ['nezha.pat_ref'] } };
		if (m === 'secret_delete') return { ok: false, code: 'E_IN_USE', in_use_by: ['nezha.pat_ref'] };
		return 3;
	} });
	const f = HN.createCredField(doc, { api, type: 'token', ref: () => 'pat', label: '令牌' });
	assert.equal(f.state(), 'unset');
	btn(f.node, '设置').click();
	assert.equal(f.state(), 'editing');
	const pw = f.node.find((n) => n.tagName === 'input')[0];
	assert.equal(pw.attrs.type, 'password');
	assert.equal(pw.attrs.autocomplete, 'new-password');
	assert.equal(f.node.find((n) => /显示|明文/.test(n.textContent) && n.tagName === 'button').length, 0);
	pw.value = CANARY;
	btn(f.node, '取消').click();
	assert.equal(pw.value, '');
	assert.equal(f.state(), 'unset');
	assert.equal(f.node.find((n) => n.tagName === 'input').length, 0);
	btn(f.node, '设置').click();
	const pw2 = f.node.find((n) => n.tagName === 'input')[0];
	pw2.value = CANARY;
	btn(f.node, '保存').click();
	assert.equal(pw2.value, '', 'emptied before the request resolves');
	assert.equal(f.node.find((n) => n.tagName === 'input').length, 0);
	await flush();
	assert.deepEqual(sent[0], ['secret_set', { ref: 'pat', type: 'token', value: CANARY }]);
	assert.equal(f.state(), 'configured');
	assert.match(f.node.textContent, /\*\.example\.test #12345678 /);
	assert.doesNotMatch(f.node.textContent, new RegExp(CANARY));
	assert.doesNotMatch(f.node.textContent, /12345678ff/);
	assert.match(f.node.textContent, /被引用：哪吒\.pat_ref/);
	assert.equal(btn(f.node, '删除').disabled, true);
	// Invalid reference name: nothing is sent.
	const g = HN.createCredField(doc, { api, type: 'url', ref: () => 'Bad-Ref' });
	btn(g.node, '设置').click();
	g.node.find((n) => n.tagName === 'input')[0].value = 'x';
	btn(g.node, '保存').click();
	await flush();
	assert.equal(sent.length, 1);
	assert.match(g.node.textContent, /引用名无效/);
	// Unreferenced credential can be deleted; E_IN_USE shows the paths.
	const k = HN.createCredField(doc, { api, type: 'url', ref: () => 'u', meta: { ref: 'u', configured: true, fingerprint: 'aa', in_use_by: [] } });
	await btn(k.node, '删除').click();
	await flush();
	assert.match(k.node.textContent, /E_IN_USE.*哪吒\.pat_ref/);
});

test('inbound: fixed banner, WAN read-only state, rotate dialog shows once and clears on close', async () => {
	const HN = load();
	const client = { password: CANARY, server: 'x' };
	const be = v4Backend(HN, { inbound_rotate: (p) => ({ ok: true, schema_version: 1, one_time_client: client, export_path: '/etc/homenet/export/inbound-' + p.ref + '.client.json' }) });
	const { mount, doc } = await open(HN, be, 'inbound');
	const banner = mount.find((n) => n.className && n.className.includes('hn-fwbanner'))[0];
	assert.match(banner.textContent, /绝不修改防火墙，WAN 端口须手动放行/);
	assert.equal(banner.find((n) => n.tagName === 'button').length, 0, 'banner has no close control');
	assert.equal(mount.find((n) => n.className === 'hn-wan')[0].attrs['data-state'], 'readonly');
	for (const how of ['button', 'overlay', 'escape', 'page']) {
		btn(mount, '轮换密钥').click();
		const dlg = modal(mount, 'rotate');
		assert.match(dlg.textContent, /断开连接/);
		await btn(dlg, '确认轮换').click();
		await flush();
		assert.match(dlg.textContent, new RegExp(CANARY));
		assert.match(dlg.textContent, /仅本次显示.*inbound-in_l1\.client\.json/);
		assert.equal(HN.inboundLive(), 1);
		if (how === 'button') btn(dlg, '我已保存，关闭').click();
		if (how === 'overlay') dlg.dispatch('click');
		if (how === 'escape') doc.key('Escape');
		if (how === 'page') HN.closeModals();
		assert.equal(modal(mount, 'rotate'), undefined, how);
		assert.equal(dlg.childNodes.length, 0, how + ': DOM emptied');
		assert.doesNotMatch(mount.textContent, new RegExp(CANARY), how);
		assert.equal(HN.inboundLive(), 0, how + ': variables dropped');
	}
	assert.deepEqual(be.calls.filter((c) => c[0] === 'inbound_rotate').map((c) => c[1]), Array(4).fill({ ref: 'in_l1', protocol: 'ss2022' }));
});

test('inbound: export needs confirmation, three tabs, Blob revoked, every close path destroys it', async () => {
	const HN = load();
	const bundle = { uri: 'share-uri-' + CANARY, clash_node_yaml: 'node: ' + CANARY, clash_portable_yaml: 'portable: ' + CANARY, client_json: { password: CANARY }, notice: '国内直连为精简规则' };
	const be = v4Backend(HN, { inbound_export: { ok: true, schema_version: 1, export_bundle: bundle } });
	const urls = [];
	const deps = { URL: { createObjectURL: () => { urls.push('blob:1'); return 'blob:1'; }, revokeObjectURL: (u) => urls.push('revoked ' + u) }, Blob: function (parts) { this.parts = parts; } };
	const { mount, doc, a } = await open(HN, be, 'inbound', { deps });
	for (const how of ['button', 'overlay', 'escape', 'page']) {
		btn(mount, '导出 / 扫码').click();
		const dlg = modal(mount, 'export');
		assert.ok(!be.calls.some((c) => c[0] === 'inbound_export' && how === 'button'), 'nothing sent before confirmation');
		const host = dlg.find((n) => n.attrs && n.attrs['aria-label'] === '临时主机')[0];
		host.value = 'h.example.test';
		dlg.find((n) => n.attrs && n.attrs['aria-label'] === '临时端口')[0].value = '8443';
		await btn(dlg, '我了解风险，导出').click();
		await flush();
		assert.equal(host.value, '');
		const tabs = dlg.find((n) => n.attrs && n.attrs.role === 'tab').map((n) => n.textContent);
		assert.deepEqual(tabs, ['手机扫码', '便携完整 YAML', '单节点 YAML / JSON']);
		const svg = dlg.find((n) => n.tagName === 'svg')[0];
		assert.equal(svg.childNodes[0].attrs.fill, '#ffffff');
		dlg.find((n) => n.attrs && n.attrs['data-tab'] === 'portable' && n.tagName === 'button')[0].click();
		assert.match(dlg.textContent, /国内直连为精简规则/);
		btn(dlg, '下载').click();
		dlg.find((n) => n.attrs && n.attrs['data-tab'] === 'node' && n.tagName === 'button')[0].click();
		assert.match(dlg.textContent, /JSON/);
		assert.equal(HN.inboundLive(), 1);
		if (how === 'button') btn(dlg, '关闭').click();
		if (how === 'overlay') dlg.dispatch('click');
		if (how === 'escape') doc.key('Escape');
		if (how === 'page') await a.show('overview');
		assert.equal(modal(mount, 'export'), undefined, how);
		assert.equal(dlg.childNodes.length, 0);
		assert.doesNotMatch(mount.textContent, new RegExp(CANARY));
		assert.equal(HN.inboundLive(), 0);
		if (how === 'page') await a.show('inbound');
	}
	assert.deepEqual(urls.slice(0, 2), ['blob:1', 'revoked blob:1']);
	assert.equal(urls.filter((u) => u.startsWith('revoked')).length, urls.filter((u) => !u.startsWith('revoked')).length);
	assert.deepEqual(be.calls.find((c) => c[0] === 'inbound_export')[1], { listener_id: 'l1', endpoint_override: { host: 'h.example.test', port: 8443 } });
});

test('nezha: unknown stays unknown, warnings prominent, pull polls 2 s, E_TIMEOUT shown as unknown, import sends selection', async () => {
	const HN = load();
	let pull = 'final';
	const be = v4Backend(HN, {
		nezha_status: { ok: true, schema_version: 1, enabled: true, configured: true, pulled_at: 't', result_code: 'NEZHA_PARTIAL',
			warnings: [{ code: 'pat_scope_excessive' }, { code: 'pat_scope_unbounded' }, { code: 'vps_not_visible', vps_id: 5 }],
			vps: [{ vps_id: 3, status: 'online', export_available: true, export: { nodes_sha256_prefix: 'abc', nodes: [{ name: 'na', region: 'R1', protocol: 'vless-reality' }, { name: 'nb', region: 'R2', protocol: 'anytls' }] } },
				{ vps_id: 4, status: 'unknown', reason: 'never_pulled', export_available: false, export: null },
				{ vps_id: 5, status: 'weird', export_available: false, export: null }] },
		task_status: () => ({ ok: true, schema_version: 1, task_id: ID, action: 'nezha_pull', stale: false,
			state: pull === 'final' ? 'succeeded' : 'timed_out', result_code: pull === 'final' ? 'NEZHA_OK' : 'E_TIMEOUT',
			reason: pull === 'final' ? 'warnings=pat_scope_excessive,vps_not_visible@5' : 'deadline_exceeded', log_tail: [] }),
		nezha_import: (p) => ({ ok: true, schema_version: 1, revision: 4, vps_id: p.vps_id, imported: ['nz1'] })
	});
	const { mount, timers } = await open(HN, be, 'maint');
	const st = (id) => mount.find((n) => n.attrs && n.attrs['data-vps'] === id)[0].find((n) => n.className === 'hn-vps-status')[0];
	assert.equal(st('3').textContent, '在线');
	assert.equal(st('4').textContent, '未知');
	assert.equal(st('4').attrs['data-status'], 'unknown');
	assert.equal(st('5').textContent, '未知', 'unrecognised status is unknown, not offline');
	assert.doesNotMatch(mount.find((n) => n.attrs && n.attrs['data-vps'] === '4')[0].textContent, /离线|失败/);
	const warn = mount.find((n) => n.className && n.className.includes('hn-nezha-warn'))[0];
	assert.equal(warn.attrs.role, 'alert');
	assert.deepEqual(warn.find((n) => n.tagName === 'li').map((n) => n.attrs['data-code']), ['pat_scope_excessive', 'pat_scope_unbounded', 'vps_not_visible']);
	assert.match(warn.textContent, /服务器 5/);
	await btn(mount, '立即拉取').click();
	await flush();
	assert.ok(be.calls.some((c) => c[0] === 'task_start_nezha_pull'));
	assert.match(mount.textContent, /拉取结束：全部成功/);
	assert.equal(mount.find((n) => n.className && n.className.includes('hn-nezha-warn')).length, 2, 'task warnings shown too');
	pull = 'timeout';
	await btn(mount, '立即拉取').click();
	await flush();
	const bar = mount.find((n) => n.className === 'hn-taskbar')[0];
	assert.equal(bar.attrs['data-phase'], 'timeout');
	assert.match(bar.textContent, /状态未知/);
	assert.doesNotMatch(bar.textContent, /失败|成功/);
	assert.match(mount.textContent, /拉取状态未知；已缓存的状态保持不变。查看技术日志E_TIMEOUT/);
	const cb = mount.find((n) => n.tagName === 'input' && n.attrs['aria-label'] === '导入 nb')[0];
	cb.checked = true;
	await btn(mount, '导入所选').click();
	await flush();
	assert.deepEqual(be.calls.find((c) => c[0] === 'nezha_import')[1], { vps_id: 3, nodes: ['nb'] });
	assert.match(mount.textContent, /已导入：nz1/);
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_apply' || c[0] === 'task_start_sync'), 'import never applies');
	void timers;
});

test('task bar: E_TIMEOUT result is shown as status unknown', async () => {
	const HN = load();
	const doc = createDocument();
	const api = HN.createApi({ call: async () => ({ ok: true, schema_version: 1, task_id: ID, action: 'sync', state: 'timed_out', stale: false, result_code: 'E_TIMEOUT', log_tail: [] }) });
	const bar = HN.createTaskBar(doc, api, manualTimers());
	const end = await bar.track(ID);
	assert.equal(end.phase, 'timeout');
	assert.equal(bar.node.getAttribute('data-phase'), 'timeout');
	assert.equal(bar.node.find((n) => n.className === 'hn-task-state')[0].textContent, '状态未知');
	assert.doesNotMatch(bar.node.textContent, /失败|成功/);
});

test('overview: audit_v4 folded details and the router_addrs hint; Chinese UCI labels', async () => {
	const HN = load();
	const be = v4Backend(HN, {
		status: { ok: true, schema_version: 1, tx: { pending_present: false }, uci: { core_type: 'Meta', operation_mode: 'fake-ip' } },
		audit_v4: { ok: true, schema_version: 1, mode: 'v4', pass: false, intent_drift: true, generation_id: GEN, summary: { fail: 1, warn: 1, info: 0 },
			findings: [{ code: 'i1_cycle', severity: 'fail', path: 'groups.a' }, { code: 'sensitive_ai_relaxed', severity: 'warn', path: 'groups.b' }, { code: 'rule_order', severity: 'fail', path: 'rules.x' }] }
	});
	const { mount } = await open(HN, be);
	assert.match(mount.textContent, /虚拟 IP 模式/);
	assert.match(mount.textContent, /Meta 内核/);
	assert.match(mount.textContent, /仅在同步（sync）时采集；路由器接口 IP 变化后须重新同步/);
	// PR-ENV-CHECK: the E6 card adds its own fold before; pick the audit fold.
	const fold = mount.find((n) => n.tagName === 'details' && n.find((k) => k.tagName === 'h4').length)[0];
	assert.deepEqual(fold.find((n) => n.tagName === 'h4').map((n) => n.textContent), ['拓扑防成环', '高敏隔离', 'C1–C10 规则顺序']);
	assert.equal(fold.find((n) => n.tagName === 'li' && n.attrs['data-status'] === 'warn').length, 1);
	assert.match(mount.textContent, /未通过/);
});

test('page modules use only registered methods; visiting pages never starts a vps deploy', async () => {
	const HN = load();
	const be = v4Backend(HN);
	const r = await open(HN, be, 'routing');
	await r.a.show('inbound');
	await r.a.show('maint');
	await r.a.show('overview');
	const used = new Set(be.calls.filter((c) => c[0] !== 'access').map((c) => c[0]));
	for (const m of used) if (m !== 'access') assert.ok(HN.REAL_METHODS.includes(m) || m === 'access', m);
	assert.ok(!used.has('task_start_vps_deploy'));
	assert.equal((await HN.createApi(be).pending('task_start_vps_deploy')).code, 'UI_NOT_INTEGRATED');
});

// F1: after E_STALE the old review is void; re-precheck rebuilds the footer.
const footActs = (loop) => loop.find((n) => n.tagName === 'button' && (n.attrs['data-action'] === 'apply' || n.textContent === '重新预检'));
const GEN2 = 'g-20260101T000000Z-bbbbbbbb';

async function staleLoop(HN, second) {
	let reports = 0;
	const hold = { on: false };
	const be = v4Backend(HN, {
		task_status: () => ({ ok: true, schema_version: 1, task_id: ID, action: 'sync', state: hold.on ? 'running' : 'succeeded', stale: false, result_code: hold.on ? null : 'OK', log_tail: [] }),
		render_report: () => (++reports === 1 ? { ok: true, schema_version: 1, generation_id: GEN, can_apply: true, findings: [], diff: {} } : second),
		task_start_apply: (p) => (p.generation_id === GEN ? { ok: false, schema_version: 1, error: 'E_STALE', detail: 'stale_generation' }
			: { ok: true, schema_version: 1, task_id: ID, state: 'queued' })
	});
	const r = await open(HN, be, 'routing');
	await dirty(r.mount);
	await btn(r.mount, '检查并生效').click();
	await drain(r.timers);
	const loop = modal(r.mount, 'apply-loop');
	const oldApply = btn(loop, '应用');
	oldApply.click();
	btn(modal(r.mount, 'apply-confirm'), '确认应用').click();
	await drain(r.timers);
	return Object.assign(r, { be, loop, oldApply, hold });
}

test('F1: E_STALE on apply disables and removes the old apply button at once', async () => {
	const HN = load();
	const r = await staleLoop(HN, { ok: true, schema_version: 1, generation_id: GEN2, can_apply: true, findings: [], diff: {} });
	assert.match(r.loop.textContent, /E_STALE/);
	assert.equal(r.oldApply.disabled, true);
	assert.equal(r.oldApply.attrs['aria-disabled'], 'true');
	assert.equal(r.oldApply.parentNode, null, 'old apply removed from the footer');
	assert.deepEqual(footActs(r.loop).map((b) => b.textContent), ['重新预检']);
	r.oldApply.click();
	assert.equal(modal(r.mount, 'apply-confirm'), undefined, 'a detached old apply opens nothing');
});

test('F1: re-precheck clears the footer, apply is unavailable while polling, new report leaves exactly one apply', async () => {
	const HN = load();
	const r = await staleLoop(HN, { ok: true, schema_version: 1, generation_id: GEN2, can_apply: false,
		findings: [{ code: 'i1_cycle', severity: 'fail', path: 'groups.x' }], diff: {} });
	const retry = btn(r.loop, '重新预检');
	r.hold.on = true;
	retry.click();
	await flush();
	// Precheck running (task_status poll pending): no action button at all.
	assert.ok(r.timers.pending.length > 0, 'task polling in progress');
	assert.deepEqual(footActs(r.loop), []);
	assert.equal(retry.parentNode, null);
	assert.equal(retry.disabled, true);
	r.oldApply.click();
	assert.equal(modal(r.mount, 'apply-confirm'), undefined, 'nothing can be applied while polling');
	r.hold.on = false;
	await drain(r.timers);
	assert.match(r.loop.textContent, /已禁止应用/);
	const acts = footActs(r.loop);
	assert.equal(acts.filter((b) => b.attrs['data-action'] === 'apply').length, 1);
	assert.equal(acts.filter((b) => b.textContent === '重新预检').length, 0);
	const apply = btn(r.loop, '应用');
	assert.notEqual(apply, r.oldApply);
	assert.equal(apply.disabled, true);
	assert.equal(apply.attrs['aria-disabled'], 'true');
	apply.click();
	r.oldApply.click();
	assert.equal(modal(r.mount, 'apply-confirm'), undefined);
	assert.equal(r.be.calls.filter((c) => c[0] === 'task_start_apply').length, 1);
});

test('F1: the new apply uses only the generation_id of the latest render_report', async () => {
	const HN = load();
	const r = await staleLoop(HN, { ok: true, schema_version: 1, generation_id: GEN2, can_apply: true, findings: [], diff: {} });
	btn(r.loop, '重新预检').click();
	await drain(r.timers);
	const acts = footActs(r.loop);
	assert.equal(acts.length, 1, 'one apply, no duplicate buttons');
	const apply = acts[0];
	assert.equal(apply.disabled, false);
	assert.equal(apply.attrs['aria-disabled'], undefined);
	apply.click();
	const cm = modal(r.mount, 'apply-confirm');
	assert.match(cm.textContent, new RegExp(GEN2));
	assert.doesNotMatch(cm.textContent, new RegExp(GEN));
	btn(cm, '确认应用').click();
	// While the apply task runs the button cannot be pressed again.
	assert.equal(apply.disabled, true);
	await drain(r.timers);
	assert.deepEqual(r.be.calls.filter((c) => c[0] === 'task_start_apply').map((c) => c[1]), [{ generation_id: GEN }, { generation_id: GEN2 }]);
	assert.match(r.loop.textContent, /应用结束/);
});

test('F1: repeated E_STALE never stacks footer buttons', async () => {
	const HN = load();
	const be = v4Backend(HN, { render_report: { ok: false, code: 'E_STALE', reason: 'stale_generation' } });
	const r = await open(HN, be, 'routing');
	await dirty(r.mount);
	await btn(r.mount, '检查并生效').click();
	await drain(r.timers);
	const loop = modal(r.mount, 'apply-loop');
	for (let i = 0; i < 3; i++) {
		assert.deepEqual(footActs(loop).map((b) => b.textContent), ['重新预检']);
		btn(loop, '重新预检').click();
		await drain(r.timers);
	}
	assert.deepEqual(footActs(loop).map((b) => b.textContent), ['重新预检']);
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_apply'));
});

// ---- PR-UI-3: one-click VPS deploy dialog and UI-F14/F16/F17/F19 ----
const PAT = 'nzp_' + 'q'.repeat(24);
const deployBtn = (mount) => btn(mount, '一键部署 VPS 节点');

function fillDeploy(dlg, o) {
	const inp = (label) => dlg.find((n) => (n.tagName === 'input' || n.tagName === 'select') && n.attrs['aria-label'] === label)[0];
	const v = Object.assign({ port: '443', sni: 'www.example.test', dest: 'www.example.test:443', name: 'hk_a', pat: PAT }, o);
	inp('端口').value = v.port;
	inp('SNI').value = v.sni;
	inp('回落目标（dest）').value = v.dest;
	inp('节点名').value = v.name;
	inp('一次性部署令牌').value = v.pat;
	return inp;
}

function deployBackend(HN, states, extra) {
	let i = 0;
	return v4Backend(HN, Object.assign({
		task_start_vps_deploy: (p) => ({ ok: true, schema_version: 1, method: 'task_start_vps_deploy', task_id: ID, action: 'vps_deploy', state: 'queued' }),
		task_status: () => Object.assign({ ok: true, schema_version: 1, task_id: ID, action: 'vps_deploy', stale: false, log_tail: [] }, states[Math.min(i++, states.length - 1)])
	}, extra));
}

const RUN1 = { state: 'running', log_tail: ['[homenet] vps deploy: stage 1: deploy token limited to vps 3 with exec+write scope'] };
const RUN3 = { state: 'running', log_tail: ['[homenet] vps deploy: stage 1: x', '[homenet] vps deploy: stage 2: x', '[homenet] vps deploy: stage 3/4: remote deploy finished, export written'] };

test('PR-UI-3 deploy: no entry for non-admin accounts (not rendered, not just disabled)', async () => {
	const HN = load();
	const be = v4Backend(HN, { deny: { intent_set: true, task_start_apply: true, secret_set: true, inbound_rotate: true, inbound_export: true, nezha_import: true } });
	const { mount } = await open(HN, be, 'maint');
	assert.equal(deployBtn(mount), undefined);
	assert.equal(mount.find((n) => n.className === 'hn-deploy-entry').length, 0);
	assert.doesNotMatch(mount.textContent, /一键部署/);
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_vps_deploy'));
	// Admin sees it.
	const HN2 = load();
	const r2 = await open(HN2, v4Backend(HN2), 'maint');
	assert.ok(deployBtn(r2.mount));
});

test('PR-UI-3 deploy: form from whitelist and enums.regions, protocol read-only, auto_import defaults to false', async () => {
	const HN = load();
	let sent = null;
	const be = deployBackend(HN, [{ state: 'succeeded', result_code: 'VPS_DEPLOY_OK', reason: null }], {
		// Snapshot at call time (a real transport serialises here).
		task_start_vps_deploy: (p) => { sent = JSON.parse(JSON.stringify(p)); return { ok: true, schema_version: 1, task_id: ID, action: 'vps_deploy', state: 'queued' }; }
	});
	const { mount } = await open(HN, be, 'maint');
	deployBtn(mount).click();
	const dlg = modal(mount, 'vps-deploy');
	const sel = (l) => dlg.find((n) => n.tagName === 'select' && n.attrs['aria-label'] === l)[0];
	assert.deepEqual(sel('目标服务器').childNodes.map((o) => o.value), ['3', '4', '5']);
	assert.deepEqual(sel('地区').childNodes.map((o) => o.value), ENUMS.regions);
	// V6: protocol is a closed select (vless-reality | hysteria2), no free text input.
	assert.deepEqual(sel('协议').childNodes.map((o) => o.value), ['vless-reality', 'hysteria2']);
	assert.equal(dlg.find((n) => n.tagName === 'input' && n.attrs['aria-label'] === '协议').length, 0, 'protocol is not free text');
	sel('协议').value = 'vless-reality';
	const auto = dlg.find((n) => n.tagName === 'input' && n.attrs['aria-label'] === '自动导入')[0];
	assert.equal(auto.attrs.type, 'checkbox');
	assert.equal(auto.checked, false);
	const pat = dlg.find((n) => n.attrs && n.attrs['aria-label'] === '一次性部署令牌')[0];
	assert.equal(pat.attrs.type, 'password');
	assert.match(dlg.textContent, /一次性部署令牌，用完即焚，零落盘/);
	fillDeploy(dlg, {});
	await btn(dlg, '开始部署').click();
	await flush();
	assert.equal(be.calls.filter((c) => c[0] === 'task_start_vps_deploy').length, 1);
	// After the reply the dialog dropped the token from its own params object.
	assert.equal('deploy_pat' in be.calls.find((c) => c[0] === 'task_start_vps_deploy')[1], false);
	assert.equal(sent.deploy_pat, PAT);
	assert.deepEqual(Object.keys(sent).sort(), ['auto_import', 'deploy_pat', 'dest', 'node_name', 'port', 'protocol', 'region', 'sni', 'vps_id']);
	assert.equal(sent.auto_import, false);
	assert.equal(sent.vps_id, 3);
	assert.equal(sent.port, 443);
	assert.equal(sent.protocol, 'vless-reality');
	assert.equal(sent.region, 'R1');
});

test('PR-UI-3 deploy: on submit the token input is emptied and removed; the token reaches no DOM, task bar or later call', async () => {
	const HN = load();
	let seen = null;
	const be = deployBackend(HN, [RUN1, { state: 'failed', result_code: 'VPS_DEPLOY_FAILED', reason: 'pat_scope_insufficient' }], {
		task_start_vps_deploy: (p) => { seen = p.deploy_pat; return { ok: true, schema_version: 1, task_id: ID, action: 'vps_deploy', state: 'queued' }; }
	});
	const { mount, timers } = await open(HN, be, 'maint');
	deployBtn(mount).click();
	const dlg = modal(mount, 'vps-deploy');
	fillDeploy(dlg, {});
	const pat = dlg.find((n) => n.attrs && n.attrs['aria-label'] === '一次性部署令牌')[0];
	btn(dlg, '开始部署').click();
	// Synchronously at submit: value empty, node detached, before any reply.
	assert.equal(pat.value, '');
	assert.equal(pat.parentNode, null);
	assert.equal(dlg.find((n) => n.attrs && n.attrs['aria-label'] === '一次性部署令牌').length, 0);
	assert.equal(dlg.find((n) => n.attrs && n.attrs.type === 'password').length, 0);
	await flush();
	assert.equal(seen, PAT, 'the token was sent once');
	await drain(timers);
	assert.doesNotMatch(mount.textContent, /nzp_/);
	for (const n of mount.all()) {
		assert.ok(!String(n.value || '').includes('nzp_'));
		for (const v of Object.values(n.attrs || {})) assert.ok(!String(v).includes('nzp_'));
	}
	const later = be.calls.slice(be.calls.findIndex((c) => c[0] === 'task_start_vps_deploy') + 1);
	assert.ok(later.length > 0);
	assert.doesNotMatch(JSON.stringify(later), /nzp_/);
	assert.equal(be.calls.filter((c) => c[0] === 'task_start_vps_deploy').length, 1);
	assert.match(dlg.textContent, /部署失败：部署令牌缺少执行或写入权限（pat_scope_insufficient）/);
});

test('PR-UI-3 deploy: OK / IMPORTED end only with the manual guide, never sync or apply; polls every 2 s with stage progress', async () => {
	for (const code of ['VPS_DEPLOY_OK', 'VPS_DEPLOY_IMPORTED']) {
		const HN = load();
		const be = deployBackend(HN, [RUN1, RUN3, { state: 'succeeded', result_code: code, reason: null, log_tail: RUN3.log_tail }]);
		const r = await open(HN, be, 'maint');
		deployBtn(r.mount).click();
		const dlg = modal(r.mount, 'vps-deploy');
		fillDeploy(dlg, {});
		btn(dlg, '开始部署').click();
		await flush();
		assert.match(dlg.textContent, /阶段进度：1 \/ 5/);
		assert.equal(r.timers.pending[0].ms, 2000);
		await r.timers.runNext();
		assert.match(dlg.textContent, /阶段进度：4 \/ 5/);
		await drain(r.timers);
		const res = dlg.find((n) => n.className === 'hn-deploy-result')[0];
		assert.equal(res.attrs['data-result'], code, code);
		assert.match(res.textContent, /请前往『线路与分流』手动执行预检与应用/);
		assert.match(res.textContent, code === 'VPS_DEPLOY_OK' ? /已部署/ : /已导入/);
		assert.ok(!be.calls.some((c) => c[0] === 'task_start_sync' || c[0] === 'task_start_apply' || c[0] === 'intent_set'), code + ': no sync/apply');
		const go = res.find((n) => n.attrs && n.attrs['data-action'] === 'goto-routing')[0];
		await go.click();
		await flush();
		assert.equal(r.a.state.page, 'routing', 'view switch only');
		assert.equal(modal(r.mount, 'vps-deploy'), undefined);
		assert.ok(!be.calls.some((c) => c[0] === 'task_start_sync' || c[0] === 'task_start_apply' || c[0] === 'intent_set'), code + ': still no sync/apply');
	}
});

test('PR-UI-3 deploy: E_TIMEOUT and the 300 s client cap show 状态未知, not failure', async () => {
	const HN = load();
	const be = deployBackend(HN, [{ state: 'timed_out', result_code: 'E_TIMEOUT', reason: 'deadline_exceeded' }]);
	const r = await open(HN, be, 'maint');
	deployBtn(r.mount).click();
	let dlg = modal(r.mount, 'vps-deploy');
	fillDeploy(dlg, {});
	btn(dlg, '开始部署').click();
	await drain(r.timers);
	let res = dlg.find((n) => n.className === 'hn-deploy-result')[0];
	assert.equal(res.attrs['data-result'], 'unknown');
	assert.match(res.textContent, /部署状态未知/);
	assert.doesNotMatch(res.textContent, /部署失败/);
	// Never-ending task: the poller stops after 300 s / 2 s = 150 polls.
	const HN2 = load();
	const be2 = deployBackend(HN2, [RUN1]);
	const r2 = await open(HN2, be2, 'maint');
	deployBtn(r2.mount).click();
	dlg = modal(r2.mount, 'vps-deploy');
	fillDeploy(dlg, {});
	btn(dlg, '开始部署').click();
	await flush();
	let n = 0;
	while (r2.timers.pending.length && n < 400) { await r2.timers.runNext(); n++; }
	await flush();
	assert.equal(be2.calls.filter((c) => c[0] === 'task_status').length, 150);
	res = dlg.find((n2) => n2.className === 'hn-deploy-result')[0];
	assert.equal(res.attrs['data-result'], 'unknown');
	assert.doesNotMatch(res.textContent, /部署失败/);
});

test('UI-F20 deploy: an unknown outcome (E_TIMEOUT, 300 s cap) has no 失败/成功 wording anywhere in the dialog body', async () => {
	const body = (dlg) => dlg.find((n) => n.className === 'hn-modal-body')[0];
	const HN = load();
	const be = deployBackend(HN, [{ state: 'timed_out', result_code: 'E_TIMEOUT', reason: 'deadline_exceeded' }]);
	const r = await open(HN, be, 'maint');
	deployBtn(r.mount).click();
	let dlg = modal(r.mount, 'vps-deploy');
	fillDeploy(dlg, {});
	btn(dlg, '开始部署').click();
	await drain(r.timers);
	assert.equal(dlg.find((n) => n.className === 'hn-deploy-result')[0].attrs['data-result'], 'unknown');
	assert.equal(dlg.find((n) => n.className === 'hn-task-state')[0].textContent, '状态未知');
	assert.match(body(dlg).textContent, /部署状态未知：[^（]*查看技术日志E_TIMEOUT/);
	assert.doesNotMatch(body(dlg).textContent, /失败|成功/);
	const HN2 = load();
	const be2 = deployBackend(HN2, [RUN1]);
	const r2 = await open(HN2, be2, 'maint');
	deployBtn(r2.mount).click();
	dlg = modal(r2.mount, 'vps-deploy');
	fillDeploy(dlg, {});
	btn(dlg, '开始部署').click();
	await flush();
	let n = 0;
	while (r2.timers.pending.length && n < 400) { await r2.timers.runNext(); n++; }
	await flush();
	assert.equal(dlg.find((n2) => n2.className === 'hn-deploy-result')[0].attrs['data-result'], 'unknown');
	assert.match(body(dlg).textContent, /部署状态未知/);
	assert.doesNotMatch(body(dlg).textContent, /失败|成功/);
});

test('PR-UI-3 deploy: unknown failure reason is shown as its code; E_VALIDATION shows code + Chinese label only', async () => {
	assert.equal(load().nezhaDeployReason('brand_new_reason'), 'brand_new_reason');
	const HN = load();
	assert.match(HN.nezhaDeployReason('remote_exit_7'), /远端脚本异常退出（remote_exit_7）/);
	const be = v4Backend(HN, { task_start_vps_deploy: { ok: false, schema_version: 1, code: 'E_VALIDATION', error: 'E_VALIDATION', errors: [{ path: 'vps_id', code: 'enum' }, { path: 'odd.path[0]', code: 'pattern' }] } });
	const { mount } = await open(HN, be, 'maint');
	deployBtn(mount).click();
	const dlg = modal(mount, 'vps-deploy');
	fillDeploy(dlg, {});
	btn(dlg, '开始部署').click();
	await flush();
	assert.match(dlg.textContent, /校验未通过（E_VALIDATION）：目标服务器 enum，字段 pattern/);
	assert.doesNotMatch(dlg.textContent, /vps_id|odd\.path|nzp_/);
	assert.equal(dlg.find((n) => n.attrs && n.attrs.type === 'password').length, 0);
});

test('PR-UI-3 deploy: front-end pre-check blocks bad values without a request; empty whitelist disables submit', async () => {
	const HN = load();
	const be = v4Backend(HN);
	const { mount } = await open(HN, be, 'maint');
	deployBtn(mount).click();
	const dlg = modal(mount, 'vps-deploy');
	fillDeploy(dlg, { port: '80', sni: 'a;b', dest: 'nohost', name: 'Bad-Name', pat: 'nzp_short' });
	btn(dlg, '开始部署').click();
	await flush();
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_vps_deploy'));
	assert.match(dlg.textContent, /端口 pattern，SNI pattern，回落目标（dest） pattern，节点名 pattern，一次性部署令牌 pattern/);
	const HN2 = load();
	const d = intentDoc(HN2);
	d.nezha.vps_whitelist = [];
	const be2 = v4Backend(HN2, { intent_get: Object.assign({ ok: true, schema_version: 1, present: true, valid: true, revision: 3, intent: d, enums: ENUMS, errors: [], secrets_meta: [] }) });
	const r2 = await open(HN2, be2, 'maint');
	deployBtn(r2.mount).click();
	const dlg2 = modal(r2.mount, 'vps-deploy');
	const go = btn(dlg2, '开始部署');
	assert.equal(go.disabled, true);
	assert.match(dlg2.textContent, /服务器白名单为空：请先/);
	// A transaction-state refresh does not re-enable it.
	r2.a.guard.setBlocked(false);
	assert.equal(go.disabled, true);
	fillDeploy(dlg2, {});
	go.click();
	await flush();
	assert.ok(!be2.calls.some((c) => c[0] === 'task_start_vps_deploy'));
});

const BAD_HOSTS = ['-ab.example', 'ab-.cd', 'a..example', 'example.', '.example', 'a'.repeat(64), 'exa_mple.com'];
const GOOD_HOSTS = ['www.example.com', 'a-b.example', 'x1.y2.z3'];
const msgOf = (dlg) => dlg.find((n) => n.className === 'hn-deploy-msg')[0].textContent;

test('P1 deploy: sni / dest host labels checked like the backend (validHost); rejected values send no request', async () => {
	const HN = load();
	const be = v4Backend(HN);
	const { mount } = await open(HN, be, 'maint');
	deployBtn(mount).click();
	const dlg = modal(mount, 'vps-deploy');
	for (const h of BAD_HOSTS) {
		assert.equal(HN.nezhaValidHost(h), false, h);
		fillDeploy(dlg, { sni: h });
		btn(dlg, '开始部署').click();
		await flush();
		assert.equal(msgOf(dlg), '校验未通过（E_VALIDATION）：SNI pattern', 'sni ' + h);
		fillDeploy(dlg, { dest: h + ':443' });
		btn(dlg, '开始部署').click();
		await flush();
		assert.equal(msgOf(dlg), '校验未通过（E_VALIDATION）：回落目标（dest） pattern', 'dest ' + h);
	}
	for (const dv of ['a..b:443', 'ok.example:65536']) {
		assert.equal(HN.nezhaValidDest(dv), false, dv);
		fillDeploy(dlg, { dest: dv });
		btn(dlg, '开始部署').click();
		await flush();
		assert.equal(msgOf(dlg), '校验未通过（E_VALIDATION）：回落目标（dest） pattern', 'dest ' + dv);
	}
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_vps_deploy'));
});

test('P1 deploy: valid hosts pass the front-end check for sni and dest and are sent', async () => {
	for (const h of GOOD_HOSTS) {
		const HN = load();
		assert.equal(HN.nezhaValidHost(h), true, h);
		assert.equal(HN.nezhaValidDest(h + ':65535'), true, h);
		let sent = null;
		const be = deployBackend(HN, [{ state: 'succeeded', result_code: 'VPS_DEPLOY_OK', reason: null }], {
			task_start_vps_deploy: (p) => { sent = JSON.parse(JSON.stringify(p)); return { ok: true, schema_version: 1, task_id: ID, action: 'vps_deploy', state: 'queued' }; }
		});
		const { mount } = await open(HN, be, 'maint');
		deployBtn(mount).click();
		const dlg = modal(mount, 'vps-deploy');
		fillDeploy(dlg, { sni: h, dest: h + ':8443' });
		btn(dlg, '开始部署').click();
		await flush();
		assert.ok(sent, h + ' sent');
		assert.equal(sent.sni, h);
		assert.equal(sent.dest, h + ':8443');
	}
});

test('P2-2 deploy: intent_set allowed but task_start_vps_deploy denied renders no deploy entry', async () => {
	const HN = load();
	const be = v4Backend(HN, { deny: { task_start_vps_deploy: true } });
	const { mount, a } = await open(HN, be, 'maint');
	assert.equal(a.state.perms.intent_set, true);
	assert.equal(a.state.perms.task_start_vps_deploy, false);
	assert.equal(deployBtn(mount), undefined);
	assert.equal(mount.find((n) => n.className === 'hn-deploy-entry').length, 0);
	assert.doesNotMatch(mount.textContent, /一键部署/);
	// The settings editor (intent_set allowed) is still writable.
	assert.ok(mount.find((n) => n.tagName === 'summary' && n.textContent === '哪吒面板、只读令牌、服务器白名单与全局选项').length === 1);
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_vps_deploy'));
});

test('UI-F14: node mode select reads enums.node_modes; missing / empty is fail-closed', async () => {
	const open1 = async (enums) => {
		const HN = load();
		const be = v4Backend(HN, { intent_get: { ok: true, schema_version: 1, present: true, valid: true, revision: 3, intent: intentDoc(HN), enums, errors: [], secrets_meta: [] } });
		const r = await open(HN, be, 'routing');
		const row = r.mount.find((n) => n.attrs && n.attrs['data-path'] === 'self_nodes[0]')[0];
		btn(row, '编辑').click();
		const dlg = modal(r.mount, 'edit');
		return { r, be, dlg, sel: dlg.find((n) => n.tagName === 'select' && n.attrs['aria-label'] === '模式')[0] };
	};
	const ok = await open1(Object.assign({}, ENUMS, { node_modes: ['relay', 'direct', 'hop'] }));
	assert.equal(ok.sel.disabled, false);
	assert.deepEqual(ok.sel.childNodes.slice(1).map((o) => [o.value, o.textContent]), [['relay', '中转'], ['direct', '直连'], ['hop', 'hop']]);
	for (const nm of [undefined, [], 'direct', null]) {
		const e = Object.assign({}, ENUMS);
		if (nm === undefined) delete e.node_modes; else e.node_modes = nm;
		const x = await open1(e);
		assert.equal(x.sel.disabled, true, String(nm));
		assert.deepEqual(x.sel.childNodes.slice(1), [], 'no hard-coded fallback list');
		assert.match(x.dlg.textContent, /后端版本过旧，需升级 homenet ≥ 1\.0\.0-10/);
		// Saving keeps the stored mode unchanged.
		btn(x.dlg, '保存到草稿').click();
		await flush();
		assert.match(x.r.mount.textContent, /R1 · 中转/);
	}
});

test('UI-F16: a report without a non-empty generation_id blocks apply; no apply without parameters', async () => {
	for (const gen of [undefined, '', null, 7]) {
		const HN = load();
		const be = v4Backend(HN, { render_report: { ok: true, schema_version: 1, mode: 'v4', generation_id: gen, can_apply: true, findings: [], diff: {} } });
		const { mount, timers } = await open(HN, be, 'routing');
		await dirty(mount);
		await btn(mount, '检查并生效').click();
		await drain(timers);
		const loop = modal(mount, 'apply-loop');
		const apply = btn(loop, '应用');
		assert.equal(apply.disabled, true, String(gen));
		assert.equal(apply.attrs['aria-disabled'], 'true');
		assert.match(loop.textContent, /缺少代际（generation_id），已禁止应用/);
		apply.click();
		assert.equal(modal(mount, 'apply-confirm'), undefined);
		assert.ok(!be.calls.some((c) => c[0] === 'task_start_apply'), String(gen));
	}
});

test('UI-F17: validationText shows Chinese labels, never the raw path', async () => {
	const HN = load();
	const r = { errors: [{ path: 'value', code: 'pattern' }, { path: 'fields.server', code: 'required' }, { path: 'secrets.weird[3]', code: 'range' }, { path: 'fields.__proto__', code: 'type' }] };
	const t = HN.validationText(r);
	assert.equal(t, '：凭据内容 pattern，服务器 required，字段 range，字段 type');
	assert.doesNotMatch(t, /value|fields|secrets|weird|__proto__/);
	assert.equal(HN.validationText({ errors: [{ path: 'x', code: 'enum' }] }, { x: '自定义' }), '：自定义 enum');
	assert.equal(HN.validationText({ errors: [{ path: 'toString', code: 'enum' }] }, {}), '：字段 enum');
	assert.equal(HN.validationText({}), '');
	// Through the credential field: the save error shows labels only.
	const doc = createDocument();
	const api = { call: async () => ({ ok: false, code: 'E_VALIDATION', errors: [{ path: 'fields.sni', code: 'pattern' }, { path: 'raw.key', code: 'type' }] }) };
	const f = HN.createCredField(doc, { api, ref: () => 'node_a', type: 'node', fields: [{ key: 'sni', label: 'SNI' }], label: '节点' });
	btn(f.node, '设置').click();
	f.node.find((n) => n.tagName === 'input')[0].value = CANARY;
	btn(f.node, '保存').click();
	await flush();
	assert.match(f.node.textContent, /：SNI pattern，字段 type/);
	assert.doesNotMatch(f.node.textContent, /fields\.sni|raw\.key/);
	assert.doesNotMatch(f.node.textContent, new RegExp(CANARY));
});

test('UI-F19: WAN hint wording (read-only check, never modifies the firewall)', async () => {
	const HN = load();
	const { mount } = await open(HN, v4Backend(HN), 'inbound');
	const wan = mount.find((n) => n.className === 'hn-wan')[0];
	assert.equal(wan.textContent, '仅只读检查、绝不修改防火墙放行；同步 (sync) 任务日志会提示未见放行规则的端口');
	assert.doesNotMatch(wan.textContent, /不检查/);
});
// PR-ENV-CHECK E6: the runtime environment card renders status.env (state
// badge, F/W counts, core, firewall, UTC time; checks folded), maps the 33
// codes to Chinese, shows unknown codes raw and never starts a check.
const ENV_CODES = ['bash_missing', 'ca_bundle_missing', 'core_exec_failed', 'core_missing', 'core_version_alpha', 'core_version_old',
	'core_version_unreadable', 'curl_missing', 'dep_dnsmasq_full_missing', 'dep_ip_full_missing', 'dep_jsonfilter_missing',
	'dep_kmod_tun_missing', 'dep_unzip_missing', 'dns_ipv6_uci_mismatch', 'firewall_none', 'intent_protocol_unsupported', 'ip_missing',
	'mem_low', 'netstat_ss_missing', 'nslookup_missing', 'openclash_config_missing', 'openclash_init_missing', 'openclash_not_installed',
	'openclash_version_untested', 'overlay_space_low', 'pkg_db_unreadable', 'ruby_missing', 'ruby_yaml_missing',
	'smart_enabled_unsupported', 'tmp_space_low', 'tproxy_module_missing', 'ubus_missing', 'uci_missing'];

test('E6: env code map is exactly the frozen 33-code closed set, short Chinese text', () => {
	const HN = load();
	assert.deepEqual(Object.keys(HN.ENV_TEXT).sort(), ENV_CODES);
	for (const c of ENV_CODES) assert.ok(HN.ENV_TEXT[c].length <= 24 && /[\u4e00-\u9fff]/.test(HN.ENV_TEXT[c]), c);
});

test('E6: runtime environment card after 配置与运行, four states, unknown code raw', async () => {
	const envOf = (state, checks, extra) => Object.assign({ schema_version: 1, state, cache_state: 'present', stale: false, source: 'doctor_env',
		probe_state: 'skipped_low_mem', checked_at: '2026-12-01T00:00:00Z', mem_available_kib: 40000,
		core: { version: 'v1.19.34', flavor: 'meta' }, capabilities: { smart: 'unsupported', anytls_out: 'supported', anytls_in: 'supported',
			trojan_in: 'supported', hysteria2: 'unknown', direct_nameserver: 'supported' }, firewall: 'fw4',
		counts: { fatal: checks.filter((c) => c.level === 'fatal').length, warn: checks.filter((c) => c.level === 'warn').length, info: 0 }, checks }, extra);
	for (const [env, badge, text] of [
		[envOf('ok', []), 'ok', '正常'],
		[envOf('warn', [{ code: 'mem_low', level: 'warn' }, { code: 'zz_new_code', level: 'warn' }], { stale: true }), 'warn', '有警告'],
		[envOf('bad', [{ code: 'core_missing', level: 'fatal' }]), 'bad', '有严重问题'],
		[{ schema_version: 1, state: 'not_checked', cache_state: 'missing', stale: false, source: null, probe_state: 'not_run', checked_at: null,
			mem_available_kib: null, core: { version: null, flavor: 'unknown' }, capabilities: {}, firewall: 'unknown', counts: { fatal: 0, warn: 0, info: 0 }, checks: [] }, 'muted', '未检测']
	]) {
		const HN = load();
		const be = v4Backend(HN, { status: { ok: true, schema_version: 1, tx: { pending_present: false }, env } });
		const { mount } = await open(HN, be);
		const h3 = mount.find((n) => n.tagName === 'h3').map((n) => n.textContent);
		assert.equal(h3.indexOf('运行环境'), h3.indexOf('配置与运行') + 1, h3.join(','));
		const card = mount.find((n) => n.tagName === 'h3' && n.textContent === '运行环境')[0].parentNode;
		const head = card.find((n) => n.className === 'hn-env-head')[0];
		const b = head.find((n) => n.className === 'hn-badge');
		assert.equal(b[0].attrs['data-tone'], badge);
		assert.equal(b[0].textContent, text);
		assert.match(head.textContent, new RegExp('严重 ' + env.counts.fatal + '.*警告 ' + env.counts.warn));
		if (env.checked_at) assert.match(card.textContent, /v1\.19\.34 \/ meta.*fw4.*2026-12-01T00:00:00Z/);
		else assert.match(card.textContent, /尚未检测/);
		if (env.stale) assert.match(head.textContent, /结果可能过期/);
		const fold = card.find((n) => n.tagName === 'details')[0];
		assert.ok(fold && !fold.attrs.open, 'details folded');
		if (badge === 'warn') {
			assert.match(fold.textContent, /警告：可用内存低于 24 MiB mem_low/);
			assert.match(fold.textContent, /zz_new_code zz_new_code/, 'unknown code shown raw');
			assert.match(fold.textContent, /内存不足，已跳过/);
		}
		assert.ok(!be.calls.some((c) => /^task_start_/.test(c[0])), 'the card never starts a task');
	}
});

// ---- V6 (luci-app-homenet 1.0.0-16): deploy protocol select, hysteria2 node fields, firewall reminder, UI-F31 ----
const FP = '0123456789abcdef'.repeat(4);
const rowOf = (dlg, label) => dlg.find((n) => n.className === 'cbi-value' && n.childNodes[0].textContent === label)[0];

async function v6Deploy(proto, states) {
	const HN = load();
	let sent = null;
	const be = deployBackend(HN, states || [{ state: 'succeeded', result_code: 'VPS_DEPLOY_OK', reason: null, log_tail: ['firewall: action_required udp/24443'] }], {
		task_start_vps_deploy: (p) => { sent = JSON.parse(JSON.stringify(p)); return { ok: true, schema_version: 1, task_id: ID, action: 'vps_deploy', state: 'queued' }; }
	});
	const { mount, timers } = await open(HN, be, 'maint');
	deployBtn(mount).click();
	const dlg = modal(mount, 'vps-deploy');
	const sel = dlg.find((n) => n.tagName === 'select' && n.attrs['aria-label'] === '协议')[0];
	const inp = fillDeploy(dlg, {});
	sel.value = proto;
	sel.dispatch('change');
	return { HN, be, dlg, sel, inp, timers, sent: () => sent };
}

test('V6 deploy: hysteria2 hides sni / dest, empties them, shows the firewall reminder; vless-reality restores them', async () => {
	const { dlg, sel, inp } = await v6Deploy('hysteria2');
	const fw = dlg.find((n) => n.className === 'hn-hint hn-deploy-fw')[0];
	assert.equal(fw.textContent, '需在 VPS 防火墙手动放行 UDP 端口；本工具不会修改防火墙');
	assert.equal(fw.hidden, false);
	assert.equal(rowOf(dlg, 'SNI').hidden, true);
	assert.equal(rowOf(dlg, '回落目标（dest）').hidden, true);
	assert.equal(inp('SNI').value, '');
	assert.equal(inp('回落目标（dest）').value, '');
	sel.value = 'vless-reality';
	sel.dispatch('change');
	assert.equal(fw.hidden, true);
	assert.equal(rowOf(dlg, 'SNI').hidden, false);
	assert.equal(rowOf(dlg, '回落目标（dest）').hidden, false);
});

test('V6 deploy: hysteria2 submit sends all 9 keys with sni / dest "" and protocol hysteria2; result shows udp/<port>', async () => {
	const r = await v6Deploy('hysteria2');
	await btn(r.dlg, '开始部署').click();
	await flush();
	const sent = r.sent();
	assert.deepEqual(Object.keys(sent).sort(), ['auto_import', 'deploy_pat', 'dest', 'node_name', 'port', 'protocol', 'region', 'sni', 'vps_id']);
	assert.equal(sent.protocol, 'hysteria2');
	assert.equal(sent.sni, '');
	assert.equal(sent.dest, '');
	assert.equal(sent.port, 443);
	await drain(r.timers);
	const res = r.dlg.find((n) => n.className === 'hn-deploy-result')[0];
	assert.equal(res.attrs['data-result'], 'VPS_DEPLOY_OK');
	assert.match(res.textContent, /需在 VPS 防火墙手动放行 UDP 端口；本工具不会修改防火墙：udp\/24443/);
});

test('V6 deploy: an over-long or out-of-range firewall port is never truncated or shown (P2-1)', async () => {
	for (const [line, want] of [['firewall: action_required udp/123456', null], ['firewall: action_required udp/70000', null], ['firewall: action_required udp/65535', '65535']]) {
		const r = await v6Deploy('hysteria2', [{ state: 'succeeded', result_code: 'VPS_DEPLOY_OK', reason: null, log_tail: [line] }]);
		await btn(r.dlg, '开始部署').click();
		await flush();
		await drain(r.timers);
		const text = r.dlg.find((n) => n.className === 'hn-deploy-result')[0].textContent;
		assert.match(text, /需在 VPS 防火墙手动放行 UDP 端口；本工具不会修改防火墙/, line);
		if (want) assert.match(text, new RegExp('防火墙：udp/' + want + '(?!\\d)'), line);
		else assert.doesNotMatch(text, /udp\/|12345|7000/, line);
	}
});

test('V6 deploy: vless-reality still validates and sends sni / dest; no firewall reminder in the result', async () => {
	const r = await v6Deploy('vless-reality', [{ state: 'succeeded', result_code: 'VPS_DEPLOY_OK', reason: null }]);
	r.inp('SNI').value = 'bad..host';
	await btn(r.dlg, '开始部署').click();
	await flush();
	assert.equal(r.sent(), null, 'invalid sni blocks the request');
	assert.match(msgOf(r.dlg), /SNI pattern/);
	r.inp('SNI').value = 'www.example.test';
	await btn(r.dlg, '开始部署').click();
	await flush();
	assert.equal(r.sent().protocol, 'vless-reality');
	assert.equal(r.sent().sni, 'www.example.test');
	assert.equal(r.sent().dest, 'www.example.test:443');
	await drain(r.timers);
	assert.doesNotMatch(r.dlg.find((n) => n.className === 'hn-deploy-result')[0].textContent, /防火墙/);
});

function nodeCred(api) {
	const HN = load();
	const doc = createDocument();
	const V = ['vless-reality'], H = ['hysteria2'];
	const f = HN.createCredField(doc, { api, ref: () => 'node_h', type: 'node', label: '节点', fields: [
		{ key: 'protocol', label: '协议', options: ['vless-reality', 'anytls', 'hysteria2'] }, { key: 'server', label: '服务器' }, { key: 'port', label: '端口' },
		{ key: 'sni', label: 'SNI' }, { key: 'uuid', label: 'UUID', p: V }, { key: 'public_key', label: '公钥', p: V },
		{ key: 'password', label: '密码', p: ['anytls', 'hysteria2'] }, { key: 'fingerprint', label: '证书指纹 SHA-256', p: H, ok: (v) => /^[0-9a-f]{64}$/.test(v) },
		{ key: 'up', label: '上行 Mbps', p: H, ok: (v) => /^[1-9][0-9]{0,4}$/.test(v) && v <= 65535 }] });
	btn(f.node, '设置').click();
	const el = (l) => f.node.find((n) => n.attrs && n.attrs['aria-label'] === l)[0];
	const shown = () => f.node.find((n) => n.className === 'hn-cred-input' && !n.hidden).map((n) => n.childNodes[1].attrs['aria-label']);
	const pick = (p) => { el('协议').value = p; el('协议').dispatch('change'); };
	return { f, el, shown, pick };
}

test('V6 node: fields follow the protocol; switching hides and empties the others', () => {
	const n = nodeCred({ call: async () => ({ ok: true, data: {} }) });
	n.pick('vless-reality');
	assert.deepEqual(n.shown(), ['协议', '服务器', '端口', 'SNI', 'UUID', '公钥']);
	n.el('UUID').value = 'u-1';
	n.pick('anytls');
	assert.deepEqual(n.shown(), ['协议', '服务器', '端口', 'SNI', '密码']);
	assert.equal(n.el('UUID').value, '', 'hidden field emptied');
	n.pick('hysteria2');
	assert.deepEqual(n.shown(), ['协议', '服务器', '端口', 'SNI', '密码', '证书指纹 SHA-256', '上行 Mbps']);
});

test('V6 node: hysteria2 sends only its own keys; fingerprint / up pre-checked without a request', async () => {
	const calls = [];
	const api = { call: async (m, p) => { calls.push(JSON.parse(JSON.stringify(p))); return { ok: true, data: { secret: { ref: 'node_h', configured: true, fingerprint: 'aa', in_use_by: [] } } }; } };
	let n = nodeCred(api);
	n.pick('hysteria2');
	const fill = (o) => Object.entries(o).forEach(([k, v]) => { n.el(k).value = v; });
	for (const bad of [FP.toUpperCase(), FP.slice(0, 63), FP.match(/../g).join(':')]) {
		n = nodeCred(api);
		n.pick('hysteria2');
		fill({ 服务器: 'hy2.example.test', 端口: '8443', 密码: 'pw', '证书指纹 SHA-256': bad });
		btn(n.f.node, '保存').click();
		await flush();
		assert.match(n.f.node.textContent, /校验未通过（E_VALIDATION）：证书指纹 SHA-256 pattern/);
	}
	n = nodeCred(api);
	n.pick('hysteria2');
	fill({ 服务器: 'hy2.example.test', 端口: '8443', 密码: 'pw', '证书指纹 SHA-256': FP, '上行 Mbps': '70000' });
	btn(n.f.node, '保存').click();
	await flush();
	assert.match(n.f.node.textContent, /上行 Mbps pattern/);
	assert.equal(calls.length, 0, 'pre-check failures send nothing');
	n = nodeCred(api);
	n.pick('hysteria2');
	fill({ 服务器: 'hy2.example.test', 端口: '8443', 密码: 'pw', '证书指纹 SHA-256': FP, '上行 Mbps': '50' });
	btn(n.f.node, '保存').click();
	await flush();
	assert.equal(calls.length, 1);
	assert.deepEqual(calls[0].fields, { protocol: 'hysteria2', server: 'hy2.example.test', port: '8443', password: 'pw', fingerprint: FP, up: '50' });
});

test('V6 node: E_VALIDATION on fingerprint / up / down shows Chinese labels', () => {
	const HN = load();
	assert.equal(HN.validationText({ errors: [{ path: 'fields.fingerprint', code: 'pattern' }, { path: 'fields.up', code: 'range' }, { path: 'fields.down', code: 'range' }] }),
		'：证书指纹 pattern，上行 range，下行 range');
});

test('UI-F31: hn.css colours audit rows with status unknown in --hn-muted', () => {
	const css = require('fs').readFileSync(require('path').join(__dirname, '../../luci-app-homenet/htdocs/luci-static/resources/homenet/hn.css'), 'utf8');
	assert.match(css, /\.hn-findings li\[data-status="unknown"\]\{color:var\(--hn-muted\)\}/);
	assert.match(css, /\.hn-root \[hidden\]\{display:none!important\}/);
});
