'use strict';
// U1 (v1.2.0, luci-app-homenet 1.0.0-17) developer tests: Contract v2
// feature detect, weak-network preset, pure self-hosted note, relay_spof
// behind the warn ack, apply downtime notice, APPLY_FAILED_RESTORED
// attribution, hy2 SNI rule, VPS cleanup and the active probe cooldown.
// Synthetic data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const { load, manualTimers, flush } = require('./load.js');
const { createDocument } = require('./fake-dom.js');

const ID = 't-20260101T000000Z-0000000a';
const GEN = 'g-20260101T000000Z-aaaaaaaa';
const PAT = 'nzp_' + 'q'.repeat(20);
const ENUMS = { roles: ['standard'], regions: ['R1'], pool_strategies: ['fallback'], rule_types: ['DOMAIN'], rule_targets: ['DIRECT'],
	geodata_loader: ['standard'], find_process_mode: ['off'], rule_profile: ['standard'], sensitive_fallback: ['REJECT'],
	node_protocols: ['vless-reality', 'hysteria2'], node_modes: ['direct', 'relay'], nezha_tools: ['meta.whoami'] };

function backend(HN, o) {
	o = Object.assign({ contract: 2, subs: true, deny: {} }, o);
	const calls = [];
	return {
		calls,
		call: async (object, method, p) => {
			calls.push([method, JSON.parse(JSON.stringify(p || {}))]);
			if (object === 'session') return { access: !o.deny[p.function] };
			if (o[method]) return typeof o[method] === 'function' ? o[method](p, calls) : o[method];
			const env = { ok: true, schema_version: 1, method };
			if (o.contract !== null) env.contract = o.contract;
			switch (method) {
			case 'status': return Object.assign(env, { tx: { pending_present: false } });
			case 'audit': return Object.assign(env, { summary: {}, findings: [] });
			case 'audit_v4': return Object.assign(env, { mode: 'v4', pass: true, findings: [], summary: {} });
			case 'snapshots': return Object.assign(env, { total: 0, snapshots: [] });
			case 'intent_get': {
				const d = { self_nodes: [{ id: 'n1', region: 'R1', node_ref: 'node_a', mode: 'direct' }], self_pools: [{ id: 'p1', members: ['n1'] }],
					general: { default_landing_pool: 'p1', health_interval_s: 300 }, sensitive: { ai: { fail_closed: true } },
					nezha: { enabled: true, panel_ref: 'panel', pat_ref: 'pat', vps_whitelist: [7, 8] } };
				if (o.subs) d[HN.SUB_KEY] = [{ id: 's1', role: 'standard', priority: 1, subscription_ref: 'sub_a' }];
				return Object.assign(env, { present: true, valid: true, revision: 3, intent: d, enums: ENUMS, errors: [], secrets_meta: [] });
			}
			case 'intent_set': return Object.assign(env, { revision: p.base_revision + 1 });
			case 'task_start_sync': case 'task_start_apply': case 'task_start_probe': case 'task_start_vps_cleanup': case 'task_start_vps_deploy':
				o.last = method;
				return Object.assign(env, { task_id: ID, state: 'queued' });
			// taskEnd applies to every task except the precheck sync.
			case 'task_status': return Object.assign(env, { task_id: ID, action: 'sync', state: 'succeeded', stale: false, result_code: 'OK', log_tail: [] },
				o.last === 'task_start_sync' ? {} : o.taskEnd || {});
			case 'render_report': return Object.assign(env, { mode: 'v4', generation_id: GEN, can_apply: true, findings: o.findings || [], diff: { groups: {}, proxies: {} } });
			case 'nezha_status': return Object.assign(env, { enabled: true, configured: true, warnings: [], vps: [{ vps_id: 7, status: 'online', export: { nodes: [{ name: 'hy_a', protocol: 'hysteria2' }] } }] });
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

async function loopWith(findings, extra) {
	const HN = load();
	const be = backend(HN, Object.assign({ findings }, extra));
	const r = await open(HN, be, 'routing');
	const radio = r.mount.find((n) => n.tagName === 'input' && n.attrs.type === 'radio' && n.value === 'weak')[0];
	radio.checked = true;
	radio.dispatch('change');
	await btn(r.mount, '检查并生效').click();
	await drain(r.timers);
	return Object.assign(r, { HN, be, loop: modal(r.mount, 'apply-loop') });
}

test('U1 feature detect: without contract 2 no v2 control is rendered and v1 flows stay', async () => {
	const HN = load();
	const be = backend(HN, { contract: null });
	const r = await open(HN, be, 'routing');
	assert.equal(cls(r.mount, 'hn-preset').length, 0);
	assert.equal(cls(r.mount, 'hn-pure').length, 0);
	await r.a.show('overview');
	assert.equal(cls(r.mount, 'hn-probe').length, 0);
	await r.a.show('maint');
	assert.equal(cls(r.mount, 'hn-cleanup-entry').length, 0);
	assert.ok(btn(r.mount, '一键部署 VPS 节点'), 'v1 deploy entry stays');
	assert.ok(btn(r.mount, '连通性探测'), 'v1 probe stays');
	assert.ok(!be.calls.some((c) => c[0] === 'task_start_vps_cleanup'));
});

test('U1 S2: weak preset edits general.network_preset in the draft and goes out via intent_set', async () => {
	const r = await loopWith([]);
	const set = r.be.calls.find((c) => c[0] === 'intent_set')[1];
	assert.equal(set.intent.general.network_preset, 'weak');
	assert.equal(set.intent.general.health_interval_s, 300, 'the preset never rewrites health_interval_s client side');
});

test('U1 S3: zero subscriptions shows the pure self-hosted note', async () => {
	const HN = load();
	const r = await open(HN, backend(HN, { subs: false }), 'routing');
	const note = cls(r.mount, 'hn-pure')[0];
	assert.match(note.textContent, /纯自建 · 无订阅/);
	assert.match(note.textContent, /默认落地池 p1/);
});

test('U1 S4: relay_spof is explained, sensitive groups stay fail-closed, apply blocked until the warn ack', async () => {
	const r = await loopWith([{ code: 'relay_spof', severity: 'warn', path: 'groups.X S-s1' }]);
	const box = cls(r.loop, 'hn-spof')[0];
	assert.match(box.textContent, /订阅前置 s1/);
	assert.match(box.textContent, /保持 fail-closed/);
	const apply = btn(r.loop, '应用');
	assert.equal(apply.disabled, true);
	apply.click();
	assert.equal(modal(r.mount, 'apply-confirm'), undefined, 'no confirm before the ack');
	const ack = byLabel(r.loop, '我已知晓上述告警项');
	ack.checked = true;
	ack.dispatch('change');
	assert.equal(apply.disabled, false);
	ack.checked = false;
	ack.dispatch('change');
	assert.equal(apply.disabled, true, 'unchecking blocks apply again');
});

test('U1 S5: confirm shows the downtime guidance; APPLY_FAILED_RESTORED shows the v2 attribution', async () => {
	const at = { egress_chain: ['Proxies', 'G', 'HK 01'], providers: [{ name: 'sub_s1', nodes: 0, status: 'HTTP 403' }], restored_snapshot: 'snap-1' };
	const r = await loopWith([], { taskEnd: { state: 'recovered', result_code: 'APPLY_FAILED_RESTORED', attribution: at } });
	btn(r.loop, '应用').click();
	const cm = modal(r.mount, 'apply-confirm');
	assert.match(cm.textContent, /约 26–38 秒/);
	assert.match(cm.textContent, /约 13–19 秒/);
	await btn(cm, '确认应用').click();
	await drain(r.timers);
	const p = cls(r.loop, 'hn-restored')[0];
	assert.match(p.textContent, /APPLY_FAILED_RESTORED/);
	assert.match(p.textContent, /Proxies → G → HK 01/);
	assert.match(p.textContent, /sub_s1：0 个节点 · HTTP 403/);
	assert.match(p.textContent, /snap-1/);
});

test('U1 S6: hy2 SNI rule mirrors deploy-node.sh hy2_name', () => {
	const HN = load();
	const ok = ['edge-a.internal', 'a.b', 'x1.y2.z3', 'a'.repeat(63) + '.b'];
	const bad = ['Edge.internal', 'single', 'a..b', '-a.b', 'a-.b', 'a.b-', '10.0.0.1', 'a b.c', 'a;b.c', 'a.b/c', '*.a.b',
		'mycert.local', 'key.example', 'a'.repeat(64) + '.b', ('a'.repeat(60) + '.').repeat(5) + 'b'];
	for (const s of ok) assert.deepEqual(HN.nezhaHy2Errors(s), [], s);
	for (const s of bad) assert.ok(HN.nezhaHy2Errors(s).length > 0, s);
	assert.ok(HN.nezhaHy2Errors('Edge_A..internal').length >= 3, 'every failed rule is listed');
});

async function deployV2() {
	const HN = load();
	let sent = null;
	const be = backend(HN, { task_start_vps_deploy: (p) => { sent = JSON.parse(JSON.stringify(p)); return { ok: true, schema_version: 1, task_id: ID, state: 'queued' }; },
		taskEnd: { action: 'vps_deploy', state: 'succeeded', result_code: 'VPS_DEPLOY_OK', sni_changed: true } });
	const r = await open(HN, be, 'maint');
	btn(r.mount, '一键部署 VPS 节点').click();
	const dlg = modal(r.mount, 'vps-deploy');
	const sel = byLabel(dlg, '协议');
	sel.value = 'hysteria2';
	sel.dispatch('change');
	byLabel(dlg, '端口').value = '24443';
	byLabel(dlg, '节点名').value = 'hy_a';
	byLabel(dlg, '一次性部署令牌').value = PAT;
	const sni = byLabel(dlg, 'SNI');
	return { r, dlg, setSni: (v) => { sni.value = v; sni.dispatch('input'); }, sent: () => sent };
}

test('U1 S6: v2 hy2 deploy shows the SNI field, lists rule failures, warns about cert/pin, sends the SNI', async () => {
	const d = await deployV2();
	const row = d.dlg.find((n) => n.className === 'cbi-value' && n.childNodes[0].textContent === 'SNI')[0];
	assert.equal(row.hidden, false);
	d.setSni('Edge_A.internal');
	assert.ok(cls(d.dlg, 'hn-err-code').length >= 2);
	assert.equal(cls(d.dlg, 'hn-sni-warn')[0].hidden, true);
	await btn(d.dlg, '开始部署').click();
	assert.equal(d.sent(), null, 'an invalid SNI is never sent');
	d.setSni('edge-a.internal');
	assert.equal(cls(d.dlg, 'hn-err-code').length, 0);
	assert.equal(cls(d.dlg, 'hn-sni-warn')[0].hidden, false);
	await btn(d.dlg, '开始部署').click();
	await drain(d.r.timers);
	assert.equal(d.sent().sni, 'edge-a.internal');
	assert.equal(d.sent().dest, '');
	assert.match(d.dlg.textContent, /SNI 已变更：证书与 pin 已重新生成/);
});

test('U1 S6: VPS cleanup needs the typed VPS id, sends confirm = String(vps_id), keeps the notes, drops the token', async () => {
	const HN = load();
	let sent = null;
	const be = backend(HN, { task_start_vps_cleanup: (p) => { sent = JSON.parse(JSON.stringify(p)); return { ok: true, schema_version: 1, task_id: ID, state: 'queued' }; },
		taskEnd: { action: 'vps_cleanup', state: 'succeeded', result_code: 'OK', mode: 'remove', protocol: 'hysteria2', export_nodes_left: 0, router_nodes_left: 1 } });
	const r = await open(HN, be, 'maint');
	btn(r.mount, 'VPS 清理…').click();
	const dlg = modal(r.mount, 'vps-cleanup');
	for (const t of [/不会自动应用/, /路由器侧已导入的节点需在 LuCI 手动删除/, /不修改防火墙/]) assert.match(dlg.textContent, t);
	assert.match(dlg.textContent, /输入 VPS 编号 7 以确认/);
	assert.match(dlg.textContent, /hy_a（hysteria2）/);
	const go = btn(dlg, '执行清理');
	assert.equal(go.disabled, true);
	const conf = byLabel(dlg, '确认编号');
	conf.value = 'hy_a';
	conf.dispatch('input');
	assert.equal(go.disabled, true, 'a node name is not the confirmation');
	conf.value = '7';
	conf.dispatch('input');
	assert.equal(go.disabled, false);
	const pat = byLabel(dlg, '一次性部署令牌');
	pat.value = PAT;
	byLabel(dlg, '协议').value = 'hysteria2';
	await go.click();
	await drain(r.timers);
	assert.deepEqual(sent, { vps_id: 7, mode: 'remove', protocol: 'hysteria2', confirm: '7', deploy_pat: PAT });
	assert.equal(pat.value, '');
	assert.equal(byLabel(dlg, '一次性部署令牌'), undefined);
	assert.match(dlg.textContent, /仍有 1 个已导入的节点未被删除/);
});

test('U1 S6: uninstall sends no protocol; E_CONFIRM is localized', async () => {
	const HN = load();
	let sent = null;
	const be = backend(HN, { task_start_vps_cleanup: (p) => { sent = JSON.parse(JSON.stringify(p)); return { ok: false, code: 'E_CONFIRM' }; } });
	const r = await open(HN, be, 'maint');
	btn(r.mount, 'VPS 清理…').click();
	const dlg = modal(r.mount, 'vps-cleanup');
	const un = dlg.find((n) => n.tagName === 'input' && n.value === 'uninstall')[0];
	un.checked = true;
	dlg.find((n) => n.tagName === 'input' && n.value === 'remove')[0].checked = false;
	un.dispatch('change');
	const conf = byLabel(dlg, '确认编号');
	conf.value = '7';
	conf.dispatch('input');
	byLabel(dlg, '一次性部署令牌').value = PAT;
	await btn(dlg, '执行清理').click();
	await flush();
	assert.equal(sent.mode, 'uninstall');
	assert.ok(!('protocol' in sent));
	assert.match(dlg.textContent, /确认编号不匹配/);
});

test('U1 S7: active probe sends scope active, then mirrors the server cooldown (E_RATE_LIMIT retry_after_s)', async () => {
	const HN = load();
	let n = 0;
	const be = backend(HN, { task_start_probe: () => (++n === 1 ? { ok: false, code: 'E_RATE_LIMIT', retry_after_s: 3 } : { ok: true, schema_version: 1, task_id: ID, state: 'queued' }) });
	const r = await open(HN, be, 'overview');
	const b = btn(r.mount, '探测当前出口');
	await b.click();
	await flush();
	assert.deepEqual(be.calls.filter((c) => c[0] === 'task_start_probe').map((c) => c[1]), [{ scope: 'active' }]);
	const cd = cls(r.mount, 'hn-cool')[0];
	assert.match(cd.textContent, /3 秒后/);
	assert.equal(b.disabled, true);
	await r.timers.runNext();
	assert.match(cd.textContent, /2 秒后/);
	await r.timers.runNext();
	await r.timers.runNext();
	assert.equal(cd.textContent, '');
	assert.equal(b.disabled, false);
});
