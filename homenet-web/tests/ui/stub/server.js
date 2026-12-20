// SPDX-License-Identifier: GPL-3.0-or-later
// homenet-web QA stub: serves the shipped SPA (homenet-web/www) and a
// same-origin /ubus JSON-RPC endpoint that plays rpcd + the homenet object
// with synthetic data (TEST-NET / *.invalid / example names only).
// Control plane (test only): POST /__ctl/reset {contract_max, caps, audit,
// applied, pendingTx, pins},
// POST /__ctl/expire (kill every session; ?again=<method> also kills the session
// that next calls homenet <method>, so a retried call sees -32002), GET /__ctl/state.
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.QA_PORT || 18791);
const HOST = '127.0.0.1';
const paths = require(path.join(__dirname, '..', '..', 'paths.js'));
const packageVersion = process.env.QA_PACKAGE_VERSION || paths.packageVersion();
const WWW = paths.WWW; // homenet-web/www
const USER = 'root';
const PASS = 'qa-fixture-pw';
const NOW = '2026-01-01T00:00:00Z';
const GEN = 'g4-20260101T000000Z-0000000a';
const SUB = 'airports'; // intent.json data-layer key (v2.1 schema)
const CAPS = { acme: true, ca_fingerprint: true, ca_fingerprint_protocols: ['anytls', 'vless-ws-tls'], network_preset: true,
  probe_scope: true, smart_toggle: true, web_config: true, adopt: true, rule_sets: true, data_refresh: true, smart_lightgbm: true, rule_sets_inline: true, via_auto: true, service_routes: true, fast_recovery:true, dns_evidence:true, dns_aaaa:true,recovery_traffic:true,service_trace:true, rule_switches:true,media_exits:true,path_groups:true,business_rules:true, layered_rules:true, network_review:true, rule_inspection: true, inbound_quick: true, tailscale_exit: true, sub_update: true, vps_discover: true, vps_nodes: true, vps_protocols: ['hysteria2', 'vless-reality', 'vless-ws-tls'] };
// intent_get enums: the backend's closed value tables (subset used by the console forms)
const ENUMS = { find_process_mode: ['off', 'strict', 'always'], geodata_loader: ['memconservative', 'standard'],
  rule_profile: ['standard', 'no_adblock', 'minimal'], listener_modes: ['local', 'public'],
  listener_protocols: ['ss2022', 'anytls', 'trojan', 'vless-reality', 'socks', 'mixed'], route_modes: ['split_isolated', 'home_direct'],
  nezha_tools: ['meta.whoami', 'server.list', 'server.get', 'fs.read'],
  secret_types: ['url', 'token', 'node', 'domain_list', 'pem_pair', 'endpoint', 'inbound_cred'],
  rule_targets: ['DIRECT', 'REJECT', 'PROXY', 'LOW_COST', 'pool:<id>', 'DIRECT_FIRST', 'CHINA', 'AI', 'HQ_IP', 'STREAM', 'NETFLIX', 'YOUTUBE'],
  rule_set_behaviors: ['domain', 'ipcidr', 'classical'], rule_set_formats: ['text', 'yaml', 'mrs'] };

let scn, sessions, tasks, seq, counts, rev, intentDoc, appliedRev, expireAgain = '', webCfg = {};
let lastAdoptConfirm = '', lastApplyParams = null; // v1.6.0 PR G
let extraSecrets = {}, deleted = {}; // secrets written / deleted through the console in this scenario
const ROUTE_B_TOKEN = 'qa' + '0'.repeat(62); // Route B fixture access token (test only)

function fixtureIntent() {
  const d = { schema_version: 1 };
  d[SUB] = [
    { id: 's1', role: 'standard', priority: 1, subscription_ref: 'sub_main', label: 'QA 订阅 A' },
    { id: 's2', role: 'fallback', priority: 2, subscription_ref: 'sub_spare', label: 'QA 订阅 B' }
  ];
  Object.assign(d, {
    self_nodes: [
      { id: 'n1', region: 'HK', node_ref: 'node_n1', mode: 'direct', via: null, label: 'QA 节点 1' },
      { id: 'n2', region: 'JP', node_ref: 'node_n2', mode: 'relay', via: { airport: 's1' }, label: 'QA 节点 2' }
    ],
    self_pools: [{ id: 'p1', members: ['n1'], strategy: 'fallback', label: 'QA 直连池' }, { id: 'p2', members: ['n2'], strategy: 'fallback', label: 'QA 中转池' }],
    general: { default_landing_pool: 'p1', low_cost_pool: 'p2', ipv6: false, geodata_loader: 'memconservative', health_interval_s: 300 },
    sensitive: { ai: { pools: ['p2'], fail_closed: false, fallback: 'PROXY' }, hq_ip: { pools: ['p2'], fail_closed: true, fallback: 'REJECT' } }, custom_rules: [], tunnels: [],
    inbound: { enabled: true, lan_allow: ['192.0.2.0/24'], listeners: [
      { id: 'l1', mode: 'public', protocol: 'ss2022', listen: '0.0.0.0', port: 24443, route_mode: 'split_isolated', cred_ref: 'in_l1' },
      { id: 'l2', mode: 'local', protocol: 'mixed', listen: '192.0.2.1', port: 7892, route_mode: 'split_isolated' }
    ] },
    nezha: { enabled: true, panel_ref: 'nz_panel', pat_ref: 'nz_pat', vps_whitelist: [7, 8] }
  });
  if(scn.duplicateSukka){
    d.rule_sets=[{id:'manual',behavior:'domain',format:'text',url:'https://ruleset.skk.moe/Clash/domainset/download.txt',interval_s:43200}];
    d.custom_rules=[{type:'RULE-SET',value:'manual',target:'LOW_COST'}];
  }
  if (scn.nezhaOff) d.nezha = { enabled: false, panel_ref: null, pat_ref: null, vps_whitelist: [] };
  if (scn.unusedNode) d.self_nodes.push({id:'n3',region:'HK',mode:'direct',via:null,node_ref:'node_n3',label:'QA unused'});
  if(scn.routeExperience){
    d.front_groups=[{id:'front1',label:'香港前置',members:['node:n1'],fallback:'standard'}];
    d.self_pools[1].front_group='front1';
    d.self_pools.push({id:'auto',auto:{region:'HK'},strategy:'fallback',label:'自动香港'});
    d.general.layered_rules=true;
    d.general.media_exits={youtube:{members:['pool:p2'],fail_closed:true}};
    d.custom_rules=[{type:'DOMAIN',value:'demo.example.invalid',target:'pool:p2',dns_target:'DIRECT'}];
    if(scn.duplicateMember)d.self_pools[0].members.push('n3');
    if(scn.frontLoop)d.self_pools[1].members.push('n3');
  }
  if(scn.costFront)d[SUB][1].role='low_cost';
  if (scn.roleVia) d.self_nodes[1].via = { role: 'low_cost' }; // v1.6.0: adopted relay nodes use a front role
  if (scn.pins) {
    // A3: two relay nodes in one pool pinned to different relay regions
    d.self_nodes[1].via = { airport: 's1', region: 'JP' };
    d.self_nodes.push({ id: 'n3', region: 'US', node_ref: 'node_n3', mode: 'relay', via: { airport: 's1', region: 'SG' }, label: 'QA 节点 3' });
    d.self_pools[1].members = ['n2', 'n3'];
  }
  return d;
}

function reset(over) {
  expireAgain = '';
  extraSecrets = {}; deleted = {};
  // audit: live (saved vs applied revision) | pass | fail | failwarn | compile | livefail | error | malformed | v3
  scn = Object.assign({ contract: 4, contract_max: 4, caps: true, taskPolls: 2, renewReason: 'action_busy', audit: 'live', applied: true, pendingTx: false, pins: false }, over || {});
  scn.changedFP = {};
  sessions = new Set();
  webCfg = {}; lastAdoptConfirm = ''; lastApplyParams = null;
  /* v1.5.0 PR L: a LuCI 2 host page session (the embedded console uses it, no login) */
  if (scn.hostSession) sessions.add(scn.hostSession);
  tasks = {};
  seq = 0;
  lastSubUpdate = null; subUpdated = {};
  discovered = null; discImported = {}; lastDiscover = null; lastImport = null;
  mnodes = stubNodes(); lastNodes = null; vps9Listed = false;
  /* v2.4.x: a node left by a failed first create */
  if (scn.cleanupFailed) mnodes.push(stubNode('k1', 'anytls', 31001, 'host', { state: 'cleanup_failed', version: '', actions: ['remove'], blocked: { edit: 'cleanup_failed' } }));
  /* v2.5.0: a third-party node whose program was stopped and disabled */
  if (scn.disabledNode) mnodes.push(stubNode('k2', 'vless-reality', 443, 'third', { state: 'disabled', version: '', actions: ['restore', 'remove'], blocked: { edit: 'disabled', takeover: 'disabled' } }));
  counts = {};
  rev = 1;
  intentDoc = fixtureIntent();
  if(scn.streamSwitch)intentDoc.general.media_exits={youtube:{members:["sub:s1:JP","pool:p2","sub:s2:HK"],fail_closed:true}};
  appliedRev = scn.applied ? rev : 0;
  /* v2.0.0: an unmanaged router (no intent.json yet) */
  if (scn.unmanaged) { rev = 0; intentDoc = null; appliedRev = 0; }
}
reset();

const env = (method, extra) => Object.assign({ ok: true, schema_version: 1, method: method, source: 'qa', collected_at: NOW }, extra);
const biz = (method, code, extra) => Object.assign({ ok: false, schema_version: 1, method: method, code: code }, extra || {});

function statusBody() {
  const s = env('status', {
    config: { present: true, state: 'configured', loaded_state: 'loaded' }, runtime: { state: 'running', pid: '1234', uptime_seconds: '93600', source: 'proc' },
    memory: { state: 'loaded', total_kb: '262144', available_kb: String(scn.memFreeKb || 131072), source: '/proc/meminfo' },
    oom: scn.oomUnknown ? { state: 'unknown', count: '' } : { state: 'loaded', count: String(scn.oomCount || 0), source: 'dmesg' }, uci: { core_type: 'Meta' },
    /* v2.4.0: detected core (scn.core: 'meta' | 'alpha_smart' | 'none') */
    env: scn.core === 'none' ? undefined : { core: scn.core === 'alpha_smart' ? { version: null, flavor: 'alpha_smart' } : { version: 'v1.19.34', flavor: 'meta' } },
    tx: { state_present: !!scn.pendingTx, pending_present: !!scn.pendingTx, state: 'unknown', phase: null, generation_id: GEN }, warnings: [], contract: scn.contract,
    homenet_version: packageVersion,
    data_refresh: { scheduled: true, last: scn.refreshFail ? { at: '2026-12-06T03:12:00Z', geo: 'failed', lgbm: 'skipped', pid_same: true, reason: 'download_failed' } : null }
  });
  if (scn.contract_max) s.contract_max = scn.contract_max;
  if (scn.caps) s.capabilities = {...CAPS, exit_recovery: !!scn.exitRecovery};
  if (scn.caps && scn.noAdopt) { delete s.capabilities.adopt; delete s.capabilities.rule_sets; }
  return s;
}

function secrets() {
  const m = (ref, type, host) => ({ ref: ref, type: type, configured: true, host_masked: host, fingerprint: scn.changedFP[ref] || (ref==='sub_spare'&&!scn.duplicateSource?'0f1e2d3c':'1a2b3c4d5e6f7a8b'), updated_at: NOW, in_use_by: [] });
  return [m('sub_main', 'url', 'q***.invalid'), m('sub_spare', 'url', 'r***.invalid'), m('node_n1', 'node', null), m('node_n2', 'node', null),
    m('nz_panel', 'url', 'p***.invalid'), m('nz_pat', 'token', null), m('in_l1', 'inbound_cred', null), m('old_unused', 'token', null)]
    .concat((scn.pins||scn.unusedNode) ? [m('node_n3', 'node', null)] : []).concat(Object.keys(extraSecrets).map(r => m(r, extraSecrets[r], null)))
    .filter(s => !deleted[s.ref] && (intentDoc || extraSecrets[s.ref])).map(s => Object.assign(s, { in_use_by: JSON.stringify(intentDoc || {}).includes('"' + s.ref + '"') ? ['intent'] : [] }));
}

function nezhaStatus() {
  if (scn.nezhaOff) {
    return env('nezha_status', { enabled: false, configured: false, pulled_at: '', result_code: 'NEZHA_NOT_CONFIGURED', reason: 'not_configured', warnings: [], vps: [] });
  }
  return env('nezha_status', {
    enabled: true, configured: true, pulled_at: NOW, result_code: 'NEZHA_OK', reason: null, warnings: [],
    vps: [
      { vps_id: 7, status: 'online', reason: scn.cacheMismatch?'cache_mismatch':null, export_fresh:!scn.cacheMismatch, last_pull_at: NOW, last_ok_at: NOW, export_available: true,
        export: { nodes: [Object.assign({ name: 'jp3', region: 'JP', protocol: 'vless-ws-tls' }, scn.noAcmeHosts ? {} : { host: 'edge.example.invalid' }), { name: 'jp2', region: 'JP', protocol: 'hysteria2' }] },
        /* v2.2.0: nodes found by a discovery (synthetic) */
        discovered: discovered ? { generated_at: NOW, nodes: discovered.map(n => Object.assign({}, n, { imported: !!discImported[n.name] })) } : null,
        /* v2.3.0: managed nodes (synthetic status, no credential) */
        nodes: { version: 2, generated_at: NOW, front_port: 443, firewall: 'ufw', nodes: mnodes, groups: STUB_GROUPS, forms: STUB_FORMS } },
      { vps_id: 8, status: 'offline', reason: 'unreachable', last_pull_at: NOW, last_ok_at: null, export_available: false, export: null }
    ].concat(scn.vps9 ? [ /* v2.3.2: status unknown, no node list from the VPS yet, export + discovery known */
      { vps_id: 9, status: 'unknown', reason: 'fs_read_tool_error', last_pull_at: NOW, last_ok_at: NOW, export_available: true,
        export: { nodes: [{ name: 'hk1', region: 'HK', protocol: 'hysteria2', port: '8443', imported: true }] },
        discovered: { generated_at: NOW, nodes: [{ name: 'ex_vr_443', region: 'US', protocol: 'vless-reality', port: '443', imported: false }] },
        /* v2.4.0: a `list` on VPS 9 writes its status file (forms) */
        nodes: vps9Listed ? { version: 2, generated_at: NOW, front_port: 443, firewall: 'ufw', nodes: [], groups: [], forms: STUB_FORMS } : null }] : [])
  });
}

/* v1.6.0: a synthetic adoption preview in the shape adopt_preview returns */
function adoptReport() {
  const blk = !!scn.adoptBlocker;
  return {
    ok: true, confirm: 'a1b2c3d4e5f6', blockers: blk ? 1 : 0,
    invariants: { router_self_proxy: blk ? '1' : '0', router_self_proxy_ok: !blk, enable_redirect_dns: '2', enable_redirect_dns_ok: true, dnsmasq_server_lines: 0, ipv6: true },
    hooks: { custom_overwrite_lines: 8, custom_dns_servers: 4, enable_custom_dns: '1', action: 'disable_after_backup' },
    subscriptions: [{ name: 'SUB-A', src: '#1a2b3c4d', status: 'carry', id: 'sub_a', role: 'standard', priority: 1 },
      { name: 'SUB-B', src: '#5e6f7a8b', status: 'carry', id: 'sub_b', role: 'fallback', priority: 2 },
      { name: 'SELF-HK', src: '#9c0d1e2f', status: 'drop', reason: 'self_hosted_nodes' }],
    rule_sets: [{ name: 'ai_non_ip', behavior: 'classical', format: 'text', src: '#0f1e2d3c', status: 'carry', id: 'ai_non_ip' },
      { name: 'apple_cdn', behavior: 'domain', format: 'text', src: '#4b5a6978', status: 'carry', id: 'apple_cdn' },
      { name: 'oc-cn-domain', status: 'injected' }],
    rules: [{ pos: 1, type: 'RULE-SET', match: 'ai_non_ip', target: 'AI专用', v4: 'AI', status: 'carry' },
      { pos: 2, type: 'DOMAIN-SUFFIX', match: 'domain(len 12)', target: '中国', v4: 'CHINA', status: 'carry' },
      { pos: 3, type: 'SRC-IP-CIDR', match: 'private cidr/16', target: 'DIRECT', status: 'drop', reason: 'unsupported_type' },
      { pos: 4, type: 'MATCH', target: 'NO-MATCH', status: 'builtin' }],
    groups: [{ name: 'Proxies', type: 'select', members: 3, providers: 0, v4: 'Proxies', status: 'carry' },
      { name: '香港', type: 'fallback', members: 2, providers: 0, v4: 'region', status: 'approx' },
      { name: '香港-自建', type: 'fallback', members: 0, providers: 1, status: 'drop', reason: 'self_hosted_nodes' }],
    listeners: [{ type: 'shadowsocks', port: 8848, listen: 'any', status: 'drop', reason: 'recreate_after_cutover' }],
    uci_diff: [{ key: 'enable_respect_rules', from: '1', to: '0' }],
    general: { ipv6: true, smart_core: 'keep' }, counts: { rule_sets: 2, custom_rules: 2, airports: 2 },
    signoff: ['custom_dns_disabled', 'custom_overwrite_disabled', 'sensitive_not_isolated'],
    drops: (blk ? [{ id: 'router_self_proxy', kind: 'invariant', severity: 'blocker', code: 'router_self_proxy_not_0', count: 1 }] : [])
      .concat([{ id: 'rule:3', kind: 'rule', severity: 'signoff', code: 'unsupported_type', count: 1 },
        { id: 'listeners', kind: 'listener', severity: 'signoff', code: 'recreate_after_cutover', count: 1 }])
  };
}

function newTask(action, extra) {
  const id = 't-20260101T000000Z-' + ('0000000' + (++seq).toString(16)).slice(-8);
  tasks[id] = Object.assign({ action: action, polls: 0 }, extra || {});
  return { ok: true, schema_version: 1, task_id: id, action: action, state: 'queued', accepted_at: NOW };
}

/* v2.1.3: what the core reports per subscription (synthetic; counts / times / numbers only) */
var lastSubUpdate = null, subUpdated = {}; // reset in reset()
var discovered = null, discImported = {}, lastDiscover = null, lastImport = null; // v2.2.0, reset in reset()
var mnodes = [], lastNodes = null, vps9Listed = false; // v2.3.0, reset in reset()
/* v2.3.0: synthetic status.v1.json v2 (every node of the VPS, its source, actions, groups, forms) */
function stubNode(name, protocol, port, source, extra) {
  return Object.assign({ name: name, protocol: protocol, port: port, transport: protocol === 'hysteria2' ? 'udp' : 'tcp', shared: false, source: source,
    engine: protocol === 'anytls' ? 'sing-box' : 'xray', version: '26.11.9', state: 'running', group: '', actions: ['edit', 'remove'], blocked: {},
    imported: false, import_from: 'export' }, extra || {});
}
function stubNodes() {
  return [
    stubNode('r1', 'vless-reality', 443, 'docker', { node_id:scn.streamSwitch?'n1':'nz7_r1', shared: true, version: 'outdated', imported: true }),
    stubNode('ws1', 'vless-ws-tls', 2083, 'host', { version: '', actions: ['edit', 'remove', 'takeover'] }),
    stubNode('ex_vr_9443', 'vless-reality', 9443, 'third', { version: '', group: 'g0123456789', actions: ['edit', 'remove', 'takeover'], import_from: 'discovered' }),
    stubNode('ex_vm_38080', 'vmess-ws', 38080, 'third', { version: '', group: 'g0123456789', actions: ['edit', 'remove', 'takeover'], import_from: 'discovered' })
  ];
}
const STUB_GROUPS = [{ id: 'g0123456789', type: 'systemd', kind: 'xray', members: ['ex_vm_38080', 'ex_vr_9443'], others: [], state: 'running' }];
const L2 = (zh, en) => ({ zh: zh, en: en });
const FN = { key: 'name', type: 'name', required: true, label: L2('节点名', 'Node name') };
const FR = { key: 'region', type: 'region', required: true, label: L2('地区', 'Region') };
const FP = { key: 'port', type: 'port', required: false, label: L2('端口（留空 = 共享端口）', 'Port (empty = shared port)') };
const FPR = { key: 'port', type: 'port', required: true, label: L2('端口', 'Port') };
const FS = { key: 'sni', type: 'host', required: true, label: L2('伪装域名（如 www.microsoft.com）', 'Camouflage domain (e.g. www.microsoft.com)') };
const FPATH = { key: 'path', type: 'path', required: true, label: L2('路径', 'Path') };
const STUB_FORMS = {
  methods: [
    { id: 'docker', label: L2('Docker（推荐）', 'Docker (recommended)'), note: L2('每个节点一个容器；TLS 节点可共用端口；自动放行防火墙；可一键升级内核。', 'One container per node; TLS nodes can share a port; firewall opened automatically; one-click core upgrade.'),
      protocols: [{ id: 'vless-reality', label: L2('VLESS-Reality', 'VLESS-Reality'), fields: [FN, FR, FP, FS] }, { id: 'vmess-ws', label: L2('VMess（WS）', 'VMess (WS)'), fields: [FN, FR, FPR, FPATH] }] },
    { id: 'host', label: L2('宿主机', 'Host'), note: L2('直接安装在系统里，不需要 Docker；每个节点单独端口；升级需重新部署。', 'Installed on the system, no Docker needed; one port per node; upgrade by redeploying.'),
      protocols: [{ id: 'hysteria2', label: L2('Hysteria2', 'Hysteria2'), fields: [FN, FR, FPR] }] }
  ],
  edit: { 'vless-reality': [Object.assign({}, FR, { required: false }), Object.assign({}, FPR, { required: false }), { key: 'rotate', type: 'flag', required: false, label: L2('更换凭据（客户端需重新导入）', 'Rotate credentials (clients must import again)') }],
    'vmess-ws': [Object.assign({}, FR, { required: false }), Object.assign({}, FPR, { required: false })], 'vless-ws-tls': [Object.assign({}, FR, { required: false }), Object.assign({}, FPR, { required: false })] }
};
function subStatus() {
  if (scn.subStatus === 'down') return { available: false, reason: 'controller_unreachable', subs: [], at: NOW };
  if (scn.subStatus === 'invalid') return { available: false, reason: 'invalid_provider', subs: [], at: NOW };
  if (scn.subStatus === 'both') return { available: false, reason: 'invalid_provider', incomplete: ['s1','s2'], subs: [], at: NOW };
  const day = 86400, now = Math.floor(Date.parse('2026-12-06T14:05:00Z') / 1000), G = 1073741824;
  const result = { available: true, at: NOW, subs: [
    { id: 's1', regions:{JP:[9,10],HK:[40,44],DE:[0,0],GB:[0,2]}, nodes: subUpdated.s1 ? 92 : 90, alive: subUpdated.s1 ? 85 : 80, updated_at: subUpdated.s1 || '2026-12-06T14:02:15Z',
      upload: 432785225, download: 12630609039, total: 1000 * G, expire: now + 120 * day },
    { id: 's2', nodes: 117, alive: 114, updated_at: '2026-12-05T12:09:03Z', upload: 0, download: 236 * G, total: 250 * G, expire: now + 5 * day }
  ] };
  if (scn.subStatus === 'partial') {
    result.incomplete = ['s2'];
    result.subs.pop();
  }
  return result;
}

function taskStatus(p) {
  const t = tasks[p.task_id];
  if (!t) return biz('task_status', 'E_NOT_FOUND');
  t.polls++;
  const done = t.polls >= scn.taskPolls;
  const base = { task_id: p.task_id, action: t.action, stale: false, accepted_at: NOW, deadline_seconds: 120, log_tail: ['[homenet] qa step ' + t.polls] };
  if (scn.staleAction===t.action) return env('task_status',{...base,stale:true,state:'running'});
  if (t.action==='adopt' && scn.adoptFailed) return env('task_status',{...base,...scn.adoptFailed});
  if (t.action === 'sync' && scn.checkTiming) {
    base.log_tail = ['[homenet] compile', '[homenet] warning', '[homenet][WARN] [precheck:wait]'];
    if (t.polls >= 2) base.log_tail.push('[homenet] precheck_wait_ms=12100', '[homenet] [precheck:core]');
    if (done) base.log_tail.push('[homenet] precheck_core_ms=4250');
  }
  if (!done) return env('task_status', Object.assign(base, { state: 'running', result_code: null, reason: null }));
  if (t.action === 'vps_renew' && scn.renewResult)
    return env('task_status',Object.assign(base,{state:'succeeded',exit_code:0,result_code:'VPS_RENEW_OK',result:scn.renewResult}));
  if (t.action === 'vps_renew' && scn.renewReason)
    return env('task_status', Object.assign(base, { state: 'failed', exit_code: 1, result_code: 'VPS_RENEW_FAILED', reason: scn.renewReason }));
  if (t.action === 'sync' && Array.isArray(scn.syncFailLog)) /* a failed v4 compile as logged on a real router (v1.4.2 finding) */
    return env('task_status', Object.assign(base, { state: 'failed', exit_code: 1, result_code: 'ERROR', reason: null, log_tail: scn.syncFailLog }));
  if (t.action === 'apply' && scn.applyRecoveryFailed) /* v1.5.0 PR A: settled-health reason of a failed recovery */
    return env('task_status', Object.assign(base, { state: 'recovery_failed', exit_code: 3, result_code: 'RESTORE_FAILED', reason: scn.applyRecoveryFailed }));
  if (['apply','adopt','rollback'].includes(t.action) && scn.rollbackIssue) {
    base.result={rollback_issue:scn.rollbackIssue};
    if(t.action==='apply' && scn.applyRestored)
      return env('task_status', Object.assign(base,{state:'recovered',exit_code:2,result_code:'APPLY_FAILED_RESTORED'}));
  }
  if (t.action === 'apply') {
    if (scn.persistenceIssue) base.result={...base.result,persistence_issue:scn.persistenceIssue};
    if (!scn.persistenceIssue || scn.persistenceIssue==='cleanup') {
      appliedRev = t.rev;
      scn.linkPending=false;
    }
  }
  if (t.action === 'vps_nodes' && t.node_action === 'upgrade' && scn.upgradeRollbackFailed) /* v2.4.0 */
    return env('task_status', Object.assign(base, { state: 'failed', exit_code: 1, result_code: 'VPS_NODES_FAILED', reason: 'remote_exit_7',
      /* review: the per-node failure line is cut off by the 8-line tail of stdout; the stderr line names the node */
      log_tail: ['n2', 'n3', 'n4', 'n5', 'n6', 'n7', 'n8'].map(n => '[homenet] vps nodes: vps: homenet-nodes: node ' + n + ' current')
        .concat(['[homenet] vps nodes: vps: homenet-nodes: upgrade_summary upgraded=0 rolled_back=0 failed=1',
          '[homenet] vps nodes: vps: homenet-nodes: error: upgrade_failed_nodes h1',
          '[homenet][ERR] vps nodes: stage 3 failed (remote_exit_7)']) }));
  if (t.action === 'vps_nodes') {
    const o = t.options || {};
    if (!t.applied) {
      t.applied = true;
      const act = t.node_action, nm = o.name;
      if (act === 'list' && t.vps_id === 9) vps9Listed = true;
      const grp = (n) => n.group ? mnodes.filter(x => x.group === n.group) : [n];
      const self = mnodes.find(x => x.name === nm);
      t.removed = [];
      if (act === 'add') mnodes.push(stubNode(o.name, o.proto, Number(o.port || 443), o.method === 'host' ? 'host' : 'docker', { shared: !o.port, actions: o.method === 'host' ? ['edit', 'remove', 'takeover'] : ['edit', 'remove'] }));
      if (act === 'remove' && self) {
        if (self.source === 'third') grp(self).forEach(x => { x.state = 'disabled'; x.actions = ['restore']; x.blocked = { edit: 'disabled', remove: 'disabled', takeover: 'disabled' }; t.removed.push(x.name); });
        else { mnodes = mnodes.filter(x => x.name !== nm); t.removed.push(nm); }
      }
      if ((act === 'takeover' || act === 'edit') && self && self.source !== 'docker') grp(self).forEach(x => { x.source = 'docker'; x.version = '26.11.9'; x.actions = ['edit', 'remove'].concat(x.group ? ['restore'] : []); });
      if (act === 'edit' && self && o.port) self.port = Number(o.port);
      if (act === 'restore' && self) grp(self).forEach(x => { x.source = x.group ? 'third' : 'host'; x.state = 'running'; x.actions = ['edit', 'remove', 'takeover']; x.blocked = {}; });
      if (act === 'upgrade') mnodes.forEach(n => { if (n.source === 'docker') n.version = '26.11.9'; });
    }
    const rm = {};
    (t.removed || []).forEach(x => { rm[x] = 'removed'; });
    return env('task_status', Object.assign(base, { state: 'succeeded', exit_code: 0, result_code: 'VPS_NODES_OK', reason: null,
      result: { action: t.node_action, events: (t.removed || []).map(x => 'removed ' + x), exported: mnodes.length,
        notices: scn.nodesCdn && t.node_action === 'add' ? ['reality_target_cdn ' + (t.options || {}).name + ' cloudflare'] : [],
        cloud_firewall_hint: t.node_action === 'add' ? ['443/tcp'] : [], router_nodes_removed: rm,
        ...(t.node_action==='upgrade'&&scn.checkUpgrade?{
          events:['upgrade_summary upgraded=2 rolled_back=1 failed=0'],router_synced:true,
          upgrade_checks:[
            {name:'r1',action:'upgraded',process:'running',cert:'unexpired'},
            {name:'h1',action:'upgrade_failed_rolled_back',process:'inactive',cert:'certificate'},
            {name:'s1',action:'upgraded',process:'unknown'}
          ]
        }:{}) } }));
  }
  if (t.action === 'vps_discover') {
    discovered = [
      { name: 'ex_vr_443', region: t.region, protocol: 'vless-reality', port: '443' },
      { name: 'ex_at_8443', region: t.region, protocol: 'anytls', port: '8443' },
      { name: 'dk_hy_38443', region: t.region, protocol: 'hysteria2', port: '38443' },
      { name: 'dk_vm_38080', region: t.region, protocol: 'vmess', port: '38080' }];
    return env('task_status', Object.assign(base, { state: 'succeeded', exit_code: 0, result_code: 'VPS_DISCOVER_OK', reason: null,
      result: { exported: 4, skipped: 1, skip_reasons: ['unsupported'] } }));
  }
  if (t.action === 'sub_update') {
    if(scn.subDiagnostic) return env('task_status', Object.assign(base, {state:'failed',exit_code:1,result_code:'SUB_UPDATE_FAILED',
      reason:'download_failed',result:{diagnostic:scn.subDiagnostic,pid_same:true,retained:!scn.noCache,nodes:scn.noCache?0:90,alive:scn.noCache?0:80}}));
    if (scn.subUpdateFail) return env('task_status', Object.assign(base, { state: 'failed', exit_code: 1, result_code: 'SUB_UPDATE_FAILED', reason: 'download_failed' }));
    subUpdated[t.sub] = '2026-12-06T14:06:30Z';
    base.result={added:5,removed:3};
  }
  return env('task_status', Object.assign(base, { state: 'succeeded', exit_code: 0, result_code: 'OK', reason: null,
    generation_id: t.action === 'sync' || t.action === 'apply' ? GEN : null }));
}

function audit() {
  const f = (code, severity, path) => ({ code: code, severity: severity, path: path || '' });
  const body = (findings, extra) => {
    const sum = { fail: 0, warn: 0, info: 0 };
    findings.forEach((x) => { sum[x.severity]++; });
    return env('audit_v4', Object.assign({ mode: 'v4', pass: !sum.fail, intent_drift: false, generation_id: GEN, findings: findings, summary: sum }, extra || {}));
  };
  if (Array.isArray(scn.auditFindings)) return body(scn.auditFindings); /* v1.5.0 F: arbitrary findings */
  if (!intentDoc) return env('audit_v4', { mode: 'unmanaged', pass: false, intent_drift: false, generation_id: null,
    findings: [f('unmanaged', 'info', 'intent')], summary: { fail: 0, warn: 0, info: 1 } });
  switch (scn.audit) {
    case 'error': return biz('audit_v4', 'E_INTERNAL');
    case 'malformed': return env('audit_v4', { mode: 'v4' });
    case 'pass': return body([f('core_version', 'info', 'core')]);
    case 'fail': return body([f('config_drift', 'fail', 'config')]);
    case 'compile': return body([f('compile', 'fail', 'config')]);
    case 'livefail': return body([f('i3_relay_dialer', 'fail', 'live.i3_relay_dialer')]);
    case 'failwarn': return body([f('config_drift', 'fail', 'config'), f('relay_spof', 'warn', 'self_pools'), f('core_version', 'info', 'core')]);
    default:
      if (!appliedRev) return body([f('not_applied', 'info', 'generation')], { generation_id: null });
      return body([], { intent_drift: !!scn.linkPending || appliedRev !== rev });
  }
}

function homenet(method, p) {
  counts[method] = (counts[method] || 0) + 1;
  switch (method) {
    case 'status': return statusBody();
    case 'intent_get': {
      const r = env('intent_get', { present: !!intentDoc, valid: !!intentDoc, revision: rev, intent: intentDoc ? JSON.parse(JSON.stringify(intentDoc)) : null, errors: [], enums: JSON.parse(JSON.stringify(ENUMS)), secrets_meta: secrets(), contract: scn.contract });
      if (scn.configRecovery) r.config_recovery = scn.configRecovery;
      if (scn.contract_max) r.contract_max = scn.contract_max;
      // the static capabilities tables are always present (contracts/intent_get.schema.json);
      // the Contract v3 feature keys only with caps
      r.capabilities = Object.assign({ features: { intent_store: true, secret_store: true, v4_compiler: true }, limits: { airports: 8 },
        protocols: [{ name: 'ss2022', inbound: true, outbound: false }], schema_version: 1 }, scn.caps ? JSON.parse(JSON.stringify(CAPS)) : {});
      return r;
    }
    case 'secret_list': return env('secret_list', { secrets: secrets() });
    case 'audit_v4': return audit();
    case 'snapshots': return env('snapshots', { total: 1, snapshots: [{ name: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', size: 2048, mtime: scn.snapMtime || '2026-01-01 03:04:05' }] });
    case 'nezha_status': return nezhaStatus();
    case 'intent_set':
      if (scn.valFailPath) return biz(method, 'E_VALIDATION', { errors: [{ path: scn.valFailPath, message: 'invalid field' }] });
      if (p.base_revision !== rev) return biz(method, 'E_CONFLICT');
      intentDoc = p.intent; rev++;
      return env(method, { revision: rev });
    case 'render_report':
      return env(method, { mode: 'v4', generation_id: GEN, findings: [], can_apply: true, diff: {} });
    case 'task_status': return taskStatus(p);
    case 'task_start_probe': return newTask('probe');
    case 'task_start_sync': return newTask('sync');
    case 'task_start_apply': lastApplyParams = p; return newTask('apply', { rev: rev });
    case 'task_start_rollback': return newTask('rollback');
    case 'secret_batch': {
      if (scn.rejectBatchOnce) { scn.rejectBatchOnce = false; return biz(method, 'E_INTERNAL'); }
      if (p.initial && rev !== 0) return biz(method, 'E_CONFLICT');
      for (const item of p.items) extraSecrets[item.ref] = item.type;
      if (p.rotate) extraSecrets[p.rotate.ref] = 'inbound_cred';
      if (p.initial) { intentDoc = p.initial; rev++; }
      return env(method, p.initial ? { revision: rev } : {});
    }
    case 'secret_set':
      if (scn.rejectSecretOnce) { scn.rejectSecretOnce = false; return biz(method, 'E_INVALID_PARAM'); }
      if (!p.ref || !p.type) return biz(method, 'E_INVALID_PARAM');
      if (p.type==='url' && p.fields) {
        const {base,add,replace,match}=p.fields;
        const old=secrets().find(x=>x.ref===p.ref);
        if (String(rev)!==base || (add && (old || intentDoc?.[SUB]?.some(x=>x.id===add))) ||
            (replace && match!==(scn.changedFP[p.ref] || old?.fingerprint.slice(0,8) || ''))) return biz(method,'E_CONFLICT');
        scn.changedFP[p.ref]='9f8e7d6c';
      }
      if (scn.trackURL && p.type==='url') scn.linkPending=true;
      extraSecrets[p.ref] = p.type;
      return env(method, { secret: { ref: p.ref, type: p.type, configured: true, host_masked: null, fingerprint: '9f8e7d6c5b4a3921', updated_at: NOW, in_use_by: [] } });
    case 'task_start_nezha_pull': return newTask('nezha_pull');
    case 'task_start_data_refresh': return newTask('data_refresh'); /* v2.0.0 */
    case 'task_start_sub_update': /* v2.1.3: one subscription re-fetched through the controller */
      if (!/^[a-z][a-z0-9_]{0,15}$/.test(String(p.sub || ''))) return biz('task_start_sub_update', 'E_INVALID_PARAM');
      lastSubUpdate = p.sub; return newTask('sub_update', { sub: p.sub });
    case 'service_rules':
      if (p.plan?.inspect) {
        const { rules, remove } = p.plan;
        if (remove) return env(method, { remaining: rules.length - remove.length, dns_changed: false });
        return env(method, { sources:scn.duplicateSukka&&p.plan.business?{1:{index:1,provider:'sk_download',reason:'shared'}}:{},...(p.plan.compare?{exits:p.plan.business?{"part:downloads":["",p.plan.parts.downloads||"LOW_COST"],google:["PROXY","HQ_IP"]}:{},moves:{"@ads":[42,12],openai:[19,20]},dns_changed:true}:{}),inspection: rules.map((x, i) => ({
          index: i + 1, kind: x.disabled ? 'disabled' : x.value === 'api.example.invalid' ? 'conflict' : 'none',
          matches: x.disabled ? [] : [{ service: 'google-gemini', target: 'AI', earlier:x.priority!=='force', count: 2,full:!!p.plan.layered,
            dns_conflict: !!p.plan.layered && (x.dns_target || x.target) !== 'AI' }]
        })) });
      }
      if (p.plan) {
        const { target, routes, parent, profile } = p.plan;
        const owners = { youtube: 'YOUTUBE', github: 'PROXY', ...routes };
        const conflicts = {}, take = {};
        for (const [group, ids] of Object.entries({google:['youtube','google-gemini'], microsoft:['github','onedrive']})) {
          if (owners[group] !== target || (parent && parent !== group)) continue;
          for (const id of ids) if (owners[id] && owners[id] !== target && !(profile === 'minimal' && id === 'youtube')) {
            conflicts[id] = group;
            take[id] = target;
          }
        }
        return env(method, { conflicts, take });
      }
      return env('service_rules', {available: true, providers: Object.fromEntries(['telegram_domain', 'telegram_ip', 'openai_domain', 'anthropic_domain', 'youtube_domain', 'netflix_domain'].map(k => [k, '2026-12-10T20:15:00Z']))});
    case 'sub_status': return scn.subStatus === 'error' ? biz('sub_status', 'E_CTL_UNREACHABLE') : env('sub_status', subStatus()); /* v2.1.3 */
    case 'media_unpin':
      if(!scn.stalePin||p.group!=='NETFLIX'||p.confirm!==true)throw Error('Unexpected pin removal');
      scn.stalePin=false;
      return env(method,{complete:true});
    case 'dns_reconnect':return env(method,{closed:1,complete:true});
    case 'network_review':
      if(scn.smartPool&&!p.query)return env(method,{health:{pins:{NETFLIX:scn.stalePin?'stale':undefined,YOUTUBE:'fixed'},media:{NETFLIX:['pool:p2','SMART'],YOUTUBE:['pool:p1','SMART']},pool_health:{p2:true},pool_at:{p2:1767225884},nodes:{n2:{alive:false,at:1767225600}}}});
      if(scn.lowReview&&(!p.query||p.query==='recovery:'))return env(method,{health:{low_memory:true}});
      if(p.query?.startsWith('service:')){
        const result=scn.siteReplies?.shift();
        if(result==='busy')return biz(method,'E_BUSY');
        return env(method,result||{http:204,ms:126});
      }
      if(p.dns_probe){const group=p.query==='video.example.org'?'YOUTUBE':'AI';return env(method,{dns:{result:'resolved',stale_group:group,reused:true,path:{group,exit:'policy'}}});}
      return env(method,p.query&&p.query!=='recovery:'?{state:'pending',stage:'ready',active:{kind:'DOMAIN',target:'DIRECT'},preview:{kind:'DOMAIN',index:1,target:'AI',dns:'AI',partial:true},live:{hits:0}}:{sub_cache:scn.historyCache,health:{recovery_state:scn.pendingHealth?'pending':'applied',traffic:scn.streamSwitch&&p.query==='recovery:'?{YOUTUBE:'both'}:{},datagrams:scn.streamSwitch&&p.query==='recovery:'?{YOUTUBE:{v6:true,reply:true}}:{},switches:scn.streamSwitch?{YOUTUBE:{to:'pool:p2',from:'sub:s1:JP',at:1796622000,previous:1796621914,recheck:'site'}}:{},media:{YOUTUBE:scn.streamSwitch?['pool:p2','node:n2']:['PROXY','pool:p1','node:n1'],NETFLIX:['PROXY','sub:s1','SMART'],STREAM:['LOW_COST','pool:p2','node:n2']},groups:{p1:'fixture-pool'},nodes:{n1:{alive:true,delay:62},n2:{alive:false,failures:3,front:true}},selected:{p1:'n1'}}});
    case 'access_manage': {
      const q=p.request;
      if(scn.tsMissing && scn.tsInstall){
        if(q.action==='install'){
          if(!q.confirm || q.revision!=='package-pin')return biz(method,'E_CONFLICT');
          if(scn.tsAsync){
            scn.tsStarted=true;
            return env(method,{state:'installing',stage:'direct'});
          }
          if(scn.tsBadFile) return env(method,{state:'missing',install_error:'checksum'});
          scn.tsMissing=false;
          return env(method,{state:'installed'});
        }
        if(scn.tsStarted && !scn.tsChecked){
          scn.tsChecked=true;
          return env(method,{state:'installing',stage:'proxy'});
        }
        if(scn.tsStarted && !scn.tsInterrupted)scn.tsMissing=false;
        else return env(method,{state:'missing',revision:'package-pin',install_version:packageVersion,install_arch:'aarch64_generic',install_error:scn.tsStarted?'interrupted':''});
      }
      if (scn.tsMismatch) return env(method,{state:'missing',install_error:'version'});
      if (scn.tsService) return env(method,{state:scn.tsService});
      if (scn.tsMissing) return env(method,{state:'missing'});
      if (scn.tsUnknown) return env(method,{state:'unknown',advertised:false,approved:false});
      if(q.action==='exits'){
        if(!q.confirm || q.revision!=='anonymous-selection') return biz(method,'E_CONFLICT');
        if(scn.tsBurst)return env(method,{exits:{state:'ok',samples:5,at:170,truncated:true,rows:Array.from({length:24},(_,i)=>({node:i===23?'Tail <b>24</b>':'Exit '+(i+1),mode:'fake',opened:169-i,seen:i===0?2:31}))}});
        const rows=[{node:'Tokyo <b>01</b>',group:'Smart',mode:'sniff',opened:55}];
        if(scn.exitSeen)rows.unshift({node:'JP 02',group:'Smart',mode:'fake',opened:130});
        scn.exitSeen=true;
        return env(method,{exits:{state:'ok',at:rows.length===1?100:170,rows}});
      }
      if(q.action==='diagnose'){
        if (!q.confirm || q.revision!=='anonymous-selection' || scn.tsQualityStale) return biz(method,'E_CONFLICT');
        if (scn.tsResumed) return env(method,{quality:{verdict:'resumed',path:'unknown',after:'relay',tunnel_ms:[-1,-1],relay_send_only:true,discovery_ms:780,via:'relay',retry_ms:384,core:'ok',dns:'ok',domestic:'ok',overseas:'ok'}});
        return env(method,{quality:{verdict:'link',path:'relay',same_region:false,relay_route:'proxy',tunnel_ms:[750,-1],discovery_ms:479,core:'ok',dns:'ok',domestic:'ok',overseas:'ok',dns_queries:6,dns_errors:0,relay_errors:0,web_retries:2,tunnel_in:11,tunnel_out:29,in_drops:0,out_drops:1}});
      }
      if (q.action!=='status'&&q.action!=='inspect'){
        if (!q.confirm || q.revision!==(scn.tsOn?'ts1':'ts0') || scn.tsStale) return biz(method,'E_CONFLICT');
        if(q.action==='finish_exit')delete scn.tsPending;
        scn.tsOn=q.action==='enable_exit';
      }
      return env(method,{state:'running',online:2,direct:1,relay:1,advertised:!!scn.tsOn,approved:!!scn.tsApproved,
        exit_capture:!scn.tsLegacy,guard:scn.tsOn&&!scn.tsExternal?'armed':'available',
        external:scn.tsExternal,split:scn.tsSplit,pending:scn.tsPending,protection:scn.tsProtected,checks:q.action==='inspect'?{zone:'ok',dns_local:'check',approved:'later'}:undefined,
        recovery:scn.tsRecovery,incident:scn.tsIncident,roam:scn.tsRoam,
        clients:[{kind:'android',active:true,path:'relay',token:'anonymous-selection'}],
        reason:scn.tsReason,revision:scn.tsOn?'ts1':'ts0',change:scn.tsOn?'remove':'add'});
    }
    case 'inbound_network':
      if (p.listener_id) return env(method, { available: true, observed: !!scn.entrySeen });
      return env(method, scn.entryNet || { available: true, addresses: ['2001:db8::5'], ddns: { 'home.example.invalid': true }, ports: [24443, 24444] });
    case 'inbound_export':
      if (p.listener_id !== 'l1') return biz(method, 'E_NOT_FOUND');
      return env(method, { export_bundle: { probe_url: 'https://www.baidu.com/', client_json: {name:'HomeNet-l1'},
        clash_node_yaml: 'proxies:\n  - name: HomeNet-l1\n    type: ss\n    server: 192.0.2.1\n    port: 24443\n', uri: 'hnqa://export/qa-fixture-not-a-real-key@192.0.2.1:24443#l1',
        clash_portable_yaml: 'proxies:\n  - name: l1\n    type: ss\n    server: 192.0.2.1\n    port: 24443\n', notice: 'QA fixture bundle' } });
    case 'inbound_rotate': {
      if (!/^[a-z][a-z0-9_]{0,31}$/.test(String(p.ref)) || !ENUMS.listener_protocols.includes(p.protocol)) return biz(method, 'E_VALIDATION', { code: 'E_VALIDATION' });
      extraSecrets[p.ref] = 'inbound_cred';
      // one-time client: the canary must never reach the DOM or app state
      return env(method, { ref: p.ref, export_path: '/etc/homenet/export/inbound-' + p.ref + '.client.json',
        one_time_client: { protocol: p.protocol, password: 'QA-ONE-TIME-CANARY-0001' } });
    }
    case 'secret_delete': {
      const used = JSON.stringify(intentDoc || {}).includes('"' + p.ref + '"');
      if (used) return biz(method, 'E_IN_USE', { code: 'E_IN_USE', in_use_by: ['intent'] });
      deleted[p.ref] = true;
      return env(method, { ref: p.ref, deleted: true });
    }
    case 'adopt_preview': /* v1.6.0 PR C: redacted preview (synthetic) */
      if (!scn.caps) return null;
      return env(method, { report: adoptReport() });
    case 'task_start_adopt': /* v1.6.0 PR D */
      if (!scn.caps) return null;
      counts.adopt = (counts.adopt || 0) + 1;
      if (!/^[0-9a-f]{12}$/.test(String(p.confirm))) return biz(method, 'E_INVALID_PARAM');
      if (scn.expectWindow && p.confirm_window !== '1') return biz(method,'E_INVALID_PARAM');
      lastAdoptConfirm = p.confirm;
      return newTask('adopt');
    case 'web_config': /* v1.5.0 PR L */
      if (!scn.caps) return null;
      return env(method, Object.assign({ present: true, enabled: true, port: 8090, running: true, reserved_ports: [80, 443, 9090, 7893, 24443] }, webCfg));
    case 'web_config_set':
      if (!scn.caps) return null;
      counts.webSet = (counts.webSet || 0) + 1;
      if (typeof p.enabled !== 'boolean' || !Number.isInteger(p.port)) return biz(method, 'E_INVALID_PARAM');
      if (p.port < 1024 || p.port > 65535 || [80, 443, 9090, 7893, 24443].includes(p.port))
        return biz(method, 'E_VALIDATION', { errors: [{ path: 'port', code: p.port < 1024 || p.port > 65535 ? 'range' : 'conflict' }] });
      webCfg = { enabled: p.enabled, port: p.port, running: p.enabled };
      return env(method, { enabled: p.enabled, port: p.port, restart: 'scheduled' });
    case 'task_start_vps_discover': /* v2.2.0 */
      if (!scn.caps) return null;
      if (!/^nzp_[A-Za-z0-9_-]{16,256}$/.test(String(p.deploy_pat))) return biz(method, 'E_INVALID_PARAM');
      if (!/^(HK|TW|JP|SG|US|KR|GB|DE)$/.test(String(p.region))) return biz(method, 'E_VALIDATION', { errors: [{ path: 'region', code: 'enum' }] });
      lastDiscover = { vps_id: p.vps_id, region: p.region };
      return newTask('vps_discover', { region: p.region });
    case 'task_start_vps_nodes': /* v2.3.0 */
      if (!scn.caps) return null;
      if (!/^nzp_[A-Za-z0-9_-]{16,256}$/.test(String(p.deploy_pat))) return biz(method, 'E_INVALID_PARAM');
      if (typeof p.action !== 'string' || (p.options && typeof p.options !== 'object')) return biz(method, 'E_INVALID_PARAM');
      lastNodes = { vps_id: p.vps_id, action: p.action, options: p.options || {} };
      return newTask('vps_nodes', { options: lastNodes.options, node_action: lastNodes.action, vps_id: p.vps_id });
    case 'nezha_import': /* v2.2.0: source discovered (synthetic) */
      if (p.source === 'discovered') {
        if (!discovered) return biz(method, 'E_NOT_FOUND');
        (p.nodes || []).forEach(n => { discImported[n] = true; });
        lastImport = p;
        return env(method, { revision: rev, vps_id: p.vps_id, imported: (p.nodes || []).map(n => 'nz' + n.length), source: 'discovered' });
      }
      lastImport = p;
      /* v2.4.x: like the router, an import writes the intent (a self node per imported name) */
      if (intentDoc) {
        (p.nodes || []).forEach(n => { if (!intentDoc.self_nodes.some(x => x.id === 'nz' + p.vps_id + '_' + n)) intentDoc.self_nodes.push({ id: 'nz' + p.vps_id + '_' + n, region: 'US', node_ref: 'node_nz' + p.vps_id + '_' + n, mode: 'direct', via: null, label: n }); });
        rev++;
      }
      return env(method, { revision: rev, vps_id: p.vps_id, imported: (p.nodes || []).map(n => 'nz' + p.vps_id + '_' + n) });
    case 'task_start_acme_renew':
      if (!scn.caps) return null;
      if (!/^nzp_[A-Za-z0-9_-]{16,256}$/.test(String(p.deploy_pat))) return biz(method, 'E_INVALID_PARAM');
      return newTask('vps_renew', { host: p.host });
    default: return null;
  }
}

const DENIED = { error: { code: -32002, message: 'Access denied' } };
function rpcCall(sid, obj, method, params) {
  if (obj === 'session' && method === 'login') {
    if (params && params.username === USER && params.password === PASS) {
      const s = crypto.randomBytes(16).toString('hex');
      sessions.add(s);
      counts.login = (counts.login || 0) + 1;
      return { result: [0, { ubus_rpc_session: s, timeout: 300, expires: 300, acls: {}, data: { username: USER } }] };
    }
    return { result: [6] };
  }
  if (!sessions.has(sid)) return DENIED;
  if (obj === 'session' && method === 'access') return { result: [0, { access: true }] };
  if (obj === 'session' && method === 'destroy') { sessions.delete(sid); counts.destroy = (counts.destroy || 0) + 1; return { result: [0] }; }
  if (obj !== 'homenet') return { result: [4] };
  if (expireAgain && method === expireAgain) { expireAgain = ''; sessions.delete(sid); return DENIED; }
  const r = homenet(method, params || {});
  if (r) withEnvelope(r);
  return r ? { result: [0, r] } : { result: [3] };
}

/* contract 3 envelope per contracts/envelope.schema.json, derived from the reply like the backend does
   (scn.envelope: 'v1' default | 'bad' = malformed). */
function withEnvelope(r) {
  if (!('ok' in r)) return;
  if (scn.envelope === 'bad') { r.envelope = { v: 9, ok: 'yes' }; return; }
  const e = { v: 1, ok: r.ok !== false, code: 'ok' };
  if (r.ok === false) {
    e.code = r.code;
    const dc = r.detail_code || (Array.isArray(r.errors) && r.errors[0] && r.errors[0].code);
    if (dc) e.detail_code = dc;
    if (Array.isArray(r.errors) && r.errors[0] && r.errors[0].path) e.path = r.errors[0].path;
  }
  r.envelope = e;
}

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
function readBody(req) {
  return new Promise((resolve) => { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => resolve(b)); });
}
function json(res, obj) {
  res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://' + HOST);
  if (url.pathname === '/__ctl/health') return json(res, { ok: true });
  if (url.pathname === '/__ctl/state') return json(res, { counts: counts, sessions: sessions.size, adoptConfirm: lastAdoptConfirm, lastApply: lastApplyParams });
  if (url.pathname === '/__ctl/reset' && req.method === 'POST') { const b = await readBody(req); reset(b ? JSON.parse(b) : {}); return json(res, { ok: true }); }
  if (url.pathname === '/__ctl/substatus' && req.method === 'POST') {
    const b = await readBody(req);
    const m = b ? (JSON.parse(b).mode || '') : '';
    if (m) scn.subStatus = m === 'ok' ? true : m;      // 'ok' | 'down' | 'error'
    subUpdated.s1 = '2026-12-06T14:06:30Z';
    return json(res, { ok: true, mode: scn.subStatus });
  }
  if (url.pathname === '/__ctl/expire' && req.method === 'POST') { sessions.clear(); expireAgain = url.searchParams.get('again') || ''; return json(res, { ok: true }); }
  /* Route B emulation (scn.routeB): the homenet-serve REST + SSE surface over the same fixture */
  if (url.pathname === '/api/v1/health') {
    if (!scn.routeB) { res.writeHead(404); return res.end('not found'); }
    return json(res, { ok: true, route: 'b' });
  }
  if (scn.routeB && url.pathname.indexOf('/api/v1/') === 0) {
    if (req.headers.authorization !== 'Bearer ' + ROUTE_B_TOKEN) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, code: 'E_AUTH', envelope: { v: 1, ok: false, code: 'E_AUTH' } }));
    }
    counts.rest = (counts.rest || 0) + 1;
    const m = url.pathname.match(/^\/api\/v1\/call\/([a-z0-9_]+)$/);
    if (m && req.method === 'POST') {
      const r = homenet(m[1], JSON.parse(await readBody(req) || '{}'));
      if (!r) { res.writeHead(404); return res.end('{}'); }
      withEnvelope(r);
      return json(res, r);
    }
    const e = url.pathname.match(/^\/api\/v1\/tasks\/([A-Za-z0-9-]+)\/events$/);
    if (e) {
      counts.sse = (counts.sse || 0) + 1;
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' });
      const tick = () => {
        const s = homenet('task_status', { task_id: e[1] });
        res.write('event: status\ndata: ' + JSON.stringify(s) + '\n\n');
        if (!s.ok || ['succeeded', 'failed', 'recovered', 'recovery_failed', 'timed_out'].includes(s.state)) return res.end();
        setTimeout(tick, 100);
      };
      return tick();
    }
    res.writeHead(404); return res.end('{}');
  }
  if (url.pathname === '/__luci2-host.html') {   /* v1.5.0 PR L: stands in for the LuCI 2 view (L.env + same-origin frame) */
    res.writeHead(200, { 'Content-Type': TYPES['.html'], 'Cache-Control': 'no-store' });
    return res.end('<!DOCTYPE html><html><head><meta charset="utf-8"><title>LuCI</title></head><body style="margin:0;font:14px serif;background:#eee">' +
      '<header style="height:56px;background:#333;color:#fff">LuCI</header><script>window.L = { env: { sessionid: ' + JSON.stringify(scn.hostSession || '') +
      ', ubuspath: "/ubus/" } };</script><iframe id="hn" title="HomeNet" src="/index.html#/overview" style="display:block;border:0;width:100%;height:calc(100vh - 56px)"></iframe></body></html>');
  }
  if ((url.pathname === '/ubus' || url.pathname === '/ubus/') && req.method === 'POST') {
    if (url.pathname === '/ubus/') counts.ubusSlash = (counts.ubusSlash || 0) + 1;
    const b = JSON.parse(await readBody(req) || '{}');
    const [sid, obj, method, params] = (b.params || []);
    return json(res, Object.assign({ jsonrpc: '2.0', id: b.id }, rpcCall(sid, obj, method, params)));
  }
  const rel = url.pathname === '/' ? 'index.html' : url.pathname.replace(/^\/+/, '');
  if (!/^[a-z][a-z-]*\.(html|js|css)$/.test(rel) || !fs.existsSync(path.join(WWW, rel))) { res.writeHead(404); return res.end('not found'); }
  res.writeHead(200, { 'Content-Type': TYPES[path.extname(rel)], 'Cache-Control': 'no-store' });
  res.end(fs.readFileSync(path.join(WWW, rel)));
});

// The standalone entry point is also used for docs and contract tests.
if (require.main === module) server.listen(PORT, HOST);
module.exports = server;
