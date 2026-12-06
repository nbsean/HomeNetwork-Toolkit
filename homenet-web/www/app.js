/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ==========================================================================
   HomeNet web console · app.js (homenet-web, views only)
   Views talk exclusively to `api` (HomeNetApi.createApiClient). They contain
   no wire / RPC details. The backend must speak contract 3; every optional
   control is gated on status.capabilities.
   ========================================================================== */
(function () {
  'use strict';

  /* ---------------------------------------------------------------- 1. utils */
  const $ = (id) => document.getElementById(id);
  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }

  function toast(msg) {
    const host = $('toastHost');
    const el = document.createElement('div');
    el.className = 'toast-item';
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => { if (el.parentNode) el.parentNode.removeChild(el); }, 3200);
  }

  function copyText(text, okMsg) {
    const ta = document.createElement('textarea');
    ta.value = text; ta.setAttribute('readonly', '');
    ta.style.position = 'fixed'; ta.style.left = '-9999px';
    document.body.appendChild(ta); ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
    ta.value = ''; document.body.removeChild(ta);
    toast(ok ? (okMsg || '已复制') : '复制失败，请手动选中复制');
  }

  /* ---------------------------------------------------------------- 2. modal (template pattern) */
  let modalCleanup = null;
  function closeModal() {
    if (typeof modalCleanup === 'function') { const fn = modalCleanup; modalCleanup = null; fn(); }
    const host = $('modalHost');
    while (host.firstChild) host.removeChild(host.firstChild);
  }
  function openModal(title, bodyHtml, footHtml, onMount, onCleanup) {
    closeModal();
    modalCleanup = onCleanup || null;
    $('modalHost').innerHTML =
      '<div class="modal-mask" id="modalMask">' +
        '<div class="modal-card" role="dialog" aria-modal="true">' +
          '<div class="modal-head">' +
            '<h3 class="modal-title" id="modalTitle">' + esc(title) + '</h3>' +
            '<button type="button" class="modal-close" id="modalCloseBtn" aria-label="关闭">×</button>' +
          '</div>' +
          '<div id="modalBody">' + bodyHtml + '</div>' +
          '<div class="modal-foot" id="modalFoot">' + (footHtml || '') + '</div>' +
        '</div>' +
      '</div>';
    $('modalCloseBtn').addEventListener('click', closeModal);
    $('modalMask').addEventListener('click', (e) => { if (e.target.id === 'modalMask') closeModal(); });
    document.querySelectorAll('#modalFoot [data-close]').forEach(b => b.addEventListener('click', closeModal));
    if (typeof onMount === 'function') onMount();
  }
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && $('modalHost').firstChild && !$('authHost').firstChild) closeModal();
  });

  /* ---------------------------------------------------------------- 3. api + state */
  const Api = window.HomeNetApi;
  /* Route A: same-origin /ubus JSON-RPC (the only transport shipped). */
  /* Route A (default): same-origin /ubus JSON-RPC. Route B: homenet-serve REST + SSE, chosen once at boot. */
  /* v1.5.0: embedded in LuCI 2 (same-origin frame of the LuCI view): the
     host page's session and ubus path are used, no second login. */
  const HOST = (function () {
    try {
      const p = window.parent;
      if (!p || p === window || !p.L || !p.L.env || typeof p.L.env.sessionid !== 'string') return null;
      const path = typeof p.L.env.ubuspath === 'string' && /^\/[A-Za-z0-9_\/-]*$/.test(p.L.env.ubuspath) ? p.L.env.ubuspath : '/ubus/';
      return { session: () => (p.L && p.L.env && typeof p.L.env.sessionid === 'string' ? p.L.env.sessionid : ''), endpoint: path };
    } catch (_) { return null; }  /* cross-origin parent: standalone behaviour */
  })();
  if (HOST) document.body.setAttribute('data-embed', 'luci');
  let transport = HOST ? Api.createRpcTransport({ endpoint: HOST.endpoint, session: HOST.session }) : Api.createRpcTransport({ endpoint: '/ubus' });
  let api = Api.createApiClient(transport, { onAuthRequired: () => openLogin(true) });
  function useRouteB() {
    transport = Api.createRestTransport({ base: 'api/v1/' });
    api = Api.createApiClient(transport, { onAuthRequired: () => openLogin(true) });
  }
  const routeB = () => transport.kind === 'rest';

  const S = {
    route: 'overview',
    status: null,
    saved: null,            // SAVED intent (intent_get); not the running config, see audit
    draft: null,            // local edits (dirty when !== saved)
    audit: null,            // audit_v4 view, or { error: code } (fail closed)
    generation: '',
    findings: [],
    snapshots: [],
    secrets: [],
    nezha: null,
    auditOpen: false,
    probeScope: 'active',
    probeCooldownUntil: 0,
    activeTask: null,
    taskUnsub: null,
    lastRenew: null,        // latest task_start_acme_renew result read through task_status (memory only)
    lastFailure: null,
    enums: {}               // intent_get enums: the backend's closed value tables (form options)
  };

  const REGION_ZH = { HK: '港', TW: '台', JP: '日', SG: '新', US: '美', KR: '韩', GB: '英', DE: '德' };
  const ROLE_ZH = { standard: '标准前置', low_cost: '低成本前置', fallback: '备用兜底' };
  const PROTO_ZH = {
    shadowsocks: 'Shadowsocks AEAD-2022', 'vless-reality': 'VLESS-Reality', hy2: 'Hysteria2',
    'vless-ws-cdn': 'VLESS + WS + TLS（经 CDN）', 'vless-xhttp-cdn': 'VLESS + XHTTP + TLS（经 CDN）',
    mixed: 'Mixed（带认证）', socks: 'SOCKS5（带认证）'
  };

  /* capability helpers: the backend speaks contract 3 and lists each
     optional feature in capabilities. */
  function contract3() { return !!(S.status && typeof S.status.contract === 'number' && S.status.contract >= 3); }
  function caps() { return (contract3() && S.status.capabilities) || null; }
  function hasCap(k) { const c = caps(); return !!(c && c[k]); }
  function capList(k) { const c = caps(); return (c && Array.isArray(c[k])) ? c[k] : []; }

  function diffCount(a, b) {
    if (a === b) return 0;
    if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return 1;
    if (Array.isArray(a) !== Array.isArray(b)) return 1;
    const keys = {};
    Object.keys(a).forEach(k => { keys[k] = 1; });
    Object.keys(b).forEach(k => { keys[k] = 1; });
    let n = 0;
    Object.keys(keys).forEach(k => { n += diffCount(a[k], b[k]); });
    return n;
  }
  function dirtyCount() { return (S.saved && S.draft) ? diffCount(S.saved, S.draft) : 0; }

  /* A1: audit headline, fail closed (fail > warn > all pass; an error or a
     missing / malformed report is never green) */
  function auditState() {
    const a = S.audit;
    if (!a || a.error) return { cls: 'red', text: '审计不可用（' + ((a && a.error) || '未读取') + '）', fail: 0, warn: 0, error: true };
    const fail = a.summary.fail, warn = a.summary.warn;
    if (fail) return { cls: 'red', text: fail + ' 项失败' + (warn ? ' · ' + warn + ' 项告警' : ''), fail: fail, warn: warn };
    if (warn) return { cls: 'amber', text: warn + ' 项告警', fail: 0, warn: warn };
    return { cls: 'green', text: '全部合规通过', fail: 0, warn: 0 };
  }
  /* A2: two separate facts. draft vs saved (local) and saved vs running
     (audit_v4 mode / not_applied / intent_drift / live findings + status
     pending tx). Live findings (report.go liveFindings): config_missing /
     config_drift / config_unparsable compare the running config with the
     applied generation; live.* re-checks it against the saved intent, so
     those count only when the saved intent is the applied one. */
  const LIVE_CODES = ['config_missing', 'config_drift', 'config_unparsable'];
  function liveFail(a, scope) {
    return (a.findings || []).find(f => f.status === 'fail' &&
      (scope === 'config' ? LIVE_CODES.indexOf(f.id) >= 0 : /^live\./.test(f.detail || '')));
  }
  function driftLines() {
    const n = dirtyCount(), a = S.audit, st = S.status || {};
    const out = [n ? { cls: 'amber', id: 'driftDraft', text: n + ' 项未保存改动' } : { cls: 'green', id: 'driftDraft', text: '草稿与已保存一致' }];
    const mismatch = (f) => ({ cls: 'red', text: '运行配置与已生效版本不一致（' + f.id + '）' });
    let run, lf;
    if (!a || a.error) run = { cls: 'red', text: '运行状态未知：审计不可用' };
    else if (a.mode === 'invalid') run = { cls: 'red', text: '已保存的策略无效，未生效' };
    else if (a.not_applied || !a.generation_id) run = { cls: 'amber', text: '已保存，尚未生效' };
    else if ((lf = liveFail(a, 'config'))) run = mismatch(lf);
    else if (a.intent_drift) run = { cls: 'amber', text: '已保存/已同步，尚未生效（与运行中不一致）' };
    else if ((lf = liveFail(a, 'live'))) run = mismatch(lf);
    else if (st.pending_tx) run = { cls: 'amber', text: '运行状态待确认（有未完成事务）' };
    else run = { cls: 'green', text: '已生效（与运行中一致）' };
    run.id = 'driftRun';
    out.push(run);
    if (st.pending_tx) out.push({ cls: 'red', id: 'driftTx', text: '有未完成事务' });
    return out;
  }

  /* relay_spof mirror of audit_v4 (client hint only; the server is authoritative) */
  function relaySpof(it) {
    const relays = it.self_pools.filter(p => p.mode === 'relay');
    if (!relays.length || relays.some(p => /^role:/.test(p.via))) return false; /* v2.1.0: a role front fails over across subscriptions */
    const vias = {};
    relays.forEach(p => { vias[p.via] = 1; });
    return Object.keys(vias).length === 1;
  }

  /* ---------------------------------------------------------------- 4. errors */
  const ERR_ZH = {
    E_CONFIRM: '需要显式确认',
    E_VALIDATION: '配置校验未通过',
    E_INVALID_PARAM: '参数不被后端接受',
    E_NOT_FOUND: '对象或方法不存在',
    E_BUSY: '已有任务在运行，请等待其结束',
    E_PENDING_TX: '存在未完成的应用事务，请先等待完成或回滚',
    E_RATE_LIMIT: '操作过于频繁',
    E_AUTH: '会话无效或已过期',
    E_DENIED: '当前账号无权执行此操作（rpcd ACL）',
    E_CONFLICT: '配置已被其他会话修改，请刷新后重试',
    E_STALE: '预检结果已过期，请重新检查',
    E_IN_USE: '该凭据仍被配置引用',
    E_TRANSPORT: '与路由器通信失败'
  };
  /* task failure reasons (task_status.reason) */
  const REASON_ZH = {
    action_busy: '该 VPS 有其他操作正在进行，请稍后再试',
    not_configured: '尚未完成节点面板配置',
    stale_generation: '预检结果已过期，请重新检查',
    /* v1.5.0: settled-health reasons of a failed recovery / rollback */
    proxy_disabled_after_restore: '恢复后代理插件被自身停用（通常是代理内核启动失败）；本工具不会自动重新启用，请检查内核与 Smart 设置后在插件中手动启动',
    proxy_service_not_running: '恢复后代理插件服务未在运行',
    core_not_running: '恢复后未找到运行中的代理内核',
    core_ambiguous: '恢复后同时存在多个代理内核进程',
    core_config_mismatch: '恢复后代理内核未加载预期的配置文件',
    core_unstable: '恢复后代理内核在观察期内反复重启',
    controller_unreachable: '恢复后代理内核控制器无响应',
    /* v1.6.0: adoption / hot reload / maintenance window */
    stale_preview: '路由器配置在预览后发生变化，请重新预览',
    blockers: '预览中仍有阻断项',
    already_v4: '已由本工具管理，无需接管',
    backup_failed: '接管前备份失败，未做任何修改',
    sync_failed: '预检未通过，已撤销接管（路由器未改动）',
    invariant_violation: '接管后关键开关异常，已恢复原配置',
    hot_reload_reverted: '热重载未通过检查，已恢复上一份配置（未重启）',
    hot_reload_revert_failed: '热重载恢复失败，请手动检查代理插件（未自动重启）',
    maintenance_window_required: '此改动需要重启代理插件，请勾选维护窗口确认后再应用'
  };
  function reasonText(r) { return r ? (REASON_ZH[r] || r) : ''; }
  /* v4 compile findings that block a pre-check (code@path in the "[ERR] v4 编译未通过" log line) */
  const FINDING_ZH = {
    inbound_core_version: '代理内核版本过低或无法识别：外部回连入口使用的协议需要更新的 Mihomo 正式版内核（如 trojan 入站需 v1.19.3 及以上，AnyTLS 需 v1.19.34 及以上）。请在代理插件中切换到满足要求的正式版内核，或改用 ss2022 等基础协议',
    outbound_core_version: '代理内核版本过低或无法识别：节点使用的协议需要更新的 Mihomo 正式版内核。请在代理插件中切换到满足要求的正式版内核',
    inbound_rule: '外部回连入口的分流规则不完整',
    inbound_proxy_key: '外部回连入口不应直接指定出口',
    /* v1.5.0 F: every compiler / audit code (audit_v4, render_report, pre-check) */
    compile: '策略无法编译，请检查草稿中的配置',
    compiler_version: '配置由其他版本的编译器生成，请重新检查并生效',
    config_drift: '运行中的配置与本工具生成的配置不一致（可能被手动修改）',
    config_missing: '未找到已生成的配置文件',
    config_unparsable: '运行中的配置文件无法解析',
    skeleton_missing: '缺少配置骨架模板，请重新安装 homenet',
    stale_generation: '预检结果已过期，请重新检查',
    not_applied: '已保存的策略尚未生效',
    runtime_config_unreadable: '无法读取代理内核正在使用的配置',
    runtime_drift: '代理内核正在使用的配置与发布的配置不一致',
    render: '生成配置文本失败',
    rule_final: '最后一条规则不是兜底规则',
    rule_order: '规则顺序不符合要求（敏感与自定义规则须在通用规则之前）',
    rule_target: '规则指向了不存在的策略组',
    ref_unknown: '引用了不存在的组或节点',
    graph_limit: '策略组嵌套过深或数量过多',
    i1_cycle: '策略组之间存在循环引用',
    i1_include_all: '策略组错误地包含了全部节点',
    i2_frontend_reaches_self: '中转前置能绕回自建落地，可能形成回环',
    i3_relay_dialer: '中转节点没有正确的前置拨号',
    i4_sensitive_reach: '敏感分组可能经过非预期的出口',
    i4_sensitive_shape: '敏感分组结构不符合隔离要求',
    sensitive_ai_relaxed: 'AI 专用的落地池全部失效时会改走代理出口（可在「自建节点与落地池」的用途列表改为直接拒绝）',
    sensitive_hq_ip_relaxed: '高质量 IP 的落地池全部失效时会改走代理出口（可在「自建节点与落地池」的用途列表改为直接拒绝）',
    i5_dns_drift: '生成的 DNS 设置在重新解析后发生变化',
    i5_reparse: '生成的配置重新解析失败',
    i5_rules_drift: '生成的规则在重新解析后发生变化',
    provider_filter: '订阅节点筛选条件无效',
    provider_lazy: '订阅健康检查设置不符合要求',
    relay_spof: '全部中转池经由同一个上游订阅，该订阅故障会同时中断所有中转线路',
    tls_bypass: '有节点跳过了 TLS 证书校验',
    inbound_isolation: '外部回连入口未与局域网正确隔离',
    inbound_route: '外部回连入口的出口设置无效',
    dns_binding: 'DNS 服务器与出口的绑定不正确',
    dns_direct_first: '国内 DNS 未优先直连',
    dns_fallback: 'DNS 兜底设置不正确',
    dns_group_name: 'DNS 指向了不存在的策略组',
    dns_missing: '缺少 DNS 设置',
    dns_respect_rules: 'DNS 未按分流规则解析',
    dns_ruleset: 'DNS 分流规则集缺失或不正确',
    dns_suffix: 'DNS 域名后缀规则不正确',
    dns_target: 'DNS 解析目标不正确',
    nameserver: 'DNS 服务器地址无效',
    core_version: '代理内核版本检查',
    intent_: '保存的策略未通过校验',
    smart_core_mismatch: 'Smart 设置与已安装的代理内核不符：已启用 Smart，但内核不是 Smart 版本（插件启动时会尝试下载 Smart 内核，失败后会停用自身）。请在常规设置中关闭 Smart，或先在插件中安装 Smart 内核'
  };
  /* v1.5.0 F: readable text of one finding code (live.* prefix and intent_<field code> included) */
  const FIELD_ZH = { required: '缺少必填项', unknown_key: '含有未知字段', type: '类型错误', range: '超出范围', count: '数量不符合要求', pattern: '格式不正确',
    enum: '不在可选范围内', duplicate: '存在重复项', ref_missing: '引用不存在', ref_type: '引用类型不匹配', sensitive: '敏感字段不能明文保存', conflict: '与其他设置冲突' };
  function findingText(code) {
    const c = String(code || '').replace(/^live\./, '');
    if (FINDING_ZH[c]) return FINDING_ZH[c];
    if (c.indexOf('intent_') === 0) return FINDING_ZH.intent_ + (FIELD_ZH[c.slice(7)] ? '：' + FIELD_ZH[c.slice(7)] : '');
    return '';
  }
  window.__hnFindingCopyGaps = () => Object.keys(FINDING_ZH).concat(Object.keys(FIELD_ZH).map(k => FIELD_ZH[k])).filter(k => {
    const zh = FINDING_ZH[k] || k;
    if (!window.HomeNetI18n) return true;
    const was = window.HomeNetI18n.lang(); window.HomeNetI18n.setLang('en');
    const same = window.HomeNetI18n.tr(zh) === zh; window.HomeNetI18n.setLang(was);
    return same;
  });
  /* failed sync: the blocking findings and the warnings of the log tail, readable; raw codes only as a fallback */
  function syncFailHtml(logs) {
    const lines = Array.isArray(logs) ? logs.map(String) : [];
    const errs = [], warns = [];
    lines.forEach(l => {
      const m = l.match(/v4 编译未通过:\s*(.+)$/);
      if (m) m[1].split(/[\s,，]+/).filter(Boolean).forEach(x => { const c = x.split('@')[0]; errs.push(findingText(c) || ('编译检查未通过：' + x)); });
      else if (/\[ERR\]/.test(l)) errs.push(l.replace(/^\[[^\]]*\]\[ERR\]\s*/, ''));
      else if (/\[WARN\]/.test(l)) warns.push(l.replace(/^\[[^\]]*\]\[WARN\]\s*/, ''));
    });
    if (!errs.length) return '';
    return '<div class="notice red"><span><strong>预检未通过</strong>：' + errs.map(esc).join('；') + '</span></div>' +
      (warns.length ? '<div class="field-hint" style="margin-top:8px;">' + warns.map(esc).join('<br>') + '</div>' : '');
  }
  function errText(e) {
    if (!e) return '未知错误';
    let t = (ERR_ZH[e.code] || e.code || '错误');
    if (e.code === 'E_VALIDATION' && e.path) t += '：字段 ' + e.path;
    if (e.code === 'E_RATE_LIMIT' && e.retry_after_s) t += '，请 ' + e.retry_after_s + ' 秒后重试';
    if (e.code === 'E_INVALID_PARAM' && e.param) t += '（' + e.param + '）';
    if (e.code === 'E_NOT_FOUND' && e.ref) t += '（' + e.ref + '）';
    return t + (e.code ? ' · ' + e.code : '');
  }
  function errNotice(e) {
    return '<div class="notice red"><span>' + esc(errText(e)) + '</span></div>';
  }
  function showError(e) { toast(errText(e)); }

  /* ---------------------------------------------------------------- 5. login / re-login / logout */
  let authResolve = null;
  function openLogin(isRelogin) {
    if (HOST && isRelogin) {   /* embedded: the LuCI session expired; LuCI owns the login */
      $('authHost').innerHTML = '<div class="modal-mask" style="z-index:150;"><div class="modal-card" role="dialog" aria-modal="true" style="width:min(95vw,420px);">' +
        '<div class="modal-head"><h3 class="modal-title">会话已过期</h3></div><p class="login-lead">路由器管理界面的登录已失效，请刷新页面重新登录。</p>' +
        '<div class="modal-foot"><button type="button" class="btn primary" id="btnHostReload">刷新页面</button></div></div></div>';
      $('btnHostReload').addEventListener('click', () => { try { window.parent.location.reload(); } catch (_) { window.location.reload(); } });
      return new Promise(() => {});
    }
    return new Promise((resolve) => {
      authResolve = resolve;
      $('authHost').innerHTML =
        '<div class="modal-mask" style="z-index:150;">' +
          '<div class="modal-card" role="dialog" aria-modal="true" style="width:min(95vw,420px);">' +
            '<div class="modal-head"><h3 class="modal-title">' + (isRelogin ? '会话已过期，请重新登录' : '登录 HomeNet') + '</h3></div>' +
            (isRelogin
              ? '<div class="notice amber" style="margin-bottom:14px;"><span>路由器拒绝了上一次请求（会话失效）。重新登录后将<strong>自动重试一次</strong>刚才的操作，未保存的草稿不会丢失。</span></div>'
              : '<p class="login-lead">' + (routeB() ? '独立服务模式：输入 homenet-serve 启动时显示的访问令牌。令牌只保存在本页内存中，刷新或关闭页面即失效。' : '使用路由器账户登录（默认 root）。会话令牌只保存在本页内存中，刷新或关闭页面即失效。') + '</p>') +
            '<form id="loginForm" autocomplete="off">' +
              '<div class="field"' + (routeB() ? ' hidden' : '') + '><label class="field-label" for="inpUser">用户名</label>' +
                '<input class="input" id="inpUser" value="root" autocomplete="username"></div>' +
              '<div class="field"><label class="field-label" for="inpPass">' + (routeB() ? '访问令牌' : '密码') + '</label>' +
                '<input class="input" id="inpPass" type="password" autocomplete="current-password" placeholder="' + (routeB() ? '启动时输出的 64 位令牌' : '路由器登录密码') + '">' +
                '<div class="field-err" id="loginErr" style="display:none;"></div></div>' +
              '<div class="modal-foot" style="margin-top:6px;">' +
                '<button type="submit" class="btn primary" id="btnLogin">' + (isRelogin ? '重新登录并重试' : '登录') + '</button>' +
              '</div>' +
            '</form>' +
          '</div>' +
        '</div>';
      const form = $('loginForm');
      setTimeout(() => { const p = $('inpPass'); if (p) p.focus(); }, 0);
      form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const btn = $('btnLogin');
        btn.disabled = true; btn.textContent = '登录中…';
        try {
          await api.login($('inpUser').value.trim() || 'root', $('inpPass').value);
          $('inpPass').value = '';
          $('authHost').innerHTML = '';
          const r = authResolve; authResolve = null;
          renderSession();
          if (!isRelogin) await loadAll();
          if (r) r(true);
        } catch (e) {
          btn.disabled = false; btn.textContent = isRelogin ? '重新登录并重试' : '登录';
          const el = $('loginErr'); el.style.display = 'block';
          el.textContent = e.code === 'E_AUTH' ? (routeB() ? '访问令牌无效' : '用户名或密码错误') : errText(e);
          $('inpPass').classList.add('is-err');
        }
      });
    });
  }

  async function logout() {
    try { await api.logout(); } catch (_) { /* ignore */ }
    if (S.taskUnsub) { S.taskUnsub(); S.taskUnsub = null; }
    S.status = null; S.saved = null; S.draft = null; S.activeTask = null; S.audit = null; S.auditOpen = false;
    closeModal(); renderTaskBanner(); renderDirtyBar(); renderSession();
    $('viewHost').innerHTML = '';
    openLogin(false);
  }

  function renderSession() {
    const box = $('sessionBox');
    if (!api.isAuthed()) { box.innerHTML = ''; return; }
    if (HOST) { box.innerHTML = ''; renderBrand(); return; }  /* embedded: LuCI owns the session */
    box.innerHTML = '<button type="button" class="btn sm" id="btnLogout">退出</button>';
    $('btnLogout').addEventListener('click', logout);
    renderBrand();
  }

  /* topbar: user-facing runtime status only (protocol metadata lives in
     the collapsible technical-details panel) */
  function runtimeBadge() {
    const st = S.status;
    if (!st) return { cls: '', dot: 'gray', text: '未连接' };
    if (st.pending_tx || dirtyCount() > 0) return { cls: 'amber', dot: 'amber', text: '有待应用' };
    if (st.running) return { cls: 'green', dot: 'green', text: '运行中' };
    return { cls: 'red', dot: 'red', text: '未运行' };
  }
  function renderBrand() {
    const pill = $('brandPill');
    const b = api.isAuthed() ? runtimeBadge() : { cls: '', dot: 'gray', text: '未登录' };
    pill.className = 'pill' + (b.cls ? ' ' + b.cls : '');
    pill.innerHTML = '<span class="dot ' + b.dot + '"></span>' + esc(b.text);
  }

  /* v2.1.0: plain-language details (versions, where the console talks to, last refresh) */
  function techDetails() {
    const st = S.status || {}, r = st.data_refresh, l = r && r.last;
    const rows = [
      ['HomeNet 版本', st.version || '未知'],
      ['代理内核', st.device ? st.device.replace(/^内核 /, '') : '未知'],
      ['控制台连接', routeB() ? '经独立服务' : '经路由器管理接口' + (HOST ? '（同一登录会话）' : '')],
      ['接口版本', st.contract >= 3 ? '与后端匹配' : '需要升级后端'],
      ['当前生效版本', S.generation || '尚未生成'],
      ['地理数据上次更新', l ? fmtAt(l.at) + (l.reason ? ' · 未完成' : ' · 成功') : '尚未运行']
    ];
    return '<details class="card tech-details" id="techDetails"><summary>技术详情</summary><dl>' +
      rows.map(x => '<dt>' + esc(x[0]) + '</dt><dd>' + esc(x[1]) + '</dd>').join('') + '</dl></details>';
  }

  /* ---------------------------------------------------------------- 6. data loading */
  async function loadAll() {
    try {
      const [st, ig] = await Promise.all([api.getStatus(), api.getIntent()]);
      S.status = st;
      S.saved = ig.intent;
      S.draft = clone(ig.intent);
      S.enums = ig.enums || {};
      await loadSide();
    } catch (e) { showError(e); }
    renderSession();
    render();
  }
  async function loadSide() {
    const soft = (p, dflt) => p.catch((e) => { if (e && e.code === 'E_AUTH') throw e; return dflt; });
    /* the audit never degrades to an empty (green) list: an error is kept */
    const auditOf = (p) => p.catch((e) => { if (e && e.code === 'E_AUTH') throw e; return { error: (e && e.code) || 'E_UNKNOWN' }; });
    const [au, sn, sl, nz] = await Promise.all([
      auditOf(api.query('audit_v4')), soft(api.query('snapshots'), { items: [] }),
      soft(api.query('secret_list'), { items: [] }), soft(api.query('nezha_status'), { configured: false, vps: [], lkg_at: '—' })
    ]);
    S.audit = au;
    S.findings = au.findings || [];
    S.generation = au.generation_id || (S.status && S.status.generation_id) || '';
    S.snapshots = sn.items || [];
    S.secrets = sl.items || [];
    S.nezha = nz;
    S.web = hasCap('web_config') ? await soft(api.query('web_config'), null) : null;
  }
  async function refreshAfterTask() {
    try {
      const [st, ig] = await Promise.all([api.getStatus(), api.getIntent()]);
      S.status = st; S.saved = ig.intent; S.enums = ig.enums || {};
      await loadSide();
    } catch (e) { showError(e); }
    renderSession(); render();
  }
  function secretOf(ref) { return S.secrets.find(s => s.ref === ref) || { ref: ref, configured: false }; }

  /* ---------------------------------------------------------------- 7. task banner (template component) */
  function runTask(title, method, params, opts) {
    opts = opts || {};
    return api.startTask(method, params).then((r) => {
      if (S.taskUnsub) S.taskUnsub();
      S.activeTask = { title: title, method: method, phase: '已提交', percent: 6, state: 'running',
        elapsed: 0, timeout: 0, logs: [], logExpanded: false, result: null };
      renderTaskBanner();
      S.taskUnsub = api.subscribeTask(r.task_id, (snap, err) => {
        if (err) { showError(err); return; }
        const t = S.activeTask; if (!t) return;
        t.phase = snap.phase; t.percent = snap.percent; t.state = snap.state;
        t.elapsed = snap.elapsed_s; t.timeout = snap.timeout_s; t.logs = snap.log_tail;
        if (snap.state !== 'running') {
          t.result = snap.result;
          t.reason = snap.reason; t.result_code = snap.result_code;
          if (snap.state === 'failed' && snap.reason) t.phase = snap.phase + ' · ' + reasonText(snap.reason);
          S.taskUnsub = null;
          if (snap.action === 'vps_renew') S.lastRenew = { state: snap.state, result_code: snap.result_code, reason: snap.reason, at: new Date().toISOString().slice(0, 16).replace('T', ' ') };
          if (opts.onDone) opts.onDone(snap);
          refreshAfterTask();
        }
        renderTaskBanner();
        if (opts.onUpdate) opts.onUpdate(snap);
      });
      return r;
    });
  }

  function renderTaskBanner() {
    const host = $('taskBannerHost');
    const t = S.activeTask;
    if (!t) { host.innerHTML = ''; return; }
    const cls = t.state === 'ok' ? 'ok' : (t.state === 'failed' ? 'fail' : (t.state === 'warn' ? 'warn' : ''));
    const dot = t.state === 'ok' ? 'green' : (t.state === 'failed' ? 'red' : 'gray');
    host.innerHTML =
      '<div class="task-banner ' + cls + '">' +
        '<div class="task-head">' +
          '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0;">' +
            '<span class="dot ' + dot + '"></span><strong>' + esc(t.title) + '</strong>' +
            '<span style="color:var(--text-3);font-size:12.5px;">' + esc(t.phase) + (t.timeout ? ' · ' + t.elapsed + 's / ' + t.timeout + 's' : '') + '</span>' +
          '</div>' +
          '<div class="task-actions">' +
            '<button type="button" class="btn ghost sm" id="btnToggleTaskLog">' + (t.logExpanded ? '收起脱敏日志' : '展开脱敏日志 (' + t.logs.length + ')') + '</button>' +
            (t.state !== 'running' ? '<button type="button" class="btn ghost sm" id="btnDismissTask">关闭</button>' : '') +
          '</div>' +
        '</div>' +
        '<div class="task-progress-track"><div class="task-progress-fill" style="width:' + t.percent + '%;"></div></div>' +
        (t.logExpanded ? '<div class="task-log-tail">' + esc(t.logs.join('\n')) + '</div>' : '') +
      '</div>';
    $('btnToggleTaskLog').addEventListener('click', () => { t.logExpanded = !t.logExpanded; renderTaskBanner(); });
    const d = $('btnDismissTask');
    if (d) d.addEventListener('click', () => { S.activeTask = null; renderTaskBanner(); });
  }
  function taskRunning() { return !!(S.activeTask && S.activeTask.state === 'running'); }

  /* ---------------------------------------------------------------- 8. dirty bar (template component) */
  function renderDirtyBar() {
    const host = $('dirtyBarHost');
    const n = dirtyCount();
    if (n <= 0 || !api.isAuthed()) { host.innerHTML = ''; return; }
    const spof = relaySpof(S.draft);
    host.innerHTML =
      '<div class="dirty-bar">' +
        '<div class="dirty-bar-inner">' +
          '<div style="display:flex;align-items:center;gap:8px;min-width:0;">' +
            '<span class="dot amber"></span>' +
            '<span>有 <strong>' + n + '</strong> 项修改未生效' + (spof ? ' · <span style="color:var(--amber);">含 relay_spof 告警</span>' : '') + '</span>' +
          '</div>' +
          '<div class="dirty-actions">' +
            '<button type="button" class="btn sm" id="btnDiscardDraft">放弃修改</button>' +
            '<button type="button" class="btn primary sm" id="btnValidateApply">检查并生效</button>' +
          '</div>' +
        '</div>' +
      '</div>';
    $('btnDiscardDraft').addEventListener('click', () => {
      S.draft = clone(S.saved);
      toast('已放弃未生效修改');
      render();
    });
    $('btnValidateApply').addEventListener('click', () => openApplyModal());
  }

  /* ---------------------------------------------------------------- 9. PAGE overview */
  let cooldownTimer = null;
  function cooldownLeft() { return Math.max(0, Math.ceil((S.probeCooldownUntil - Date.now()) / 1000)); }
  function syncProbeBtn() {
    const b = $('btnProbeNow');
    const left = cooldownLeft();
    if (b) {
      b.disabled = left > 0 || taskRunning();
      b.textContent = left > 0 ? ('冷却中 · ' + left + 's') : '立即探活';
    }
    const n = $('probeCdNote');
    if (n) n.style.display = left > 0 ? '' : 'none';
    if (left <= 0 && cooldownTimer) { clearInterval(cooldownTimer); cooldownTimer = null; }
  }
  function startCooldown(sec) {
    S.probeCooldownUntil = Date.now() + sec * 1000;
    if (!cooldownTimer) cooldownTimer = setInterval(syncProbeBtn, 1000);
    syncProbeBtn();
  }

  function chainHtml(pool, it) {
    if (!pool) return '<span class="flow-chip">家庭设备</span><span class="flow-arrow">→</span><span class="flow-chip primary">上游订阅兜底</span>';
    const via = pool.mode !== 'relay' ? null : pool.viaRole ? { label: ROLE_ZH[pool.viaRole] || pool.viaRole }
      : pool.via ? (it.subs.find(a => a.id === pool.via) || { label: pool.via }) : null;
    return '<span class="flow-chip">家庭设备</span><span class="flow-arrow">→</span>' +
      (via ? '<span class="flow-chip">' + esc(via.label) + '</span><span class="flow-arrow">→</span>' : '') +
      '<span class="flow-chip primary">' + esc(pool.label) + '</span><span class="flow-arrow">→</span><span class="flow-chip">目标网站</span>';
  }

  function attributionCard() {
    const f = S.lastFailure;
    if (!f) return '';
    return '<section class="card" style="border-color:var(--red-border);">' +
      '<div class="card-head"><div><div class="card-title-row"><h2 class="card-title">上次应用失败 · 已自动恢复</h2><span class="pill red">APPLY_FAILED_RESTORED</span></div>' +
      '<div class="card-sub">现网已回到 <span class="mono">' + esc(f.restored_generation) + '</span>，草稿保留未丢失</div></div>' +
      '<div class="item-actions"><button type="button" class="btn sm" id="btnShowAttr">查看归因</button><button type="button" class="btn ghost sm" id="btnDismissAttr">忽略</button></div></div>' +
      '</section>';
  }

  function renderOverview() {
    const st = S.status, it = S.saved;
    const pools = it.self_pools;
    const def = pools.find(p => p.id === it.general.default_landing_pool) || pools[0];
    const eco = pools.find(p => p.id === it.general.low_cost_pool) || pools[0];
    const memKnown = st.mem_total_mib != null && st.mem_free_mib != null && st.mem_total_mib > 0;
    const memPct = memKnown ? Math.round((1 - st.mem_free_mib / st.mem_total_mib) * 100) : 0;
    const au = auditState();
    const scopes = capList('probe_scope');
    const preset = hasCap('network_preset') ? (it.general.network_preset || 'standard') : '';
    const pureSelf = it.subs.length === 0;

    $('viewHost').innerHTML =
      '<div class="stack">' +
        attributionCard() +
        '<section class="metrics-grid">' +
          '<div class="metric-card"><span class="metric-label">运行状态</span>' +
            '<div class="metric-val"><span class="dot ' + (st.running ? 'green' : 'red') + '"></span>' + esc(st.running ? '运行中' : (st.runtime_state === 'failed' ? '启动失败' : st.runtime_state === 'stopped' ? '未运行' : '未知')) + '</div>' +
            '<span class="metric-meta">' + esc(st.device ? st.device + ' · ' : '') + (st.running ? '已运行 ' + Math.floor(st.uptime_s / 86400) + ' 天 ' + Math.floor(st.uptime_s % 86400 / 3600) + ' 小时' : '代理内核未运行') + '</span>' +
            (st.version ? '<span class="metric-meta" id="hnVersion">HomeNet ' + esc(st.version) + '</span>' : '') + '</div>' +
          '<div class="metric-card"><span class="metric-label">路由器内存</span>' +
            '<div class="metric-val">' + (memKnown ? st.mem_free_mib + ' / ' + st.mem_total_mib + ' MiB 可用' : '未知') + '</div>' +
            '<div class="bar-track"><div class="bar-fill" style="width:' + memPct + '%;"></div></div>' +
            '<span class="metric-meta">' + st.oom_count + ' 次 OOM' + (preset ? ' · 网络预设：' + (preset === 'weak' ? '弱网' : '标准') : '') + '</span>' + '</div>' +
          '<div class="metric-card"><span class="metric-label">当前生效版本</span>' +
            '<div class="metric-val mono" style="font-size:15px;">' + esc(S.generation || '尚未生成') + '</div>' +
            driftLines().map(l => '<span class="metric-meta drift-line" id="' + l.id + '"><span class="dot ' + l.cls + '"></span>' + esc(l.text) + '</span>').join('') + '</div>' +
        '</section>' +

        '<section class="card">' +
          '<div class="card-head"><div><div class="card-title-row"><h2 class="card-title">当前流量走向</h2>' +
            (pureSelf ? '<span class="pill accent">纯自建模式 · 无上游订阅</span>' : '') + '</div>' +
            '<div class="card-sub">按当前已生效策略自动分流 · 修改「线路与分流」并应用后同步</div></div></div>' +
          '<div class="row-list">' +
            '<div class="flow-row"><div><div class="flow-title">日常海外访问</div><div class="flow-sub">默认落地池 · ' + (pureSelf ? '纯自建：故障时无订阅兜底' : '断线自动切上游订阅兜底') + '</div></div>' +
              '<div class="flow-chain">' + chainHtml(def, it) + '</div></div>' +
            '<div class="flow-row"><div><div class="flow-title">下载与省流通道</div><div class="flow-sub">优先低成本落地，故障时回落默认出口</div></div>' +
              '<div class="flow-chain">' + chainHtml(eco, it) + '</div></div>' +
          '</div>' +
          '<div class="btn-row" style="margin-top:16px;padding-top:14px;border-top:1px solid var(--border);">' +
            (scopes.length
              ? '<select class="select" id="selProbeScope" style="width:auto;">' + scopes.map(s => '<option value="' + esc(s) + '"' + (S.probeScope === s ? ' selected' : '') + '>' +
                  ({ all: '探活范围：全部线路', active: '探活范围：常用出口组' }[s] || s) + '</option>').join('') + '</select>'
              : '') +
            '<button type="button" class="btn primary" id="btnProbeNow">立即探活</button>' +
            '<button type="button" class="btn" id="btnToggleAudit">' + (S.auditOpen ? '收起安全审计明细' : '展开安全审计明细') +
              (au.error ? '（不可用）' : ((au.fail || au.warn) ? '（' + [au.fail ? au.fail + ' 项失败' : '', au.warn ? au.warn + ' 项告警' : ''].filter(Boolean).join(' · ') + '）' : '')) + '</button>' +
          '</div>' +
          '<div class="notice amber" id="probeCdNote" style="margin-top:12px;display:none;"><span>路由器限制探活频率：60 秒内仅允许一次。冷却时间以路由器返回的 <span class="mono">retry_after_s</span> 为准。</span></div>' +
        '</section>' +

        (S.auditOpen
          ? '<section class="card"><div class="card-head"><div><h3 class="card-title">策略安全审计明细</h3><div class="card-sub">只读核验报告（audit_v4 · 按严重度排序）</div></div>' +
              '<span class="pill ' + au.cls + '" id="auditPill">' + esc(au.text) + '</span></div>' +
              (au.error ? '<div class="notice red" id="auditErr"><span>无法读取审计报告，合规状态未知（不视为通过）。请稍后刷新重试。</span></div>' : '<div class="table-wrap"><table class="clean-table"><thead><tr><th style="width:170px;">检查项</th><th style="width:80px;">状态</th><th>说明</th></tr></thead><tbody>' +
                S.findings.map(f => '<tr><td class="mono">' + esc(f.id) + '</td><td><span class="pill ' + (f.status === 'pass' ? 'green' : (f.status === 'warn' ? 'amber' : 'red')) + '">' +
                  (f.status === 'pass' ? '通过' : (f.status === 'warn' ? '告警' : '失败')) + '</span></td><td>' + (findingText(f.id) ? esc(findingText(f.id)) + (f.detail ? ' <span class="mono" style="color:var(--text-3);">' + esc(f.detail) + '</span>' : '') : esc(f.detail)) + '</td></tr>').join('') +
              '</tbody></table></div>') + '</section>'
          : '') +
        techDetails() +
      '</div>';

    const sel = $('selProbeScope');
    if (sel) sel.addEventListener('change', () => { S.probeScope = sel.value; });
    $('btnProbeNow').addEventListener('click', () => {
      const p = scopes.length ? { scope: S.probeScope } : {};
      runTask('立即探活（task_start_probe）', 'task_start_probe', p).catch((e) => {
        if (e.code === 'E_RATE_LIMIT' && e.retry_after_s) { startCooldown(e.retry_after_s); toast('探活冷却中，' + e.retry_after_s + ' 秒后可再次探活'); }
        else showError(e);
      });
    });
    $('btnToggleAudit').addEventListener('click', () => { S.auditOpen = !S.auditOpen; render(); });
    const sa = $('btnShowAttr'); if (sa) sa.addEventListener('click', () => openAttribution(S.lastFailure));
    const da = $('btnDismissAttr'); if (da) da.addEventListener('click', () => { S.lastFailure = null; render(); });
    syncProbeBtn();
    if (cooldownLeft() > 0 && !cooldownTimer) cooldownTimer = setInterval(syncProbeBtn, 1000);
  }

  /* ---------------------------------------------------------------- 10. PAGE routes */
  const PRESETS = {
    standard: { zh: '标准网络', desc: '家宽稳定、延迟低：按配置的探测间隔检查线路', diff: ['探测间隔按配置（默认 300 秒）'] },
    weak: { zh: '弱网 / 高丢包', desc: '移动网络或高丢包链路：拉长探测间隔并放宽自动选优，减少误判切换', diff: ['探测间隔下限 600 秒', 'url-test 容差 100'] }
  };
  /* v4 defaults that apply to every preset (compiler constants, not preset-specific) */
  const V4_DEFAULTS = ['lazy: true', 'timeout 5000 ms', 'max-failed-times 5', '探测间隔错峰'];

  /* table-driven form fields (shared by the general / inbound / Nezha forms).
     spec: { k, label, t: 'bool'|'enum'|'int'|'text'|'lines', opts?, min?, max?, hint?, text? }
     Options of an enum come from intent_get enums (the backend's closed tables). */
  function fieldHtml(id, f, v) {
    const lab = '<label class="field-label" for="' + id + '">' + esc(f.label) + '</label>';
    const hint = f.hint ? '<div class="field-hint">' + esc(f.hint) + '</div>' : '';
    if (f.t === 'bool') {
      return '<div class="item-row" style="padding:0;border:none;margin-bottom:14px;"><div class="item-main"><div class="item-title"><span id="' + id + 'L">' + esc(f.label) + '</span></div>' +
        (f.hint ? '<div class="item-meta">' + esc(f.hint) + '</div>' : '') + '</div><div class="item-actions"><label class="switch">' +
        '<input type="checkbox" id="' + id + '" aria-labelledby="' + id + 'L"' + (v ? ' checked' : '') + '><span class="switch-track"></span></label></div></div>';
    }
    let ctl;
    if (f.t === 'enum') {
      ctl = '<select class="select" id="' + id + '">' + (f.opts || []).map(o => '<option value="' + esc(o) + '"' + (o === v ? ' selected' : '') + '>' +
        esc(f.text ? f.text(o) : o) + '</option>').join('') + '</select>';
    } else if (f.t === 'lines') {
      ctl = '<textarea class="input mono" id="' + id + '" rows="3" spellcheck="false">' + esc((v || []).join('\n')) + '</textarea>';
    } else {
      ctl = '<input class="input' + (f.t === 'int' ? '' : ' mono') + '" id="' + id + '"' + (f.t === 'int' ? ' type="number" inputmode="numeric"' +
        (f.min != null ? ' min="' + f.min + '"' : '') + (f.max != null ? ' max="' + f.max + '"' : '') : ' spellcheck="false"') +
        ' value="' + esc(v == null ? '' : v) + '">';
    }
    return '<div class="field">' + lab + ctl + hint + '<div class="field-err" id="' + id + 'E" style="display:none;"></div></div>';
  }
  /* read one field back; returns { v } or { err } */
  function fieldRead(id, f) {
    const el = $(id);
    if (!el) return { v: undefined };
    if (f.t === 'bool') return { v: !!el.checked };
    if (f.t === 'lines') return { v: el.value.split('\n').map(s => s.trim()).filter(Boolean) };
    const s = el.value.trim();
    if (f.t === 'int') {
      if (!/^-?[0-9]+$/.test(s)) return { err: '请输入整数' };
      const n = parseInt(s, 10);
      if ((f.min != null && n < f.min) || (f.max != null && n > f.max)) return { err: '范围 ' + f.min + '–' + f.max };
      return { v: n };
    }
    if (f.t === 'enum' && (f.opts || []).indexOf(s) < 0) return { err: '不在可选范围内' };
    return { v: s };
  }
  /* read a whole spec; shows per-field errors; null when any field is invalid */
  function formRead(prefix, spec) {
    const out = {};
    let ok = true;
    spec.forEach((f, i) => {
      const id = prefix + i, r = fieldRead(id, f), e = $(id + 'E');
      if (e) { e.style.display = r.err ? '' : 'none'; e.textContent = r.err || ''; }
      if (r.err) ok = false; else if (r.v !== undefined) out[f.k] = r.v;
    });
    return ok ? out : null;
  }

  const GEN_ZH = { memconservative: '省内存（推荐）', standard: '标准', off: '不启用', strict: '严格', always: '始终',
    no_adblock: '不含广告拦截', minimal: '精简', keep: '保持插件当前设置', on: '开启', '': '保持插件当前设置' };
  function generalSpec() {
    const e = S.enums || {}, txt = (o) => GEN_ZH[o] || o;
    return [
      { k: 'ipv6', label: 'IPv6', t: 'bool', hint: '关闭后生成的配置不解析也不代理 IPv6（同时关闭代理内核的 IPv6 与 IPv6 DNS 开关）；默认开启' },
      { k: 'geodata_loader', label: '地理数据加载方式', t: 'enum', opts: e.geodata_loader || ['memconservative', 'standard'], text: txt },
      { k: 'find_process_mode', label: '按进程匹配', t: 'enum', opts: e.find_process_mode || ['off', 'strict', 'always'], text: txt,
        hint: '路由器上通常保持关闭' },
      { k: 'health_interval_s', label: '默认探测间隔（秒）', t: 'int', min: 60, max: 3600 },
      { k: 'rule_profile', label: '规则档位', t: 'enum', opts: e.rule_profile || ['standard', 'no_adblock', 'minimal'], text: txt }
    ].concat(hasCap('smart_toggle') ? [{ k: 'smart_core', label: 'Smart 内核模式', t: 'enum', opts: ['', 'on', 'off'], text: txt,
      hint: '开启或关闭时同时设置插件的 Smart 开关、自动切换与内核类型；不会下载或更换内核文件。与已安装内核不符时预检会拒绝' }] : [])
      .concat(hasCap('smart_lightgbm') ? [{ k: 'smart_lightgbm', label: 'Smart 组使用 LightGBM 模型', t: 'bool',
        hint: '仅在 Smart 内核上生效：Smart 策略组按模型预测的权重选择节点，每周更新任务会同时更新模型；切换只需热重载，不中断网络' }] : []);
  }
  const GEN_DEF = { ipv6: true, geodata_loader: 'memconservative', find_process_mode: 'off', health_interval_s: 300, rule_profile: 'standard', smart_core: '', smart_lightgbm: false };
  function generalValue(g, k) { return g[k] === undefined ? GEN_DEF[k] : g[k]; }

  function generalCard() {
    const g = S.draft.general, spec = generalSpec();
    const sum = spec.map(f => { const v = generalValue(g, f.k); return f.t === 'bool' ? (v ? '开' : '关') : (f.text ? f.text(v) : v); });
    return '<section class="card" id="cardGeneral"><div class="card-head" style="margin-bottom:0;"><div><div class="card-title-row"><h2 class="card-title">常规设置</h2>' +
        '<span class="pill ' + (generalValue(g, 'ipv6') ? 'green' : '') + '">IPv6 ' + (generalValue(g, 'ipv6') ? '开' : '关') + '</span></div>' +
        '<div class="card-sub">' + esc(spec.map((f, i) => f.label + '：' + sum[i]).slice(1).join(' · ')) + '</div></div>' +
        '<div class="item-actions"><button type="button" class="btn sm" id="btnGeneral">编辑</button></div></div></section>';
  }
  function openGeneral() {
    const g = S.draft.general, spec = generalSpec();
    openModal('常规设置',
      '<div class="notice" style="margin-bottom:14px;"><span>修改写入草稿；需「检查并生效」后才会应用到路由器。</span></div>' +
      spec.map((f, i) => fieldHtml('gen' + i, f, generalValue(g, f.k))).join(''),
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="genSave">保存到草稿</button>',
      () => {
        $('genSave').addEventListener('click', () => {
          const v = formRead('gen', spec);
          if (!v) return;
          /* only keys that differ from the effective value are written, so an untouched form never changes the saved document */
          Object.keys(v).forEach(k => {
            if (v[k] === generalValue(g, k)) return;
            if ((k === 'smart_core' && v[k] === '') || (k === 'smart_lightgbm' && v[k] === false)) delete g[k]; else g[k] = v[k]; /* defaults are never stored */
          });
          closeModal(); render();
        });
      });
  }

  function renderRoutes() {
    const d = S.draft;
    const pureSelf = d.subs.length === 0;
    const spof = relaySpof(d);
    const preset = d.general.network_preset || 'standard';
    const showPreset = hasCap('network_preset');
    const presetList = capList('network_preset');

    $('viewHost').innerHTML =
      '<div class="stack">' +
        generalCard() +
        (showPreset
          ? '<section class="card"><div class="card-head"><div><div class="card-title-row"><h2 class="card-title">全局网络预设</h2>' +
              '<span class="pill ' + (preset === 'weak' ? 'amber' : 'green') + '">' + esc((PRESETS[preset] || { zh: preset }).zh) + '</span></div>' +
              '<div class="card-sub">弱网预设只调整探测间隔下限与 url-test 容差；修改后需「检查并生效」</div></div></div>' +
              '<div class="grid-2">' + presetList.map(k => {
                const p = PRESETS[k] || { zh: k, desc: '', diff: [] };
                return '<label class="check-pill block' + (preset === k ? ' sel' : '') + '"><input type="radio" name="preset" value="' + esc(k) + '"' + (preset === k ? ' checked' : '') + '>' +
                  '<span><strong>' + esc(p.zh) + '</strong><span class="opt-desc">' + esc(p.desc) + '</span>' +
                  '<span class="preset-diff">' + p.diff.map(x => '<span class="pill">' + esc(x) + '</span>').join('') + '</span></span></label>';
              }).join('') + '</div>' +
              '<div class="preset-defaults" id="presetDefaults">所有预设始终启用的 v4 默认值：' + V4_DEFAULTS.map(x => '<span class="pill">' + esc(x) + '</span>').join('') + '</div>' +
            '</section>'
          : '') +

        '<section class="card"><div class="card-head"><div><div class="card-title-row">' +
            '<h2 class="card-title">上游订阅（' + d.subs.length + '/8）</h2>' +
            '<span class="pill ' + (pureSelf ? 'accent' : (d.subs.length === 1 ? 'accent' : 'green')) + '">' +
              (pureSelf ? '纯自建模式（无上游订阅）' : (d.subs.length === 1 ? '单订阅精简模式' : '多订阅主备模式')) + '</span></div>' +
            '<div class="card-sub">外部代理订阅用作中转前置与断网兜底 · 订阅链接只写不回显</div></div>' +
            '<div class="item-actions">' +
              (pureSelf ? '' : '<button type="button" class="btn ghost sm" id="btnPureSelf">切换为纯自建</button>') +
              '<button type="button" class="btn sm" id="btnAddSub"' + (d.subs.length >= 8 ? ' disabled' : '') + '>+ 添加订阅源</button>' +
            '</div></div>' +
          (pureSelf
            ? '<div class="notice"><span><strong>纯自建模式：</strong>未配置任何上游订阅。所有流量只走自建落地池；不生成订阅兜底组，自建全部离线时境外访问将中断（按设计 fail-closed）。中转池必须改为直连。</span></div>'
            : '<div class="row-list">' + d.subs.map((ap, i) => {
                const sec = secretOf(ap.subscription_ref);
                return '<div class="item-row"><div class="item-main"><div class="item-title"><span>' + esc(ap.label) + '</span>' +
                  '<span class="pill">' + esc(ROLE_ZH[ap.role] || ap.role) + ' · 优先级 ' + esc(ap.priority) + '</span>' +
                  (d.sub_primary === ap.id ? '<span class="pill accent">主订阅</span>' : '') + '</div>' +
                  '<div class="item-meta">' + (sec.configured ? '已配置' + (sec.host_masked ? ' · ' + esc(sec.host_masked) : '') + (sec.fp ? ' · #' + esc(sec.fp) : '') : '<span style="color:var(--red);">未配置订阅链接</span>') +
                  (ap.regions.length ? ' · 地区：' + esc(ap.regions.map(r => REGION_ZH[r] || r).join('/')) : '') + '</div></div>' +
                  '<div class="item-actions"><button type="button" class="btn ghost sm btn-edit-ap" data-idx="' + i + '">编辑</button>' +
                  '<button type="button" class="btn ghost danger-text sm btn-del-ap" data-idx="' + i + '">删除</button></div></div>';
              }).join('') + '</div>') +
        '</section>' +

        '<section class="card"><div class="card-head"><div><h2 class="card-title">自建节点与落地池</h2>' +
            '<div class="card-sub">目标网站看到的最终出口 · 每个池可设为直连或经上游订阅中转</div></div>' +
            '<div class="item-actions"><button type="button" class="btn sm" id="btnAddPool"' + (d.self_pools.length >= 16 || !d.self_nodes.length ? ' disabled' : '') + '>+ 添加落地池</button></div></div>' +
          usesBlock(d) +
          '<h3 class="card-title sub-head">落地池（' + d.self_pools.length + '）</h3>' +
          (spof
            ? '<div class="notice amber" style="margin-bottom:14px;"><span><strong>relay_spof 单点风险：</strong>所有「经中转」的落地池都经由同一个上游订阅（' +
                esc((d.subs.find(a => a.id === d.self_pools.find(p => p.mode === 'relay').via) || { label: '?' }).label) + '）。该订阅故障时所有中转线路会同时中断；建议把中转方式改为「自动」（多订阅故障切换）。应用前需要在确认弹窗中勾选知晓。</span></div>'
            : '') +
          '<div class="row-list">' + d.self_pools.map((p, i) =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span>' + esc(p.label) + '</span>' +
              '<span class="pill ' + (p.mode === 'direct' ? 'green' : 'accent') + '">' + (p.mode === 'direct' ? '直连' : '经中转') + '</span>' +
              poolUses(d, p.id).map(u => '<span class="pill">' + u + '</span>').join('') + '</div>' +
              '<div class="item-meta">节点：' + esc(p.nodes.map(id => (d.self_nodes.find(n => n.id === id) || { label: id }).label).join('、')) +
                (p.strategy && p.strategy !== 'fallback' ? ' · ' + esc(STRAT_ZH[p.strategy] || p.strategy) : '') + '</div></div>' +
              '<div class="item-actions">' +
                '<button type="button" class="btn ghost sm btn-edit-pool" data-id="' + esc(p.id) + '">编辑</button>' +
                '<button type="button" class="btn ghost danger-text sm btn-del-pool" data-id="' + esc(p.id) + '"' + (poolInUse(d, p.id) ? ' disabled title="正在用作默认或成本优化落地"' : '') + '>删除</button>' +
                '<select class="select sel-mode" data-idx="' + i + '" style="width:auto;"><option value="direct"' + (p.mode === 'direct' ? ' selected' : '') + '>直连</option>' +
                  '<option value="relay"' + (p.mode === 'relay' ? ' selected' : '') + (pureSelf ? ' disabled' : '') + '>经中转</option></select>' +
                (p.mode === 'relay'
                  ? '<select class="select sel-via" data-idx="' + i + '" style="width:auto;">' + viaOptions(d).map(o => '<option value="' + esc(o[0]) + '"' + (p.via === o[0] ? ' selected' : '') + '>' + esc(o[1]) + '</option>').join('') + '</select>'
                  : '') +
              '</div></div>').join('') + '</div>' +
          '<h3 class="card-title sub-head">自建节点（' + d.self_nodes.length + '）</h3>' +
          '<div class="row-list">' + d.self_nodes.map(n =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span>' + esc(n.label) + '</span>' +
              '<span class="pill">' + esc(REGION_ZH[n.region] || n.region) + '</span>' +
              '<span class="pill ' + (n.mode === 'direct' ? 'green' : 'accent') + '">' + (n.mode === 'direct' ? '直连' : '经中转') + '</span></div>' +
              '<div class="item-meta">' + (n.mode === 'relay' && n.via ? nodeViaText(d, n.via) : '直接连接') + '</div></div>' +
              '<div class="item-actions"><button type="button" class="btn ghost sm btn-edit-node" data-id="' + esc(n.id) + '">编辑</button></div></div>').join('') + '</div>' +
        '</section>' +
        (hasCap('rule_sets_inline') ? ruleSetsCard(d) : '') +
        rulesCard(d) +
      '</div>';

    $('btnGeneral').addEventListener('click', openGeneral);
    $('btnAddPool').addEventListener('click', () => openPool(null));
    document.querySelectorAll('.btn-edit-pool').forEach(b => b.addEventListener('click', () => openPool(b.dataset.id)));
    document.querySelectorAll('.btn-del-pool').forEach(b => b.addEventListener('click', () => {
      const i = d.self_pools.findIndex(p => p.id === b.dataset.id);
      if (i >= 0 && !poolInUse(d, b.dataset.id)) { d.self_pools.splice(i, 1); render(); }
    }));
    document.querySelectorAll('.btn-edit-node').forEach(b => b.addEventListener('click', () => openNode(b.dataset.id)));
    document.querySelectorAll('.btn-edit-use').forEach(b => b.addEventListener('click', () => openUse(b.dataset.k)));
    document.querySelectorAll('.btn-edit-ap').forEach(b => b.addEventListener('click', () => openEditSub(Number(b.dataset.idx))));
    $('btnAddRule').addEventListener('click', () => openRule(-1));
    const rq = $('ruleQ'), rt = $('ruleT'), rm = $('btnRulesMore');
    if (rq) rq.addEventListener('input', () => { RF.q = rq.value; const p = rq.selectionStart; render(); const n = $('ruleQ'); if (n) { n.focus(); n.setSelectionRange(p, p); } });
    if (rt) rt.addEventListener('change', () => { RF.t = rt.value; render(); });
    if (rm) rm.addEventListener('click', () => { RF.open = true; render(); });
    if (hasCap('rule_sets_inline')) wireRuleSets(d);
    document.querySelectorAll('.btn-edit-rule').forEach(b => b.addEventListener('click', () => openRule(Number(b.dataset.idx))));
    document.querySelectorAll('.btn-del-rule').forEach(b => b.addEventListener('click', () => { d.custom_rules.splice(Number(b.dataset.idx), 1); render(); }));
    document.querySelectorAll('.btn-rule-up').forEach(b => b.addEventListener('click', () => {
      const i = Number(b.dataset.idx); if (i < 1) return;
      const r = d.custom_rules.splice(i, 1)[0]; d.custom_rules.splice(i - 1, 0, r); render();
    }));
    document.querySelectorAll('.btn-rule-down').forEach(b => b.addEventListener('click', () => {
      const i = Number(b.dataset.idx); if (i >= d.custom_rules.length - 1) return;
      const r = d.custom_rules.splice(i, 1)[0]; d.custom_rules.splice(i + 1, 0, r); render();
    }));
    document.querySelectorAll('input[name="preset"]').forEach(r => r.addEventListener('change', () => { d.general.network_preset = r.value; render(); }));
    const ps = $('btnPureSelf');
    if (ps) ps.addEventListener('click', () => {
      d.subs = []; d.sub_primary = '';
      d.self_pools.forEach(p => { if (p.mode === 'relay') { p.mode = 'direct'; delete p.via; } });
      toast('已切换为纯自建草稿：中转池已改为直连');
      render();
    });
    $('btnAddSub').addEventListener('click', openAddSub);
    document.querySelectorAll('.btn-del-ap').forEach(b => b.addEventListener('click', () => {
      const ap = d.subs[Number(b.dataset.idx)];
      d.subs.splice(Number(b.dataset.idx), 1);
      d.self_pools.forEach(p => { if (p.mode === 'relay' && p.via === ap.id) { if (d.subs.length) p.via = hasCap('via_auto') ? 'role:standard' : d.subs[0].id; else { p.mode = 'direct'; delete p.via; } } });
      if (d.sub_primary === ap.id) d.sub_primary = d.subs.length ? d.subs[0].id : '';
      render();
    }));
    document.querySelectorAll('.sel-mode').forEach(s => s.addEventListener('change', () => {
      const p = d.self_pools[Number(s.dataset.idx)];
      p.mode = s.value;
      if (p.mode === 'relay') p.via = p.via || (hasCap('via_auto') ? 'role:standard' : d.subs[0] && d.subs[0].id); else delete p.via;
      render();
    }));
    document.querySelectorAll('.sel-via').forEach(s => s.addEventListener('change', () => { d.self_pools[Number(s.dataset.idx)].via = s.value; render(); }));
  }

  /* ---------------------------------------------------------------- v1.5.0 F: custom rules (ordered; first match wins) */
  const RULE_TYPE_ZH = { DOMAIN: '完整域名', 'DOMAIN-SUFFIX': '域名后缀', 'DOMAIN-KEYWORD': '域名关键词', 'IP-CIDR': 'IPv4 网段', 'IP-CIDR6': 'IPv6 网段',
    GEOSITE: '地理站点分类', GEOIP: '地理 IP 分类', 'DST-PORT': '目标端口', 'PROCESS-NAME': '进程名' };
  const RULE_IP = { 'IP-CIDR': 1, 'IP-CIDR6': 1, GEOIP: 1 };
  const TARGET_ZH = { DIRECT: '直连', REJECT: '拒绝', PROXY: '代理（默认出口）', LOW_COST: '成本优化出口', DIRECT_FIRST: '直连优先', CHINA: '国内',
    AI: 'AI 专用', HQ_IP: '高质量 IP', STREAM: '海外流媒体', NETFLIX: 'Netflix', YOUTUBE: 'YouTube' };
  function ruleTargetText(d, t) {
    if (t.indexOf('pool:') === 0) { const p = d.self_pools.find(x => x.id === t.slice(5)); return '落地池 ' + (p ? p.label : t.slice(5)); }
    return TARGET_ZH[t] || t;
  }
  function ruleTargets(d) {
    const g = ((S.enums && S.enums.rule_targets) || ['DIRECT', 'REJECT', 'PROXY', 'LOW_COST']).filter(t => t !== 'pool:<id>');
    return g.concat(d.self_pools.map(p => 'pool:' + p.id));
  }
  /* client-side check mirrors the backend closed rules; intent_set / sync stay authoritative */
  function ruleValueErr(type, v) {
    const dom = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;
    const cidr4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(3[0-2]|[12]?\d)$/;
    switch (type) {
      case 'DOMAIN': case 'DOMAIN-SUFFIX': return dom.test(v) ? '' : '域名格式不正确';
      case 'DOMAIN-KEYWORD': return v && !/[\s,]/.test(v) && v.length <= 128 ? '' : '关键词不能含空格或逗号';
      case 'PROCESS-NAME': return v && !/[,\/\\]/.test(v) && v.length <= 128 ? '' : '进程名不能含逗号或斜杠';
      case 'IP-CIDR': return cidr4.test(v) ? '' : '请输入 IPv4 网段，如 192.0.2.0/24';
      case 'IP-CIDR6': return /^[0-9a-f:]+\/(12[0-8]|1[01]\d|\d?\d)$/i.test(v) && v.indexOf(':') >= 0 && v.indexOf('.') < 0 ? '' : '请输入 IPv6 网段，如 2001:db8::/32';
      case 'GEOSITE': case 'GEOIP': return /^!?[a-z0-9@!_-]{1,64}$/i.test(v) ? '' : '分类名称不正确';
      case 'DST-PORT': {
        const m = v.match(/^(\d{1,5})(?:-(\d{1,5}))?$/); if (!m) return '请输入端口或端口范围，如 443 或 5000-5100';
        const a = +m[1], b = m[2] ? +m[2] : a; return a >= 1 && b <= 65535 && a <= b ? '' : '端口范围 1–65535';
      }
    }
    return '类型不受支持';
  }
  /* ---------------------------------------------------------------- v2.1.0: custom rule sets
     A rule set is a remote list (one provider). Using it = a RULE-SET custom rule (target + position in the
     single rule list). Public links stay in the intent; links that look private (token / key / subscription
     path) go to the vault automatically, or when the user ticks 私密链接. */
  const RS_BEH = { domain: '域名列表', ipcidr: 'IP 网段列表', classical: '混合规则' };
  function rsPrivate(u) { return /[?&;](token|key|auth|sig|secret|pass|uuid|sub|flag|clash|target)\w*=|\/(link|sub|subscribe|api\/v1\/client)\/|\/[\w-]{32,}/i.test(u.replace(/^https:\/\/[^\/]+/, '')); }
  function rsGuess(u) {
    const p = u.toLowerCase().replace(/[?#].*$/, '');
    const fmt = /\.mrs$/.test(p) ? 'mrs' : /\.ya?ml$/.test(p) ? 'yaml' : 'text';
    const beh = /non_ip/.test(p) ? 'classical' : /(\/|_)(ip|ipcidr|cidr)(\/|\.)|geoip/.test(p) ? 'ipcidr' : /domainset|geosite|_domain\.|\/domain\//.test(p) ? 'domain' : 'classical';
    return { format: fmt, behavior: beh };
  }
  function rsTarget(d, id) { const r = (d.custom_rules || []).find(x => x.type === 'RULE-SET' && x.value === id); return r ? r.target : ''; }
  function ruleSetsCard(d) {
    const ss = d.rule_sets || [];
    return '<section class="card" id="cardRuleSets"><div class="card-head"><div><h2 class="card-title">自定义规则集（' + ss.length + '/64）</h2>' +
        '<div class="card-sub">远程规则列表，按去向加入下方规则顺序；含令牌的私密链接保存在凭据库</div></div>' +
        '<div class="item-actions"><button type="button" class="btn sm" id="btnRsBatch">批量导入</button><button type="button" class="btn sm" id="btnRsAdd"' + (ss.length >= 64 ? ' disabled' : '') + '>+ 添加规则集</button></div></div>' +
      (ss.length ? '' : '<div class="card-sub">尚无自定义规则集。</div>') +
      '<div class="row-list">' + ss.map((s, i) => { const t = rsTarget(d, s.id), r = (d.custom_rules || []).find(x => x.type === 'RULE-SET' && x.value === s.id);
        return '<div class="item-row' + (r && r.disabled ? ' muted' : '') + '"><div class="item-main"><div class="item-title"><span>' + esc(s.label || s.id) + '</span>' +
            '<span class="pill">' + esc(RS_BEH[s.behavior] || s.behavior) + '</span>' + (s.url_ref ? '<span class="pill amber">私密链接</span>' : '') +
            (r && r.disabled ? '<span class="pill">已停用</span>' : '') + '</div>' +
          '<div class="item-meta">' + esc(s.host || '—') + ' · ' + esc(s.format) + ' → ' + esc(t ? ruleTargetText(d, t) : '未使用') + '</div></div>' +
          '<div class="item-actions"><button type="button" class="btn ghost sm btn-rs-edit" data-idx="' + i + '">编辑</button>' +
            '<button type="button" class="btn ghost danger-text sm btn-rs-del" data-idx="' + i + '">删除</button></div></div>'; }).join('') + '</div></section>';
  }
  function wireRuleSets(d) {
    $('btnRsAdd').addEventListener('click', () => openRuleSet(-1));
    $('btnRsBatch').addEventListener('click', openRuleSetBatch);
    document.querySelectorAll('.btn-rs-edit').forEach(b => b.addEventListener('click', () => openRuleSet(Number(b.dataset.idx))));
    document.querySelectorAll('.btn-rs-del').forEach(b => b.addEventListener('click', () => {
      const s = d.rule_sets[Number(b.dataset.idx)];
      d.rule_sets.splice(Number(b.dataset.idx), 1);
      d.custom_rules = (d.custom_rules || []).filter(r => !(r.type === 'RULE-SET' && r.value === s.id));
      render();
    }));
  }
  /* saves one set: a public URL inline, a private one via secret_set (ref rs_<id>) */
  async function putRuleSet(d, i, id, url, beh, fmt, target, label, priv, late) {
    const cur = i >= 0 ? d.rule_sets[i] : null;
    const s = { id: id, label: label, behavior: beh, format: fmt, url: '', url_ref: '', interval_s: cur ? cur.interval_s : 0, host: '' };
    if (url) {
      if (priv) { await api.mutate('secret_set', { ref: 'rs_' + id, type: 'url', value: url }); s.url_ref = 'rs_' + id; }
      else s.url = url;
      s.host = (/^https:\/\/([^\/?#:]+)/.exec(url) || [])[1] || '';
    } else if (cur) { s.url = cur.url; s.url_ref = cur.url_ref; s.host = cur.host; }
    if (cur) d.rule_sets[i] = s; else d.rule_sets.push(s);
    d.custom_rules = d.custom_rules || [];
    const r = d.custom_rules.find(x => x.type === 'RULE-SET' && x.value === id);
    if (r) { r.target = target; if (late) r.late = true; else delete r.late; }
    else { const n = { type: 'RULE-SET', value: id, target: target }; if (late) n.late = true; if (beh === 'ipcidr') n.no_resolve = true; d.custom_rules.push(n); }
  }
  function openRuleSet(i) {
    const d = S.draft;
    d.rule_sets = d.rule_sets || [];
    const cur = i >= 0 ? d.rule_sets[i] : null;
    const r = cur ? (d.custom_rules || []).find(x => x.type === 'RULE-SET' && x.value === cur.id) : null;
    const opt = (id, list, v, text) => '<select class="select" id="' + id + '">' + list.map(x => '<option value="' + esc(x) + '"' + (x === v ? ' selected' : '') + '>' + esc(text(x)) + '</option>').join('') + '</select>';
    openModal(cur ? '编辑规则集' : '添加规则集',
      '<div class="field"><label class="field-label" for="rsUrl">链接' + (cur ? '（留空则保持现有链接）' : '') + '</label><input class="input mono" id="rsUrl" placeholder="https://…" spellcheck="false" autocomplete="off">' +
        '<div class="field-err" id="rsUrlE" style="display:none;"></div></div>' +
      '<label class="check-pill block"><input type="checkbox" id="rsPriv"' + (cur && cur.url_ref ? ' checked' : '') + '><span>私密链接（保存在凭据库，界面不回显）</span></label>' +
      '<div class="field"><label class="field-label" for="rsId">标识</label><input class="input mono" id="rsId" value="' + esc(cur ? cur.id : '') + '"' + (cur ? ' disabled' : '') + ' spellcheck="false">' +
        '<div class="field-hint">小写字母开头，可含数字和下划线</div><div class="field-err" id="rsIdE" style="display:none;"></div></div>' +
      '<div class="field"><label class="field-label" for="rsLabel">显示名称（可选）</label><input class="input" id="rsLabel" value="' + esc(cur ? cur.label : '') + '" maxlength="32"></div>' +
      '<div class="field"><label class="field-label" for="rsBeh">内容类型</label>' + opt('rsBeh', (S.enums && S.enums.rule_set_behaviors) || ['domain', 'ipcidr', 'classical'], cur ? cur.behavior : 'classical', x => (RS_BEH[x] || x) + ' · ' + x) + '</div>' +
      '<div class="field"><label class="field-label" for="rsFmt">文件格式</label>' + opt('rsFmt', (S.enums && S.enums.rule_set_formats) || ['text', 'yaml', 'mrs'], cur ? cur.format : 'text', x => x) + '</div>' +
      '<div class="field"><label class="field-label" for="rsTarget">去向</label>' + opt('rsTarget', ruleTargets(d), r ? r.target : 'PROXY', x => ruleTargetText(d, x)) + '</div>' +
      '<label class="check-pill block"><input type="checkbox" id="rsLate"' + (r && r.late ? ' checked' : '') + '><span>排在国内直连之后（广告拦截等大列表建议勾选）</span></label>',
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="rsSave">保存到草稿</button>',
      () => {
        $('rsUrl').addEventListener('input', () => { const u = $('rsUrl').value.trim(); if (!u) return; const g = rsGuess(u);
          $('rsBeh').value = g.behavior; $('rsFmt').value = g.format; $('rsPriv').checked = rsPrivate(u);
          if (!cur && !$('rsId').value) $('rsId').value = (u.replace(/[?#].*$/, '').split('/').pop() || '').toLowerCase().replace(/\.[a-z]+$/, '').replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+/, '').slice(0, 32); });
        $('rsSave').addEventListener('click', async () => {
          const u = $('rsUrl').value.trim(), id = cur ? cur.id : $('rsId').value.trim();
          let ok = fieldErr('rsUrl', !u && !cur ? '请输入链接' : (u && !/^https:\/\/[a-z0-9.-]+/i.test(u) ? '请输入以 https 开头的链接' : ''));
          ok = fieldErr('rsId', !/^[a-z][a-z0-9_]{0,31}$/.test(id) ? '格式不正确' : (!cur && d.rule_sets.some(s => s.id === id) ? '该标识已存在' : '')) && ok;
          if (!ok) return;
          const priv = $('rsPriv').checked || (u && rsPrivate(u));
          try { await putRuleSet(d, i, id, u, $('rsBeh').value, $('rsFmt').value, $('rsTarget').value, $('rsLabel').value.trim(), priv, $('rsLate').checked); closeModal(); render(); }
          catch (e) { showError(e); }
        });
      });
  }
  /* batch: one per line, "链接,去向[,标识]" or "标识,链接,去向" (the target may be its Chinese name); type / format guessed */
  function openRuleSetBatch() {
    const d = S.draft;
    d.rule_sets = d.rule_sets || [];
    openModal('批量导入规则集',
      '<div class="field"><label class="field-label" for="rsBatch">每行一个规则集</label><textarea class="input mono" id="rsBatch" rows="8" spellcheck="false" placeholder="https://…/reject.list,REJECT&#10;https://…/ai.list,AI,ai_list"></textarea>' +
        '<div class="field-hint">格式：链接,去向[,标识]；去向可写英文代号或中文名称，内容类型按链接自动判断</div>' +
        '<div class="field-err" id="rsBatchE" style="display:none;"></div></div>' +
      '<label class="check-pill block"><input type="checkbox" id="rsBatchLate"><span>拒绝类规则集排在国内直连之后</span></label>',
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="rsBatchSave">导入到草稿</button>',
      () => {
        $('rsBatchSave').addEventListener('click', async () => {
          const tgs = ruleTargets(d), byText = {}; tgs.forEach(t => { byText[t.toLowerCase()] = t; byText[ruleTargetText(d, t).toLowerCase()] = t; });
          const rows = [], errs = [];
          $('rsBatch').value.split(/\r?\n/).forEach((ln, k) => {
            ln = ln.trim(); if (!ln || ln[0] === '#') return;
            const f = ln.split(',').map(x => x.trim());
            const ui = f.findIndex(x => x.toLowerCase().indexOf('https:') === 0);
            if (ui < 0) { errs.push((k + 1) + ': 缺少 https 链接'); return; }
            const u = f[ui], rest = f.filter((x, j) => j !== ui);
            const tg = rest.map(x => byText[x.toLowerCase()]).find(Boolean);
            if (!tg) { errs.push((k + 1) + ': 去向不正确'); return; }
            let id = rest.find(x => /^[a-z][a-z0-9_]{0,31}$/.test(x) && !byText[x.toLowerCase()]) || (u.replace(/[?#].*$/, '').split('/').pop() || 'set').toLowerCase().replace(/\.[a-z]+$/, '').replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+/, '').slice(0, 32) || 'set';
            let n = 2; const base = id; while (d.rule_sets.some(s => s.id === id) || rows.some(r => r.id === id)) id = (base.slice(0, 29) + '_' + n++);
            rows.push({ id: id, url: u, target: tg });
          });
          if (!fieldErr('rsBatch', errs.length ? errs.slice(0, 4).join('；') : (!rows.length ? '没有可导入的行' : (d.rule_sets.length + rows.length > 64 ? '超过 64 个规则集上限' : '')))) return;
          try {
            for (const r of rows) { const g = rsGuess(r.url); await putRuleSet(d, -1, r.id, r.url, g.behavior, g.format, r.target, '', rsPrivate(r.url), $('rsBatchLate').checked && r.target === 'REJECT'); }
            closeModal(); toast('已导入 ' + rows.length + ' 个规则集到草稿'); render();
          } catch (e) { showError(e); }
        });
      });
  }

  /* v2.1.0: long lists: search + target filter; lists over 12 rows start collapsed */
  const RF = { q: '', t: '', open: false };
  function ruleMatch(d, r) {
    const q = RF.q.trim().toLowerCase();
    return (!RF.t || r.target === RF.t) && (!q || (r.value + ' ' + r.type + ' ' + ruleTargetText(d, r.target)).toLowerCase().indexOf(q) >= 0);
  }
  function rulesCard(d) {
    const rs = d.custom_rules || [];
    const shown = rs.map((r, i) => [r, i]).filter(x => ruleMatch(d, x[0]));
    const collapsed = rs.length > 12 && !RF.open && !RF.q && !RF.t;
    const tgs = []; rs.forEach(r => { if (tgs.indexOf(r.target) < 0) tgs.push(r.target); });
    return '<section class="card" id="cardRules"><div class="card-head"><div><h2 class="card-title">自定义规则（' + rs.length + '/256）</h2>' +
        '<div class="card-sub">按顺序匹配，先匹配者生效；默认位于内置分流规则之前</div></div>' +
        '<div class="item-actions"><button type="button" class="btn sm" id="btnAddRule"' + (rs.length >= 256 ? ' disabled' : '') + '>+ 添加规则</button></div></div>' +
      (rs.length ? '' : '<div class="card-sub">尚无自定义规则。</div>') +
      (rs.length > 6 ? '<div class="list-tools"><input class="input" id="ruleQ" type="search" placeholder="搜索域名、类型或去向" value="' + esc(RF.q) + '">' +
        '<select class="select" id="ruleT" aria-label="按去向筛选"><option value="">全部去向</option>' + tgs.map(t => '<option value="' + esc(t) + '"' + (RF.t === t ? ' selected' : '') + '>' + esc(ruleTargetText(d, t)) + '</option>').join('') + '</select>' +
        '<span class="card-sub" id="ruleCount">显示 ' + (collapsed ? Math.min(12, shown.length) : shown.length) + ' / ' + rs.length + '</span></div>' : '') +
      '<div class="row-list">' + (collapsed ? shown.slice(0, 12) : shown).map(x => { const r = x[0], i = x[1];
        return '<div class="item-row rule-row' + (r.disabled ? ' muted' : '') + '"><div class="item-main"><div class="item-title"><span class="pill">' + (i + 1) + '</span><span class="mono">' + esc(r.value) + '</span>' +
            (r.disabled ? '<span class="pill">已停用</span>' : '') + (r.late ? '<span class="pill accent">排在国内直连之后</span>' : '') + '</div>' +
          '<div class="item-meta">' + esc(RULE_TYPE_ZH[r.type] || r.type) + ' → ' + esc(ruleTargetText(d, r.target)) + (r.no_resolve ? ' · 不解析域名' : '') + '</div></div>' +
          '<div class="item-actions">' +
            '<button type="button" class="btn ghost sm btn-rule-up" data-idx="' + i + '" aria-label="上移"' + (i === 0 ? ' disabled' : '') + '>↑</button>' +
            '<button type="button" class="btn ghost sm btn-rule-down" data-idx="' + i + '" aria-label="下移"' + (i === rs.length - 1 ? ' disabled' : '') + '>↓</button>' +
            '<button type="button" class="btn ghost sm btn-edit-rule" data-idx="' + i + '">编辑</button>' +
            '<button type="button" class="btn ghost danger-text sm btn-del-rule" data-idx="' + i + '">删除</button></div></div>'; }).join('') + '</div>' +
      (collapsed ? '<button type="button" class="btn ghost sm" id="btnRulesMore">展开全部 ' + rs.length + ' 条</button>' : '') + '</section>';
  }
  function openRule(i) {
    const d = S.draft;
    d.custom_rules = d.custom_rules || [];
    const cur = i >= 0 ? d.custom_rules[i] : null;
    const types = (S.enums && S.enums.rule_types) || Object.keys(RULE_TYPE_ZH);
    const targets = ruleTargets(d);
    const procOff = (d.general.find_process_mode || 'off') === 'off';
    const draw = () => {
      const t = $('ruleType').value;
      $('ruleNoResolve').disabled = !RULE_IP[t];
      if (!RULE_IP[t]) $('ruleNoResolve').checked = false;
      fieldErr('ruleType', t === 'PROCESS-NAME' && procOff ? '提示：「按进程匹配」已关闭，此规则不会生效（可在常规设置中开启）' : '');
    };
    openModal(cur ? '编辑规则' : '添加规则',
      '<div class="field"><label class="field-label" for="ruleType">匹配类型</label><select class="select" id="ruleType">' + types.map(t =>
        '<option value="' + esc(t) + '"' + ((cur ? cur.type : 'DOMAIN-SUFFIX') === t ? ' selected' : '') + '>' + esc((RULE_TYPE_ZH[t] || t) + ' · ' + t) + '</option>').join('') + '</select>' +
        '<div class="field-err" id="ruleTypeE" style="display:none;"></div></div>' +
      '<div class="field"><label class="field-label" for="ruleValue">匹配内容</label><input class="input mono" id="ruleValue" value="' + esc(cur ? cur.value : '') + '" spellcheck="false" maxlength="256">' +
        '<div class="field-err" id="ruleValueE" style="display:none;"></div></div>' +
      '<div class="field"><label class="field-label" for="ruleTarget">去向</label><select class="select" id="ruleTarget">' + targets.map(t =>
        '<option value="' + esc(t) + '"' + ((cur ? cur.target : 'DIRECT') === t ? ' selected' : '') + '>' + esc(ruleTargetText(d, t)) + '</option>').join('') + '</select></div>' +
      '<label class="check-pill block"><input type="checkbox" id="ruleNoResolve"' + (cur && cur.no_resolve ? ' checked' : '') + '><span>不解析域名（仅 IP 类规则）</span></label>' +
      (hasCap('rule_sets_inline') ? '<label class="check-pill block"><input type="checkbox" id="ruleLate"' + (cur && cur.late ? ' checked' : '') + '><span>排在国内直连之后（适合广告拦截等大列表）</span></label>' +
        '<label class="check-pill block"><input type="checkbox" id="ruleOff"' + (cur && cur.disabled ? ' checked' : '') + '><span>暂时停用（保留在列表中）</span></label>' : ''),
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="ruleSave">保存到草稿</button>',
      () => {
        draw();
        $('ruleType').addEventListener('change', draw);
        $('ruleSave').addEventListener('click', () => {
          const t = $('ruleType').value;
          let v = $('ruleValue').value.trim();
          if (t === 'DOMAIN' || t === 'DOMAIN-SUFFIX') v = v.toLowerCase();
          let ok = fieldErr('ruleValue', ruleValueErr(t, v));
          if (!ok) return;
          if (t === 'IP-CIDR') { const [a, n] = v.split('/'); const m = n === '0' ? 0 : (~0 << (32 - +n)) >>> 0; const ip = a.split('.').reduce((x, o) => (x << 8) + +o, 0) >>> 0; const net = (ip & m) >>> 0; v = [24, 16, 8, 0].map(s => (net >>> s) & 255).join('.') + '/' + n; }
          const r = { type: t, value: v, target: $('ruleTarget').value };
          if (RULE_IP[t] && $('ruleNoResolve').checked) r.no_resolve = true;
          if ($('ruleLate') && $('ruleLate').checked) r.late = true;
          if ($('ruleOff') && $('ruleOff').checked) r.disabled = true;
          if (cur) d.custom_rules[i] = r; else d.custom_rules.push(r);
          closeModal(); render();
        });
      });
  }

  /* ---------------------------------------------------------------- v1.5.0 E: pool / node / subscription editors */
  const STRAT_ZH = { fallback: '故障切换', 'url-test': '自动选最快', 'load-balance': '负载均衡' };
  function poolInUse(d, id) {
    return d.general.default_landing_pool === id || d.general.low_cost_pool === id ||
      !!(d.sensitive && ['ai', 'hq_ip'].some(k => d.sensitive[k].pools.indexOf(id) >= 0));
  }
  /* v2.1.1: landing pools by use. Daily default and cost saving pick one pool and fall back to the
     upstream subscription; AI and high-quality IP pick pools (failover in order) and, when they all
     fail, either refuse or fall back to the proxy exit (intent sensitive.ai / sensitive.hq_ip). */
  const USES = [
    ['def', '日常默认', '没有命中专门规则的境外流量'],
    ['eco', '成本优化', '下载、大流量等成本优先的流量'],
    ['ai', 'AI 专用', 'OpenAI、Anthropic 等 AI 服务'],
    ['hq_ip', '高质量 IP', 'Google、PayPal、Telegram 等对出口 IP 敏感的服务']];
  const USE_TITLE = { def: '编辑日常默认', eco: '编辑成本优化', ai: '编辑 AI 专用', hq_ip: '编辑高质量 IP' };
  function usePools(d, k) {
    if (k === 'def') return d.general.default_landing_pool ? [d.general.default_landing_pool] : [];
    if (k === 'eco') return d.general.low_cost_pool ? [d.general.low_cost_pool] : [];
    return d.sensitive ? d.sensitive[k].pools : [];
  }
  function poolUses(d, id) { return USES.filter(u => usePools(d, u[0]).indexOf(id) >= 0).map(u => u[1]); }
  function useFail(d, k) {
    if (k === 'def') return ['amber', '失效改走上游订阅'];
    if (k === 'eco') return ['amber', '失效改走日常默认'];
    return d.sensitive[k].fail_closed ? ['green', '失效即拒绝'] : ['amber', '失效改走代理'];
  }
  function usesBlock(d) {
    return '<div class="row-list" id="useList">' + USES.filter(u => u[0] === 'def' || u[0] === 'eco' || d.sensitive).map(u => {
      const ids = usePools(d, u[0]), f = useFail(d, u[0]);
      const names = ids.map(id => (d.self_pools.find(p => p.id === id) || { label: id }).label);
      return '<div class="item-row" id="use_' + u[0] + '"><div class="item-main"><div class="item-title"><span>' + u[1] + '</span>' +
          '<span class="pill ' + f[0] + '">' + f[1] + '</span></div>' +
        '<div class="item-meta">' + u[2] + ' · 落地池：' + esc(names.length ? names.join('、') : '未指定') + '</div></div>' +
        '<div class="item-actions"><button type="button" class="btn ghost sm btn-edit-use" data-k="' + u[0] + '">编辑</button></div></div>'; }).join('') + '</div>';
  }
  function openUse(k) {
    const d = S.draft, u = USES.find(x => x[0] === k), multi = k === 'ai' || k === 'hq_ip', cur = usePools(d, k);
    const pick = multi
      ? '<div class="field"><span class="field-label">使用的落地池（可多选，按顺序故障切换）</span>' +
          d.self_pools.map(p => '<label class="check-pill block"><input type="checkbox" id="useP_' + esc(p.id) + '"' + (cur.indexOf(p.id) >= 0 ? ' checked' : '') + '><span>' + esc(p.label) + '</span></label>').join('') + '</div>'
      : '<div class="field"><label class="field-label" for="useSel">使用的落地池</label><select class="select" id="useSel">' +
          (k === 'eco' ? '<option value="">不指定（直接用日常默认）</option>' : '') +
          d.self_pools.map(p => '<option value="' + esc(p.id) + '"' + (cur[0] === p.id ? ' selected' : '') + '>' + esc(p.label) + '</option>').join('') + '</select></div>';
    const fail = multi
      ? '<div class="field"><span class="field-label">落地池全部失效时</span>' +
          '<label class="check-pill block"><input type="radio" name="useMode" id="useReject"' + (d.sensitive[k].fail_closed ? ' checked' : '') + '><span>直接拒绝（推荐：绝不从非预期的 IP 出去，服务暂时打不开）</span></label>' +
          '<label class="check-pill block"><input type="radio" name="useMode" id="useProxy"' + (d.sensitive[k].fail_closed ? '' : ' checked') + '><span>改走代理出口（服务不中断，但出口 IP 会变化）</span></label></div>'
      : '<div class="field"><span class="field-label">落地池失效时</span><div class="card-sub">' +
          (k === 'def' ? '自动改走上游订阅，保证日常上网不中断' : '自动改走日常默认') + '</div></div>';
    openModal(USE_TITLE[k], '<div class="card-sub" style="margin-bottom:10px;">' + u[2] + '</div>' + pick + fail + '<div class="field-err" id="useE" style="display:none;"></div>',
      '<button type="button" class="btn" id="useCancel">取消</button><button type="button" class="btn primary" id="useSave">保存到草稿</button>',
      () => {
        $('useCancel').addEventListener('click', closeModal);
        $('useSave').addEventListener('click', () => {
          if (!multi) {
            const v = $('useSel').value;
            if (k === 'def') d.general.default_landing_pool = v; else d.general.low_cost_pool = v || null;
          } else {
            const pools = d.self_pools.filter(p => { const c = $('useP_' + p.id); return c && c.checked; }).map(p => p.id);
            if (!pools.length && $('useReject').checked && !fieldErr('use', '未选择落地池时「直接拒绝」会拒绝全部这类流量；请至少选择一个落地池，或改为「改走代理出口」')) return;
            d.sensitive[k].pools = pools; d.sensitive[k].fail_closed = $('useReject').checked;
          }
          closeModal(); render();
        });
      });
  }
  /* v2.1.0: relay choices, failover first: [value, text] */
  function viaOptions(d) {
    const o = [['role:standard', '自动 · 标准前置（多订阅故障切换）'], ['role:low_cost', '自动 · 低成本前置（多订阅故障切换）']];
    return (hasCap('via_auto') ? o : []).concat(d.subs.map(a => [a.id, '固定 · ' + a.label]));
  }
  function nodeViaText(d, via) {
    if (via.role) return '经中转 · 自动：' + (ROLE_ZH[via.role] || via.role);
    if (via.region && !via.upstream) return '经中转 · 自动：' + (REGION_ZH[via.region] || via.region) + '地区（多订阅故障切换）';
    const ap = d.subs.find(a => a.id === via.upstream);
    return '经中转 · ' + esc(ap ? ap.label : via.upstream) + (via.region ? ' · ' + esc(REGION_ZH[via.region] || via.region) : '');
  }
  function fieldErr(id, msg) { const e = $(id + 'E'); if (e) { e.style.display = msg ? '' : 'none'; e.textContent = msg || ''; } return !msg; }
  function openPool(id) {
    const d = S.draft;
    const cur = id ? d.self_pools.find(p => p.id === id) : null;
    const strategies = (S.enums && S.enums.pool_strategies) || ['fallback', 'url-test', 'load-balance'];
    openModal(cur ? '编辑落地池' : '添加落地池',
      '<div class="field"><label class="field-label" for="poolId">标识</label><input class="input mono" id="poolId" value="' + esc(cur ? cur.id : '') + '"' + (cur ? ' disabled' : '') + ' spellcheck="false">' +
        '<div class="field-hint">小写字母开头，可含数字和下划线，最多 16 个字符</div><div class="field-err" id="poolIdE" style="display:none;"></div></div>' +
      '<div class="field"><label class="field-label" for="poolLabel">显示名称</label><input class="input" id="poolLabel" value="' + esc(cur && cur.label !== cur.id ? cur.label : '') + '" maxlength="32"></div>' +
      '<div class="field"><span class="field-label">成员节点</span><div class="check-stack">' + d.self_nodes.map(n =>
        '<label class="check-pill block"><input type="checkbox" id="poolM_' + esc(n.id) + '" value="' + esc(n.id) + '"' + (cur && cur.nodes.indexOf(n.id) >= 0 ? ' checked' : '') + '><span>' + esc(n.label) + ' · ' + esc(REGION_ZH[n.region] || n.region) + '</span></label>').join('') +
        '</div><div class="field-err" id="poolMembersE" style="display:none;"></div></div>' +
      '<div class="field"><label class="field-label" for="poolStrategy">选择策略</label><select class="select" id="poolStrategy">' + strategies.map(s =>
        '<option value="' + esc(s) + '"' + ((cur ? cur.strategy || 'fallback' : 'fallback') === s ? ' selected' : '') + '>' + esc(STRAT_ZH[s] || s) + '</option>').join('') + '</select></div>',
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="poolSave">保存到草稿</button>',
      () => {
        $('poolSave').addEventListener('click', () => {
          const pid = cur ? cur.id : $('poolId').value.trim();
          const members = d.self_nodes.map(n => n.id).filter(nid => $('poolM_' + nid) && $('poolM_' + nid).checked);
          let ok = fieldErr('poolId', !/^[a-z][a-z0-9_]{0,15}$/.test(pid) ? '格式不正确' : (!cur && d.self_pools.some(p => p.id === pid) ? '该标识已存在' : ''));
          ok = fieldErr('poolMembers', !members.length ? '至少选择一个节点' : (members.length > 16 ? '最多 16 个节点' : '')) && ok;
          if (!ok) return;
          const label = $('poolLabel').value.trim() || pid;
          const strategy = $('poolStrategy').value;
          if (cur) { cur.label = label; cur.nodes = members; cur.strategy = strategy; }
          else d.self_pools.push({ id: pid, label: label, mode: 'direct', nodes: members, strategy: strategy });
          closeModal(); render();
        });
      });
  }
  function openNode(id) {
    const d = S.draft;
    const n = d.self_nodes.find(x => x.id === id);
    if (!n) return;
    const regions = (S.enums && S.enums.regions) || Object.keys(REGION_ZH);
    const via = n.via || {};
    const curVia = via.role ? 'role:' + via.role : (via.upstream || (via.region ? 'role:standard' : (hasCap('via_auto') ? 'role:standard' : (d.subs[0] && d.subs[0].id) || '')));
    const draw = () => { const relay = $('nodeMode').value === 'relay'; $('nodeVia').disabled = !relay || !d.subs.length; $('nodeViaRegion').disabled = !relay || !d.subs.length; };
    openModal('编辑自建节点',
      '<div class="field"><label class="field-label" for="nodeLabel">显示名称</label><input class="input" id="nodeLabel" value="' + esc(n.label !== n.id ? n.label : '') + '" maxlength="32"></div>' +
      '<div class="field"><label class="field-label" for="nodeRegion">节点地区</label><select class="select" id="nodeRegion">' + regions.map(r =>
        '<option value="' + esc(r) + '"' + (n.region === r ? ' selected' : '') + '>' + esc((REGION_ZH[r] || r) + ' · ' + r) + '</option>').join('') + '</select></div>' +
      '<div class="field"><label class="field-label" for="nodeMode">连接方式</label><select class="select" id="nodeMode">' +
        '<option value="direct"' + (n.mode === 'direct' ? ' selected' : '') + '>直连</option>' +
        '<option value="relay"' + (n.mode === 'relay' ? ' selected' : '') + (d.subs.length ? '' : ' disabled') + '>经中转</option></select>' +
        (d.subs.length ? '' : '<div class="field-hint">未配置上游订阅，只能直连</div>') + '</div>' +
      '<div class="field"><label class="field-label" for="nodeVia">中转上游</label><select class="select" id="nodeVia">' + viaOptions(d).map(o =>
        '<option value="' + esc(o[0]) + '"' + (curVia === o[0] ? ' selected' : '') + '>' + esc(o[1]) + '</option>').join('') + '</select>' +
        '<div class="field-hint">「自动」在当前订阅失效时切换到其他订阅；「固定」只经指定订阅（该订阅故障时此节点不可用）</div></div>' +
      '<div class="field"><label class="field-label" for="nodeViaRegion">中转地区（可选）</label><select class="select" id="nodeViaRegion"><option value="">不限</option>' + regions.map(r =>
        '<option value="' + esc(r) + '"' + (via.region === r ? ' selected' : '') + '>' + esc((REGION_ZH[r] || r) + ' · ' + r) + '</option>').join('') + '</select></div>',
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="nodeSave">保存到草稿</button>',
      () => {
        draw();
        $('nodeMode').addEventListener('change', draw);
        $('nodeSave').addEventListener('click', () => {
          const relay = $('nodeMode').value === 'relay' && d.subs.length;
          const orig = JSON.stringify([n.mode, n.region, n.label, n.via]);
          n.label = $('nodeLabel').value.trim() || n.id;
          n.region = $('nodeRegion').value;
          n.mode = relay ? 'relay' : 'direct';
          if (relay) {
            const sel = $('nodeVia').value, reg = $('nodeViaRegion').value;
            /* v2.1.0: auto + region = cross-subscription region failover; auto alone = the role front; fixed = one subscription */
            const v = sel.indexOf('role:') === 0 ? (reg && hasCap('via_auto') ? { region: reg } : { role: sel.slice(5) }) : (reg ? { upstream: sel, region: reg } : { upstream: sel });
            n.via = v;
          } else n.via = null;
          closeModal(); render();
        });
      });
  }
  function openEditSub(i) {
    const d = S.draft;
    const ap = d.subs[i];
    if (!ap) return;
    const roles = (S.enums && S.enums.roles) || Object.keys(ROLE_ZH);
    openModal('编辑上游订阅',
      '<div class="field"><label class="field-label" for="apLabel">显示名称</label><input class="input" id="apLabel" value="' + esc(ap.label !== ap.id ? ap.label : '') + '" maxlength="32"></div>' +
      '<div class="field"><label class="field-label" for="apRole">角色</label><select class="select" id="apRole">' + roles.map(r =>
        '<option value="' + esc(r) + '"' + (ap.role === r ? ' selected' : '') + '>' + esc(ROLE_ZH[r] || r) + '</option>').join('') + '</select></div>' +
      '<div class="field"><label class="field-label" for="apUrl">更换订阅链接（可选，只写不回显）</label><input class="input" id="apUrl" type="password" autocomplete="off" placeholder="留空则保持现有链接">' +
        '<div class="field-err" id="apUrlE" style="display:none;"></div></div>',
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="apEditSave">保存到草稿</button>',
      () => {
        $('apEditSave').addEventListener('click', async () => {
          const url = $('apUrl').value.trim();
          if (url && !fieldErr('apUrl', /^https?:\/\/[a-z0-9.-]+/i.test(url) ? '' : '请输入有效的订阅链接')) return;
          $('apEditSave').disabled = true;
          try {
            if (url) {
              await api.mutate('secret_set', { ref: ap.subscription_ref, type: 'url', value: url });
              $('apUrl').value = '';
              try { S.secrets = (await api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
            }
            ap.label = $('apLabel').value.trim() || ap.id;
            ap.role = $('apRole').value;
            closeModal(); render();
          } catch (e) { $('apEditSave').disabled = false; showError(e); }
        });
      }, () => { const u = $('apUrl'); if (u) u.value = ''; });
  }

  function openAddSub() {
    const d = S.draft;
    const n = d.subs.length;
    let k = n; while (d.subs.some(a => a.id === 'sub_' + String.fromCharCode(97 + k))) k++;
    const id = 'sub_' + String.fromCharCode(97 + k);
    const ref = id + '_url';
    openModal('添加上游订阅',
      '<div class="field"><label class="field-label" for="inpApLabel">显示名称</label><input class="input" id="inpApLabel" placeholder="例如：备用订阅" maxlength="32"></div>' +
      '<div class="field"><label class="field-label" for="inpApUrl">订阅链接（只写，保存后不回显）</label><input class="input" id="inpApUrl" type="password" placeholder="以 https 开头的订阅链接（sub.example.invalid）" autocomplete="off">' +
        '<div class="field-hint">保存时经 secret_set 写入路由器；界面只显示主机名掩码与指纹前缀。</div><div class="field-err" id="apErr" style="display:none;"></div></div>',
      '<button type="button" class="btn" id="apCancel">取消</button><button type="button" class="btn primary" id="apSave">保存到草稿</button>',
      () => {
        $('apCancel').addEventListener('click', closeModal);
        $('apSave').addEventListener('click', async () => {
          const v = $('inpApUrl').value.trim();
          if (!/^https?:\/\/[a-z0-9.-]+/i.test(v)) { const e = $('apErr'); e.style.display = 'block'; e.textContent = '请输入有效的订阅链接'; return; }
          try {
            await api.mutate('secret_set', { ref: ref, type: 'url', value: v });
            $('inpApUrl').value = '';
            d.subs.push({ id: id, label: $('inpApLabel').value.trim() || id, priority: n + 1, role: 'standard', regions: [], subscription_ref: ref });
            if (!d.sub_primary) d.sub_primary = id;
            closeModal();
            try { S.secrets = (await api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
            render();
          } catch (e) { showError(e); }
        });
      });
  }

  /* ---------------------------------------------------------------- 11. apply flow (stepper modal) */
  function stepper(cur) {
    const names = ['1 预检', '2 确认', '3 应用'];
    return '<div class="stepper-h">' + names.map((n, i) => '<span class="pill' + (i + 1 === cur ? ' cur' : (i + 1 < cur ? ' green' : '')) + '">' + n + '</span>').join('') + '</div>';
  }

  function openApplyModal(startAt) {
    const d = S.draft;
    let report = null, cand = '', ack = false, saved = false, applying = false;
    let unsub = null;
    const spof = relaySpof(d);
    const risks = api.viaRisks(d);
    const nChanges = dirtyCount();

    /* A3: kept region / role pins of relay nodes whose upstream changes.
       Blocking until acknowledged; the upstream's regions are not exposed to
       the console, so intent_set / sync decide (fail at sync if absent). */
    function renderViaRisk() {
      $('modalBody').innerHTML =
        '<div class="notice amber" id="viaRisk" style="margin-bottom:12px;"><span><strong>中转地区约束：</strong>以下节点更换了上游订阅，原有的中转地区设置会保留。' +
          '控制台无法得知新上游提供哪些地区；若新上游不含该地区，将在同步预检时被拒绝。</span></div>' +
        '<div class="table-wrap"><table class="clean-table"><thead><tr><th>节点</th><th>保留的设置</th><th>新上游</th></tr></thead><tbody>' +
          risks.map(r => '<tr><td>' + esc(r.label) + '</td><td>' +
            (r.role ? '按角色选择（' + esc(ROLE_ZH[r.role] || r.role) + '）→ 改为指定上游' : '地区 ' + esc(REGION_ZH[r.region] || '') + ' <span class="mono">' + esc(r.region) + '</span>') +
            '</td><td>' + esc((d.subs.find(a => a.id === r.to) || { label: r.to }).label) + '</td></tr>').join('') +
        '</tbody></table></div>';
      $('modalFoot').innerHTML = '<button type="button" class="btn" id="vrBack">返回修改</button><button type="button" class="btn primary" id="vrGo">保留设置并继续</button>';
      $('vrBack').addEventListener('click', closeModal);
      $('vrGo').addEventListener('click', renderPrecheck);
    }

    function renderPrecheck() {
      $('modalBody').innerHTML = stepper(1) +
        '<div class="card-sub" style="margin-bottom:10px;">保存草稿并在沙箱中预检，尚未改动现网配置：</div>' +
        '<div class="step-list">' +
          '<div class="step-row active" id="pcS1"><span class="step-badge">1</span><span>保存意图并校验 Schema 与凭据引用</span></div>' +
          '<div class="step-row" id="pcS2"><span class="step-badge">2</span><span>拓扑检环与前置零自建复验</span></div>' +
          '<div class="step-row" id="pcS3"><span class="step-badge">3</span><span>内核语法预检</span></div>' +
        '</div><div id="pcErr"></div>';
      $('modalFoot').innerHTML = '<button type="button" class="btn" id="vaCancel">取消</button><button type="button" class="btn primary" disabled>预检中…</button>';
      $('vaCancel').addEventListener('click', closeModal);
      (async () => {
        try {
          await api.setIntent(clone(d));
          saved = true; S.saved = clone(d);
          const r = await api.startTask('task_start_sync', {});
          unsub = api.subscribeTask(r.task_id, (snap, err) => {
            if (err) { const pe = $('pcErr'); if (pe) pe.innerHTML = errNotice(err); return; }
            const idx = snap.log_tail.length;
            ['pcS1', 'pcS2', 'pcS3'].forEach((id, i) => {
              const el = $(id); if (!el) return;
              if (i < idx - (snap.state === 'running' ? 1 : 0) || snap.state !== 'running') { el.className = 'step-row done'; el.querySelector('.step-badge').textContent = '✓'; }
              else if (i === idx - 1) el.className = 'step-row active';
            });
            if (snap.state !== 'running') {
              if (snap.state !== 'ok') { showErrIn({ code: snap.result_code || 'SYNC_FAILED', message: reasonText(snap.reason) }, syncFailHtml(snap.log_tail)); return; }
              cand = snap.generation_id || (snap.result && snap.result.candidate) || '';
              api.query('render_report', { task_id: r.task_id }).then((rep) => { report = rep; cand = rep.generation_id || cand; renderConfirm(); }).catch(showErrIn);
            }
          });
        } catch (e) { showErrIn(e); }
      })();
    }
    function showErrIn(e, extra) {
      const pe = $('pcErr');
      if (pe) pe.innerHTML = (extra ? extra : errNotice(e)) + (e.code === 'E_VALIDATION' ? '<div class="field-hint">请在「线路与分流」修正字段 <span class="mono">' + esc(e.path) + '</span> 后重试。</div>' : '');
      const f = $('modalFoot'); if (f) f.innerHTML = '<button type="button" class="btn" id="vaCancel">关闭</button>';
      const c = $('vaCancel'); if (c) c.addEventListener('click', closeModal);
    }

    function renderConfirm() {
      const n = nChanges;
      $('modalBody').innerHTML = stepper(2) +
        '<div class="notice green" style="margin-bottom:14px;">预检通过 · 候选代际 <strong class="mono">' + esc(cand) + '</strong></div>' +
        '<div class="table-wrap" style="margin-bottom:14px;"><table class="clean-table"><thead><tr><th style="width:130px;">变更维度</th><th>预检摘要（render_report）</th></tr></thead><tbody>' +
          (hasCap('network_preset') ? '<tr><td>网络预设</td><td>' + esc((PRESETS[d.general.network_preset || 'standard'] || {}).zh || '—') + '</td></tr>' : '') +
          '<tr><td>上游订阅</td><td>' + (report.subs ? esc(report.subs) + ' 个订阅源' : '0 · 纯自建模式（无订阅兜底组）') + '</td></tr>' +
          '<tr><td>自建落地</td><td>' + esc(report.self_nodes) + ' 个节点 · ' + esc(report.self_pools) + ' 个落地池</td></tr>' +
          '<tr><td>外部回连</td><td>' + esc(report.listeners) + ' 个入口</td></tr>' +
          (report.findings.length ? '<tr><td>预检提醒</td><td>' + report.findings.map(f => '<div style="margin:0 0 6px;"><span class="pill ' + (f.severity === 'fail' ? 'red' : 'amber') + '" style="margin-right:6px;">' + esc(f.code) + '</span>' + esc(findingText(f.code)) + '</div>').join('') + '</td></tr>' : '') +
        '</tbody></table></div>' +
        (report.can_apply ? '' : '<div class="notice red" style="margin-bottom:10px;"><span>预检发现阻断项，无法应用；请先修正草稿。</span></div>') +
        (spof
          ? '<div class="notice amber" style="margin-bottom:10px;"><span><strong>relay_spof：</strong>全部中转池经由同一个上游订阅，该订阅故障会同时中断所有中转线路。</span></div>' +
            '<label class="check-pill block" style="margin-bottom:12px;"><input type="checkbox" id="chkSpofAck"' + (ack ? ' checked' : '') + '><span>我已知晓 relay_spof 单点风险，仍然应用</span></label>'
          : '') +
        '<div class="notice red"><span><strong>断网提醒：</strong>应用将重启代理内核，全屋网络会中断约 <strong>10–40 秒</strong>（视路由器性能与订阅数量）。若健康检查失败，将自动恢复到 <span class="mono">' + esc(S.generation || '应用前的配置') + '</span>（额外中断约 10–20 秒）。期间请勿关闭此页面或断电。</span></div>' +
        (hasCap('adopt') ? '<div class="field-hint" style="margin-top:8px;">只改订阅、节点、策略组或规则时，路由器会尝试不重启直接重新加载（不中断网络）；其余改动按上述方式重启。</div>' +
          '<label class="check-pill block" id="winWrap" style="margin-top:10px;"><input type="checkbox" id="chkWindow"' + (S.window ? ' checked' : '') + '><span>需要重启时，我确认现在是维护窗口</span></label>' : '');
      $('modalFoot').innerHTML = '<button type="button" class="btn" id="vaCancel2">取消</button>' +
        '<button type="button" class="btn primary" id="vaApplyNow"' + ((spof && !ack) || !report.can_apply ? ' disabled' : '') + '>确认应用（' + n + ' 项改动）</button>';
      $('vaCancel2').addEventListener('click', closeModal);
      const ck = $('chkSpofAck');
      if (ck) ck.addEventListener('change', () => { ack = ck.checked; $('vaApplyNow').disabled = !ack || !report.can_apply; });
      const cw = $('chkWindow'); if (cw) cw.addEventListener('change', () => { S.window = cw.checked; $('winWrap').classList.toggle('sel', cw.checked); });
      $('vaApplyNow').addEventListener('click', () => {
        const params = cand ? { generation_id: cand } : {};
        if (S.window && hasCap('adopt')) params.confirm_window = '1';
        applying = true;
        closeModal();
        runTask('应用策略代际 ' + cand + '（task_start_apply）', 'task_start_apply', params, {
          onDone: (snap) => {
            if (snap.result && snap.result.code === 'APPLY_FAILED_RESTORED') {
              S.lastFailure = snap.result;
              openAttribution(snap.result);
            } else {
              S.lastFailure = null;
              S.draft = null;            // re-cloned from fresh intent in refreshAfterTask
              if (snap.state === 'ok') toast('已应用 ' + cand);
              else if (snap.reason && REASON_ZH[snap.reason]) openModal('应用未成功 · 需要人工处理',
                '<div class="notice red"><span><strong>' + esc(snap.result_code || snap.state) + '</strong>：' + esc(reasonText(snap.reason)) + '</span></div>' +
                '<div class="field-hint" style="margin-top:8px;">未完成事务的记录已保留，可在「维护与同步 → 快照与回滚」中重试回滚。</div>',
                '<button type="button" class="btn primary" data-close>知道了</button>');
              else toast('应用未成功：' + (snap.result_code || snap.state) + (snap.reason ? ' · ' + reasonText(snap.reason) : ''));
            }
          }
        }).catch(showError);
      });
    }

    openModal('检查并生效', '', '', () => {
      if (risks.length) renderViaRisk(); else renderPrecheck();
    }, () => {
      if (unsub) unsub();
      if (saved && !applying) refreshAfterTask();   // saved (and maybe synced) but not applied: re-read audit
    });
  }

  function openAttribution(f) {
    const a = f.attribution;
    openModal('应用失败 · 已自动恢复',
      '<div class="notice red" style="margin-bottom:12px;"><span>候选代际 <span class="mono">' + esc(f.candidate) + '</span> 未通过健康检查，路由器已自动恢复到 <span class="mono">' + esc(f.restored_generation) + '</span>。现网当前可用；你的草稿已保留。</span></div>' +
      '<div class="card-sub" style="margin-bottom:8px;font-weight:600;color:var(--text-2);">失败归因</div>' +
      '<div class="attr-grid" style="margin-bottom:14px;">' +
        '<span>失败阶段</span><span class="mono">' + esc(a.stage) + '</span>' +
        '<span>失败检查项</span><span class="mono">' + esc(a.check) + '</span>' +
        '<span>现象</span><span>' + esc(a.detail) + '</span>' +
        '<span>可能原因</span><span>' + esc(a.likely_cause) + '</span>' +
        (a.changed_keys.length ? '<span>相关改动</span><span>' : '<span></span><span>') + a.changed_keys.map(k => '<span class="pill" style="margin:0 4px 4px 0;">' + esc(k) + '</span>').join('') + '</span>' +
        (a.downtime_s != null ? '<span>断网时长</span><span>共 ' + esc(a.downtime_s) + ' 秒（含恢复 ' + esc(a.restore_s) + ' 秒）</span>' : '') +
      '</div>',
      '<button type="button" class="btn" id="atClose">关闭</button><button type="button" class="btn primary" id="atEdit">返回修改草稿</button>',
      () => {
        $('atClose').addEventListener('click', closeModal);
        $('atEdit').addEventListener('click', () => { closeModal(); location.hash = '#/routes'; });
      });
  }

  /* ---------------------------------------------------------------- 12. PAGE inbound */
  function renderInbound() {
    const ib = S.draft.inbound;
    $('viewHost').innerHTML =
      '<div class="stack">' +
        '<div class="notice amber"><span><strong>防火墙安全边界：</strong>HomeNet 不修改路由器防火墙配置；公网直连入口请手动在「网络 → 防火墙」放行对应端口。</span></div>' +
        '<section class="card"><div class="item-row" style="padding:0;border:none;"><div class="item-main">' +
          '<div class="item-title"><span>启用外部回连</span><span class="pill ' + (ib.enabled ? 'green' : '') + '">' + (ib.enabled ? '已启用' : '已停用') + '</span></div>' +
          '<div class="item-meta">允许回连访问内网段：<span class="mono">' + esc(ib.lan_allow.join(', ') || '—') + '</span> · 路由器管理口与回环地址全端口封禁</div></div>' +
          '<div class="item-actions"><button type="button" class="btn sm" id="btnLanAllow">编辑网段</button>' +
            '<button type="button" class="btn sm" id="btnAddLn"' + (ib.listeners.length >= 4 ? ' disabled' : '') + '>+ 添加入口</button>' +
            '<label class="switch"><input type="checkbox" id="chkInbound" aria-label="启用外部回连"' + (ib.enabled ? ' checked' : '') + '><span class="switch-track"></span></label></div></div>' +
        '</section>' +
        '<section class="listener-grid' + (ib.enabled ? '' : ' dimmed') + '">' +
          ib.listeners.map((ln, i) => {
            const wan = ln.mode === 'local' ? '<span class="pill">WAN：无需暴露</span>'
              : '<span class="pill amber">需在防火墙手动放行</span>';
            return '<div class="listener-card"><div>' +
              '<div class="card-title-row" style="justify-content:space-between;margin-bottom:10px;"><div class="card-title-row"><h3 class="card-title">' + esc(ln.label) + '</h3>' +
                '<span class="pill ' + (ln.mode === 'public' ? 'amber' : 'accent') + '">' + (ln.mode === 'public' ? '公网直连' : '本地 / VPN') + '</span></div>' + wan + '</div>' +
              '<div class="listener-meta-grid">' +
                '<div><span class="listener-meta-label">监听地址与端口</span><span class="mono">' + esc(ln.bind) + ':' + esc(ln.port) + '</span></div>' +
                '<div><span class="listener-meta-label">传输协议</span>' + esc(PROTO_ZH[ln.protocol] || ln.protocol) + '</div>' +
                '<div><span class="listener-meta-label">分流模式</span>' + (ln.routing === 'split_isolated' ? '完整分流并隔离管理口' : '仅回家直连') + '</div>' +
                '<div><span class="listener-meta-label">外部访问入口</span>' + (ln.endpoint_masked ? '<span class="mono">' + esc(ln.endpoint_masked) + '</span>' : '<span>导出时临时填写</span>') + '</div>' +
              '</div></div>' +
              '<div>' + (ln.has_cred ? '' : '<div class="field-hint" id="rotHint' + i + '" style="text-align:right;margin:0 0 6px;">该入站未保存凭据引用，无法轮换</div>') +
              '<div class="item-actions" style="justify-content:flex-end;">' +
                '<button type="button" class="btn ghost danger-text sm btn-del-ln" data-idx="' + i + '">删除</button>' +
                '<button type="button" class="btn sm btn-edit-ln" data-idx="' + i + '">编辑</button>' +
                '<button type="button" class="btn primary sm btn-exp" data-idx="' + i + '">导出 / 扫码</button>' +
                '<button type="button" class="btn sm btn-rot" data-idx="' + i + '"' + (ln.has_cred ? '' : ' disabled aria-describedby="rotHint' + i + '"') + '>轮换密钥</button>' +
              '</div></div></div>';
          }).join('') +
        '</section>' +
      '</div>';
    $('chkInbound').addEventListener('change', (e) => { ib.enabled = e.target.checked; render(); });
    $('btnLanAllow').addEventListener('click', openLanAllow);
    $('btnAddLn').addEventListener('click', () => openListener(-1));
    document.querySelectorAll('.btn-edit-ln').forEach(b => b.addEventListener('click', () => openListener(Number(b.dataset.idx))));
    document.querySelectorAll('.btn-del-ln').forEach(b => b.addEventListener('click', () => {
      const ln = ib.listeners[Number(b.dataset.idx)];
      openModal('删除入口：' + ln.id,
        '<div class="notice amber"><span>从草稿中删除该入口；生效后对应客户端将无法连接。已保存的凭据不会被删除，可在「维护与同步 → 凭据」中清理。</span></div>',
        '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn danger" id="lnDelGo">删除</button>',
        () => $('lnDelGo').addEventListener('click', () => { ib.listeners.splice(Number(b.dataset.idx), 1); closeModal(); render(); }));
    }));
    document.querySelectorAll('.btn-exp').forEach(b => b.addEventListener('click', () => openExport(ib.listeners[Number(b.dataset.idx)])));
    document.querySelectorAll('.btn-rot').forEach(b => b.addEventListener('click', () => openRotate(ib.listeners[Number(b.dataset.idx)])));
  }

  /* v1.4 B2: lan_allow + listener CRUD (0 B Go). The backend validator is
     authoritative; the checks below only give early hints. Credentials are
     write-only: typed into the form, sent once with secret_set /
     inbound_rotate, never kept in state or shown again. */
  const CIDR_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(?:3[0-2]|[12]?\d)|[0-9a-fA-F:]*:[0-9a-fA-F:.]*\/(?:12[0-8]|1[01]\d|[1-9]?\d))$/;
  const LN_PUBLIC = ['ss2022', 'anytls', 'trojan', 'vless-reality'];
  const LN_CERT = ['anytls', 'trojan'];
  const LN_RESERVED = [22, 53, 80, 443, 9090];
  const LN_PROTO_ZH = { ss2022: 'Shadowsocks 2022', anytls: 'AnyTLS', trojan: 'Trojan', 'vless-reality': 'VLESS-Reality', socks: 'SOCKS5（带认证）', mixed: 'Mixed（带认证）' };
  const ROUTE_ZH = { split_isolated: '完整分流并隔离管理口', home_direct: '仅回家直连' };

  function openLanAllow() {
    const ib = S.draft.inbound, f = { k: 'lan_allow', label: '允许回连访问的内网段（每行一个 CIDR，最多 16 个）', t: 'lines' };
    openModal('允许访问的内网段', fieldHtml('lan0', f, ib.lan_allow),
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="lanSave">保存到草稿</button>',
      () => $('lanSave').addEventListener('click', () => {
        const v = fieldRead('lan0', f).v, bad = v.filter(c => !CIDR_RE.test(c)), e = $('lan0E');
        const err = bad.length ? '格式不正确：' + bad.join('、') : (v.length > 16 ? '最多 16 个' : '');
        e.style.display = err ? '' : 'none'; e.textContent = err;
        if (err) return;
        ib.lan_allow = v; closeModal(); render();
      }));
  }

  function freeRef(base) {
    const used = (r) => S.secrets.some(s => s.ref === r);
    if (!used(base)) return base;
    for (let n = 2; n < 100; n++) if (!used(base + '_' + n)) return base + '_' + n;
    return base + '_' + Date.now() % 100000;
  }

  function openListener(idx) {
    const ib = S.draft.inbound, isNew = idx < 0;
    const raw = isNew ? { mode: 'local', protocol: 'mixed', listen: '127.0.0.1', port: 7892 } : clone(ib.listeners[idx].raw);
    const e = S.enums || {};
    const spec = [
      { k: 'id', label: '入口 ID（小写字母开头，最多 16 位）', t: 'text' },
      { k: 'mode', label: '模式', t: 'enum', opts: e.listener_modes || ['local', 'public'], text: (o) => o === 'public' ? '公网直连' : '本地 / VPN' },
      { k: 'protocol', label: '传输协议', t: 'enum', opts: e.listener_protocols || Object.keys(LN_PROTO_ZH), text: (o) => LN_PROTO_ZH[o] || o },
      { k: 'listen', label: '监听地址（公网直连用 0.0.0.0 或 ::）', t: 'text' },
      { k: 'port', label: '端口', t: 'int', min: 1024, max: 65535 },
      { k: 'route_mode', label: '分流模式', t: 'enum', opts: e.route_modes || ['split_isolated', 'home_direct'], text: (o) => ROUTE_ZH[o] || o },
      { k: 'reality_dest', label: 'Reality 伪装目标（host:port，可留空用默认）', t: 'text' },
      { k: 'reality_server_names', label: 'Reality SNI（每行一个，可留空）', t: 'lines' }
    ];
    const val = (k) => k === 'route_mode' ? (raw.route_mode || 'split_isolated') : (raw[k] == null ? (k === 'reality_server_names' ? [] : '') : raw[k]);
    const credNote = isNew ? '保存时自动生成该入口的凭据（只写，不回显）；客户端配置请在保存后用「导出 / 扫码」获取。'
      : '更换协议时会生成新的凭据；其它修改沿用现有凭据。';
    openModal(isNew ? '添加入口' : '编辑入口：' + raw.id,
      '<div class="notice" style="margin-bottom:14px;"><span>' + credNote + '</span></div>' +
      spec.map((f, i) => '<div id="lnw' + i + '">' + fieldHtml('ln' + i, f, val(f.k)) + '</div>').join('') +
      '<div id="lnCertBox"><div class="field"><label class="field-label" for="lnCert">TLS 证书（PEM，只写' + (raw.cert_ref ? '；留空沿用已保存的证书' : '') + '）</label>' +
        '<textarea class="input mono" id="lnCert" rows="3" spellcheck="false" autocomplete="off"></textarea></div>' +
      '<div class="field"><label class="field-label" for="lnKey">TLS 私钥（PEM，只写，不回显）</label>' +
        '<textarea class="input mono" id="lnKey" rows="3" spellcheck="false" autocomplete="off"></textarea>' +
        '<div class="field-err" id="lnCertE" style="display:none;"></div></div></div>' +
      '<div class="field"><label class="field-label" for="lnEpHost">公网访问主机名（可选，只写' + (raw.endpoint_ref ? '；留空沿用已保存的' : '') + '）</label>' +
        '<input class="input mono" id="lnEpHost" spellcheck="false" autocomplete="off"></div>' +
      '<div class="field"><label class="field-label" for="lnEpPort">公网端口（可选，端口转发时填写）</label>' +
        '<input class="input" id="lnEpPort" type="number" inputmode="numeric" min="1" max="65535"><div class="field-err" id="lnEpE" style="display:none;"></div></div>',
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="lnSave">保存到草稿</button>',
      () => {
        if (!isNew) $('ln0').disabled = true;
        const sync = () => {
          const p = $('ln2').value;
          $('lnCertBox').style.display = LN_CERT.indexOf(p) >= 0 ? '' : 'none';
          $('lnw6').style.display = $('lnw7').style.display = p === 'vless-reality' ? '' : 'none';
        };
        $('ln2').addEventListener('change', sync); sync();
        $('lnSave').addEventListener('click', () => saveListener(idx, raw, spec).catch((err) => { $('lnSave').disabled = false; showError(err); }));
      },
      () => { ['lnCert', 'lnKey', 'lnEpHost', 'lnEpPort'].forEach(id => { const el = $(id); if (el) el.value = ''; }); });
  }

  async function saveListener(idx, raw, spec) {
    const ib = S.draft.inbound, isNew = idx < 0;
    const v = formRead('ln', spec);
    if (!v) return;
    const errAt = (i, msg) => { const el = $('ln' + i + 'E'); el.style.display = ''; el.textContent = msg; return null; };
    if (!/^[a-z][a-z0-9_]{0,15}$/.test(v.id)) return errAt(0, '小写字母开头，只含小写字母、数字、下划线，最多 16 位');
    if (ib.listeners.some((l, i) => i !== idx && l.id === v.id)) return errAt(0, '入口 ID 已存在');
    if (v.mode === 'public' && LN_PUBLIC.indexOf(v.protocol) < 0) return errAt(2, '公网直连只支持 ' + LN_PUBLIC.map(p => LN_PROTO_ZH[p]).join(' / '));
    if (v.mode === 'public' && v.listen !== '0.0.0.0' && v.listen !== '::') return errAt(3, '公网直连须监听 0.0.0.0 或 ::');
    if (LN_RESERVED.indexOf(v.port) >= 0) return errAt(4, '保留端口，不可使用');
    if (ib.listeners.some((l, i) => i !== idx && l.port === v.port)) return errAt(4, '端口已被其它入口使用');
    const reality = v.protocol === 'vless-reality', needCert = LN_CERT.indexOf(v.protocol) >= 0;
    const cert = $('lnCert').value.trim(), key = $('lnKey').value.trim();
    const certE = $('lnCertE');
    certE.style.display = 'none';
    if (needCert && (!!cert !== !!key || (!cert && !raw.cert_ref))) { certE.style.display = ''; certE.textContent = '该协议需要证书与私钥（两项都填）'; return null; }
    const epHost = $('lnEpHost').value.trim(), epPort = $('lnEpPort').value.trim(), epE = $('lnEpE');
    epE.style.display = 'none';
    if ((epPort && !epHost && !raw.endpoint_ref) || (epPort && !/^[0-9]{1,5}$/.test(epPort))) { epE.style.display = ''; epE.textContent = '请先填写主机名；端口为 1–65535'; return null; }

    $('lnSave').disabled = true;
    const out = clone(raw);
    const put = (k, val, dflt) => { if (val === dflt && !(k in raw)) delete out[k]; else out[k] = val; };
    out.id = v.id; out.mode = v.mode; out.protocol = v.protocol; out.listen = v.listen; out.port = v.port;
    put('route_mode', v.route_mode, 'split_isolated');
    if (needCert && cert) {
      const ref = raw.cert_ref || freeRef('cert_' + v.id);
      await api.mutate('secret_set', { ref: ref, type: 'pem_pair', fields: { cert: cert, key: key } });
      out.cert_ref = ref;
    }
    if (!needCert) delete out.cert_ref;
    if (epHost) {
      const ref = raw.endpoint_ref || freeRef('ep_' + v.id), fields = { host: epHost };
      if (epPort) fields.external_port = epPort;
      await api.mutate('secret_set', { ref: ref, type: 'endpoint', fields: fields });
      out.endpoint_ref = ref;
    }
    if (reality && v.reality_dest) out.reality_dest = v.reality_dest; else delete out.reality_dest;
    if (reality && v.reality_server_names.length) out.reality_server_names = v.reality_server_names; else delete out.reality_server_names;
    if (isNew || v.protocol !== raw.protocol || !raw.cred_ref) {
      const ref = freeRef('in_' + v.id);
      await api.mutate('inbound_rotate', { ref: ref, protocol: v.protocol });
      out.cred_ref = ref;
    }
    ['lnCert', 'lnKey', 'lnEpHost', 'lnEpPort'].forEach(id => { $(id).value = ''; });
    try { S.secrets = (await api.query('secret_list')).items || S.secrets; } catch (_) { /* masked hosts refresh on next load */ }
    const hostOf = (r) => (S.secrets.find(s => s.ref === r) || {}).host_masked || '';
    const view = Api.listenerView(out, hostOf);
    if (isNew) ib.listeners.push(view); else ib.listeners[idx] = view;
    closeModal(); render();
    toast(isNew ? '已添加入口（草稿），检查并生效后启用' : '已修改入口（草稿）');
  }

  function openExport(ln) {
    let bundle = null, tab = 'qr';
    function draw() {
      const body = $('modalBody'); if (!body || !bundle) return;
      body.innerHTML =
        '<div class="tab-strip"><button type="button" class="' + (tab === 'qr' ? 'active' : '') + '" data-t="qr">手机扫码（本地离线）</button>' +
          '<button type="button" class="' + (tab === 'yaml' ? 'active' : '') + '" data-t="yaml">客户端 YAML</button></div>' +
        (tab === 'qr'
          ? '<div class="qr-stage"><div class="qr-white-frame">' + window.OfflineQR.renderSVG(bundle.uri) + '</div>' +
              '<div class="field-hint">二维码由浏览器本地生成，白底 + 4 模块静区，零外链请求</div>' +
              '<div class="uri-box">' + esc(bundle.uri) + '</div>' +
              '<button type="button" class="btn primary sm" id="btnCopyUri">复制分享链接</button></div>'
          : '<pre class="code-block">' + esc(bundle.client_yaml) + '</pre>') +
        (bundle.notice ? '<div class="field-hint" style="margin-top:12px;">' + esc(bundle.notice) + '</div>' : '');
      body.querySelectorAll('[data-t]').forEach(b => b.addEventListener('click', () => { tab = b.dataset.t; draw(); }));
      const c = $('btnCopyUri'); if (c) c.addEventListener('click', () => copyText(bundle.uri, '已复制分享链接'));
    }
    openModal('导出客户端配置：' + ln.label, '<div class="card-sub">正在生成…</div>',
      '<button type="button" class="btn primary" id="btnCloseExp">关闭并清除屏幕凭据</button>',
      () => {
        $('btnCloseExp').addEventListener('click', closeModal);
        api.mutate('inbound_export', { listener: ln.id }).then((b) => { bundle = b; draw(); }).catch((e) => { $('modalBody').innerHTML = errNotice(e); });
      }, () => { bundle = null; });
  }

  function openRotate(ln) {
    openModal('轮换密钥：' + ln.label,
      '<div class="notice amber" style="margin-bottom:12px;"><span>轮换后旧客户端立即失效，需要重新扫码导入；新密钥在下一次「检查并生效」后才在路由器上启用。</span></div>' +
      '<div class="field"><label class="field-label" for="inpRot">输入入口 ID <span class="mono">' + esc(ln.id) + '</span> 以确认</label><input class="input" id="inpRot" autocomplete="off"></div>',
      '<button type="button" class="btn" id="rotCancel">取消</button><button type="button" class="btn danger" id="rotGo" disabled>轮换</button>',
      () => {
        $('rotCancel').addEventListener('click', closeModal);
        $('inpRot').addEventListener('input', (e) => { $('rotGo').disabled = e.target.value !== ln.id; });
        $('rotGo').addEventListener('click', () => {
          api.mutate('inbound_rotate', { listener: ln.id, confirm: $('inpRot').value })
            .then(() => { closeModal(); toast('已轮换，应用后生效'); }).catch(showError);
        });
      });
  }

  /* ---------------------------------------------------------------- 13. validators (mirror the deploy script) */
  /* Client-side hint only; the backend validator is authoritative. */
  const NON_NEUTRAL = ['proxy', 'vpn', 'hy2', 'hysteria', 'vless', 'vmess', 'trojan', 'v2ray', 'xray', 'clash', 'shadowsocks', 'gfw', 'tunnel'];
  function validateHost(s, opts) {
    const errs = [];
    if (!s) return ['必填'];
    if (s !== s.toLowerCase()) errs.push('必须全部小写');
    const lo = s.toLowerCase();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(lo) || lo.indexOf(':') >= 0 || /^\[/.test(lo)) errs.push('不能是 IP 地址，必须是域名');
    if (lo.length > 253) errs.push('总长度不能超过 253 个字符');
    const labels = lo.split('.');
    if (labels.length < 2) errs.push('至少包含两级标签（如 a.example）');
    labels.forEach(l => {
      if (l.length < 1 || l.length > 63) errs.push('每级标签长度须为 1–63 个字符');
      else if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l)) errs.push('标签「' + l + '」只能含 a–z、0–9、-，且不能以 - 开头或结尾');
    });
    if (opts && opts.neutral) {
      const hit = NON_NEUTRAL.filter(w => lo.indexOf(w) >= 0);
      if (hit.length) errs.push('包含非中性词「' + hit.join('、') + '」，容易被识别，请换成普通站点名');
    }
    return errs.filter((x, i, a) => a.indexOf(x) === i);
  }
  function validatePath(p) {
    if (!p) return ['必填'];
    if (p[0] !== '/') return ['必须以 / 开头'];
    if (p.length < 2 || p.length > 64) return ['长度须为 2–64 个字符'];
    if (!/^\/[A-Za-z0-9._~\/-]+$/.test(p)) return ['只能含字母、数字与 . _ ~ / -'];
    return [];
  }
  function errList(errs) { return errs.length ? '<div class="field-err">' + errs.map(esc).join('<br>') + '</div>' : ''; }

  /* ---------------------------------------------------------------- 14. VPS deploy (hy2 / reality + v1.3 CDN) */
  const REGION_CODES = ['HK', 'TW', 'JP', 'SG', 'US', 'KR', 'GB', 'DE'];
  function patField(id, val) {
    return '<div class="field"><label class="field-label" for="' + id + '">一次性部署 PAT（仅内存直传，不落盘）</label>' +
      '<input class="input" id="' + id + '" type="password" autocomplete="off" value="' + esc(val || '') + '" placeholder="临时 PAT，任务结束即可在面板吊销"></div>';
  }
  function patOk(v) { return /^nzp_[A-Za-z0-9_-]{16,256}$/.test(v || ''); }

  function openDeploy(vpsId, preset) {
    preset = preset || {};
    const protos = capList('vps_protocols').length ? capList('vps_protocols') : ['hy2', 'vless-reality'];
    const vpsList = (S.nezha && S.nezha.vps) || [];
    const f = {
      vps_id: vpsId || (vpsList[0] && vpsList[0].id),
      protocol: preset.protocol && protos.indexOf(preset.protocol) >= 0 ? preset.protocol : protos[0],
      sni_mode: preset.sni ? 'custom' : 'auto', sni: preset.sni || '', dest: '',
      cdn_host: preset.cdn_host || '', path: preset.path || '',
      port: 443, node_name: '', region: 'HK', pat: ''
    };
    const touched = { sni: !!preset.sni, cdn_host: !!preset.cdn_host, path: !!preset.path };
    const isCdn = () => /-cdn$/.test(f.protocol);

    function errs() {
      const e = {};
      if (f.protocol === 'hy2' && f.sni_mode === 'custom') e.sni = validateHost(f.sni, { neutral: true });
      if (f.protocol === 'vless-reality') { e.sni = validateHost(f.sni); e.dest = /^[a-z0-9.-]+:\d{1,5}$/i.test(f.dest) ? [] : ['格式为 域名:端口']; }
      if (isCdn()) { e.cdn_host = validateHost(f.cdn_host, { neutral: true }); e.path = validatePath(f.path); }
      e.port = (f.port === 443 || (f.port >= 1024 && f.port <= 65535)) ? [] : ['端口须为 443 或 1024–65535'];
      e.node_name = /^[a-z0-9_]{1,24}$/.test(f.node_name) ? [] : ['1–24 位小写字母、数字或下划线'];
      return e;
    }
    function valid() { const e = errs(); return Object.keys(e).every(k => !e[k].length) && patOk(f.pat) && !!f.vps_id; }

    function draw() {
      const e = errs();
      const cdnProtos = protos.filter(p => /-cdn$/.test(p));
      $('modalBody').innerHTML =
        '<div class="grid-2">' +
          '<div class="field"><label class="field-label" for="dVps">目标 VPS</label><select class="select" id="dVps">' +
            vpsList.map(v => '<option value="' + esc(v.id) + '"' + (v.id === f.vps_id ? ' selected' : '') + '>#' + esc(v.id) + (v.name ? ' ' + esc(v.name) : '') + '</option>').join('') + '</select></div>' +
          '<div class="field"><label class="field-label" for="dProto">协议</label><select class="select" id="dProto">' +
            protos.filter(p => !/-cdn$/.test(p)).map(p => '<option value="' + p + '"' + (p === f.protocol ? ' selected' : '') + '>' + esc(PROTO_ZH[p] || p) + '</option>').join('') +
            (cdnProtos.length ? '<option value="' + (isCdn() ? f.protocol : cdnProtos[0]) + '"' + (isCdn() ? ' selected' : '') + '>VLESS + TLS 经 CDN</option>' : '') +
          '</select></div>' +
        '</div>' +
        '<div class="grid-3">' +
          '<div class="field"><label class="field-label" for="dPort">端口</label><input class="input mono" id="dPort" inputmode="numeric" value="' + esc(f.port) + '" autocomplete="off">' + errList(e.port) + '</div>' +
          '<div class="field"><label class="field-label" for="dName">节点名</label><input class="input mono" id="dName" value="' + esc(f.node_name) + '" placeholder="例如 hk2" autocomplete="off">' + (f.node_name ? errList(e.node_name) : '') + '</div>' +
          '<div class="field"><label class="field-label" for="dRegion">地区</label><select class="select" id="dRegion">' +
            REGION_CODES.map(r => '<option value="' + r + '"' + (r === f.region ? ' selected' : '') + '>' + esc(REGION_ZH[r] || r) + '</option>').join('') + '</select></div>' +
        '</div>' +
        (f.protocol === 'hy2'
          ? '<div class="field"><span class="field-label">hy2 伪装 SNI</span><div class="check-grid">' +
              '<label class="check-pill"><input type="radio" name="sniMode" value="auto"' + (f.sni_mode === 'auto' ? ' checked' : '') + '> 自动（推荐）</label>' +
              '<label class="check-pill"><input type="radio" name="sniMode" value="custom"' + (f.sni_mode === 'custom' ? ' checked' : '') + '> 自定义</label></div>' +
              (f.sni_mode === 'custom'
                ? '<input class="input' + (touched.sni ? (e.sni.length ? ' is-err' : ' is-ok') : '') + '" id="dSni" style="margin-top:8px;" placeholder="例如 static.example.com" value="' + esc(f.sni) + '" autocomplete="off">' +
                  (touched.sni ? errList(e.sni) : '') +
                  '<div class="field-hint">规则与部署脚本一致：全小写 · 至少两级 · 每级 1–63 · 总长 ≤ 253 · 不能是 IP · 不含 proxy / vpn 等非中性词</div>'
                : '') + '</div>'
          : '') +
        (f.protocol === 'vless-reality'
          ? '<div class="grid-2">' +
              '<div class="field"><label class="field-label" for="dSni">伪装 SNI</label><input class="input" id="dSni" value="' + esc(f.sni) + '" placeholder="www.example.com" autocomplete="off">' + (touched.sni ? errList(e.sni) : '') + '</div>' +
              '<div class="field"><label class="field-label" for="dDest">伪装目标（域名:端口）</label><input class="input mono" id="dDest" value="' + esc(f.dest) + '" placeholder="www.example.com:443" autocomplete="off"></div>' +
            '</div>'
          : '') +
        (isCdn()
          ? '<div class="notice" style="margin-bottom:14px;"><span>流量路径：客户端 → CDN（TLS）→ VPS 源站（TLS）。CDN 侧需开启代理并启用回源 TLS 校验；VPS 防火墙由你自行管理。</span></div>' +
            '<div class="field"><span class="field-label">传输方式</span><div class="check-grid">' +
              cdnProtos.map(p => '<label class="check-pill"><input type="radio" name="dTr" value="' + p + '"' + (p === f.protocol ? ' checked' : '') + '> ' + (p.indexOf('xhttp') >= 0 ? 'XHTTP' : 'WebSocket') + '</label>').join('') +
            '</div></div>' +
            '<div class="grid-2">' +
              '<div class="field"><label class="field-label" for="dCdn">CDN 接入域名（自有域名）</label>' +
                '<input class="input' + (touched.cdn_host ? (e.cdn_host.length ? ' is-err' : ' is-ok') : '') + '" id="dCdn" placeholder="edge.example.com" value="' + esc(f.cdn_host) + '" autocomplete="off">' +
                (touched.cdn_host ? errList(e.cdn_host) : '') + '</div>' +
              '<div class="field"><label class="field-label" for="dPath">路径</label>' +
                '<input class="input mono' + (touched.path ? (e.path.length ? ' is-err' : ' is-ok') : '') + '" id="dPath" placeholder="/assets/v2" value="' + esc(f.path) + '" autocomplete="off">' +
                (touched.path ? errList(e.path) : '') + '</div>' +
            '</div>' +
            (hasCap('acme')
              ? '<div class="field-hint" style="margin-bottom:14px;">源站证书由 VPS 上的 ACME 签发，续期定时器在 VPS 上运行；也可在「自有域名证书」卡片中手动续期。</div>'
              : '')
          : '') +
        patField('dPat', f.pat) +
        '<div class="notice"><span>部署完成只会生成候选节点，不会自动应用；请到「线路与分流」加入落地池后再「检查并生效」。</span></div>';
      bind();
      syncBtn();
    }
    function syncBtn() { const b = $('dGo'); if (b) b.disabled = !valid(); }
    function bind() {
      $('dVps').addEventListener('change', (e) => { f.vps_id = Number(e.target.value); });
      $('dProto').addEventListener('change', (e) => { f.protocol = e.target.value; draw(); });
      $('dRegion').addEventListener('change', (e) => { f.region = e.target.value; });
      document.querySelectorAll('input[name="sniMode"]').forEach(r => r.addEventListener('change', () => { f.sni_mode = r.value; draw(); }));
      document.querySelectorAll('input[name="dTr"]').forEach(r => r.addEventListener('change', () => { f.protocol = r.value; draw(); }));
      [['dSni', 'sni'], ['dCdn', 'cdn_host'], ['dPath', 'path'], ['dDest', 'dest'], ['dName', 'node_name'], ['dPort', 'port']].forEach(([id, k]) => {
        const el = $(id); if (!el) return;
        el.addEventListener('input', () => { f[k] = k === 'port' ? Number(el.value) : el.value; syncBtn(); });
        el.addEventListener('change', () => { touched[k] = true; draw(); const n = $(id); if (n) n.focus(); });
      });
      $('dPat').addEventListener('input', (e) => { f.pat = e.target.value; syncBtn(); });
    }

    openModal('一键部署自建节点', '',
      '<button type="button" class="btn" id="dCancel">取消</button><button type="button" class="btn primary" id="dGo" disabled>开始部署</button>',
      () => {
        draw();
        $('dCancel').addEventListener('click', closeModal);
        $('dGo').addEventListener('click', () => {
          const p = { vps_id: f.vps_id, protocol: f.protocol, port: f.port, node_name: f.node_name, region: f.region, pat: f.pat };
          if (f.protocol === 'hy2') p.sni = f.sni_mode === 'custom' ? f.sni : '';
          if (f.protocol === 'vless-reality') { p.sni = f.sni; p.dest = f.dest; }
          if (isCdn()) { p.cdn_host = f.cdn_host; p.path = f.path; }
          f.pat = '';
          closeModal();
          runTask('部署 #' + p.vps_id + ' ' + (PROTO_ZH[p.protocol] || p.protocol), 'task_start_vps_deploy', p).catch(showError);
        });
      }, () => { f.pat = ''; });
  }

  /* ---------------------------------------------------------------- 15. VPS cleanup (capabilities.vps_cleanup) */
  const CLEAN_PROTO = { hysteria2: 'hysteria2', 'vless-reality': 'vless-reality', 'vless-ws-tls': 'vless-ws-tls' };
  function openCleanup(vpsId) {
    const v = S.nezha.vps.find(x => x.id === vpsId) || S.nezha.vps[0];
    const managed = v.managed.filter(p => CLEAN_PROTO[p]);
    let mode = 'remove', proto = managed[0] || 'hysteria2', pat = '';
    function draw() {
      $('modalBody').innerHTML =
        '<div class="field"><span class="field-label">清理目标</span><div class="mono" style="font-size:13px;">#' + esc(v.id) +
          ' · 受管服务：' + esc(managed.length ? managed.map(p => PROTO_ZH[p] || p).join('、') : '无') + '</div></div>' +
        '<div class="field"><span class="field-label">清理方式</span>' +
          '<label class="check-pill block' + (mode === 'remove' ? ' sel' : '') + '" style="margin-bottom:8px;"><input type="radio" name="cm" value="remove"' + (mode === 'remove' ? ' checked' : '') + '>' +
            '<span><strong class="mono">--remove</strong> 停止单个协议服务并删除 HomeNet 写入的配置<span class="opt-desc">保留已安装的二进制，之后可快速重新部署</span></span></label>' +
          '<label class="check-pill block danger-sel' + (mode === 'uninstall' ? ' sel' : '') + '"><input type="radio" name="cm" value="uninstall"' + (mode === 'uninstall' ? ' checked' : '') + '>' +
            '<span><strong class="mono">--uninstall</strong> 额外卸载二进制、服务单元与证书续期定时器<span class="opt-desc">VPS 恢复到部署前状态</span></span></label></div>' +
        (mode === 'remove'
          ? '<div class="field"><label class="field-label" for="cmProto">要移除的协议</label><select class="select" id="cmProto">' +
              Object.keys(CLEAN_PROTO).map(p => '<option value="' + p + '"' + (p === proto ? ' selected' : '') + '>' + esc(PROTO_ZH[p] || p) + '</option>').join('') + '</select></div>'
          : '') +
        '<div class="notice amber"><span><strong>请注意：</strong><ul>' +
          '<li>清理<strong>不会自动应用</strong>路由器策略；</li>' +
          '<li>路由器上引用该 VPS 的节点<strong>不会被删除</strong>，请在「线路与分流」手动移除后再「检查并生效」；</li>' +
          '<li>不会修改 VPS 或路由器的<strong>防火墙</strong>规则，已放行的端口需自行关闭。</li></ul></span></div>' +
        patField('cmPat', pat) +
        '<div class="field" style="margin-top:14px;"><label class="field-label" for="cmId">输入 VPS ID <span class="mono">' + esc(v.id) + '</span> 以确认</label>' +
          '<input class="input" id="cmId" inputmode="numeric" autocomplete="off" placeholder="' + esc(v.id) + '"></div>';
      document.querySelectorAll('input[name="cm"]').forEach(r => r.addEventListener('change', () => { mode = r.value; const t = $('cmId').value; draw(); $('cmId').value = t; sync(); }));
      const ps = $('cmProto'); if (ps) ps.addEventListener('change', () => { proto = ps.value; });
      $('cmPat').addEventListener('input', (e) => { pat = e.target.value; sync(); });
      $('cmId').addEventListener('input', sync);
      sync();
    }
    function sync() {
      const b = $('cmGo'); if (!b) return;
      const ok = $('cmId').value.trim() === String(v.id) && patOk(pat);
      b.disabled = !ok;
      b.textContent = mode === 'uninstall' ? '卸载 #' + v.id : '移除 #' + v.id;
    }
    openModal('清理 VPS 部署', '',
      '<button type="button" class="btn" id="cmCancel">取消</button><button type="button" class="btn danger" id="cmGo" disabled>移除</button>',
      () => {
        draw();
        $('cmCancel').addEventListener('click', closeModal);
        $('cmGo').addEventListener('click', () => {
          const p = { vps_id: v.id, mode: mode, protocol: proto, confirm: $('cmId').value.trim(), pat: pat };
          pat = '';
          closeModal();
          runTask('清理 #' + v.id + '（--' + mode + '）', 'task_start_vps_cleanup', p, {
            onDone: (snap) => { if (snap.state === 'ok') toast('清理完成 · 请手动删除路由器上引用该 VPS 的节点'); }
          }).catch(showError);
        });
      }, () => { pat = ''; });
  }

  /* ---------------------------------------------------------------- 16. CA fingerprint (write-only, per node) */
  /* Per-node credential form (secret_set type node replaces the whole
     credential). The optional ca_sha256 pin is offered only for protocols
     listed in capabilities.ca_fingerprint_protocols (anytls / vless-ws-tls;
     never hysteria2, whose fingerprint already is the pin, nor reality).
     Every value is write-only: inputs are password fields cleared on close. */
  const NODE_FORM = {
    'vless-reality': [['uuid', 'UUID', 1, 1], ['public_key', 'Reality 公钥', 1, 1], ['short_id', 'Short ID（可选）', 0, 1], ['sni', 'SNI', 0, 0]],
    anytls: [['password', '密码', 1, 1], ['sni', 'SNI（可选）', 0, 0]],
    hysteria2: [['password', '密码', 1, 1], ['fingerprint', '证书指纹（必填，64 位十六进制）', 1, 1], ['sni', 'SNI（可选）', 0, 0]],
    'vless-ws-tls': [['uuid', 'UUID', 1, 1], ['host', 'Host 域名', 1, 0], ['path', '路径', 1, 0], ['sni', 'SNI（可选）', 0, 0]]
  };
  const NODE_PROTO_ZH = { 'vless-reality': 'VLESS-Reality', anytls: 'AnyTLS', hysteria2: 'Hysteria2', 'vless-ws-tls': 'VLESS + TLS（WS / XHTTP）', vmess: 'VMess' };
  function openCaReplace() {
    const nodes = S.secrets.filter(s => s.type === 'node');
    const pinProtos = capList('ca_fingerprint_protocols');
    let proto = 'anytls';
    const val = (id) => { const el = $(id); return el ? el.value.trim() : ''; };
    function fieldsHtml() {
      return [['server', '服务器地址', 1, 0], ['port', '端口', 1, 0]].concat(NODE_FORM[proto]).map(f =>
        '<div class="field"><label class="field-label" for="nf_' + f[0] + '">' + esc(f[1]) + '</label>' +
          '<input class="input' + (f[3] ? ' mono' : '') + '" id="nf_' + f[0] + '" type="' + (f[3] ? 'password' : 'text') + '" autocomplete="off"></div>').join('') +
        (proto === 'vless-ws-tls' ? '<div class="field"><label class="field-label" for="nf_transport">传输</label><select class="select" id="nf_transport"><option value="ws">WebSocket</option><option value="xhttp">XHTTP</option></select></div>' : '') +
        (pinProtos.indexOf(proto) >= 0
          ? '<div class="field" id="caField"><label class="field-label" for="caInp">CA 指纹 ca_sha256（可选）</label>' +
              '<input class="input mono" id="caInp" type="password" autocomplete="off" placeholder="64 位十六进制，可含冒号">' +
              '<div class="field-hint">只写：保存后界面只显示「已配置」，不会回显任何字符。</div><div class="field-err" id="caErr" style="display:none;"></div></div>'
          : '<div class="field-hint" id="caNa">' + esc(NODE_PROTO_ZH[proto]) + ' 不使用 CA 指纹（' + (proto === 'hysteria2' ? '证书指纹即固定项' : '无证书链') + '）。</div>');
    }
    function caOk() {
      const raw = val('caInp').replace(/:/g, '').toLowerCase();
      return { raw: raw, ok: !raw || /^[0-9a-f]{64}$/.test(raw) };
    }
    function draw() {
      $('nfFields').innerHTML = fieldsHtml();
      const inp = $('caInp');
      if (inp) inp.addEventListener('input', () => {
        const c = caOk(), e = $('caErr');
        e.style.display = c.ok ? 'none' : 'block';
        e.textContent = '格式应为 64 位十六进制（当前 ' + c.raw.length + ' 位）';
        inp.classList.toggle('is-err', !c.ok);
      });
    }
    openModal('录入节点凭据',
      '<div class="notice" style="margin-bottom:12px;"><span>重新录入整条节点凭据（经 <span class="mono">secret_set</span> 写入路由器，覆盖原值）。所有字段只写不回显；可选的 <span class="mono">ca_sha256</span> 用于固定自签或私有 CA。</span></div>' +
      '<div class="field"><label class="field-label" for="caRef">节点凭据</label><select class="select" id="caRef">' +
        nodes.map(s => '<option value="' + esc(s.ref) + '">' + esc(s.ref) + '</option>').join('') + '</select></div>' +
      '<div class="field"><label class="field-label" for="nfProto">协议</label><select class="select" id="nfProto">' +
        Object.keys(NODE_FORM).map(k => '<option value="' + k + '"' + (k === proto ? ' selected' : '') + '>' + esc(NODE_PROTO_ZH[k]) + '</option>').join('') + '</select></div>' +
      '<div id="nfFields"></div><div id="nfErr"></div>',
      '<button type="button" class="btn" id="caCancel">取消</button><button type="button" class="btn primary" id="nfSave">保存凭据</button>',
      () => {
        draw();
        $('nfProto').addEventListener('change', (e) => { proto = e.target.value; draw(); });
        $('caCancel').addEventListener('click', closeModal);
        $('nfSave').addEventListener('click', async () => {
          const c = caOk();
          const f = { protocol: proto };
          ['server', 'port'].concat(NODE_FORM[proto].map(x => x[0]), proto === 'vless-ws-tls' ? ['transport'] : []).forEach(k => { const v = val('nf_' + k); if (v) f[k] = v; });
          const miss = [['server', 1], ['port', 1]].concat(NODE_FORM[proto].map(x => [x[0], x[2]])).filter(x => x[1] && !f[x[0]]);
          if (miss.length || !c.ok) { $('nfErr').innerHTML = '<div class="field-err">' + (miss.length ? '请填写必填字段' : 'CA 指纹格式不正确') + '</div>'; return; }
          if (c.raw && pinProtos.indexOf(proto) >= 0) f.ca_sha256 = c.raw;
          try {
            await api.mutate('secret_set', { ref: $('caRef').value, type: 'node', fields: f });
            closeModal();
            toast('节点凭据已保存（只写，不回显）');
            try { S.secrets = (await api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
            render();
          } catch (e) { $('nfErr').innerHTML = errNotice(e); }
        });
      }, () => { document.querySelectorAll('#modalBody input').forEach(i => { i.value = ''; }); });
  }

  /* ---------------------------------------------------------------- 17. PAGE maintenance */
  /* ACME status: derived from capabilities.acme, the intent's own-domain
     configuration (CDN host names of the node export) and the latest
     task_start_acme_renew result read through task_status. There is no
     status.acme call. */
  function acmeView() {
    if (!hasCap('acme')) return null;
    const hosts = [];
    ((S.nezha && S.nezha.vps) || []).forEach(v => (v.hosts || []).forEach(h => hosts.push({ vps_id: v.id, host: h })));
    const r = S.lastRenew;
    let state = '未检查', cls = '';
    if (r) {
      if (r.state === 'ok') { state = '上次续期成功'; cls = 'green'; }
      else { state = '上次续期失败' + (r.reason ? ' · ' + reasonText(r.reason) : ''); cls = 'amber'; }
    }
    return { hosts: hosts, state: state, cls: cls, last: r };
  }

  /* v1.5.0: console entry (dedicated web instance on its own port; the LuCI
     web server is never touched). Shown with capability web_config. */
  function webUrl(port) {
    const h = location.hostname;
    const host = /:/.test(h) && !/^\[/.test(h) ? '[' + h + ']' : h;
    return 'http://' + host + ':' + port + '/';
  }
  /* v2.0.0: weekly GeoIP / GeoSite (+ LightGBM) refresh through the core controller */
  const REFRESH_ZH = { ok: '已更新', failed: '失败', skipped: '跳过' };
  const REFRESH_REASON_ZH = { core_not_running: '代理内核未运行', controller_unreachable: '控制器不可达', download_failed: '下载失败（可能没有可用的出口）', busy: '有其他事务正在运行', unmanaged: '未接管' };
  function fmtAt(iso) {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    const z = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()) + ' ' + z(d.getHours()) + ':' + z(d.getMinutes());
  }
  function refreshCard() {
    const d = S.status && S.status.data_refresh;
    if (!hasCap('data_refresh') || !d) return '';
    const l = d.last, bad = l && l.reason && l.reason !== 'unmanaged';
    return '<section class="card" id="cardRefresh"><div class="card-head"><div><div class="card-title-row"><h2 class="card-title">地理数据与模型更新</h2>' +
        '<span class="pill ' + (bad ? 'amber' : l ? 'green' : '') + '" id="refreshState">' + (bad ? '上次失败' : l ? '正常' : '尚未运行') + '</span></div>' +
        '<div class="card-sub">经代理内核控制器更新 GeoIP / GeoSite（Smart 内核且开启 LightGBM 时含模型），内核不重启、网络不中断；失败时保留现有文件，不会反复重试</div>' +
        '<div class="card-sub" id="refreshLast">' + (l ? '上次 ' + esc(fmtAt(l.at)) + ' · GeoIP/GeoSite ' + esc(REFRESH_ZH[l.geo] || l.geo) + ' · LightGBM ' + esc(REFRESH_ZH[l.lgbm] || l.lgbm) +
          (bad ? ' · ' + esc(REFRESH_REASON_ZH[l.reason] || l.reason) : '') : '尚无记录') + ' · 每周自动更新：' + (d.scheduled ? '已开启' : '未开启') + '</div></div>' +
        '<div class="item-actions"><button type="button" class="btn sm" id="btnRefreshNow">立即更新</button></div></div></section>';
  }

  function webCard() {
    const w = S.web;
    if (!w) return '';
    const on = w.present && w.enabled;
    return '<section class="card" id="cardWeb"><div class="card-head"><div><div class="card-title-row"><h2 class="card-title">控制台入口</h2>' +
        '<span class="pill ' + (on ? (w.running ? 'green' : 'amber') : '') + '" id="webState">' + (!w.present ? '未安装' : on ? (w.running ? '已启用' : '已启用 · 未运行') : '已关闭') + '</span></div>' +
        '<div class="card-sub">独立控制台在局域网地址的单独端口上提供与本页相同的界面；关闭后仍可在路由器管理界面中使用' +
          (on ? ' · 地址 <span class="mono">' + esc(webUrl(w.port)) + '</span>' : '') + '</div></div>' +
        (w.present ? '<div class="item-actions"><button type="button" class="btn sm" id="btnWebCfg">设置</button></div>' : '') + '</div></section>';
  }
  function openWebCfg() {
    const w = S.web;
    const used = (w.reserved_ports || []).filter(p => p !== w.port);
    openModal('控制台入口',
      '<div class="notice" style="margin-bottom:14px;"><span>只修改独立控制台自己的服务，不影响路由器管理界面、网络与代理。保存后该服务会重启；若你正通过它访问本页，连接会中断，请改用新地址。</span></div>' +
      fieldHtml('webEn', { label: '启用独立控制台', t: 'bool' }, w.enabled) +
      fieldHtml('webPort', { label: '端口', t: 'int', min: 1024, max: 65535, hint: '1024–65535；不能与 80、443、代理内核控制器或已用端口相同' }, w.port),
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="webSave">保存</button>',
      () => {
        $('webSave').addEventListener('click', async () => {
          const en = fieldRead('webEn', { t: 'bool' }).v, pr = fieldRead('webPort', { t: 'int', min: 1024, max: 65535 });
          const errEl = $('webPortE');
          const bad = pr.err || (used.indexOf(pr.v) >= 0 ? '该端口已被占用或保留' : '');
          errEl.style.display = bad ? '' : 'none'; errEl.textContent = bad;
          if (bad) return;
          $('webSave').disabled = true;
          try {
            await api.mutate('web_config_set', { enabled: en, port: pr.v });
            S.web = Object.assign({}, w, { enabled: en, port: pr.v, running: en });
            closeModal(); render();
            toast(en ? '已保存，控制台地址：' + webUrl(pr.v) : '已关闭独立控制台');
          } catch (e) {
            $('webSave').disabled = false;
            if (e.code === 'E_VALIDATION') { errEl.style.display = ''; errEl.textContent = '该端口不可用（超出范围或与已用端口冲突）'; } else showError(e);
          }
        });
      });
  }

  /* v1.6.0 PR G: adoption of the router's own proxy plugin configuration
     (adopt_preview -> per-item sign-off -> task_start_adopt). The preview
     carries no URL / domain / IP: sources are hash prefixes. */
  const ADOPT_ST = { carry: ['green', '迁移'], approx: ['amber', '近似迁移'], builtin: ['', '已内置'], unused: ['', '未使用'], injected: ['', '插件注入'], drop: ['red', '不迁移'], ok: ['green', '满足'], bad: ['red', '不满足'] };
  const ADOPT_CODE_ZH = {
    self_hosted_nodes: '自建节点由订阅文件提供（经前置拨号），v4 自建节点需在凭据库中录入',
    unsupported_url: '订阅地址不是 https',
    unsupported_provider: '规则集类型或格式不受支持',
    rule_set_dropped: '引用的规则集未迁移',
    unmapped_target: '去向策略组无法对应到 v4',
    unsupported_type: '规则类型不受支持',
    malformed: '规则格式无法识别',
    recreate_after_cutover: '接管后在「外部回连」中重新创建',
    self_hosted_groups: '只包含自建节点的策略组',
    router_self_proxy_kept: '路由器自身流量走代理的设置保持不变（接管不修改 router_self_proxy）',
    inline_proxies_no_subscription: '配置中的节点是展开后的内联节点，且代理插件中没有同名的订阅：请先在代理插件中添加该订阅，或改用「新建配置」',
    subscription_entry: '来自代理插件的订阅设置',
    no_upstream: '没有可迁移的上游订阅（可改用「新建配置」）',
    too_many_rules: '自定义规则超过上限',
    sensitive_not_isolated: 'AI / 高质量 IP 分流不再固定到自建落地，改为跟随代理组',
    custom_overwrite_disabled: '自定义覆写脚本将停用（已备份）',
    custom_dns_disabled: '自定义 DNS 服务器将停用（已备份）'
  };
  function adoptCode(c) { return ADOPT_CODE_ZH[c] || c; }
  function adoptPill(st) { const p = ADOPT_ST[st] || ['', st]; return '<span class="pill' + (p[0] ? ' ' + p[0] : '') + '">' + esc(p[1]) + '</span>'; }

  function adoptTable(head, rows) {
    return '<div class="table-wrap" style="margin-bottom:12px;"><table class="clean-table"><thead><tr>' + head.map(h => '<th>' + esc(h) + '</th>').join('') +
      '</tr></thead><tbody>' + rows.join('') + '</tbody></table></div>';
  }

  async function openAdopt() {
    let rep;
    try { rep = (await api.query('adopt_preview', {})).report; } catch (e) { showError(e); return; }
    const signs = (rep.signoff || []).map(c => ({ key: 's:' + c, text: adoptCode(c) }))
      .concat((rep.drops || []).filter(d => d.severity === 'signoff').map(d => ({ key: 'd:' + d.id, text: d.id + ' · ' + adoptCode(d.code) + (d.count > 1 ? '（' + d.count + '）' : '') })));
    const blockers = (rep.drops || []).filter(d => d.severity === 'blocker');
    const checked = {};
    const inv = rep.invariants || {};
    const body =
      (blockers.length
        ? '<div class="notice red" id="adoptBlockers" style="margin-bottom:12px;"><span><strong>阻断项：</strong>' + blockers.map(b => esc(b.id) + ' · ' + esc(adoptCode(b.code))).join('；') + '。解决后重新预览。</span></div>'
        : '<div class="notice green" style="margin-bottom:12px;"><span>没有阻断项 · 确认码 <span class="mono">' + esc(rep.confirm) + '</span></span></div>') +
      '<div class="card-sub" style="margin-bottom:6px;">关键开关</div>' +
      adoptTable(['开关', '当前值', '要求'], [
        '<tr><td class="mono">router_self_proxy</td><td class="mono">' + esc(inv.router_self_proxy || '—') + '</td><td>保持不变</td></tr>',
        '<tr><td class="mono">enable_redirect_dns</td><td class="mono">' + esc(inv.enable_redirect_dns || '—') + '</td><td class="nowrap">' + (inv.enable_redirect_dns_ok ? adoptPill('ok') : '接管后设为') + ' 2</td></tr>',
        '<tr><td>IPv6</td><td>' + (inv.ipv6 ? '开启' : '关闭') + '</td><td>保持不变</td></tr>']) +
      '<div class="card-sub" style="margin-bottom:6px;">上游订阅（' + (rep.subscriptions || []).length + '）</div>' +
      adoptTable(['名称', '来源', '处理'], (rep.subscriptions || []).map(s => '<tr><td class="nowrap">' + esc(s.name) + '</td><td class="mono">' + esc(s.src) + '</td><td>' + adoptPill(s.status) +
        (s.role ? ' ' + esc(ROLE_ZH[s.role] || s.role) : '') + (s.reason ? ' · ' + esc(adoptCode(s.reason)) : '') + '</td></tr>')) +
      '<div class="card-sub" style="margin-bottom:6px;">规则集（' + (rep.rule_sets || []).length + '）</div>' +
      adoptTable(['名称', '类型', '来源', '处理'], (rep.rule_sets || []).map(s => '<tr><td>' + esc(s.name) + '</td><td>' + esc(s.behavior || '—') + '</td><td class="mono">' + esc(s.src || '—') +
        '</td><td>' + adoptPill(s.status) + '</td></tr>')) +
      '<details class="adopt-more" style="margin-bottom:12px;"><summary><span>规则（' + (rep.rules || []).length + '）</span> · <span>策略组（' + (rep.groups || []).length + '）</span></summary>' +
        adoptTable(['#', '类型', '匹配', '去向', '处理'], (rep.rules || []).map(r => '<tr><td>' + esc(r.pos) + '</td><td>' + esc(r.type) + '</td><td class="mono">' + esc(r.match || '') +
          '</td><td>' + esc(r.target) + (r.v4 ? ' → ' + esc(r.v4) : '') + '</td><td>' + adoptPill(r.status) + (r.reason ? ' · ' + esc(adoptCode(r.reason)) : '') + '</td></tr>')) +
        adoptTable(['策略组', '类型', '对应', '处理'], (rep.groups || []).map(g => '<tr><td>' + esc(g.name) + '</td><td>' + esc(g.type) + '</td><td>' + esc(g.v4 === 'region' ? '地区组' : (g.v4 || '—')) +
          '</td><td>' + adoptPill(g.status) + '</td></tr>')) +
        adoptTable(['受管开关', '当前', '接管后'], (rep.uci_diff || []).map(u => '<tr><td class="mono">' + esc(u.key) + '</td><td class="mono">' + esc(u.from || '—') + '</td><td class="mono">' + esc(u.to) + '</td></tr>')) +
      '</details>' +
      (signs.length ? '<div class="card-sub" style="margin-bottom:6px;">逐项确认（' + signs.length + '）</div>' + signs.map((s, i) =>
        '<label class="check-pill block adopt-sign" style="margin-bottom:6px;"><input type="checkbox" data-k="' + esc(s.key) + '" id="adoptSign' + i + '"><span>' + esc(s.text) + '</span></label>').join('') : '') +
      '<label class="check-pill block danger-sel" id="adoptWinWrap" style="margin:10px 0 0;"><input type="checkbox" id="adoptWin"><span>我确认现在是维护窗口：接管会重启代理插件，全屋 DNS 与网络会中断约 10–40 秒；失败会自动恢复原配置</span></label>';
    openModal('接管现有配置 · 预览', body,
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="adoptGo" disabled>确认接管</button>',
      () => {
        const go = $('adoptGo');
        const upd = () => {
          const all = signs.every(s => checked[s.key]);
          go.disabled = !!blockers.length || !all || !$('adoptWin').checked;
        };
        document.querySelectorAll('.adopt-sign input').forEach(el => el.addEventListener('change', () => {
          checked[el.dataset.k] = el.checked; el.closest('label').classList.toggle('sel', el.checked); upd();
        }));
        $('adoptWin').addEventListener('change', (ev) => { $('adoptWinWrap').classList.toggle('sel', ev.target.checked); upd(); });
        go.addEventListener('click', () => {
          go.disabled = true;
          closeModal();
          runTask('接管现有配置（task_start_adopt）', 'task_start_adopt', { confirm: rep.confirm }, {
            onDone: (snap) => { if (snap.state === 'ok') toast('已接管：现在由本工具管理'); else toast('接管未完成，已恢复原配置：' + (snap.reason ? reasonText(snap.reason) : (snap.result_code || snap.state))); }
          }).catch(showError);
        });
      });
  }

  function renderMaintenance() {
    const nz = S.nezha || { vps: [], lkg_at: '—', configured: false };
    const c = caps();
    const ac = acmeView();
    const cleanupOn = hasCap('vps_cleanup');
    const pinCount = S.secrets.filter(s => s.type === 'node').length;

    $('viewHost').innerHTML =
      '<div class="stack">' +
        (!c
          ? '<div class="notice" id="noCapsNotice"><span>路由器上的 homenet 软件包版本过旧（需要接口版本 3）：请先升级 homenet，部署、清理、证书续期、CA 指纹与网络预设入口已隐藏。</span></div>'
          : '') +

        nezhaCard() +
        '<section class="card"><div class="card-head"><div><h2 class="card-title">VPS 节点同步与一键部署</h2>' +
            '<div class="card-sub">日常拉取仅用只读 PAT；部署使用一次性 PAT 内存直传 · 最近拉取 ' + esc(nz.lkg_at) + '</div></div>' +
            '<div class="item-actions"><button type="button" class="btn sm" id="btnPull">立即拉取状态</button>' +
            '<button type="button" class="btn primary sm" id="btnDeploy"' + (nz.vps.length ? '' : ' disabled') + '>+ 一键部署</button></div></div>' +
          (nz.vps.length ? '' : '<div class="card-sub">' + (nz.configured ? '白名单内暂无服务器。' : '尚未配置节点面板，或尚未拉取。') + '</div>') +
          '<div class="row-list">' + nz.vps.map(v =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span class="dot ' + (v.status === 'online' ? 'green' : 'red') + '"></span>' +
              '<span>#' + esc(v.id) + (v.name ? ' ' + esc(v.name) : '') + '</span><span class="pill ' + (v.status === 'online' ? 'green' : 'amber') + '">' + (v.status === 'online' ? '在线' : '离线') + '</span></div>' +
              '<div class="item-meta">' + esc(v.load) + ' · 受管服务：' + esc(v.managed.length ? v.managed.map(p => PROTO_ZH[p] || p).join('、') : '无') + '</div></div>' +
              '<div class="item-actions"><button type="button" class="btn sm btn-dep" data-id="' + esc(v.id) + '">部署</button>' +
                (cleanupOn ? '<button type="button" class="btn ghost danger-text sm btn-cln" data-id="' + esc(v.id) + '">清理</button>' : '') +
              '</div></div>').join('') + '</div>' +
        '</section>' +

        (ac
          ? '<section class="card" id="cardAcme"><div class="card-head"><div><div class="card-title-row"><h2 class="card-title">自有域名证书（ACME）</h2>' +
                '<span class="pill' + (ac.cls ? ' ' + ac.cls : '') + '" id="acmeState">' + esc(ac.state) + '</span></div>' +
                '<div class="card-sub">CDN 源站证书由 VPS 上的定时器自动续期；此处可手动触发一次续期</div>' +
                '<div class="card-sub" id="acmeScope">状态为本次会话内最近一次续期结果；刷新页面后清空</div></div></div>' +
              (ac.hosts.length
                ? '<div class="row-list">' + ac.hosts.map((h, i) =>
                    '<div class="item-row"><div class="item-main"><div class="item-title"><span class="mono">' + esc(h.host) + '</span></div>' +
                      '<div class="item-meta">VPS #' + esc(h.vps_id) + (ac.last && ac.last.at ? ' · 本次会话内最近一次续期结果：' + esc(ac.last.result_code || ac.last.state) + '（' + esc(ac.last.at) + '）' : '') + '</div></div>' +
                      '<div class="item-actions"><button type="button" class="btn sm btn-renew" data-idx="' + i + '">立即续期</button></div></div>').join('') + '</div>'
                : '<div class="card-sub">尚无使用自有域名的 CDN 节点；部署「VLESS + TLS 经 CDN」后会出现在这里。</div>') +
            '</section>'
          : '') +

        (hasCap('ca_fingerprint')
          ? '<section class="card" id="cardCa"><div class="card-head"><div><h2 class="card-title">节点 CA 指纹（可选）</h2>' +
                '<div class="card-sub">节点使用自签或私有 CA 时，在节点凭据中写入 ca_sha256 以固定 TLS 证书；只写不回显</div></div>' +
                '<div class="item-actions"><button type="button" class="btn sm" id="btnCaReplace"' + (pinCount ? '' : ' disabled') + '>录入节点凭据</button></div></div>' +
              '<div class="card-sub">支持的协议：' + esc(capList('ca_fingerprint_protocols').map(p => NODE_PROTO_ZH[p] || p).join('、') || '—') + '</div>' +
            '</section>'
          : '') +

        '<section class="card"><div class="card-head"><div><h2 class="card-title">快照与回滚</h2><div class="card-sub">回滚会重启代理内核，断网约 13–19 秒</div></div></div>' +
          (S.snapshots.length ? '' : '<div class="card-sub">暂无快照。</div>') +
          '<div class="row-list">' + S.snapshots.map(s =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span class="mono">' + esc(s.id) + '</span></div>' +
              '<div class="item-meta">' + esc(s.at) + '</div></div>' +
              '<div class="item-actions"><button type="button" class="btn sm btn-rb" data-id="' + esc(s.id) + '">回滚到此</button></div></div>').join('') + '</div>' +
        '</section>' +
        refreshCard() +
        webCard() +
        secretsCard() +
        techDetails() +
      '</div>';

    $('btnPull').addEventListener('click', () => runTask('拉取节点状态', 'task_start_nezha_pull', {}).catch(showError));
    $('btnDeploy').addEventListener('click', () => openDeploy());
    document.querySelectorAll('.btn-dep').forEach(b => b.addEventListener('click', () => openDeploy(Number(b.dataset.id))));
    document.querySelectorAll('.btn-cln').forEach(b => b.addEventListener('click', () => openCleanup(Number(b.dataset.id))));
    document.querySelectorAll('.btn-renew').forEach(b => b.addEventListener('click', () => openRenew(ac.hosts[Number(b.dataset.idx)])));
    const cr = $('btnCaReplace'); if (cr) cr.addEventListener('click', openCaReplace);
    document.querySelectorAll('.btn-rb').forEach(b => b.addEventListener('click', () => openRollback(b.dataset.id)));
    $('btnNezhaCfg').addEventListener('click', openNezhaCfg);
    const wc = $('btnWebCfg'); if (wc) wc.addEventListener('click', openWebCfg);
    const rn = $('btnRefreshNow'); if (rn) rn.addEventListener('click', () => runTask('更新地理数据与模型', 'task_start_data_refresh', {}, {
      onDone: (snap) => toast(snap.state === 'succeeded' || snap.result_code === 'DATA_REFRESH_OK' ? '地理数据已更新' : '更新未完成，现有文件保持不变' + (snap.reason ? '：' + (REFRESH_REASON_ZH[snap.reason] || snap.reason) : ''))
    }).catch(showError));
    document.querySelectorAll('.btn-sdel').forEach(b => b.addEventListener('click', () => openSecretDelete(b.dataset.ref)));
  }

  /* v1.4 B3: Nezha panel settings (0 B Go). Source of truth = intent_get
     (nezha section) + secret_list metadata. The panel URL and the read-only
     token are write-only: an empty field keeps the stored value and sends
     nothing. tools is shown, never edited. */
  function nezhaCard() {
    const n = S.draft.nezha || { enabled: false, vps_whitelist: [] };
    const url = n.panel_ref ? secretOf(n.panel_ref) : null, tok = n.pat_ref ? secretOf(n.pat_ref) : null;
    const st = (s) => !s ? '未设置' : (s.configured ? '已保存' + (s.host_masked ? ' · ' + esc(s.host_masked) : '') + (s.fp ? ' · #' + esc(s.fp) : '') : '<span style="color:var(--red);">引用的凭据不存在</span>');
    return '<section class="card" id="cardNezha"><div class="card-head" style="margin-bottom:0;"><div><div class="card-title-row"><h2 class="card-title">节点面板设置</h2>' +
        '<span class="pill ' + (n.enabled ? 'green' : '') + '">' + (n.enabled ? '已启用' : '未启用') + '</span></div>' +
        '<div class="card-sub">面板地址：' + st(url) + ' · 只读令牌：' + st(tok) + ' · 服务器白名单：' + esc(n.vps_whitelist.length ? n.vps_whitelist.join('、') : '—') + '</div></div>' +
        '<div class="item-actions"><button type="button" class="btn sm" id="btnNezhaCfg">编辑</button></div></div></section>';
  }

  function openNezhaCfg() {
    const n = S.draft.nezha;
    const tools = (n.tools || (S.enums && S.enums.nezha_tools) || []);
    const spec = [
      { k: 'enabled', label: '启用节点面板同步', t: 'bool', hint: '启用后需同时配置面板地址与只读令牌' },
      { k: 'vps_whitelist', label: '服务器 ID 白名单（每行一个正整数，最多 16 个）', t: 'lines' }
    ];
    const has = (ref) => !!ref && secretOf(ref).configured;
    openModal('节点面板设置',
      '<div class="notice" style="margin-bottom:14px;"><span>面板地址与只读令牌只写不回显：留空表示沿用已保存的值，不会发送。修改写入草稿，需「检查并生效」。</span></div>' +
      fieldHtml('nz0', spec[0], n.enabled) +
      '<div class="field"><label class="field-label" for="nzUrl">面板地址（https://…）' + (has(n.panel_ref) ? '；已保存，留空沿用' : '') + '</label>' +
        '<input class="input mono" id="nzUrl" spellcheck="false" autocomplete="off" placeholder="' + (has(n.panel_ref) ? '已保存（不显示）' : '以 https:// 开头的面板地址') + '">' +
        '<div class="field-err" id="nzUrlE" style="display:none;"></div></div>' +
      '<div class="field"><label class="field-label" for="nzTok">只读令牌（PAT）' + (has(n.pat_ref) ? '；已保存，留空沿用' : '') + '</label>' +
        '<input class="input mono" id="nzTok" type="password" spellcheck="false" autocomplete="off" placeholder="' + (has(n.pat_ref) ? '已保存（不显示）' : '') + '">' +
        '<div class="field-err" id="nzTokE" style="display:none;"></div></div>' +
      fieldHtml('nz1', spec[1], n.vps_whitelist.map(String)) +
      '<div class="field"><span class="field-label">允许调用的只读工具（只读显示）</span><div>' + (tools.length ? tools.map(x => '<span class="pill mono">' + esc(x) + '</span>').join(' ') : '—') + '</div></div>',
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="nzSave">保存到草稿</button>',
      () => $('nzSave').addEventListener('click', () => saveNezhaCfg(spec).catch((e) => { $('nzSave').disabled = false; showError(e); })),
      () => { ['nzUrl', 'nzTok'].forEach(id => { const el = $(id); if (el) el.value = ''; }); });
  }

  async function saveNezhaCfg(spec) {
    const n = S.draft.nezha;
    const v = formRead('nz', spec);
    if (!v) return;
    const errAt = (id, msg) => { const el = $(id); el.style.display = msg ? '' : 'none'; el.textContent = msg || ''; return !msg; };
    const wl = v.vps_whitelist;
    const ids = wl.map(s => /^[1-9][0-9]{0,9}$/.test(s) ? Number(s) : NaN);
    if (!errAt('nz1E', ids.some(x => !(x >= 1 && x <= 2147483647)) ? '每行一个正整数' : (new Set(ids).size !== ids.length ? '有重复的 ID' : (ids.length > 16 ? '最多 16 个' : '')))) return;
    const url = $('nzUrl').value.trim(), tok = $('nzTok').value.trim();
    if (!errAt('nzUrlE', url && !/^https?:\/\/[^\s/?#]+/i.test(url) ? '请输入 http(s):// 开头的面板地址' : '')) return;
    const hasUrl = !!url || (!!n.panel_ref && secretOf(n.panel_ref).configured), hasTok = !!tok || (!!n.pat_ref && secretOf(n.pat_ref).configured);
    if (!errAt('nzTokE', v.enabled && (!hasUrl || !hasTok) ? '启用前需要面板地址与只读令牌' : '')) return;
    $('nzSave').disabled = true;
    const urlRef = n.panel_ref || freeRef('nz_panel'), tokRef = n.pat_ref || freeRef('nz_pat');
    if (url) await api.mutate('secret_set', { ref: urlRef, type: 'url', value: url });
    if (tok) await api.mutate('secret_set', { ref: tokRef, type: 'token', value: tok });
    $('nzUrl').value = ''; $('nzTok').value = '';
    if (url) n.panel_ref = urlRef;
    if (tok) n.pat_ref = tokRef;
    n.enabled = v.enabled;
    n.vps_whitelist = ids;
    try { S.secrets = (await api.query('secret_list')).items || S.secrets; } catch (_) { /* metadata refreshes on next load */ }
    closeModal(); render();
    toast('已更新节点面板设置（草稿）');
  }

  /* v1.4 B3: credential store overview; only references the saved intent
     does not use can be deleted (the backend refuses E_IN_USE otherwise). */
  const SECRET_TYPE_ZH = { url: '链接', token: '令牌', node: '节点', domain_list: '域名列表', pem_pair: '证书与私钥', endpoint: '公网端点', inbound_cred: '入站凭据' };
  function secretsCard() {
    const rows = S.secrets.slice().sort((a, b) => a.ref < b.ref ? -1 : 1);
    return '<section class="card" id="cardSecrets"><div class="card-head"><div><h2 class="card-title">凭据（' + rows.length + '）</h2>' +
        '<div class="card-sub">只显示引用名、类型与指纹前缀</div><div class="card-sub" id="sdelHint">标为「使用中」的凭据仍被已保存的配置引用，需先在配置中移除才能删除</div></div></div>' +
      (rows.length ? '<div class="row-list">' + rows.map((s) => {
        const used = (s.in_use_by || []).length > 0;
        return '<div class="item-row"><div class="item-main"><div class="item-title"><span class="mono">' + esc(s.ref) + '</span>' +
          '<span class="pill">' + esc(SECRET_TYPE_ZH[s.type] || s.type) + '</span>' + (used ? '<span class="pill green">使用中</span>' : '<span class="pill amber">未使用</span>') + '</div>' +
          '<div class="item-meta">' + (s.host_masked ? esc(s.host_masked) + ' · ' : '') + (s.fp ? '#' + esc(s.fp) : '—') + '</div></div>' +
          '<div class="item-actions">' + (used
            ? '<span class="field-hint sdel-locked" aria-describedby="sdelHint">使用中，不可删除</span>'
            : '<button type="button" class="btn ghost danger-text sm btn-sdel" data-ref="' + esc(s.ref) + '">删除</button>') + '</div></div>';
      }).join('') + '</div>' : '<div class="card-sub">暂无凭据。</div>') +
    '</section>';
  }
  function openSecretDelete(ref) {
    openModal('删除凭据：' + ref,
      '<div class="notice red" style="margin-bottom:12px;"><span>删除后不可恢复；该凭据当前未被已保存的配置引用。</span></div>' +
      '<div class="field"><label class="field-label" for="sdIn">输入引用名 <span class="mono">' + esc(ref) + '</span> 以确认</label><input class="input mono" id="sdIn" autocomplete="off"></div>',
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn danger" id="sdGo" disabled>删除</button>',
      () => {
        $('sdIn').addEventListener('input', (e) => { $('sdGo').disabled = e.target.value !== ref; });
        $('sdGo').addEventListener('click', () => {
          $('sdGo').disabled = true;
          api.mutate('secret_delete', { ref: ref }).then(async () => {
            try { S.secrets = (await api.query('secret_list')).items || []; } catch (_) { S.secrets = S.secrets.filter(s => s.ref !== ref); }
            closeModal(); render(); toast('已删除凭据 ' + ref);
          }).catch((e) => { closeModal(); showError(e); });
        });
      });
  }

  function openRenew(h) {
    let pat = '';
    openModal('续期证书：' + h.host,
      '<div class="notice" style="margin-bottom:12px;"><span>续期在 VPS 上执行；新证书完整后才替换旧证书，失败时 VPS 保留原证书。</span></div>' + patField('rnPat', ''),
      '<button type="button" class="btn" id="rnC">取消</button><button type="button" class="btn primary" id="rnGo" disabled>立即续期</button>',
      () => {
        $('rnC').addEventListener('click', closeModal);
        $('rnPat').addEventListener('input', (e) => { pat = e.target.value; $('rnGo').disabled = !patOk(pat); });
        $('rnGo').addEventListener('click', () => {
          const p = { vps_id: h.vps_id, host: h.host, pat: pat };
          pat = '';
          closeModal();
          runTask('证书续期 · ' + h.host, 'task_start_acme_renew', p).catch(showError);
        });
      }, () => { pat = ''; });
  }

  function openRollback(id) {
    openModal('回滚到 ' + id,
      '<div class="notice red"><span><strong>断网提醒：</strong>回滚将重启代理内核，全屋网络中断约 <strong>13–19 秒</strong>。未生效的草稿会保留。</span></div>',
      '<button type="button" class="btn" id="rbC">取消</button><button type="button" class="btn danger" id="rbGo">确认回滚</button>',
      () => {
        $('rbC').addEventListener('click', closeModal);
        $('rbGo').addEventListener('click', () => { closeModal(); runTask('回滚到 ' + id, 'task_start_rollback', { snapshot: id }).catch(showError); });
      });
  }

  /* ---------------------------------------------------------------- 17b. onboarding (v2.0.0)
     A router without an intent (audit mode "unmanaged") shows two ways in:
     adopt the proxy plugin configuration it already runs (adopt_preview ->
     task_start_adopt), or create a fresh configuration from a subscription
     link (secret_set -> intent_set rev 0 -> the normal check-and-apply flow).
     Never a dead end: both stay available until one of them succeeds. */
  function unmanaged() { return !!(S.audit && S.audit.mode === 'unmanaged'); }

  function renderOnboarding() {
    const adoptOn = hasCap('adopt');
    $('viewHost').innerHTML =
      '<div class="stack" id="onboarding">' +
        '<section class="card"><div class="card-head"><div><h2 class="card-title">欢迎使用 HomeNet</h2>' +
          '<div class="card-sub">本路由器尚未由 HomeNet 管理。选择一种方式开始；在你确认生效之前，路由器上的代理设置不会被修改。</div></div></div>' +
          '<div class="grid-2">' +
            '<div class="onboard-opt" id="optAdopt"><h3 class="card-title">接管现有配置</h3>' +
              '<div class="card-sub">已经在用代理插件（订阅或手写配置）？先只读预览每一项如何迁移，确认后一键接管；失败自动恢复原配置，也可随时还原。</div>' +
              '<div class="btn-row"><button type="button" class="btn primary" id="btnOnbAdopt"' + (adoptOn ? '' : ' disabled') + '>预览接管</button></div></div>' +
            '<div class="onboard-opt" id="optFresh"><h3 class="card-title">新建配置</h3>' +
              '<div class="card-sub">还没有可用的配置？填入订阅链接即可开始，自建节点、分流规则和外部回连之后都可以在控制台中添加。</div>' +
              '<div class="btn-row"><button type="button" class="btn" id="btnOnbFresh">新建配置</button></div></div>' +
          '</div>' +
        '</section>' +
        webCard() +
        techDetails() +
      '</div>';
    const a = $('btnOnbAdopt'); if (a) a.addEventListener('click', openAdopt);
    $('btnOnbFresh').addEventListener('click', openFreshSetup);
    const wc = $('btnWebCfg'); if (wc) wc.addEventListener('click', openWebCfg);
  }

  function openFreshSetup() {
    openModal('新建配置',
      '<div class="field"><label class="field-label" for="inpFreshLabel">订阅显示名称</label><input class="input" id="inpFreshLabel" placeholder="例如：家用订阅" maxlength="32"></div>' +
      '<div class="field"><label class="field-label" for="inpFreshUrl">订阅链接（只写，保存后不回显）</label><input class="input" id="inpFreshUrl" type="password" placeholder="https://…" autocomplete="off">' +
        '<div class="field-hint">链接只保存在路由器的凭据库中；界面只显示主机名掩码与指纹前缀。</div><div class="field-err" id="freshErr" style="display:none;"></div></div>' +
      '<div class="field-hint">保存后进入「检查并生效」：先在沙箱中预检，确认后才会应用到路由器（首次应用会重启代理插件，全屋网络中断约 10–40 秒）。</div>',
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="freshSave">保存并检查</button>',
      () => {
        $('freshSave').addEventListener('click', async () => {
          const url = $('inpFreshUrl').value.trim();
          const err = $('freshErr');
          if (!/^https:\/\/[a-z0-9.-]+/i.test(url)) { err.style.display = 'block'; err.textContent = '请输入以 https 开头的订阅链接'; return; }
          const btn = $('freshSave'); btn.disabled = true;
          try {
            await api.mutate('secret_set', { ref: 'sub_a_url', type: 'url', value: url });
            $('inpFreshUrl').value = '';
            await api.createIntent({ id: 'sub_a', ref: 'sub_a_url', label: $('inpFreshLabel').value.trim() || 'Home' });
            closeModal();
            S.draft = null;
            await refreshAfterTask();
            S.route = 'overview';
            toast('已保存新配置，请检查并生效');
            if (!unmanaged()) openApplyModal();
          } catch (e) { btn.disabled = false; err.style.display = 'block'; err.textContent = errText(e); }
        });
      });
  }

  /* ---------------------------------------------------------------- 18. router + render */
  const ROUTES = { overview: renderOverview, routes: renderRoutes, inbound: renderInbound, maintenance: renderMaintenance };

  function render() {
    document.querySelectorAll('.nav-tab').forEach(a => a.classList.toggle('active', a.dataset.tab === S.route));
    if (!api.isAuthed() || !S.status || !S.saved) {
      $('viewHost').innerHTML = '<div class="card"><div class="card-sub">请先登录以读取路由器状态。</div></div>';
      renderDirtyBar();
      return;
    }
    if (!S.draft) S.draft = clone(S.saved);
    if (unmanaged()) { renderOnboarding(); renderDirtyBar(); renderBrand(); return; }
    (ROUTES[S.route] || renderOverview)();
    renderDirtyBar();
    renderBrand();
  }

  /* ---------------------------------------------------------------- 19. theme (memory only) + hash routing
     The theme follows the system preference by default; the topbar switch
     overrides it for this page view only (nothing is persisted). */
  const THEMES = { light: 'argon-light', dark: 'argon-dark', classic: 'bootstrap' };
  let themeChoice = 'auto';
  const darkMq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  function applyTheme() {
    const t = themeChoice === 'auto' ? ((darkMq && darkMq.matches) ? 'argon-dark' : 'argon-light') : THEMES[themeChoice];
    document.body.setAttribute('data-theme', t || 'argon-light');
  }
  $('selTheme').addEventListener('change', (e) => { themeChoice = THEMES[e.target.value] ? e.target.value : 'auto'; applyTheme(); });
  /* v1.4 B5: zh / en (memory only; the browser language picks the start value) */
  const I18N = window.HomeNetI18n;
  if (I18N) {
    const pick = /^zh\b/i.test(navigator.language || 'zh') ? 'zh' : 'en';
    $('selLang').value = pick;
    I18N.setLang(pick);
    $('selLang').addEventListener('change', (e) => { I18N.setLang(e.target.value); });
  }
  if (darkMq && typeof darkMq.addEventListener === 'function') darkMq.addEventListener('change', applyTheme);

  function parseHash() {
    const h = location.hash.replace(/^#\/?/, '');
    const qi = h.indexOf('?');
    const route = (qi >= 0 ? h.slice(0, qi) : h) || 'overview';
    return { route: ROUTES[route] ? route : 'overview' };
  }

  /* v1.5.0: framed by srcdoc (LuCI 2 embed behind a web server that refuses framing .html), the document URL is
     about:srcdoc and a "#/x" link would resolve against the host page and navigate the frame away. Route links
     are handled in place: the hash is set on this document, which fires hashchange as usual. */
  document.addEventListener('click', (e) => {
    const a = e.target && e.target.closest ? e.target.closest('a[href^="#/"]') : null;
    if (!a || location.protocol !== 'about:') return;
    e.preventDefault();
    const r = a.getAttribute('href').replace(/^#\/?/, '');
    S.route = ROUTES[r] ? r : 'overview';   /* route in place; a srcdoc document does not reliably fire hashchange */
    try { history.replaceState(null, '', '#/' + S.route); } catch (_) { /* about:srcdoc may refuse */ }
    closeModal(); render(); window.scrollTo(0, 0);
  });
  window.addEventListener('hashchange', () => {
    S.route = parseHash().route;
    closeModal();
    render();
    window.scrollTo(0, 0);
  });

  /* ---------------------------------------------------------------- 20. boot */
  (async function boot() {
    applyTheme();
    S.route = parseHash().route;
    if (!HOST && await Api.detectRoute() === 'b') useRouteB();
    render();
    if (HOST && api.isAuthed()) { renderSession(); await loadAll(); } else openLogin(false);
  })();
})();
