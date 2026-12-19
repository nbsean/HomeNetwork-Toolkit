/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ==========================================================================
   HomeNet web console · app.js (homenet-web, views only)
   Views talk exclusively to `api` (HomeNetApi.createApiClient). They contain
   no wire / RPC details. The backend must speak contract 4; every optional
   control is gated on status.capabilities.
   ========================================================================== */
(function () {
  'use strict';

  /* ---------------------------------------------------------------- 1. utils */
  const $ = (id) => document.getElementById(id);
  const onClick = (id, handler) => $(id).addEventListener('click', handler);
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
  let modalCleanup = null, modalOpener = null;
  function closeModal() {
    if (typeof modalCleanup === 'function') { const fn = modalCleanup; modalCleanup = null; fn(); }
    const host = $('modalHost');
    const had = !!host.firstChild;
    while (host.firstChild) host.removeChild(host.firstChild);
    /* v2.4.x: focus goes back to what opened the dialog (when it is still on the page) */
    const o = modalOpener; modalOpener = null;
    if (had && o && document.contains(o) && typeof o.focus === 'function') o.focus();
  }
  const FOCUSABLE = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  function modalFocusables() {
    const card = document.querySelector('#modalHost .modal-card');
    return card ? [...card.querySelectorAll(FOCUSABLE)].filter(el => el.offsetParent !== null) : [];
  }
  // Only enter after validation. Keep the lock tied to this dialog, even
  // if navigation or session expiry replaces it before the RPC returns.
  async function withSave(id, write, fail = showError) {
    const btn = $(id);
    if (!btn || btn.disabled) return;
    const controls = [...$('modalMask').querySelectorAll('button:enabled,input:enabled,textarea:enabled,select:enabled')];
    const draft = S.draft;
    const current = () => btn.isConnected && draft === S.draft;
    controls.forEach(c => { c.disabled = true; });
    try { await write(current); }
    catch (e) { if (current()) fail(e); }
    finally { controls.forEach(c => { c.disabled = false; }); }
  }
  function validHost(host) {
    if (!host.includes(':')) return host.length <= 253 && host.split('.').every(x => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(x));
    if (!/^[a-f0-9:.]+$/i.test(host)) return false;
    try { return new URL('https://[' + host + ']').hostname.startsWith('['); } catch (_) { return false; }
  }
  function validPort(port) { return /^[1-9][0-9]{0,4}$/.test(port) && Number(port) <= 65535; }
  function validSecretURL(url) {
    const m = /^https:\/\/(?:\[([a-fA-F0-9:.]+)\]|([^\/:?#]+))(?::([0-9]+))?(?:[\/?#]|$)/.exec(url);
    return !!m && (!m[1] || m[1].includes(':')) && validHost(m[1] || m[2]) && (!m[3] || validPort(m[3])) &&
      !/[\x00-\x20\x7f-\x9f\\]/.test(url) && new TextEncoder().encode(url).length <= 2048;
  }
  function patOk(v) { return /^nzp_[A-Za-z0-9_-]{16,256}$/.test(v || ''); }
  function openModal(title, bodyHtml, footHtml, onMount, onCleanup) {
    const opener = modalOpener || (document.activeElement !== document.body ? document.activeElement : null);
    closeModal();
    modalOpener = opener;
    modalCleanup = onCleanup || null;
    $('modalHost').innerHTML =
      '<div class="modal-mask" id="modalMask">' +
        '<div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="modalTitle" tabindex="-1">' +
          '<div class="modal-head">' +
            '<h3 class="modal-title" id="modalTitle">' + esc(title) + '</h3>' +
            '<button type="button" class="modal-close" id="modalCloseBtn" aria-label="关闭">×</button>' +
          '</div>' +
          '<div id="modalBody">' + bodyHtml + '</div>' +
          '<div class="modal-foot" id="modalFoot">' + (footHtml || '') + '</div>' +
        '</div>' +
      '</div>';
    onClick('modalCloseBtn', closeModal);
    onClick('modalMask', (e) => { if (e.target.id === 'modalMask' && !$('modalCloseBtn').disabled) closeModal(); });
    document.querySelectorAll('#modalFoot [data-close]').forEach(b => b.addEventListener('click', closeModal));
    if (typeof onMount === 'function') onMount();
    /* v2.4.x: focus moves into the dialog unless onMount already placed it there */
    const card = document.querySelector('#modalHost .modal-card');
    if (card && !card.contains(document.activeElement)) {
      const f = modalFocusables().find(el => el.id !== 'modalCloseBtn');
      (f || card).focus();
    }
  }
  document.addEventListener('keydown', (e) => {
    if (!$('modalHost').firstChild || $('authHost').firstChild) return;
    if (e.key === 'Escape') { if (!$('modalCloseBtn')?.disabled) closeModal(); return; }
    if (e.key !== 'Tab') return;
    /* v2.4.x: Tab / Shift+Tab stay inside the dialog */
    const f = modalFocusables();
    if (!f.length) { e.preventDefault(); return; }
    const first = f[0], last = f[f.length - 1], cur = document.activeElement;
    if (e.shiftKey && (cur === first || !f.includes(cur))) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && (cur === last || !f.includes(cur))) { e.preventDefault(); first.focus(); }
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
    changedLinks: new Set(), // reference ids only. Secret writes survive a draft discard.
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
    staleDraft: false,      // unsaved edits kept over a router-side change: check-and-apply asks first
    maintMore: false,       // collapsed groups: open state for this page session only
    routesMore: false,
    routesMoreClosed: false, // the user closed an auto-opened #routesMore
    routesMoreErr: false,    // the last pre-check failed on a field inside #routesMore
    routesNodesMore: false,
    rulesOpen: false,
    enums: {}               // intent_get enums: the backend's closed value tables (form options)
  };

  const REGION_ZH = { HK: '港', TW: '台', JP: '日', SG: '新', US: '美', KR: '韩', GB: '英', DE: '德' };
  const ROLE_ZH = { standard: '标准前置', low_cost: '低成本前置', fallback: '备用兜底' };
  const PROTO_ZH = {
    shadowsocks: 'Shadowsocks AEAD-2022', 'vless-reality': 'VLESS-Reality', hy2: 'Hysteria2',
    'vless-ws-cdn': 'VLESS + WS + TLS（经 CDN）', 'vless-xhttp-cdn': 'VLESS + XHTTP + TLS（经 CDN）',
    mixed: 'Mixed（带认证）', socks: 'SOCKS5（带认证）'
  };

  /* capability helpers: the backend speaks contract 4 and lists each
     optional feature in capabilities. */
  function supportsCurrentContract() { return !!(S.status && typeof S.status.contract === 'number' && S.status.contract >= 4); }
  function caps() { return (supportsCurrentContract() && S.status.capabilities) || null; }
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
    else if (S.changedLinks.size) run = { cls: 'amber', text: '订阅链接已保存，待生效' };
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
    const relays = it.self_pools.filter(p => p.mode === 'relay' && p.via && !p.front_group && !p.front);
    if (!relays.length || relays.some(p => /^role:/.test(p.via))) return false; /* v2.1.0: a role front fails over across subscriptions */
    const vias = {};
    relays.forEach(p => { vias[p.via] = 1; });
    return Object.keys(vias).length === 1;
  }

  /* ---------------------------------------------------------------- 4. errors */
  const ERR_ZH = window.HomeNetMessages.ERR_ZH;
  /* task failure reasons (task_status.reason) */
  const REASON_ZH = window.HomeNetMessages.REASON_ZH;
  /* v2.3.0: missing_dependency:<a,b> from a VPS script's dependency check */
  function reasonText(r) {
    if (r && /^(whoami|server_list)_/.test(r)) return '读取节点面板失败（' + r + '）';
    if (r && /^missing_dependency:/.test(r)) return '服务器缺少依赖：' + r.slice(19).split(',').join('、') + '（未做任何改动；安装后重试）';
    return r ? (REASON_ZH[r] || r) : '';
  }
  /* v4 compile findings that block a pre-check (code@path in the "[ERR] v4 编译未通过" log line) */
  const FINDING_ZH = window.HomeNetMessages.FINDING_ZH;
  /* v1.5.0 F: readable text of one finding code (live.* prefix and intent_<field code> included) */
  const FIELD_ZH = window.HomeNetMessages.FIELD_ZH;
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
    if (e.code === 'E_RECOVERY_REQUIRED') return '配置恢复未完成，已暂停读写。请检查存储空间和备份文件。';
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
      onClick('btnHostReload', () => { try { window.parent.location.reload(); } catch (_) { window.location.reload(); } });
      return new Promise(() => {});
    }
    return new Promise((resolve) => {
      authResolve = resolve;
      $('authHost').innerHTML =
        '<div class="modal-mask" style="z-index:150;">' +
          '<div class="modal-card" role="dialog" aria-modal="true" style="width:min(95vw,420px);">' +
            '<div class="modal-head"><h3 class="modal-title">' + (isRelogin ? '会话已过期，请重新登录' : '登录 HomeNet') + '</h3></div>' +
            (isRelogin
              ? '<div class="notice amber" style="margin-bottom:14px;"><span>路由器拒绝了上一次请求（会话失效）。重新登录后可继续核对进度，未保存的草稿会保留。</span></div>'
              : '<p class="login-lead">' + (routeB() ? '独立服务模式：输入 homenet-serve 启动时显示的访问令牌。令牌只保存在本页内存中，刷新或关闭页面即失效。' : '使用路由器账户登录（默认 root）。会话令牌只保存在本页内存中，刷新或关闭页面即失效。') + '</p>') +
            '<form id="loginForm" autocomplete="off">' +
              '<div class="field"' + (routeB() ? ' hidden' : '') + '><label class="field-label" for="inpUser">用户名</label>' +
                '<input class="input" id="inpUser" value="root" autocomplete="username"></div>' +
              '<div class="field"><label class="field-label" for="inpPass">' + (routeB() ? '访问令牌' : '密码') + '</label>' +
                '<input class="input" id="inpPass" type="password" autocomplete="current-password" placeholder="' + (routeB() ? '启动时输出的 64 位令牌' : '路由器登录密码') + '">' +
                '<div class="field-err" id="loginErr" style="display:none;"></div></div>' +
              '<div class="modal-foot" style="margin-top:6px;">' +
                '<button type="submit" class="btn primary" id="btnLogin">' + (isRelogin ? '重新登录' : '登录') + '</button>' +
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
          const user = $('inpUser').value.trim() || 'root';
          await api.login(user, $('inpPass').value);
          if (!routeB() && user !== owner) {
            ++identity;
            if (S.taskUnsub) S.taskUnsub();
            S.taskUnsub = S.activeTask = null;
            rememberTask(null);
            owner = user;
            renderTaskBanner();
          }
          $('inpPass').value = '';
          $('authHost').innerHTML = '';
          const r = authResolve; authResolve = null;
          renderSession();
          if (!isRelogin) await loadAll();
          if (H.subPollStart) H.subPollStart();   /* v2.4.5: logout stopped the subscription poll */
          if (r) r(true);
        } catch (e) {
          btn.disabled = false; btn.textContent = isRelogin ? '重新登录' : '登录';
          const el = $('loginErr'); el.style.display = 'block';
          el.textContent = e.code === 'E_AUTH' ? (routeB() ? '访问令牌无效' : '用户名或密码错误') : errText(e);
          $('inpPass').classList.add('is-err');
        }
      });
    });
  }

  async function logout() {
    ++refreshSeq;
    side = {};
    ++identity;
    rememberTask(null);
    S.saving = null;
    if (S.taskUnsub) { S.taskUnsub(); S.taskUnsub = null; }
    S.activeTask = null;
    closeModal();
    try { await api.logout(); } catch (_) { /* ignore */ }
    if (H.subPollStop) H.subPollStop();   /* v2.4.5: stop the subscription status poll */
    S.changedLinks.clear();
    S.nodeDefaults=null; S.changeLog=[]; S.status = null; S.saved = null; S.draft = null; S.activeTask = null; S.audit = null; S.auditOpen = false;
    S.nezha = S.web = null; S.snapshots = []; S.secrets = []; S.findings = []; S.generation = '';
    S.staleDraft = false; S.routesMoreErr = false; S.routesMoreClosed = false; S.rulesOpen = false; S.subReadAt = 0;
    closeModal(); renderTaskBanner(); renderDirtyBar(); lockTaskButtons(); renderSession();
    $('viewHost').innerHTML = ''; $('railLinks').replaceChildren();
    openLogin(false);
  }

  function renderSession() {
    const box = $('sessionBox');
    if (!api.isAuthed()) { box.innerHTML = ''; return; }
    if (HOST) { box.innerHTML = ''; renderBrand(); return; }  /* embedded: LuCI owns the session */
    box.innerHTML = '<button type="button" class="btn sm" id="btnLogout">退出</button>';
    onClick('btnLogout', logout);
    renderBrand();
  }

  /* topbar: user-facing runtime status only (protocol metadata lives in
     the collapsible technical-details panel) */
  function runtimeBadge() {
    const st = S.status;
    if (!st) return { cls: '', dot: 'gray', text: '未连接' };
    if (st.pending_tx || dirtyCount() > 0 || S.changedLinks.size || S.audit?.intent_drift) return { cls: 'amber', dot: 'amber', text: '有待应用' };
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
      ['代理内核', st.core || (st.device ? st.device.replace(/^内核 /, '') : '未知')],
      ['控制台连接', routeB() ? '经独立服务' : '经路由器管理接口' + (HOST ? '（同一登录会话）' : '')],
      ['接口版本', st.contract >= 4 ? '与后端匹配' : '需要升级后端'],
      ['当前生效版本', S.generation || '尚未生成'],
      ['地理数据上次更新', l ? fmtAt(l.at) + (l.reason ? ' · 未完成' : ' · 成功') : '尚未运行']
    ];
    return '<details class="card tech-details" id="techDetails"><summary>技术详情</summary><dl>' +
      rows.map(x => '<dt>' + esc(x[0]) + '</dt><dd>' + esc(x[1]) + '</dd>').join('') + '</dl></details>';
  }

  /* ---------------------------------------------------------------- 6. data loading */
  function loadAll() {
    const session=identity;
    return refreshAfterTask({initial:true}).then(()=>{if(session===identity)resumeTask();});
  }
  // Share optional reads only within one configuration refresh. A slow
  // response from another session or an earlier refresh cannot commit.
  let side = {};
  const soft = (p, dflt) => p.catch((e) => { if (e && e.code === 'E_AUTH') throw e; return dflt; });
  async function loadVPS(current) {
    const nz = await soft(api.query('nezha_status'), { configured: false, vps: [], lkg_at: '', read_failed: true });
    if (current !== side) return;
    for (const v of nz.vps || []) {
      const prev = S.nezha?.vps?.find(x=>x.id===v.id);
      if (!prev?.nodes || !v.nodes || v.status!=='online'||v.fresh===false) continue;
      const byName=list=>new Map(list.map(n=>[n.name,[n.state,n.protocol,n.port,n.version,n.source].join('/')]));
      const a=byName(prev.nodes.nodes),b=byName(v.nodes.nodes);
      const summary={added:[],missing:[],updated:[]};
      for(const [name,state] of b) {
        if(!a.has(name))summary.added.push(name);
        else if(state!==a.get(name))summary.updated.push(name);
      }
      for(const name of a.keys())if(!b.has(name))summary.missing.push(name);
      if(summary.added.length||summary.missing.length||summary.updated.length)v.changes=summary;
      else if(v.nodes.generated_at===prev.nodes.generated_at)v.changes=prev.changes;
    }
    S.nezha = nz;
  }
  async function loadMaintenance(current) {
    try {
      const [sn,web] = await Promise.all([soft(api.query('snapshots'), {items: []}),
        hasCap('web_config') ? soft(api.query('web_config'), null) : null, H.loadVPS()]);
      if (current !== side) return;
      S.snapshots = sn.items || [];
      S.web = web;
      current.ready = true;
      if (S.route === 'maintenance') render();
    } catch (e) {
      if (current === side) { current.maintenance = current.vps = null; showError(e); }
    }
  }
  /* v2.4.x: after every refresh the draft follows the saved intent unless the user changed it:
     an untouched draft (equal to the intent read before the refresh) takes the new intent, an
     edited one is kept. The comparison runs after the reads return, so edits made while they ran
     count. keepDraft: a failed apply keeps the draft for a retry. */
  let refreshSeq = 0, verifiedRead = 0, refreshing = false;
  async function refreshAfterTask(opts) {
    const seq = ++refreshSeq, prevSaved = S.saved, links = S.changedLinks;
    refreshing = true;
    try {
      const [st, ig] = await Promise.all([api.getStatus(), api.getIntent()]);
      if (seq !== refreshSeq) return;   /* a newer refresh started: this answer is stale */
      if (opts?.initial) {
        S.status = st;
        renderBrand();
        $('viewHost').innerHTML = '<div class="card" role="status">正在读取配置…</div>';
        if (ig.recovery === 'restored') toast('上次保存中断，已恢复原配置和凭据');
        else if (ig.recovery === 'committed') toast('上次保存已完成，已清理临时文件');
        else if (ig.recovery === 'discarded') toast('上次保存中断，原配置未改变');
      }
      // Audit determines onboarding and apply state. Never assume a pass.
      const au = await api.query('audit_v4').catch(e => {
        if (e?.code === 'E_AUTH') throw e;
        return {error:e?.code || 'E_UNKNOWN'};
      });
      if (seq !== refreshSeq) return;
      const untouched = !S.draft || !prevSaved || diffCount(prevSaved, S.draft) === 0;
      S.status = st; S.saved = ig.intent; S.enums = ig.enums || {};
      S.audit = au;
      if (links === S.changedLinks && au.generation_id && !au.intent_drift && !au.summary?.fail) links.clear();
      S.findings = au.findings || [];
      S.generation = au.generation_id || st.generation_id || '';
      S.secrets = ig.secrets.items || [];
      if (untouched && !(opts && opts.keepDraft)) S.draft = S.saved ? clone(S.saved) : null;
      /* edits kept over an intent that changed on the router: saving them would overwrite that
         change, so check-and-apply asks first (S.staleDraft) */
      else if (S.saved && prevSaved && diffCount(prevSaved, S.saved) > 0 && S.draft) S.staleDraft = true;
      side = {};
      H.subInvalidate();
      if (!hasCap('sub_update')) H.subResetReads();
      verifiedRead = seq;
    } catch (e) { if (seq === refreshSeq) showError(e); }
    if (seq === refreshSeq) { refreshing = false; renderSession(); return render(); }
  }
  function secretOf(ref) { return S.secrets.find(s => s.ref === ref) || { ref: ref, configured: false }; }

  /* ---------------------------------------------------------------- 7. task banner (template component) */
  // History is scoped to the current page. Never persist credentials, task
  // options or labels. Non-default logins have no stable owner on reload.
  let identity = 0, owner = HOST ? window.parent.L.env.username || 'root' : 'root';
  const taskNames = {__proto__:null,apply:'应用配置',rollback:'回滚',adopt:'接管现有配置',
    adopt_restore:'撤销接管',sub_update:'更新订阅',vps_nodes:'管理服务器节点',vps_renew:'证书续期',
    vps_discover:'识别已有节点',data_refresh:'更新数据',nezha_pull:'同步节点',probe:'立即检查'};
  function taskHistory() {
    try { return window.top.history; } catch (_) { return window.history; }
  }
  function rememberTask(id) {
    try {
      const history = taskHistory();
      const entry = {...history.state};
      delete entry.homenetListTask;
      delete entry.homenetTask;
      if (id && owner === 'root') entry.homenetTask = [id, Date.now(), HOST ? 'luci' : transport.kind];
      history.replaceState(entry, '');
    } catch (_) {}
  }
  function resumeTask() {
    if (S.activeTask || !api.isAuthed()) return;
    let state;
    try { state = taskHistory().state; } catch (_) { return; }
    const item = state?.homenetTask;
    if (!item && !state?.homenetListTask) return;
    const id = item ? item[0] : state.homenetListTask;
    if (owner !== 'root' || (item && (item[2] !== (HOST ? 'luci' : transport.kind) ||
        !(Math.abs(Date.now()-item[1]) < 1800000))) || !/^t-\d{8}T\d{6}Z-[0-9a-f]{8}$/.test(id)) return rememberTask(null);
    followTask('读取任务状态', '', {task_id:id}, {resume:true}, !item);
  }
  function runTask(title, method, params, opts) {
    const session = identity;
    return api.startTask(method, params).then(r => {
      if (identity !== session || !api.isAuthed()) return r;
      const list = method === 'task_start_vps_nodes' && params.action === 'list';
      rememberTask(r.task_id);
      followTask(title, method, r, opts || {}, list);
      return r;
    });
  }
  function rollbackHint(info) {
    return ({__proto__:null,snapshot:'回滚点登记失败，请先核对快照',cleanup:'事务记录未清理，请检查备份目录'})[info?.rollback_issue] || '';
  }
  function commitHint(info) {
    const write = ({__proto__:null,write:'已加载，写入失败，重启前请重新检查并生效',marker:'已加载，生效记录写入失败，请核对配置',cleanup:'已生效，临时文件清理未完成'})[info.persistence_issue];
    const rollback = rollbackHint(info);
    return rollback ? (write || '已生效') + ' · ' + rollback : write;
  }
  function followTask(title, method, r, opts, list) {
      if (S.taskUnsub) S.taskUnsub();
      S.activeTask = { id: r.task_id, title: title, method: method, phase: '已提交', state: 'running', wire: 'queued',
        list, stages: [], elapsed: 0, timeout: 0, logs: [], logExpanded: false, result: null, note: null };
      renderTaskBanner(); renderDirtyBar(); lockTaskButtons();
      S.taskUnsub = api.subscribeTask(r.task_id, (snap, err) => {
        const t = S.activeTask; if (!t || t.id !== r.task_id) return;
        if (!err && (snap.stale || !taskNames[snap.action] || r.action && r.action !== snap.action)) {
          if (S.taskUnsub) S.taskUnsub();
          err = {code:'E_UNKNOWN'};
        }
        if (err) {
          t.phase = err.code === 'E_TRANSPORT' ? '连接中断，等待重连' : snap?.stale ? snap.phase : '无法读取任务状态，结果待核对';
          if (err.code !== 'E_TRANSPORT') {
            if (err.code !== 'E_UNAVAILABLE') rememberTask(null);
            t.wire = t.state = 'failed'; t.statusUnknown = true; S.taskUnsub = null;
          }
          renderTaskBanner(); renderDirtyBar(); lockTaskButtons(); return;
        }
        if (opts.resume) {
          t.method = 'task_start_' + snap.action;
          list = t.list = snap.action === 'vps_nodes' && (list || snap.result?.action === 'list' || snap.list_stage_ms?.length > 0);
          t.title = list ? '读取服务器节点情况' : taskNames[snap.action];
        }
        t.stages = snap.list_stage_ms || [];
        t.phase = snap.phase; t.state = snap.state; t.wire = snap.wire_state;
        if (list && snap.state === 'running') t.phase = snap.wire_state === 'queued' ? '排队中' : '执行中';
        t.elapsed = list ? Math.round(t.stages.reduce((a,b)=>a+b,0)/1000) : snap.elapsed_s; t.timeout = snap.timeout_s; t.logs = snap.log_tail;
        if (snap.state !== 'running') {
          t.result = snap.result;
          t.reason = snap.reason; t.result_code = snap.result_code;
          if (snap.state === 'failed' && snap.reason) t.phase = snap.phase + ' · ' + reasonText(snap.reason);
          if (snap.state === 'ok' && ['apply','adopt','rollback'].includes(snap.action)) {
            const issue = snap.action === 'rollback' ? rollbackHint(snap.result) : commitHint(snap.result || {});
            if (issue) {
              t.caution = true;
              t.phase = snap.action === 'rollback' ? '已回滚 · ' + issue : issue;
            }
          }
          S.taskUnsub = null;
          rememberTask(null);
          if (snap.action === 'adopt' && snap.state !== 'ok') {
            const code = snap.result_code;
            const text = snap.wire_state === 'recovered' && code === 'APPLY_FAILED_RESTORED' ? '接管未完成，已恢复原配置' :
              ['ERROR','E_STALE'].includes(code) && snap.wire_state === 'failed' ? '接管未完成，未切换运行配置' : '接管未完成，恢复状态待核对';
            t.phase = text + (snap.reason ? ' · ' + reasonText(snap.reason) : '');
          }
          if (opts.resume && snap.action === 'vps_nodes') H.nodeResult(snap,t.title,snap.result?.action);
          if (opts.resume && snap.action === 'sub_update') {
            const {ok,pending,note}=H.subResult(snap);
            if (note) setTaskNote([{text:note,bad:!ok&&!pending,warn:pending}],t.id);
          }
          if (opts.resume && snap.action === 'apply') {
            if (snap.wire_state === 'recovered') S.lastFailure = snap.result;
            if (snap.result?.network_state === 'restricted') {
              t.caution = true; t.phase += ' · 专用组仍拒绝或未确认，已保留断联策略';
            }
          }
          if (snap.action === 'vps_renew') S.lastRenew = { result:snap.wire_result?.last_result, verification:snap.wire_result?.verification, state: snap.state, result_code: snap.result_code, reason: snap.reason, at: new Date().toISOString().slice(0, 16).replace('T', ' ') };
          /* v2.4.x: onDone runs at once (toasts, notes, dialogs); onRefreshed runs after the refresh and only
             while this task is still the one in the banner (a newer task or a closed banner stops it) */
          if (opts.onDone) opts.onDone(snap);
          refreshAfterTask({ keepDraft: !!opts.keepDraft && opts.keepDraft(snap) }).then(() => {
            if (!S.activeTask || S.activeTask.id !== r.task_id) return;
            if (opts.onRefreshed) opts.onRefreshed(snap);
            renderTaskBanner();
          });
        }
        renderTaskBanner(); renderDirtyBar(); lockTaskButtons();
        if (opts.onUpdate) opts.onUpdate(snap);
      }, list ? { poll: true } : undefined);
  }

  /* v2.4.x: a running task shows an indeterminate bar (the router reports no progress, only the
     log), the time so far and the latest log line; a finished one shows its end state: succeeded,
     failed, recovered (failed, restored), recovery_failed, timed_out */
  const TASK_END = { succeeded: ['ok', 'green'], recovered: ['warn', 'amber'], failed: ['fail', 'red'], recovery_failed: ['fail', 'red'], timed_out: ['fail', 'red'] };
  function renderTaskBanner() {
    const host = $('taskBannerHost');
    const t = S.activeTask;
    if (!t) { host.innerHTML = ''; return; }
    const run = t.state === 'running';
    const end = run ? ['run', 'gray'] : t.caution ? TASK_END.recovered : (TASK_END[t.wire] || (t.state === 'ok' ? TASK_END.succeeded : TASK_END.failed));
    const n = t.note;
    host.innerHTML =
      '<div class="task-banner ' + end[0] + '" data-wire="' + esc(t.wire || '') + '">' +
        '<div class="task-head">' +
          '<div class="task-title-row">' +
            '<span class="dot ' + end[1] + '"></span><strong>' + esc(t.title) + '</strong>' +
            '<span class="task-phase">' + esc(t.phase) + (t.elapsed ? ' · 已用 ' + t.elapsed + ' 秒' : '') + '</span>' +
          '</div>' +
          '<div class="task-actions">' +
            '<button type="button" class="btn ghost sm" id="btnToggleTaskLog">' + (t.logExpanded ? '收起脱敏日志' : '展开脱敏日志 (' + t.logs.length + ')') + '</button>' +
            (t.state !== 'running' ? '<button type="button" class="btn ghost sm" id="btnDismissTask">关闭</button>' : '') +
          '</div>' +
        '</div>' +
        (t.list ? '<ol class="task-stages">' + ['检查权限','上传并校验脚本','VPS 执行','取回结果'].map((label,i) => {
          const ms = t.stages[i], last = i === t.stages.length-1;
          if (ms == null) return '<li>' + label + ' · 未开始</li>';
          let state = '完成';
          if (last) {
            if (t.statusUnknown) state = '状态未知';
            else if (t.state === 'running') state = '进行中';
            else if (t.state !== 'ok') state = '失败';
            else if (t.result?.router_synced === false) state = '未同步';
          }
          return '<li>' + label + ' · ' + state + ' · ' + (ms / 1000).toFixed(2) + ' 秒</li>';
        }).join('')+'</ol>' : '') +
        (run ? '<div class="task-progress-track"><div class="task-progress-fill"></div></div>' : '') +
        (n && n.items.length ? '<div class="notice ' + n.cls + ' task-note" id="taskNote"><ul>' + n.items.map(x => '<li' + (x.bad ? ' class="bad"' : (x.warn ? ' class="warn"' : '')) + '>' + esc(x.text) + '</li>').join('') + '</ul></div>' : '') +
        (t.logExpanded ? '<div class="task-log-tail">' + esc(t.logs.join('\n')) + '</div>' : '') +
      '</div>';
    onClick('btnToggleTaskLog', () => { t.logExpanded = !t.logExpanded; renderTaskBanner(); });
    const d = $('btnDismissTask');
    if (d) d.addEventListener('click', () => { rememberTask(null); S.activeTask = null; renderTaskBanner(); });
  }
  /* v2.4.x: a lasting summary of a finished task in the banner (until closed); items: [{ text, bad }] */
  function setTaskNote(items, taskId) {
    const t = S.activeTask;
    if (!t || (taskId && t.id !== taskId)) return;
    items = items.filter(x => x && x.text);
    t.note = items.length ? { cls: items.some(x => x.bad) ? 'red' : (items.some(x => x.warn) || t.state !== 'ok' ? 'amber' : 'green'), items: items } : null;
    renderTaskBanner();
  }
  function taskRunning() { return !!(S.activeTask && S.activeTask.state === 'running'); }
  /* v2.1.3: buttons that start a task are locked while one runs (the page itself is not re-rendered) */
  function lockTaskButtons() { const on = taskRunning(); document.querySelectorAll('.btn-sub-update').forEach(b => { b.disabled = on; }); }

  /* ---------------------------------------------------------------- 8. dirty bar (template component) */
  /* v2.1.3: while a task runs (or an apply is being submitted) the bar stays visible but locked: a second
     check-and-apply or a discard during an apply would race the running transaction */
  function renderDirtyBar() {
    const host = $('dirtyBarHost');
    const n = dirtyCount();
    const busy = !!S.submitting || (taskRunning() && S.activeTask.method === 'task_start_apply');
    const pending = (S.audit?.not_applied || S.audit?.intent_drift) && !S.status?.pending_tx &&
      !S.audit.error && !['invalid','unmanaged'].includes(S.audit.mode) &&
      !(S.route === 'routes' && S.draft?.subs.length && S.audit.intent_drift);
    if ((!n && !busy && !pending && !S.changedLinks.size) || !S.draft || !api.isAuthed()) { host.innerHTML = ''; return; }
    const spof = relaySpof(S.draft);
    host.innerHTML =
      '<div class="dirty-bar">' +
        '<div class="dirty-bar-inner">' +
          '<div style="display:flex;align-items:center;gap:8px;min-width:0;">' +
            '<span class="dot amber"></span>' +
            '<span>' + (busy ? '正在生效，请等待完成…' : !n ? (S.changedLinks.size ? '订阅链接已保存，待生效' : '已保存，尚未生效') : '有 <strong>' + n + '</strong> 项修改未生效' + (spof ? ' · <span style="color:var(--amber);">含单点中转风险</span>' : '')) + '</span>' +
          '</div>' +
          '<div class="dirty-actions">' +
            (n && !busy ? '<button type="button" class="btn sm" id="previewChanges">变更预览</button>' : '') +
            (n || busy ? '<button type="button" class="btn sm" id="btnDiscardDraft"' + (busy ? ' disabled' : '') + '>放弃修改</button>' : '') +
            '<button type="button" class="btn primary sm" id="btnValidateApply"' + (busy || S.saving || taskRunning() ? ' disabled' : '') + '>' + (!n && pending && !busy ? '继续检查并生效' : '检查并生效') + '</button>' +
          '</div>' +
        '</div>' +
      '</div>';
    if($('previewChanges'))onClick('previewChanges',H.previewChanges);
    if ($('btnDiscardDraft')) onClick('btnDiscardDraft', () => {
      S.draft = clone(S.saved); S.staleDraft = false; S.routesMoreErr = false; S.routesMoreClosed = false;
      toast(S.changedLinks.size ? '已放弃草稿，已保存的订阅链接仍需生效' : '已放弃未生效修改');
      render();
    });
    onClick('btnValidateApply', () => openApplyModal());
  }

  const PRESETS = {
    standard: { zh: '标准网络', desc: '家宽稳定、延迟低：按配置的探测间隔检查线路', diff: ['探测间隔按配置（默认 300 秒）'] },
    weak: { zh: '弱网 / 高丢包', desc: '移动网络或高丢包链路：拉长探测间隔并放宽自动选优，减少误判切换', diff: ['探测间隔下限 600 秒', 'url-test 容差 100'] }
  };
  // Path data is defined here by the console, never supplied by the router.
  const marks = {
    overview:'M3 3H10V10H3ZM14 3H21V10H14ZM3 14H10V21H3ZM14 14H21V21H14Z',
    routes:'M3 7H21L16 2M21 7L16 12M21 17H3L8 12M3 17L8 22',
    inbound:'M4 13V5Q4 3 6 3H18Q20 3 20 5V13M2 14H8L10 17H14L16 14H22V21H2Z',
    maintenance:'M3 6H6M10 6H21M3 12H14M18 12H21M3 18H6M10 18H21M6 6A2 2 0 1 0 10 6A2 2 0 1 0 6 6M14 12A2 2 0 1 0 18 12A2 2 0 1 0 14 12M6 18A2 2 0 1 0 10 18A2 2 0 1 0 6 18',
    world:'M22 12A10 10 0 1 1 2 12A10 10 0 1 1 22 12M2 12H22M12 2Q4 12 12 22Q20 12 12 2',
    device:'M2 4H22V17H2ZM12 17V21M7 21H17',
    cloud:'M7 18H18A4 4 0 0 0 18 10A6 6 0 0 0 6 9A4.5 4.5 0 0 0 7 18Z',
    list:'M9 5H21M9 12H21M9 19H21M3 5H4M3 12H4M3 19H4',
    down:'M12 3V16M6 10L12 16L18 10M3 16V21H21V16',
    status: 'M2 12H7L10 4L14 20L17 12H22',
    memory: 'M5 5H19V19H5ZM9 9H15V15H9ZM9 2V5M15 2V5M9 19V22M15 19V22M2 9H5M2 15H5M19 9H22M19 15H22',
    check: 'M12 2L21 6V12Q21 18 12 22Q3 18 3 12V6ZM8 12L11 15L16 9',
    server: 'M3 4H21V10H3ZM3 14H21V20H3ZM7 7H8M7 17H8',
    restore: 'M3 10A9 9 0 1 1 5 18M3 4V10H9M12 7V12L15 14',
    entry: 'M12 4H20V20H12M3 12H15M10 7L15 12L10 17'
  };
  function mark(id) {
    return '<span class="sectionMark" aria-hidden="true">' + symbol(marks[id]) + '</span>';
  }
  function symbol(path) {
    return '<svg width="19" height="19" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="' + path + '"/></svg>';
  }
  function fieldLabel(id, label) {
    return '<div class="field"><label class="field-label" for="' + esc(id) + '">' + esc(label) + '</label>';
  }
  function errorSlot(id) {
    return '<div class="field-err" id="' + esc(id) + '" style="display:none;"></div>';
  }
  function saveButtons(id, label) {
    return '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="' + esc(id) + '">' + esc(label) + '</button>';
  }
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
  function freeRef(base) {
    const used = (r) => S.secrets.some(s => s.ref === r);
    if (!used(base)) return base;
    for (let n = 2; n < 100; n++) if (!used(base + '_' + n)) return base + '_' + n;
    return base + '_' + Date.now() % 100000;
  }
  function fmtAt(iso) {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    const z = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()) + ' ' + z(d.getHours()) + ':' + z(d.getMinutes());
  }
  /* ---------------------------------------------------------------- 11. apply flow (stepper modal) */
  function stepper(cur) {
    const names = ['1 预检', '2 确认', '3 应用'];
    return '<div class="stepper-h">' + names.map((n, i) => '<span class="pill' + (i + 1 === cur ? ' cur' : (i + 1 < cur ? ' green' : '')) + '">' + n + '</span>').join('') + '</div>';
  }

  function openApplyModal(startAt) {
    // getIntent can have a newer base revision while the matching audit
    // and draft comparison are pending. Never submit against that revision.
    if (S.status?.pending_tx) return toast('有未完成事务');
    if (S.saving || taskRunning() || S.submitting) return toast('正在处理，请稍候');
    if (verifiedRead !== refreshSeq) {
      if (!refreshing) refreshAfterTask();
      return toast('正在读取配置…');
    }
    if (S.staleDraft) {
      openModal('路由器上的配置已变化',
        '<div class="notice amber"><span>你有尚未保存的修改，而路由器上的配置在此期间被改过（例如另一个页面保存、导入或删除了节点）。直接保存会用你的版本覆盖那些变化。</span></div>',
        '<button type="button" class="btn" data-close id="stReview">回去核对</button><button type="button" class="btn primary" id="stDrop">放弃我的修改，使用路由器上的配置</button>',
        () => onClick('stDrop', () => { S.draft = clone(S.saved); S.staleDraft = false; closeModal(); toast('已改用路由器上的配置'); render(); }));
      return;
    }
    const draft = S.draft, d = clone(draft), base = verifiedRead, session = identity;
    let closed = false;
    function current() {
      if (closed || session !== identity) return false;
      if (base === refreshSeq && draft === S.draft && !diffCount(d,draft)) return true;
      closeModal();
      toast('路由器上的配置已变化');
      return false;
    }
    let report = null, cand = '', times = '', ack = false, saved = false, applying = false;
    let unsub = null;
    const spof = relaySpof(d);
    const risks = api.viaRisks(d);
    const nChanges = dirtyCount() + S.changedLinks.size;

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
      onClick('vrBack', closeModal);
      onClick('vrGo', renderPrecheck);
    }

    function renderPrecheck() {
      // A delayed confirmation of retained relay settings belongs to the
      // original draft, even if a refresh completed while it was open.
      if (!current()) return;
      $('modalBody').innerHTML = stepper(1) +
        '<div class="card-sub" style="margin-bottom:10px;">保存草稿并在沙箱中预检，尚未改动现网配置：</div>' +
        '<div class="step-list">' +
          '<div class="step-row active" id="pcS1"><span class="step-badge">1</span><span>保存意图并校验 Schema 与凭据引用</span></div>' +
          '<div class="step-row" id="pcS2"><span class="step-badge">2</span><span>拓扑检环与前置零自建复验</span></div>' +
          '<div class="step-row" id="pcS3"><span class="step-badge">3</span><span>内核语法预检</span></div>' +
        '</div><div id="pcErr"></div>';
      $('modalFoot').innerHTML = '<button type="button" class="btn" id="vaCancel">取消</button><button type="button" class="btn primary" disabled>预检中…</button>';
      onClick('vaCancel', closeModal);
      (async () => {
        try {
          const checking = !dirtyCount();
          S.saving = d;
          try {
            await api.setIntent(d, checking);
          } finally {
            if (S.saving === d) { S.saving = null; renderDirtyBar(); }
          }
          if (session !== identity) return;
          if (!checking && base === refreshSeq) {
            H.recordChanges(S.saved,d);
            S.saved = d; S.staleDraft = false;
          }
          saved = true;
          if (closed) { refreshAfterTask({keepDraft:true}); return; }
          if (!current()) return;
          const r = await api.startTask('task_start_sync', {});
          if (!current()) return;
          unsub = api.subscribeTask(r.task_id, (snap, err) => {
            if (!current()) return;
            if (err && err.code !== 'E_TRANSPORT') return showErrIn(err);
            $('pcErr').innerHTML = err ? errNotice(err) : '';
            if (err) return;
            if (snap.stale) return showErrIn({code:'E_UNAVAILABLE',message:snap.phase});
            const log = snap.log_tail.join('\n');
            const waiting = log.includes('[precheck:wait]') && !log.includes('[precheck:core]');
            const idx = waiting || log.includes('[precheck:core]') ? 3 : 2;
            const step = $('pcS3');
            if (step) step.lastElementChild.textContent = (waiting ? '等待内存释放' : '内核语法预检') +
              (idx === 3 && snap.state === 'running' ? ' · 已用 ' + snap.elapsed_s + ' 秒' : '');
            ['pcS1', 'pcS2', 'pcS3'].forEach((id, i) => {
              const el = $(id); if (!el) return;
              if (i < idx - 1 || snap.state === 'ok') { el.className = 'step-row done'; el.querySelector('.step-badge').textContent = '✓'; }
              else if (i === idx - 1) el.className = 'step-row active';
            });
            if (snap.state !== 'running') {
              if (snap.state !== 'ok') { showErrIn({ code: snap.result_code || 'SYNC_FAILED', message: reasonText(snap.reason) }, syncFailHtml(snap.log_tail), snap.log_tail); return; }
              const core = /precheck_core_ms=(\d+)/.exec(log), wait = /precheck_wait_ms=(\d+)/.exec(log);
              times = core ? ' · 等待内存释放 ' + ((wait ? wait[1] : 0) / 1000).toFixed(1) + ' 秒 · 内核语法预检 ' + (core[1] / 1000).toFixed(1) + ' 秒' : '';
              cand = snap.generation_id || (snap.result && snap.result.candidate) || '';
              api.query('render_report', { task_id: r.task_id }).then((rep) => { if (!current()) return; report = rep; cand = rep.generation_id || cand; renderConfirm(); }).catch(showErrIn);
            }
          });
        } catch (e) { showErrIn(e); }
      })();
    }
    function showErrIn(e, extra, logs) {
      if (!current()) return;
      const pe = $('pcErr');
      const path=e.path||e.errors?.[0]?.path||'';
      const inbound = /^inbound\b/.test(path);
      const hint = inbound ? '请在「外部回连」检查对应入口或网段' : '请在「线路与分流」修正字段';
      if (pe) pe.innerHTML = (extra ? extra : errNotice(e)) + (e.code === 'E_VALIDATION' ? '<div class="field-hint">' + hint + ' <span class="mono">' + esc(path) + '</span> 后重试。</div>' : '');
      const f = $('modalFoot'); if (f) f.innerHTML = '<button type="button" class="btn" id="vaCancel">关闭</button>';
      const c = $('vaCancel'); if (c) c.addEventListener('click', closeModal);
      if(f&&e.code==='E_VALIDATION'&&path){
        const jump=document.createElement('button');
        jump.className='btn primary';jump.textContent='定位修改';
        jump.onclick=()=>{
          closeModal();
          if (inbound) {
            S.entryPath = path;
            if (S.route === 'inbound') render();
            else document.querySelector('a[href="#/inbound"]').click();
            return;
          }
          if(S.route==='routes')H.locateField(path);
          else if(location.protocol==='about:'){document.querySelector('a[href="#/routes"]').click();H.locateField(path);}
          else {window.addEventListener('hashchange',()=>H.locateField(path),{once:true});location.hash='#/routes';}
        };
        f.append(jump);
      }
      const morePath = (p) => /^(general(?!\.(media_exits|default_landing_pool|low_cost_pool))|rule_sets)\b/.test(String(p || ''));
      if ((e && e.code === 'E_VALIDATION' && (morePath(e.path) || (Array.isArray(e.errors) && e.errors.some(x => morePath(x && x.path))))) ||
          (Array.isArray(logs) && logs.some(l => /smart_core_mismatch/.test(String(l))))) {
        S.routesMoreErr = true; S.routesMoreClosed = false;
        if (S.route === 'routes') render();
      }
    }

    function renderConfirm() {
      S.routesMoreErr = false;
      const n = nChanges;
      $('modalBody').innerHTML = stepper(2) +
        '<div class="notice green" style="margin-bottom:14px;">预检通过 · 候选代际 <strong class="mono">' + esc(cand) + '</strong>' + esc(times) + '</div>' +
        '<div class="table-wrap" style="margin-bottom:14px;"><table class="clean-table"><thead><tr><th style="width:130px;">变更维度</th><th>预检摘要</th></tr></thead><tbody>' +
          (hasCap('network_preset') ? '<tr><td>网络预设</td><td>' + esc((PRESETS[d.general.network_preset || 'standard'] || {}).zh || '—') + '</td></tr>' : '') +
          '<tr><td>上游订阅</td><td>' + (report.subs ? esc(report.subs) + ' 个订阅源' : '0 · 纯自建模式（无订阅兜底组）') + '</td></tr>' +
          '<tr><td>自建落地</td><td>' + esc(report.self_nodes) + ' 个节点 · ' + esc(report.self_pools) + ' 个落地池</td></tr>' +
          '<tr><td>外部回连</td><td>' + esc(report.listeners) + ' 个入口</td></tr>' +
          (report.findings.length ? '<tr><td>预检提醒</td><td>' + report.findings.map(f => '<div style="margin:0 0 6px;"><span class="pill ' + (f.severity === 'fail' ? 'red' : 'amber') + '" style="margin-right:6px;">' + esc(f.code) + '</span>' + esc(findingText(f.code)) + '</div>').join('') + '</td></tr>' : '') +
        '</tbody></table></div>' +
        (report.can_apply ? '' : '<div class="notice red" style="margin-bottom:10px;"><span>预检发现阻断项，无法应用；请先修正草稿。</span></div>') +
        (spof
          ? '<div class="notice amber" style="margin-bottom:10px;"><span><strong>中转单点风险：</strong>全部中转池经由同一个上游订阅，该订阅故障会同时中断所有中转线路。</span></div>' +
            '<label class="check-pill block" style="margin-bottom:12px;"><input type="checkbox" id="chkSpofAck"' + (ack ? ' checked' : '') + '><span>我已知晓中转单点风险，仍然应用</span></label>'
          : '') +
        '<div class="notice red"><span><strong>断网提醒：</strong>应用将重启代理内核，全屋网络会中断约 <strong>10–40 秒</strong>（视路由器性能与订阅数量）。若健康检查失败，将自动恢复到 <span class="mono">' + esc(S.generation || '应用前的配置') + '</span>（额外中断约 10–20 秒）。期间请勿关闭此页面或断电。</span></div>' +
        (hasCap('adopt') ? '<div class="field-hint" style="margin-top:8px;">只改订阅、节点、策略组或规则时，路由器会尝试不重启直接重新加载（不中断网络）；其余改动按上述方式重启。</div>' +
          '<label class="check-pill block" id="winWrap" style="margin-top:10px;"><input type="checkbox" id="chkWindow"' + (S.window ? ' checked' : '') + '><span>需要重启时，我确认现在是维护窗口</span></label>' : '');
      $('modalFoot').innerHTML = '<button type="button" class="btn" id="vaCancel2">取消</button>' +
        '<button type="button" class="btn primary" id="vaApplyNow"' + ((spof && !ack) || !report.can_apply ? ' disabled' : '') + '>确认应用' + (n ? '（' + n + ' 项改动）' : '') + '</button>';
      onClick('vaCancel2', closeModal);
      const ck = $('chkSpofAck');
      if (ck) ck.addEventListener('change', () => { ack = ck.checked; $('vaApplyNow').disabled = !ack || !report.can_apply; });
      const cw = $('chkWindow'); if (cw) cw.addEventListener('change', () => { S.window = cw.checked; $('winWrap').classList.toggle('sel', cw.checked); });
      onClick('vaApplyNow', () => {
        if (!current()) return;
        const params = cand ? { generation_id: cand } : {};
        if (S.window && hasCap('adopt')) params.confirm_window = '1';
        applying = true;
        S.submitting = true;
        closeModal();
        renderDirtyBar();
        runTask('应用配置 ' + cand, 'task_start_apply', params, {
          keepDraft: (snap) => !!(snap.result && snap.result.code === 'APPLY_FAILED_RESTORED'),
          onDone: (snap) => {
            if (snap.result && snap.result.code === 'APPLY_FAILED_RESTORED') {
              S.lastFailure = snap.result;
              openAttribution(snap.result);
            } else {
              S.lastFailure = null;
              if (snap.state === 'ok') {
                const info = snap.result || {};
                const note = info.network_state === 'restricted' ? '专用组仍拒绝或未确认，已保留断联策略' : '';
                const issue = commitHint(info);
                toast([issue || '已应用 ' + cand, note, info.source_issue].filter(Boolean).join(' · '));
              }
              else if (snap.reason && REASON_ZH[snap.reason]) openModal('应用未成功 · 需要人工处理',
                '<div class="notice red"><span><strong>' + esc(snap.result_code || snap.state) + '</strong>：' + esc(reasonText(snap.reason)) + '</span></div>' +
                '<div class="field-hint" style="margin-top:8px;">未完成事务的记录已保留，可在「维护与同步 → 快照与回滚」中重试回滚。</div>',
                '<button type="button" class="btn primary" data-close>知道了</button>');
              else toast('应用未成功：' + (snap.result_code || snap.state) + (snap.reason ? ' · ' + reasonText(snap.reason) : ''));
            }
          }
        }).catch(showError).then(() => { S.submitting = false; renderDirtyBar(); }); /* the running task keeps the bar locked from here */
      });
    }

    openModal('检查并生效', '', '', () => {
      if (risks.length) renderViaRisk(); else renderPrecheck();
    }, () => {
      closed = true;
      if (unsub) unsub();
      if (saved && !applying && identity === session) refreshAfterTask();   // saved (and maybe synced) but not applied: re-read audit
    });
  }

  function openAttribution(f) {
    const a = f.attribution;
    const status = f.network_state === 'verified' ? '日常出口和 DNS 已验证。' :
      f.network_state === 'restricted' ? '日常出口和 DNS 已验证，专用组仍拒绝或未确认。' : '尚未确认网络恢复，请检查出口和 DNS。';
    openModal('应用失败 · 已退回上次配置',
      '<div class="notice red" style="margin-bottom:12px;"><span>已退回上次配置。' + esc(status) + '你的草稿已保留。</span></div>' +
      (rollbackHint(f)?'<div class="notice amber">'+esc(rollbackHint(f))+'</div>':'') +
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
        onClick('atClose', closeModal);
        onClick('atEdit', () => { closeModal(); location.hash = '#/routes'; });
      });
  }

  /* v2.1.3: byte counts and dates for the subscription status line */
  function fmtBytes(n) {
    if (!(n >= 0)) return '—';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)) + ' ' + u[i];
  }
  function fmtDay(sec) {
    const d = new Date(sec * 1000), z = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate());
  }

  /* ---------------------------------------------------------------- v2.1.2: shared namespace for the page files
     (page-*.js, loaded after this file). api / transport are getters: routeB() replaces them. */
  const H = window.HomeNetUI = window.HomeNetUI || {};
  H.loadVPS = () => side.vps ||= loadVPS(side);
  Object.defineProperty(H, 'api', { get: () => api });
  Object.defineProperty(H, 'transport', { get: () => transport });
  Object.assign(H, { withSave, validHost, validPort, validSecretURL, patOk, all: selector => document.querySelectorAll(selector), mark, symbol, onClick, fieldLabel, errorSlot, saveButtons, setTaskNote, fmtBytes, fmtDay, $, Api, PRESETS, PROTO_ZH, REGION_ZH, ROLE_ZH, S, auditState, capList, caps, clone, closeModal, copyText, diffCount, driftLines, errNotice, errText, esc, fieldHtml, fieldRead, findingText, fmtAt, formRead, freeRef, hasCap, openApplyModal, openAttribution, openModal, reasonText, refreshAfterTask, relaySpof, render, runTask, secretOf, showError, taskRunning, techDetails, toast });

  /* ---------------------------------------------------------------- 18. router + render */
  // Relative to app.js, including LuCI's same-origin srcdoc. No script name
  // comes from a URL or input. Keep a successful half if the other has to retry.
  const scriptURL = document.currentScript?.src;
  let loadingInbound;
  function loadInbound() {
    $('viewHost').innerHTML='<div class="card" role="status">正在读取配置…</div>';
    if (loadingInbound) return loadingInbound;
    const load = (file, ready) => ready() || new Promise((resolve,reject) => {
      const script=document.createElement('script');
      script.src = new URL(file,scriptURL).href;
      script.onload = () => ready() ? resolve() : script.onerror();
      script.onerror = () => { script.remove(); reject(); };
      document.head.appendChild(script);
    });
    const current=()=>S.route==='inbound' && api.isAuthed();
    return loadingInbound = Promise.allSettled([
      load('qr.js',()=>window.OfflineQR && window.portableProfile),
      load('page-inbound.js',()=>H.renderInbound)
    ]).then(results=>{
      loadingInbound=null;
      if (!current()) return;
      if (results.every(x=>x.status==='fulfilled')) return render();
      $('viewHost').innerHTML='<div class="card" role="alert">回连页面加载失败 <button class="btn sm" id="retryInbound">重试</button></div>';
      onClick('retryInbound',render);
    });
  }
  const ROUTES = { overview: () => H.renderOverview(), routes: () => H.renderRoutes(), inbound: () => H.renderInbound(), maintenance: () => H.renderMaintenance() };

  let shortcut = '';
  function navigation() {
    document.querySelectorAll('.nav-tab').forEach(a => {
      const key = a.dataset.tab, active = key === S.route;
      if (!a.querySelector('svg')) a.insertAdjacentHTML('afterbegin', symbol(marks[key]));
      a.classList.toggle('active', active);
      if (active) a.setAttribute('aria-current','page'); else a.removeAttribute('aria-current');
    });
    $('pageTitle').textContent = ({overview:'网络概览',routes:'线路与分流',inbound:'外部回连',maintenance:'维护与同步'})[S.route];
    const d = S.draft, rail = $('railLinks');
    if (!d || H.unmanaged()) { rail.replaceChildren(); return; }
    const entries = [['sources','cloud','上游订阅',d.subs],['poolList','server','落地池',d.self_pools],['ruleDetails','list','自定义规则',d.custom_rules]];
    if (!rail.firstChild) {
      rail.innerHTML = '<div>常用入口</div>' + entries.map(([key,icon,label]) =>
        '<button type="button" data-short="'+key+'">'+symbol(marks[icon])+'<span>'+label+'</span><small></small></button>').join('');
      rail.onclick = e => {
        const link=e.target.closest('button');if(!link)return;
        shortcut=link.dataset.short;
        if (S.route==='routes') revealShortcut();
        else document.querySelector('[data-tab="routes"]').click();
      };
    }
    rail.querySelectorAll('small').forEach((item,i)=>{item.textContent=entries[i][3].length;});
  }
  function revealShortcut() {
    if(!shortcut)return;
    const el=shortcut==='sources'?document.querySelector('.sources'):$(shortcut);
    shortcut='';
    if(el){if(el.tagName==='DETAILS') el.open=true;el.scrollIntoView({block:'start'});}
  }
  function render() {
    navigation();
    if (!api.isAuthed() || !S.status || !S.saved) {
      $('viewHost').innerHTML = '<div class="card"><div class="card-sub">请先登录以读取路由器状态。</div></div>';
      renderDirtyBar();
      return;
    }
    if (!S.draft) S.draft = clone(S.saved);
    if (H.unmanaged()) { H.renderOnboarding(); renderDirtyBar(); renderBrand(); return; }
    if (S.route === 'inbound' && (!H.renderInbound || !window.OfflineQR || !window.portableProfile)) {
      renderDirtyBar(); renderBrand();
      return loadInbound();
    }
    if (S.route === 'maintenance' && !side.ready) {
      $('viewHost').innerHTML = '<div class="card" role="status">正在读取配置…</div>';
      renderDirtyBar(); renderBrand();
      return side.maintenance ||= loadMaintenance(side);
    }
    if (S.route === 'routes' && hasCap('sub_update')) side.sub ||= H.subRefresh();
    (ROUTES[S.route] || H.renderOverview)();
    if (S.route === 'inbound' && S.entryPath) {
      const path = S.entryPath;
      delete S.entryPath;
      const n = /^inbound\.listeners\[(\d+)\]/.exec(path);
      const target = n ? document.querySelectorAll('.btn-edit-ln')[Number(n[1])] :
        $(path.startsWith('inbound.lan_allow') ? 'btnLanAllow' : 'chkInbound');
      (target || $('btnAddLn')).focus();
    }
    renderDirtyBar();
    renderBrand();
    if (S.route === 'routes') return side.sub;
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
  function prefs(open) {
    $('preferences').classList.toggle('shown', open);
    $('prefs').setAttribute('aria-expanded', String(open));
  }
  onClick('prefs', () => prefs(!$('preferences').classList.contains('shown')));
  function dismissMenus(e) {
    document.querySelectorAll('.morepop[open]').forEach(menu => {
      if (e.type === 'keydown' || !menu.contains(e.target)) menu.open = false;
    });
    if (e.type === 'keydown' || !e.target.closest('#prefs,#preferences')) prefs(false);
  }
  document.addEventListener('click', dismissMenus);
  document.addEventListener('keydown', e => { if (e.key === 'Escape') dismissMenus(e); });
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
    try { history.replaceState(history.state, '', '#/' + S.route); } catch (_) { /* about:srcdoc may refuse */ }
    closeModal(); render(); window.scrollTo(0, 0); revealShortcut();
  });
  window.addEventListener('hashchange', () => {
    rememberTask(taskRunning() ? S.activeTask.id : null);
    S.route = parseHash().route;
    closeModal();
    render();
    window.scrollTo(0, 0); revealShortcut();
  });

  /* ---------------------------------------------------------------- 20. boot
     v2.1.2: runs once every page file (page-*.js, after this file in index.html) has registered,
     i.e. on DOMContentLoaded; scripts are classic and in order, so they have all run by then. */
  const boot = async function boot() {
    applyTheme();
    S.route = parseHash().route;
    if (!HOST && await Api.detectRoute() === 'b') useRouteB();
    render();
    if (HOST && api.isAuthed()) { renderSession(); await loadAll(); } else openLogin(false);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else setTimeout(boot, 0);
})();
