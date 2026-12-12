/* SPDX-License-Identifier: GPL-3.0-or-later */
/* HomeNet web console · page-routes.js: the routes page (v2.1.2 split of app.js).
   Shared helpers and state come from window.HomeNetUI (app.js, loaded first); this file
   registers its own entry points there. Behaviour is unchanged from the single file. */
(function () {
  'use strict';
  const H = window.HomeNetUI;
  const { $, PRESETS, REGION_ZH, ROLE_ZH, S, capList, closeModal, esc, fieldHtml, fmtAt, fmtBytes, fmtDay, formRead, hasCap, openModal, relaySpof, render, runTask, secretOf, showError, toast } = H;

  /* ---------------------------------------------------------------- 10. PAGE routes */
  /* v4 defaults that apply to every preset (compiler constants, not preset-specific) */
  const V4_DEFAULTS = ['延迟加载', '5 秒超时', '失败 5 次切换', '错峰探测'];

  /* table-driven form fields (shared by the general / inbound / Nezha forms).
     spec: { k, label, t: 'bool'|'enum'|'int'|'text'|'lines', opts?, min?, max?, hint?, text? }
     Options of an enum come from intent_get enums (the backend's closed tables). */
  /* read one field back; returns { v } or { err } */
  /* read a whole spec; shows per-field errors; null when any field is invalid */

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

  /* ---------------------------------------------------------------- v2.1.3: subscription status + manual update
     What the running core reports per subscription (sub_status): nodes / online, last update, traffic and
     expiry when the provider sends them. 立即更新 re-fetches one subscription through the core controller
     (task_start_sub_update): no restart, the current nodes stay if the fetch fails. The core also refreshes
     every subscription on its own every 24 h. */
  const SUB_WARN_DAYS = 7, SUB_WARN_LEFT = 0.1;
  function subBusy() { return !!(S.activeTask && S.activeTask.state === 'running'); }
  function subLine(id) {
    if (!hasCap('sub_update')) return '';
    const st = S.subStatus;
    /* v2.4.5: keep the row when the first read failed, so the poll can fill it in later */
    if (!st || !st.available) return '<div class="item-meta sub-status" id="subSt_' + esc(id) + '"><span class="pill">状态暂不可读</span> 代理内核未运行或控制器不可达</div>';
    const s = (st.subs || []).find(x => x.id === id);
    if (!s) return '<div class="item-meta sub-status" id="subSt_' + esc(id) + '"><span class="pill amber">尚未生效</span> 保存并生效后才会拉取这个订阅</div>';
    const pills = [], parts = [];
    parts.push('节点 ' + s.nodes + '（在线 ' + s.alive + '）');
    parts.push(s.updated_at ? '更新于 ' + fmtAt(s.updated_at) : '尚未拉取成功');
    if (s.total > 0) {
      const used = Math.max(0, (s.upload > 0 ? s.upload : 0) + (s.download > 0 ? s.download : 0)), left = Math.max(0, s.total - used);
      parts.push('已用 ' + fmtBytes(used) + ' / ' + fmtBytes(s.total));
      if (left / s.total <= SUB_WARN_LEFT) pills.push(['amber', '流量即将用完']);
    }
    if (s.expire > 0) {
      const days = Math.floor((s.expire * 1000 - Date.now()) / 86400000);
      parts.push('到期 ' + fmtDay(s.expire));
      if (days < 0) pills.push(['red', '已过期']);
      else if (days <= SUB_WARN_DAYS) pills.push(['amber', days + ' 天后到期']);
    }
    if (s.nodes === 0) pills.push(['red', '没有节点']);
    /* v2.4.x: a compact traffic bar when the provider reports a total (amber below 10 % left) */
    let bar = '';
    if (s.total > 0) {
      const used = Math.max(0, (s.upload > 0 ? s.upload : 0) + (s.download > 0 ? s.download : 0));
      bar = '<div class="bar-track sub-bar"><div class="bar-fill' + ((s.total - used) / s.total <= SUB_WARN_LEFT ? ' amber' : '') + '" style="width:' + Math.min(100, Math.round(used / s.total * 100)) + '%;"></div></div>';
    }
    return '<div class="item-meta sub-status" id="subSt_' + esc(id) + '">' + pills.map(p => '<span class="pill ' + p[0] + '">' + esc(p[1]) + '</span> ').join('') + esc(parts.join(' · ')) + bar + '</div>';
  }
  /* v2.4.5: while the routes page is open, re-read the subscription status on its own so the
     numbers (online nodes, traffic, expiry) do not stay frozen from the moment the page loaded.
     Read-only and silent: only sub_status is queried (never a task, never prompts for re-login
     when a session expired in the background), and polling pauses after 4 min without user
     activity so rpcd's 5 min idle session timeout still works when the page is left unattended. */
  const SUB_POLL_MS = 45000, SUB_IDLE_MS = 240000;
  let subPoll = 0, subPollBusy = false, subActiveAt = Date.now(), subAuthDead = false, subEpoch = 0;
  let subFails = 0, subLastOk = 0;   // v3.0.x: remember when the console last read the status
  function hhmm(ts) { const d = new Date(ts), z = (n) => (n < 10 ? '0' : '') + n; return z(d.getHours()) + ':' + z(d.getMinutes()); }
  function subStale() {
    const el = $('subStale');
    if (!el) return;
    const show = subFails >= 2 && subLastOk > 0 && !document.hidden && S.route === 'routes';
    el.style.display = show ? '' : 'none';
    if (show) el.textContent = '当前显示的是 ' + hhmm(subLastOk) + ' 读取的状态';
  }
  async function subRefresh() {
    if (!hasCap('sub_update') || subPollBusy || subAuthDead || document.hidden) return;
    if (Date.now() - subActiveAt >= SUB_IDLE_MS) return;     // unattended: let the rpcd session expire naturally
    if (S.activeTask && S.activeTask.state === 'running') return;
    if (S.route !== 'routes') return;                        // the routes page is not on screen
    if (!H.api.isAuthed() || !S.draft) return;
    const ep = subEpoch;
    subPollBusy = true;
    try {
      const st = await H.api.query('sub_status', null, { silent: true });
      if (ep !== subEpoch) return;                           // finished after logout / re-login
      if (!subRecordRead(st)) return;
      (S.draft.subs || []).forEach(ap => {
        const el = $('subSt_' + ap.id), html = subLine(ap.id);
        if (el && html) el.outerHTML = html;
      });
    } catch (e) {
      if (ep !== subEpoch) return;                           // stale failure from an earlier session
      subRecordRead(null);
      if (e && e.code === 'E_AUTH') subAuthDead = true;      // wait for a user-initiated action to ask for re-login
    }
    finally { if (ep === subEpoch) subPollBusy = false; }    // one bad read must not stop the poll
  }
  function subMarkActive() {
    const now = Date.now(), wasIdle = now - subActiveAt >= SUB_IDLE_MS;
    subActiveAt = now;
    if (wasIdle && now - (S.subReadAt || 0) >= SUB_POLL_MS) subRefresh();
  }
  ['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach(ev => document.addEventListener(ev, subMarkActive, { passive: true }));
  window.addEventListener('hashchange', subMarkActive);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    subActiveAt = Date.now();
    subStale();
    if (subActiveAt - (S.subReadAt || 0) >= SUB_POLL_MS) subRefresh();
  });
  function subRecordRead(st) {
    S.subReadAt = Date.now();
    if (st && st.available) {
      S.subStatus = st;
      subLastOk = S.subReadAt;
      subFails = 0;
    } else subFails++;
    subStale();
    return !!(st && st.available);
  }
  function subResetReads() { serviceStatus = null; serviceRead = 0; serviceBusy = false; ++serviceEpoch; S.subStatus = null; S.subReadAt = 0; subFails = 0; subLastOk = 0; }
  function subPollStart() { ++subEpoch; subPollBusy = false; subActiveAt = Date.now(); subAuthDead = false; if (!subPoll) subPoll = setInterval(subRefresh, SUB_POLL_MS); }
  function subPollStop() { ++subEpoch; subPollBusy = false; subResetReads(); if (subPoll) { clearInterval(subPoll); subPoll = 0; } }
  subPollStart();
  function subUpdate(id) {
    const ap = S.draft.subs.find(a => a.id === id) || { label: id };
    runTask('更新订阅 ' + ap.label, 'task_start_sub_update', { sub: id }, {
      onDone: (snap) => { toast(snap.state === 'ok' ? '订阅已更新：' + ap.label : '订阅更新失败，现有节点保持不变：' + ap.label); }
    }).catch(showError);
  }

  // MetaCubeX geosite directory. Service assignments are stored in the intent draft.
  const { serviceCatalog, brands } = window.HomeNetServiceData;
  const serviceTitles = {
    openai: 'OpenAI',
    anthropic: 'Anthropic',
    paypal: 'PayPal',
    youtube: 'YouTube',
    netflix: 'Netflix',
    spotify: 'Spotify',
    github: 'GitHub',
    google: 'Google',
    telegram: 'Telegram',
    microsoft: 'Microsoft',
    apple: 'Apple',
    bilibili: '哔哩哔哩',
    onedrive: 'OneDrive',
    'google-gemini': 'Google Gemini',
    'github-copilot': 'GitHub Copilot',
    'apple-music': 'Apple Music',
    twitter: 'X（Twitter）',
    xai: 'xAI',
  };
  const serviceDefaults = {
    openai: 'AI',
    anthropic: 'AI',
    paypal: 'HQ_IP',
    youtube: 'YOUTUBE',
    netflix: 'NETFLIX',
    spotify: 'STREAM',
    github: 'PROXY',
    google: 'PROXY',
    telegram: 'PROXY',
    microsoft: 'DIRECT_FIRST',
    apple: 'DIRECT_FIRST',
    bilibili: 'DIRECT',
  };
  function element(tag, cls, txt) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt) n.textContent = txt;
    return n;
  }
  function button(txt, fn) {
    const b = element('button', 'btn ghost sm', txt);
    b.type = 'button';
    b.onclick = fn;
    return b;
  }

  const serviceName = id => serviceTitles[id] || id;
  // Only IDs and the service draft go to the read-only Go planner.
  async function servicePlan(d, target, routes, parent = '') {
    const plan = { target, routes, parent, profile: d.general.rule_profile || 'standard',
      pools: d.self_pools.map(p => p.id) };
    const result = await H.api.query('service_rules', { plan }, { silent: true });
    if (!result?.conflicts || !result.take) throw new Error('服务接管检查不可用');
    return result;
  }
  function mountServices(key) {
    const d = S.draft;
    if (!hasCap('service_routes')) return () => {};
    const base = (id) => serviceDefaults[id] || '';
    const owner = (id) => d.service_routes[id] || base(id);
    const label = (t) =>
      t === 'pool:' ? $('poolLabel').value.trim() || '新落地池' : t ? ruleTargetText(d, t) : '默认规则';
    const title = serviceName;
    const catalog = serviceCatalog;
    const container = document.getElementById('modalBody');
    const section = element('div', 'field svc-section');
    const pending = new Map();

    const effective = id => pending.has(id) ? pending.get(id) : owner(id);
    const selected = id => effective(id) === key;
    const common = [
      ['AI', ['openai', 'anthropic', 'google-gemini', 'github-copilot', 'cursor', 'xai']],
      ['影音', ['youtube', 'netflix', 'spotify', 'bilibili', 'apple-music', 'tiktok']],
      ['通讯', ['telegram', 'discord', 'twitter']],
      ['平台与支付', ['microsoft', 'apple', 'google', 'github', 'paypal', 'onedrive']],
      ['游戏', ['steam', 'epicgames', 'nintendo']],
    ];
    const enabled = id => d.general.rule_profile !== 'minimal' || !['youtube', 'netflix', 'spotify'].includes(id);
    const all = catalog.flatMap(([, ids]) => ids).filter(enabled);
    const commonIds = new Set(common.flatMap(([, ids]) => ids));
    const summaries = [];
    const settings = element('details');
    const summary = element('summary');
    const pool = key.startsWith('pool:');
    const describe = () => {
      summary.textContent = pool
        ? '成员与策略  ·  ' + document.querySelector('#poolStrategy').selectedOptions[0].textContent
        : '全部落地池失效时  →  ' + (document.querySelector('#useReject').checked ? '直接拒绝' : '改走代理出口');
    };
    settings.append(summary, ...container.childNodes);
    container.append(settings, section);
    settings.open = key === 'pool:';
    settings.onchange = describe;
    describe();
    const headline = element('strong', 'field-label');
    const tree = element('div');
    const note = element('div', 'field-hint change-note');
    note.setAttribute('aria-live', 'polite');
    document.getElementById('modalFoot').prepend(note);
    const tools = element('div', 'svc-tools');
    tools.append(headline);
    section.append(tools);
    if (pool)
      section.append(
        element('div', 'field-hint', '直接分给此池的服务只用池内节点，全池失效时跳过原组的回落或拒绝设置。'),
      );
    const exceptions = element('div', 'svc-exceptions');
    const saveButton = document.querySelector(pool ? '#poolSave' : '#useSave');
    note.before(exceptions);
    section.append(tree);
    saveButton.addEventListener('click', () => {
      queueMicrotask(() => {
        if (settings.querySelector('.field-err:not([style*="display: none"])')) settings.open = true;
      });
    });
    function setOwner(id, value) {
      if (value === owner(id)) pending.delete(id);
      else pending.set(id, value);
    }
    function toggle(id, on) {
      if (on === selected(id)) return;
      if (!on && owner(id) !== key) {
        pending.delete(id);
        return;
      }
      setOwner(id, on ? key : base(id) === key ? 'PROXY' : base(id));
    }
    const current = element('div', 'field-hint');
    tree.append(current);
    const more = element('details');
    const search = element('input', 'input');
    search.type = 'search';
    search.placeholder = '查找服务名称';
    search.setAttribute('aria-label', '查找更多服务');
    const categoryFilter = element('select', 'select');
    categoryFilter.setAttribute('aria-label', '更多服务分类');
    categoryFilter.add(new Option('所有分类', ''));
    for (const [name] of catalog) categoryFilter.add(new Option(name, name));
    const results = element('div');
    let offset = 0;
    function renderMore() {
      if (!more.open) return;
      results.replaceChildren();
      const query = search.value.trim().toLowerCase();
      const ids = catalog
        .filter(([name]) => !categoryFilter.value || name === categoryFilter.value)
        .flatMap(([, items]) => items)
        .filter(id => enabled(id) && (query || categoryFilter.value || !commonIds.has(id)) && (id + ' ' + title(id)).toLowerCase().includes(query));
      const page = ids.slice(offset, offset + 10);
      results.append(
        element(
          'div',
          'field-hint',
          ids.length ? offset + 1 + '–' + (offset + page.length) + ' / ' + ids.length : '没有匹配的扩展服务',
        ),
      );
      for (const id of page) {
        const row = element('div', 'item-row'),
          field = element('label', 'check-pill'),
          box = element('input');
        box.type = 'checkbox';
        box.checked = selected(id);
        box.dataset.service = id;
        box.onchange = () => {
          toggle(id, box.checked);
          refresh();
        };
        field.append(box, document.createTextNode(title(id)));
        row.append(field, element('span', 'item-meta', label(effective(id))));
        results.append(row);
      }
      if (offset)
        results.append(
          button('上一页', () => {
            offset -= 10;
            renderMore();
          }),
        );
      if (offset + 10 < ids.length)
        results.append(
          button('下一页', () => {
            offset += 10;
            renderMore();
          }),
        );
    }
    search.oninput = categoryFilter.onchange = () => {
      offset = 0;
      renderMore();
    };
    more.ontoggle = renderMore;
    more.append(element('summary', '', '更多服务'), search, categoryFilter, results);
    let checkVersion = 0;
    async function checkExceptions() {
      const version = ++checkVersion;
      exceptions.replaceChildren();
      const routes = { ...d.service_routes };
      for (const [id, to] of pending) {
        if (to) routes[id] = to;
        else delete routes[id];
      }
      // Opening the editor must never block a strategy-only change.
      saveButton.disabled = pending.size > 0;
      if (!pending.size && !Object.values(routes).includes(key)) return;
      try {
        const plan = await servicePlan(d, key, routes);
        if (version !== checkVersion || !exceptions.isConnected) return;
        saveButton.disabled = false;
        const children = Object.entries(plan.conflicts);
        if (!children.length) return;
        const names = children.map(([id, parent]) =>
          title(parent) + ' 下的 ' + title(id) + ' → ' + label(effective(id)));
        const take = button('一并接管 ' + children.length + ' 项', () => {
          for (const [id, value] of Object.entries(plan.take)) setOwner(id, value);
          refresh();
        });
        exceptions.append(element('span', '', '保存时保留例外 · ' + names.join('、')), take);
      } catch (_) {
        if (version !== checkVersion || !exceptions.isConnected) return;
        exceptions.append('服务接管检查失败', button('重试', checkExceptions));
      }
    }
    function refresh() {
      const active = all.filter(selected);
      const extras = active.filter((id) => !commonIds.has(id));
      current.replaceChildren();
      if (extras.length) {
        current.append(document.createTextNode('其他已选 '));
        const showSelected = (limit) => {
          for (const id of extras.slice(0, limit))
            current.append(
              button(title(id) + ' ×', () => {
                toggle(id, false);
                refresh();
              }),
            );
          if (extras.length > limit)
            current.append(
              button('展开其余 ' + (extras.length - limit) + ' 项', () => {
                current.replaceChildren();
                showSelected(extras.length);
              }),
            );
        };
        showSelected(6);
      }
      renderMore();
      for (const s of summaries) {
        const n = s.ids.filter(selected).length;
        s.box.checked = n === s.ids.length;
        s.box.indeterminate = n > 0 && n < s.ids.length;
        s.count.textContent = n + ' / ' + s.ids.length;
        for (const [id, box] of s.rows) {
          box.checked = selected(id);
          box.parentElement.title = title(id) + ' · ' + label(effective(id));
        }
      }
      headline.textContent = '适用服务　已选 ' + active.length + ' 项';
      undo.hidden = !pending.size;
      checkExceptions();
      const moves = [...pending].filter(([id, to]) => to === key && owner(id) &&
        (d.service_routes[id] || ['AI', 'HQ_IP'].includes(owner(id))));
      saveButton.textContent = moves.length ? '接管并保存到草稿' : '保存到草稿';
      const changes = [...pending]
        .slice(0, 2)
        .map(([id, to]) => title(id) + '：' + label(owner(id)) + ' → ' + label(to));
      note.replaceChildren();
      if (changes.length) {
        note.append('待保存 ' + pending.size + ' 项 · ' + changes.join('；'));
        if (pending.size > 2) {
          const detail = element('details');
          detail.append(element('summary', '', '查看其余 ' + (pending.size - 2) + ' 项'));
          for (const [id, to] of [...pending].slice(2))
            detail.append(element('div', '', title(id) + '：' + label(owner(id)) + ' → ' + label(to)));
          note.append(detail);
        }
      }
    }
    for (const [category, items] of common) {
      const ids = items.filter(id => all.includes(id));
      if (!ids.length) continue;
      const group = element('div', 'quick'),
        head = element('label', 'category'),
        check = element('input');
      check.type = 'checkbox';
      check.dataset.group = category;
      check.setAttribute('aria-label', '全选' + category);
      const count = element('small');
      head.append(check, document.createTextNode(' ' + category), count);
      const choices = element('div', 'choices'),
        rows = new Map();
      for (const id of ids) {
        const field = element('label', 'check-pill'),
          box = element('input');
        box.type = 'checkbox';
        box.dataset.service = id;
        box.onchange = () => {
          toggle(id, box.checked);
          refresh();
        };
        const short = {
          'google-gemini': 'Gemini',
          'github-copilot': 'Copilot',
          twitter: 'X',
          steam: 'Steam',
          epicgames: 'Epic Games',
          nintendo: 'Nintendo',
          tiktok: 'TikTok',
          discord: 'Discord',
          cursor: 'Cursor',
        };
        const logo = element('img', 'brand-icon');
        logo.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(brands[id]);
        logo.alt = '';
        logo.classList.toggle(
          'mono',
          [
            'openai',
            'anthropic',
            'github-copilot',
            'cursor',
            'xai',
            'twitter',
            'apple',
            'github',
            'epicgames',
            'tiktok',
          ].includes(id),
        );
        field.append(box, logo, element('span', 'brand-name-label', short[id] || title(id)));
        choices.append(field);
        rows.set(id, box);
      }
      summaries.push({ ids, box: check, count, rows });
      check.onchange = () => {
        for (const id of ids) toggle(id, check.checked);
        refresh();
      };
      group.append(head, choices);
      tree.append(group);
    }
    const undo = button('撤销勾选', () => {
      pending.clear();
      refresh();
    });
    const reset = button('恢复本组默认', () => {
      for (const id of all) if (selected(id) || base(id) === key) setOwner(id, base(id));
      refresh();
    });
    tools.append(undo, reset);
    tree.append(more);
    refresh();
    return (finalKey) => {
      for (const [id, value] of pending) {
        const to = value === 'pool:' ? finalKey : value;
        if (to === base(id)) delete d.service_routes[id];
        else d.service_routes[id] = to;
      }
    };
  }
  function assignedServices(d) {
    return [...new Set([...Object.keys(serviceDefaults), 'onedrive', ...Object.keys(d.service_routes || {})])].map(id =>
      [id, serviceTitles[id] || id, serviceDefaults[id] || '']);
  }
  function serviceSummary(d, target) {
    const names = assignedServices(d).filter(([id, , def]) => (d.service_routes[id] || def) === target).map(row => row[1]);
    return names.length ? names.slice(0, 3).join('、') + (names.length > 3 ? ' 等 ' + names.length + ' 项' : '') : '未分配服务';
  }
  let serviceStatus, serviceEpoch = 0, serviceRead = 0, serviceBusy = false;
  function serviceTime(key) {
    if (!serviceStatus) return '读取中';
    if (!serviceStatus.available) return '状态不可用';
    const providers = serviceStatus.providers || {};
    if (!(key in providers)) return '未加载';
    return providers[key] ? fmtAt(providers[key]) : '更新时间未知';
  }
  function serviceTimes(id) {
    const via = serviceStatus?.covered?.[id];
    return '<span>域名</span> · ' + (via ? esc('由 ' + serviceName(via) + ' 覆盖 · ') : '') +
      esc(serviceTime((via || id) + '_domain')) +
      (id === 'telegram' ? ' / IP · ' + esc(serviceTime('telegram_ip')) : '');
  }
  async function refreshServiceStatus() {
    if (serviceBusy) return;
    const epoch = serviceEpoch;
    serviceBusy = true;
    try { const st = await H.api.query('service_rules', null, { silent: true }); if (epoch === serviceEpoch) serviceStatus = st; }
    catch (_) { if (epoch === serviceEpoch) serviceStatus = { available: false }; }
    finally {
      if (epoch === serviceEpoch) {
        serviceBusy = false;
        serviceRead = Date.now();
        for (const [id] of assignedServices(S.draft)) {
          const el = $('serviceTime_' + id);
          if (el) el.innerHTML = serviceTimes(id);
        }
      }
    }
  }
  function serviceCard(d) {
    const routes = d.service_routes || {};
    return '<section class="card" id="cardServices"><div class="card-head"><div><h2 class="card-title">服务分流</h2>' +
      '<div class="card-sub">MetaCubeX/meta-rules-dat · jsDelivr · 每天检查，去重涉及的规则随版本更新</div></div>' +
      '<button class="btn ghost sm" id="serviceRefresh" type="button">刷新状态</button></div>' +
      '<div class="row-list">' + assignedServices(d).map(([id, name, def]) => {
        const inactive = d.general.rule_profile === 'minimal' && ['youtube', 'netflix', 'spotify'].includes(id);
        const options = ruleTargets(d).filter(t => t === routes[id] || d.general.rule_profile !== 'minimal' || !['STREAM','YOUTUBE','NETFLIX'].includes(t));
        return '<div class="item-row"><div class="item-main"><div class="item-title">' + name +
          (inactive ? ' <span class="pill">精简模式未启用</span>' : '') + '</div><div class="item-meta" id="serviceTime_' + id + '">' +
          serviceTimes(id) + '</div></div><select class="select" style="width:auto" aria-label="' + name + '" data-service="' + id + '"' +
          (inactive && !routes[id] ? ' disabled' : '') + '><option value="">跟随默认 · ' + esc(def ? ruleTargetText(d, def) : id === 'onedrive' ? 'Microsoft' : '默认规则') + '</option>' +
          options.map(t => '<option value="' + esc(t) + '"' + (routes[id] === t ? ' selected' : '') + '>' +
          esc(ruleTargetText(d, t)) + '</option>').join('') + '</select></div>';
      }).join('') + '</div></section>';
  }
  function renderRoutes() {
    const servicesOpen = $('serviceDetails')?.open;
    const d = S.draft;
    const pureSelf = d.subs.length === 0;
    const spof = relaySpof(d);
    const preset = d.general.network_preset || 'standard';
    const showPreset = hasCap('network_preset');
    const presetList = capList('network_preset');

    const presetCard = showPreset
      ? '<section class="card" id="cardPreset"><div class="card-head"><div><div class="card-title-row"><h2 class="card-title">全局网络预设</h2>' +
          '<span class="pill ' + (preset === 'weak' ? 'amber' : 'green') + '">' + esc((PRESETS[preset] || { zh: preset }).zh) + '</span></div>' +
          '<div class="card-sub">弱网预设只调整探测间隔下限与 url-test 容差；修改后需「检查并生效」</div></div></div>' +
          '<div class="grid-2">' + presetList.map(k => {
            const p = PRESETS[k] || { zh: k, desc: '', diff: [] };
            return '<label class="check-pill block' + (preset === k ? ' sel' : '') + '"><input type="radio" name="preset" value="' + esc(k) + '"' + (preset === k ? ' checked' : '') + '>' +
              '<span><strong>' + esc(p.zh) + '</strong><span class="opt-desc">' + esc(p.desc) + '</span>' +
              '<span class="preset-diff">' + p.diff.map(x => '<span class="pill">' + esc(x) + '</span>').join('') + '</span></span></label>';
          }).join('') + '</div>' +
          '<div class="preset-defaults" id="presetDefaults">所有预设默认启用：' + V4_DEFAULTS.map(x => '<span class="pill">' + esc(x) + '</span>').join('') + '</div>' +
        '</section>'
      : '';
    const moreParts = ['常规设置'].concat(showPreset ? ['全局网络预设'] : [], hasCap('rule_sets_inline') ? ['自定义规则集'] : []);
    const moreDirty = !!(S.saved && (H.diffCount(d.general, S.saved.general) > 0 || H.diffCount(d.rule_sets, S.saved.rule_sets) > 0));
    const moreAuto = moreDirty || !!S.routesMoreErr;
    if (!moreAuto) S.routesMoreClosed = false;
    const moreOpen = S.routesMore || (moreAuto && !S.routesMoreClosed);

    $('viewHost').innerHTML =
      '<div class="stack">' +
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
                  (ap.regions.length ? ' · 地区：' + esc(ap.regions.map(r => REGION_ZH[r] || r).join('/')) : '') + '</div>' +
                  subLine(ap.id) + '</div>' +
                  '<div class="item-actions">' + (hasCap('sub_update') ? '<button type="button" class="btn ghost sm btn-sub-update" data-id="' + esc(ap.id) + '"' + (subBusy() ? ' disabled' : '') + '>立即更新</button>' : '') +
                  '<button type="button" class="btn ghost sm btn-edit-ap" data-idx="' + i + '">编辑</button>' +
                  '<button type="button" class="btn ghost danger-text sm btn-del-ap" data-idx="' + i + '">删除</button></div></div>';
              }).join('') + '</div>' + '<div class="item-meta field-hint" id="subStale" style="display:none;"></div>') +
        '</section>' +

        '<section class="card"><div class="card-head"><div><h2 class="card-title">自建节点与落地池</h2>' +
            '<div class="card-sub">目标网站看到的最终出口 · 每个池可设为直连或经上游订阅中转</div></div>' +
            '<div class="item-actions"><button type="button" class="btn sm" id="btnAddPool"' + (d.self_pools.length >= 16 || !d.self_nodes.length ? ' disabled' : '') + '>+ 添加落地池</button></div></div>' +
          usesBlock(d) +
          '<h3 class="card-title sub-head">全部落地池（' + d.self_pools.length + '）</h3>' +
          (spof
            ? '<div class="notice amber" style="margin-bottom:14px;"><span><strong>中转单点风险：</strong>所有「经中转」的落地池都经由同一个上游订阅（' +
                esc((d.subs.find(a => a.id === d.self_pools.find(p => p.mode === 'relay').via) || { label: '?' }).label) + '）。该订阅故障时所有中转线路会同时中断；建议把中转方式改为「自动」（多订阅故障切换）。应用前需要在确认弹窗中勾选知晓。</span></div>'
            : '') +
          '<div class="row-list">' + d.self_pools.map((p, i) =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span>' + esc(p.label) + '</span>' +
              '<span class="pill ' + (p.mode === 'direct' ? 'green' : 'accent') + '">' + (p.mode === 'direct' ? '直连' : '经中转') + '</span>' +
              poolUses(d, p.id).map(u => '<span class="pill">' + u + '</span>').join('') + '</div>' +
              '<div class="item-meta">节点：' + esc(p.nodes.map(id => (d.self_nodes.find(n => n.id === id) || { label: id }).label).join('、')) +
                (p.strategy && p.strategy !== 'fallback' ? ' · ' + esc(STRAT_ZH[p.strategy] || p.strategy) : '') + (Object.values(d.service_routes || {}).includes('pool:' + p.id) ? ' · ' + esc(serviceSummary(d, 'pool:' + p.id)) : '') + '</div></div>' +
              '<div class="item-actions">' +
                '<button type="button" class="btn ghost sm btn-edit-pool" data-id="' + esc(p.id) + '">编辑</button>' +
                '<button type="button" class="btn ghost danger-text sm btn-del-pool" data-id="' + esc(p.id) + '"' + (poolInUse(d, p.id) ? ' disabled title="正在用作默认或成本优化落地"' : '') + '>删除</button>' +
                '<select class="select sel-mode" data-idx="' + i + '" style="width:auto;"><option value="direct"' + (p.mode === 'direct' ? ' selected' : '') + '>直连</option>' +
                  '<option value="relay"' + (p.mode === 'relay' ? ' selected' : '') + (pureSelf ? ' disabled' : '') + '>经中转</option></select>' +
                (p.mode === 'relay'
                  ? '<select class="select sel-via" data-idx="' + i + '" style="width:auto;">' + viaOptions(d).map(o => '<option value="' + esc(o[0]) + '"' + (p.via === o[0] ? ' selected' : '') + '>' + esc(o[1]) + '</option>').join('') + '</select>'
                  : '') +
              '</div></div>').join('') + '</div>' +
          '<details class="nodes-more" id="routesNodesMore"' + (S.routesNodesMore ? ' open' : '') + '><summary class="nodes-more-sum">自建节点明细（' + d.self_nodes.length + '）</summary>' +
          '<div class="row-list">' + d.self_nodes.map(n =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span>' + esc(n.label) + '</span>' +
              '<span class="pill">' + esc(REGION_ZH[n.region] || n.region) + '</span>' +
              '<span class="pill ' + (n.mode === 'direct' ? 'green' : 'accent') + '">' + (n.mode === 'direct' ? '直连' : '经中转') + '</span></div>' +
              '<div class="item-meta">' + (n.mode === 'relay' && n.via ? nodeViaText(d, n.via) : '直接连接') + '</div></div>' +
              '<div class="item-actions"><button type="button" class="btn ghost sm btn-edit-node" data-id="' + esc(n.id) + '">编辑</button></div></div>').join('') + '</div></details>' +
        '</section>' +
        (hasCap('service_routes') ? '<details id="serviceDetails" class="nodes-more"' + (servicesOpen ? ' open' : '') + '><summary class="nodes-more-sum">服务出口与规则更新</summary>' + serviceCard(d) + '</details>' : '') +
        rulesCard(d) +
        '<details class="maint-more" id="routesMore"' + (moreOpen ? ' open' : '') + '><summary class="maint-more-sum">更多设置（' + moreParts.join(' · ') + '）' +
          (moreDirty ? ' <span class="pill amber" id="routesMoreDirty">有未生效修改</span>' : '') +
        '</summary><div class="maint-more-body">' +
          generalCard() +
          presetCard +
          (hasCap('rule_sets_inline') ? ruleSetsCard(d) : '') +
        '</div></details>' +
      '</div>';

    if ($('cardServices')) {
      $('serviceRefresh').addEventListener('click', refreshServiceStatus);
      if (!serviceRead || Date.now() - serviceRead >= 60000) refreshServiceStatus();
      document.querySelectorAll('#cardServices select[data-service]').forEach(el => el.addEventListener('change', async () => {
        d.service_routes = d.service_routes || {};
        const id = el.dataset.service, to = el.value;
        const owner = k => d.service_routes[k] || serviceDefaults[k];
        const card = $('cardServices');
        const input = { ...d.service_routes, [id]: to };
        let plan = { conflicts: {}, take: {} };
        if (to) {
          const controls = [...card.querySelectorAll('select:not(:disabled)')];
          controls.forEach(c => { c.disabled = true; });
          el.value = d.service_routes[id] || '';
          try {
            plan = await servicePlan(d, to, input, id);
          } catch (_) {
            if (el.isConnected) toast('服务接管检查失败，已保留原设置');
            return;
          } finally {
            controls.forEach(c => { c.disabled = false; });
          }
          if (!el.isConnected || S.draft !== d || $('modalBody')?.querySelector('.svc-section')) return;
        }
        const conflicts = Object.keys(plan.conflicts);
        const apply = take => {
          if (to) d.service_routes[id] = to;
          else delete d.service_routes[id];
          if (take) Object.assign(d.service_routes, plan.take);
          render();
        };
        if (!conflicts.length) return apply(false);
        el.value = d.service_routes[id] || '';
        const rows = conflicts.map(k => esc(serviceName(k) + ' → ' + ruleTargetText(d, owner(k))));
        openModal('是否一并接管？',
          '<p>' + esc(serviceName(id) + ' → ' + ruleTargetText(d, to)) + '</p><p>以下服务已有独立出口</p>' +
          rows.join('<br>') + '<p class="field-hint">接管后，列出的服务和 DNS 跟随本次选择。自定义规则与断联设置不变。</p>',
          '<button type="button" class="btn ghost" data-close>取消</button>' +
          '<button type="button" class="btn" id="svcKeep">保留例外</button>' +
          '<button type="button" class="btn primary" id="svcTake">一并接管</button>', () => {
            $('svcKeep').onclick = () => { closeModal(); apply(false); };
            $('svcTake').onclick = () => { closeModal(); apply(true); };
          });
      }));
    }
    let moreWas = moreOpen;
    $('routesMore').addEventListener('toggle', (e) => {
      const open = e.target.open;
      if (open === moreWas) return;
      moreWas = open;
      if (moreAuto) { S.routesMoreClosed = !open; if (!open) S.routesMore = false; }
      else S.routesMore = open;
    });
    $('routesNodesMore').addEventListener('toggle', (e) => { S.routesNodesMore = e.target.open; });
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
    document.querySelectorAll('.btn-sub-update').forEach(b => b.addEventListener('click', () => subUpdate(b.dataset.id)));
    $('btnAddRule').addEventListener('click', () => openRule(-1));
    const rq = $('ruleQ'), rt = $('ruleT'), rm = $('btnRulesMore');
    /* v2.4.x: no re-render while an IME composes (it would break the pinyin); filter once the word is in */
    if (rq) {
      const apply = () => { RF.q = rq.value; const p = rq.selectionStart; render(); const n = $('ruleQ'); if (n) { n.focus(); n.setSelectionRange(p, p); } };
      let ime = false;   /* per element: a field rebuilt during a composition starts clean */
      rq.addEventListener('compositionstart', () => { ime = true; });
      rq.addEventListener('compositionend', () => { ime = false; apply(); });
      rq.addEventListener('input', (e) => { if (!ime && !e.isComposing) apply(); });
    }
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
    /* v2.4.x: an explicit confirmation before the draft loses every subscription */
    if (ps) ps.addEventListener('click', () => openModal('切换为纯自建',
      '<div class="notice amber"><span>将在草稿中：</span><ul>' +
        '<li>删除全部上游订阅（当前 ' + d.subs.length + '）</li>' +
        '<li>经订阅中转的落地池全部改为直连</li>' +
        '<li>没有订阅兜底：自建节点全部不可用时，境外访问会中断（fail-closed），不会回落到订阅</li></ul></div>' +
        '<div class="field-hint" style="margin-top:10px;">只改草稿，「检查并生效」前不会影响路由器；可用「放弃修改」撤销。</div>',
      '<button type="button" class="btn" data-close id="psCancel">取消</button><button type="button" class="btn danger" id="psGo">确认切换</button>',
      () => $('psGo').addEventListener('click', () => {
        d.subs = []; d.sub_primary = '';
        d.self_pools.forEach(p => { if (p.mode === 'relay') { p.mode = 'direct'; delete p.via; } });
        closeModal();
        toast('已切换为纯自建草稿：中转池已改为直连');
        render();
      })));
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
    subStale();
    if (Date.now() - (S.subReadAt || 0) >= SUB_POLL_MS) subRefresh();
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
  function rsPrivate(u) { return /[?&;](token|key|auth|sig|secret|pass|uuid|sub|flag|clash|target)\w*=|\/(link|sub|subscribe|H.api\/v1\/client)\/|\/[\w-]{32,}/i.test(u.replace(/^https:\/\/[^\/]+/, '')); }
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
          '<div class="item-meta">' + esc(s.host || '—') + ' · ' + esc(s.format) + ' ⟶ ' + esc(t ? ruleTargetText(d, t) : '未使用') + '</div></div>' +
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
      if (priv) { await H.api.mutate('secret_set', { ref: 'rs_' + id, type: 'url', value: url }); s.url_ref = 'rs_' + id; }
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
          '<div class="item-meta">' + esc(RULE_TYPE_ZH[r.type] || r.type) + ' ⟶ ' + esc(ruleTargetText(d, r.target)) + (r.no_resolve ? ' · 不解析域名' : '') + '</div></div>' +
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
      fieldErr('ruleType', t === 'PROCESS-NAME' && procOff ? '提示：「按进程匹配」已关闭，此规则不会生效（可在「更多设置 → 常规设置」中开启）' : '');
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
    return Object.values(d.service_routes || {}).includes('pool:' + id) || d.general.default_landing_pool === id || d.general.low_cost_pool === id ||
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
      const caption = ['ai', 'hq_ip'].includes(u[0]) ? serviceSummary(d, u[0] === 'ai' ? 'AI' : 'HQ_IP') : u[2];
      const names = ids.map(id => (d.self_pools.find(p => p.id === id) || { label: id }).label);
      return '<div class="item-row" id="use_' + u[0] + '"><div class="item-main"><div class="item-title"><span>' + u[1] + '</span>' +
          '<span class="pill ' + f[0] + '">' + f[1] + '</span></div>' +
        '<div class="item-meta">' + esc(caption) + ' · 落地池：' + esc(names.length ? names.join('、') : '未指定') + '</div></div>' +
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
          '<label class="check-pill block"><input type="radio" name="useMode" id="useReject"' + (d.sensitive[k].fail_closed ? ' checked' : '') + '><span>直接拒绝（推荐：不会从其他 IP 出去，期间该服务暂时无法访问）</span></label>' +
          '<label class="check-pill block"><input type="radio" name="useMode" id="useProxy"' + (d.sensitive[k].fail_closed ? '' : ' checked') + '><span>改走代理出口（服务不中断，但出口 IP 会变化）</span></label></div>'
      : '<div class="field"><span class="field-label">落地池失效时</span><div class="card-sub">' +
          (k === 'def' ? '自动改走上游订阅，保证日常上网不中断' : '自动改走日常默认') + '</div></div>';
    openModal(USE_TITLE[k], '<div class="card-sub" style="margin-bottom:10px;">' + esc(multi ? serviceSummary(d, k === 'ai' ? 'AI' : 'HQ_IP') : u[2]) + '</div>' + pick + fail + '<div class="field-err" id="useE" style="display:none;"></div>',
      '<button type="button" class="btn" id="useCancel">取消</button><button type="button" class="btn primary" id="useSave">保存到草稿</button>',
      () => {
        const saveServices = multi ? mountServices(k === 'ai' ? 'AI' : 'HQ_IP') : null;
        $('useCancel').addEventListener('click', closeModal);
        $('useSave').addEventListener('click', () => {
          if (!multi) {
            const v = $('useSel').value;
            if (k === 'def') d.general.default_landing_pool = v; else d.general.low_cost_pool = v || null;
          } else {
            const checked = d.self_pools.filter(p => $('useP_' + p.id).checked).map(p => p.id);
            const pools = checked.length === cur.length && cur.every(id => checked.includes(id)) ? cur : checked;
            if (!pools.length && $('useReject').checked && !fieldErr('use', '未选择落地池时「直接拒绝」会拒绝全部这类流量；请至少选择一个落地池，或改为「改走代理出口」')) return;
            saveServices();
            d.sensitive[k].pools = pools; d.sensitive[k].fail_closed = $('useReject').checked;
          }
          closeModal(); render();
        });
      });
  }
  /* v2.1.0: relay choices, failover first: [value, text] */
  function viaOptions(d) {
    const o = [['role:standard', '自动 · 标准前置'], ['role:low_cost', '自动 · 低成本前置']];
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
        const saveServices = mountServices('pool:' + (id || ''));
        $('poolSave').addEventListener('click', () => {
          const pid = cur ? cur.id : $('poolId').value.trim();
          const checked = d.self_nodes.map(n => n.id).filter(nid => $('poolM_' + nid).checked);
          const members = cur && checked.length === cur.nodes.length && cur.nodes.every(nid => checked.includes(nid)) ? cur.nodes : checked;
          let ok = fieldErr('poolId', !/^[a-z][a-z0-9_]{0,15}$/.test(pid) ? '格式不正确' : (!cur && d.self_pools.some(p => p.id === pid) ? '该标识已存在' : ''));
          ok = fieldErr('poolMembers', !members.length ? '至少选择一个节点' : (members.length > 16 ? '最多 16 个节点' : '')) && ok;
          if (!ok) return;
          const label = $('poolLabel').value.trim() || pid;
          const strategy = $('poolStrategy').value;
          saveServices('pool:' + pid);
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
              await H.api.mutate('secret_set', { ref: ap.subscription_ref, type: 'url', value: url });
              $('apUrl').value = '';
              try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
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
        '<div class="field-hint">保存后仅写入路由器凭据库；界面只显示主机名掩码与指纹前缀。</div><div class="field-err" id="apErr" style="display:none;"></div></div>',
      '<button type="button" class="btn" id="apCancel">取消</button><button type="button" class="btn primary" id="apSave">保存到草稿</button>',
      () => {
        $('apCancel').addEventListener('click', closeModal);
        $('apSave').addEventListener('click', async () => {
          const v = $('inpApUrl').value.trim();
          if (!/^https?:\/\/[a-z0-9.-]+/i.test(v)) { const e = $('apErr'); e.style.display = 'block'; e.textContent = '请输入有效的订阅链接'; return; }
          try {
            await H.api.mutate('secret_set', { ref: ref, type: 'url', value: v });
            $('inpApUrl').value = '';
            d.subs.push({ id: id, label: $('inpApLabel').value.trim() || id, priority: n + 1, role: 'standard', regions: [], subscription_ref: ref });
            if (!d.sub_primary) d.sub_primary = id;
            closeModal();
            try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
            render();
          } catch (e) { showError(e); }
        });
      });
  }


  Object.assign(H, { V4_DEFAULTS, GEN_ZH, generalSpec, GEN_DEF, generalValue, generalCard, openGeneral, renderRoutes, RULE_TYPE_ZH, RULE_IP, TARGET_ZH, ruleTargetText, ruleTargets, ruleValueErr, RS_BEH, rsPrivate, rsGuess, rsTarget, ruleSetsCard, wireRuleSets, putRuleSet, openRuleSet, openRuleSetBatch, RF, ruleMatch, rulesCard, openRule, STRAT_ZH, poolInUse, USES, USE_TITLE, usePools, poolUses, useFail, usesBlock, openUse, viaOptions, nodeViaText, fieldErr, openPool, openNode, openEditSub, openAddSub, subRefresh, subRecordRead, subResetReads, subPollStart, subPollStop });
})();
