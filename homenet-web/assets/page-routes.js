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
  const V4_DEFAULTS = ['延迟加载', '5 秒超时', '常规组失败 5 次触发检查', '错峰探测'];

  /* table-driven form fields (shared by the general / inbound / Nezha forms).
     spec: { k, label, t: 'bool'|'enum'|'int'|'text'|'lines', opts?, min?, max?, hint?, text? }
     Options of an enum come from intent_get enums (the backend's closed tables). */
  /* read one field back; returns { v } or { err } */
  /* read a whole spec; shows per-field errors; null when any field is invalid */

  const GEN_ZH = window.HomeNetMessages.GEN_ZH;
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
      H.saveButtons('genSave', '保存到草稿'),
      () => {
        H.onClick('genSave', () => {
          const v = formRead('gen', spec);
          if (!v) return;
          if(v.rule_profile==='minimal'&&Object.keys(g.media_exits||{}).length)return toast('请先将流媒体策略恢复默认');
          if(v.rule_profile==='minimal'&&Object.values(S.draft.service_routes||{}).some(x=>media[x]))return toast('请先更换地区流媒体出口');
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
    const note=S.subNotes?.[id];
    const s=st?.subs?.find(x=>x.id===id);
    const issue=note?.error?'<div class="sourceAlert item-meta" role="status">'+esc(note.text)+'</div>':'';
    if (!st && !S.subReadAt) return '<div class="item-meta sub-status" id="subSt_'+esc(id)+'">读取中</div>';
    /* v2.4.5: keep the row when the first read failed, so the poll can fill it in later */
    if (!s && !st?.available || s?.stale && s.nodes==null) return '<div class="item-meta sub-status" id="subSt_' + esc(id) + '"><span class="pill">状态暂不可读</span> '+(s?.stale||st?.reason==='invalid_provider'?'状态不完整':'代理内核未运行或控制器不可达')+issue+'</div>';
    if (!s) return '<div class="item-meta sub-status" id="subSt_' + esc(id) + '"><span class="pill amber">尚未生效</span> 保存并生效后才会拉取这个订阅'+issue+'</div>';
    const pills = [], parts = [];
    const online=H.subOnline(s);
    parts.push('节点 ' + s.nodes + '（在线 ' + online + '）');
    parts.push(s.updated_at ? '更新于 ' + fmtAt(s.updated_at) : '尚未拉取成功');
    if (s.total > 0) {
      const used = Math.max(0, (s.upload > 0 ? s.upload : 0) + (s.download > 0 ? s.download : 0)), left = Math.max(0, s.total - used);
      parts.push('已用 ' + fmtBytes(used) + ' / ' + fmtBytes(s.total));
      if (left / s.total <= SUB_WARN_LEFT) pills.push(['amber', '流量即将用完']);
    }
    const days = Number.isSafeInteger(s.expire) && s.expire > 0 && s.expire <= 8640000000000 ? Math.floor((s.expire * 1000 - Date.now()) / 86400000) : null;
    if (days !== null) {
      parts.push('到期 ' + fmtDay(s.expire));
      if (days < 0) pills.push(['red', '已过期']);
      else if (days <= SUB_WARN_DAYS) pills.push(['amber', days + ' 天后到期']);
    }
    if(s.unknown)pills.push(['amber','未知 '+s.unknown]);
    else if(s.nodes&&online===0)pills.push(['amber','暂无在线节点']);
    if(note&&!issue)parts.push(note.text);
    if (s.nodes === 0) pills.push(['red', '没有节点']);
    /* v2.4.x: a compact traffic bar when the provider reports a total (amber below 10 % left) */
    let bar = '';
    if (s.total > 0) {
      const used = Math.max(0, (s.upload > 0 ? s.upload : 0) + (s.download > 0 ? s.download : 0));
      bar = '<div class="bar-track sub-bar"><div class="bar-fill' + ((s.total - used) / s.total <= SUB_WARN_LEFT ? ' amber' : '') + '" style="width:' + Math.min(100, Math.round(used / s.total * 100)) + '%;"></div></div>';
    }
    const used = Math.max(0, s.upload || 0) + Math.max(0, s.download || 0);
    const pct = Math.round(used * 1000 / s.total) / 10;
    return '<div class="sub-data" id="subSt_' + esc(id) + '">' +
      '<div class="sourceOnline"><div class="countLine"><span class="mobileLabel">在线</span><b>' + esc(online) + '</b> / ' + esc(s.nodes) + '</div>' +
      '<div class="sourceMeta">' + (s.updated_at ? esc(fmtAt(s.updated_at).slice(5)) + ' 更新' : '尚未更新') + '</div></div>' +
      '<div class="sourceTraffic">' + (s.total > 0 ? '<div class="quantity"><span><span class="mobileLabel">已用 </span>' +
        esc(fmtBytes(used)) + ' / ' + esc(fmtBytes(s.total)) + '</span><b class="' + (pct >= 90 ? 'high' : '') + '">' + pct + '%</b></div>' + bar : '—') + '</div>' +
      '<div class="sourceExpiry"><div class="dateText">' + (days === null ? (s.expire === 0 ? '无到期限制' : '未提供') : '<span class="mobileLabel">到期 </span>' + esc(fmtDay(s.expire))) +
      '</div><div class="sourceMeta ' + (days < 0 ? 'expired' : days !== null && days <= SUB_WARN_DAYS ? 'high' : '') + '">' +
      (days === null ? '' : days < 0 ? '已过期' : days === 0 ? '今天到期' : '剩余 ' + days + ' 天') + '</div></div>' +
      '<div class="sourceMore item-meta">' + pills.map(p => '<span class="pill ' + p[0] + '">' + esc(p[1]) + '</span> ').join('') + esc(parts.join(' · ')) + '</div>'+
      (s.stale?'<div class="sourceAlert item-meta" role="status">'+(subFails&&st.reason!=='invalid_provider'?'内核状态读取失败':'状态不完整')+' · 上次缓存 '+hhmm(s.stale)+'</div>':'')+issue+'</div>';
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
      subRecordRead(st);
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
    const previous=S.subStatus;
    const cached=id=>{
      const old=previous?.subs?.find(s=>s.id===id);
      return {...old,id,stale:old?.stale||subLastOk||true};
    };
    S.subReadAt = Date.now();
    const ok = Array.isArray(st?.subs) && (st.available === true || !!st.incomplete?.length);
    if (ok) {
      for(const s of st.subs){
        const old=S.subNotes?.[s.id];
        if(old?.error&&s.updated_at&&s.updated_at!==old.at&&old.at!==undefined)delete S.subNotes[s.id];
      }
      // Keep earlier numbers visible only as a labelled snapshot. Do not use
      // them as current evidence in the region picker or health summary.
      for(const id of st.incomplete||[]){
        st.subs.push(cached(id));
      }
      S.subStatus = st;
      if(st.available)subLastOk = S.subReadAt;
      subFails = 0;
    } else {
      ++subFails;
      // A failed whole-controller read must invalidate the region picker
      // immediately. Keep only labelled, timestamped last-known counts.
      S.subStatus = {available:false,reason:st?.reason,subs:previous?.subs?.map(s=>cached(s.id))};
    }
    if($('mediaGroup')?.open)$('mediaGroup').ontoggle?.();
    if($('exitRegion'))$('exitRegion').dispatchEvent(new Event('refresh'));
    for(const {id} of S.draft?.subs||[]){
      const el=$('subSt_'+id);
      if(el&&(!ok||!previous?.available||JSON.stringify(previous.subs?.find(s=>s.id===id))!==JSON.stringify(st.subs.find(s=>s.id===id))))el.outerHTML=subLine(id);
    }
    subStale();
    return ok;
  }
  function subInvalidate() { ++subEpoch; subPollBusy = false; }
  function subResetReads() { sourceBaseline=null; checkedProviders = ''; serviceStatus = null; serviceRead = 0; serviceBusy = false; ++serviceEpoch; S.subNotes=null; S.subStatus = null; S.subReadAt = 0; subFails = 0; subLastOk = 0; }
  function subPollStart() { ++subEpoch; subPollBusy = false; subActiveAt = Date.now(); subAuthDead = false; if (!subPoll) subPoll = setInterval(subRefresh, SUB_POLL_MS); }
  function subPollStop() { ++subEpoch; subPollBusy = false; subResetReads(); if (subPoll) { clearInterval(subPoll); subPoll = 0; } }
  subPollStart();
  function subscriptionError(snap,r){
    if(snap.reason==='core_changed'||r?.pid_same===false&&r?.diagnostic)return '内核状态已变化，请刷新核对';
    const reason=({
      '404':'上游返回 404，链接可能已过期，可在编辑中更换',
      '403':'上游返回 403，请核对订阅权限和网络限制',
      controller_404:'控制器未找到订阅，请核对生效配置',
      controller_403:'控制器拒绝更新，请核对权限',
      timeout:'更新超时，请稍后重试',format:'订阅格式错误，请核对链接和订阅格式',
      empty:'订阅没有可用节点',controller:'控制器不可达',
      unknown_sub:'请先检查并生效',controller_unreachable:'控制器不可达',core_not_running:'代理内核未运行',unmanaged:'请先检查并生效'
    })[r?.diagnostic||snap.reason]||'请检查链接、有效期及网络';
    if(!r?.pid_same)return reason;
    if(r.retained&&r.nodes>0)return reason+' · 原节点仍在 '+r.nodes+' 个'+(r.alive?' · 在线 '+r.alive:' · 暂无在线记录');
    return reason+(r.diagnostic==='empty'&&r.nodes===0?' · 当前列表为空':' · 原节点状态待核实');
  }
  function subUpdate(id) {
    const ap = S.draft.subs.find(a => a.id === id) || { label: id };
    runTask('更新订阅 ' + ap.label, 'task_start_sub_update', { sub: id }, {
      onDone:snap=>{
        const r=snap.wire_result,ok=snap.state==='ok';
        const pending = !ok && r?.diagnostic === 'unverified';
        const diff=ok&&Number.isInteger(r?.added)&&Number.isInteger(r?.removed)?'新增 '+r.added+' · 移出 '+r.removed:'';
        const note=pending?'更新请求已发送，节点列表待核实':ok?diff:subscriptionError(snap,r);
        (S.subNotes||={})[id]={text:note,error:!ok,at:S.subStatus?.subs?.find(x=>x.id===id)?.updated_at};
        if(!ok&&S.activeTask){S.activeTask.phase=note;S.activeTask.caution=pending;}
        if(pending)return toast(note+' · '+ap.label);
        toast((ok?'订阅已更新':'订阅更新失败')+' · '+ap.label+(ok&&note?' · '+note:''));
      }
    }).catch(showError);
  }

  // MetaCubeX geosite directory. Service assignments are stored in the intent draft.
  const { serviceCatalog, brands } = window.HomeNetServiceData;
  const serviceTitles = {...window.HomeNetMessages.serviceTitles,'apple-cn':'Apple 中国','apple-update':'Apple 更新','win-update':'Windows 更新','google-play':'Google Play','google-gemini':'Gemini','github-copilot':'GitHub Copilot'};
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

  const off=(d,k)=>d.general.disabled_rules?.[k]===true;
  function toggleRule(g,k,enabled){
    if(!enabled)(g.disabled_rules||={})[k]=true;
    else if(g.disabled_rules){delete g.disabled_rules[k];if(!Object.keys(g.disabled_rules).length)delete g.disabled_rules;}
  }
  const offOption=(d,k)=>hasCap('rule_switches')?'<option value="OFF"'+(off(d,k)?' selected':'')+'>不启用</option>':'';
  const serviceName = id => serviceTitles[id] || id;
  // Only IDs and the service draft go to the read-only Go planner.
  async function servicePlan(d, target, routes, parent = '', edited=[]) {
    const plan = { target, routes, parent, ...(d.general.business_rules?{business:true}:{}), profile: d.general.rule_profile || 'standard',
      pools: d.self_pools.map(p => p.id) };
    if(pathsEnabled()){
     const ids=(d.exit_groups||[]).map(g=>g.id);
     if(target.startsWith('exit:')&&!ids.includes(target.slice(5)))ids.push(target.slice(5));
     if(ids.length)plan.exits=ids;
    }
    if(d.general.disabled_rules){
      plan.disabled={...d.general.disabled_rules};
      for(const k of [parent,...edited])delete plan.disabled[k];
    }
    const result = await H.api.query('service_rules', { plan }, { silent: true });
    if (!result?.conflicts || !result.take) throw new Error('服务接管检查不可用');
    return result;
  }
  function mountServices(key, client) {
    const d = S.draft;
    if (!client && !hasCap('service_routes')) return () => {};
    const base = (id) => defaults(d)[id] || '';
    const owner = (id) => off(d,id)?'':d.service_routes[id] || base(id);
    const label = (t) => client ? (t === key ? '回家' : '本机直连') :
      t===key&&key.startsWith('exit:')?$('pathLabel').value.trim()||'自定义出口组':t === 'pool:' ? $('poolLabel').value.trim() || '新落地池' : t ? ruleTargetText(d, t) : '默认规则';
    const title = serviceName;
    const catalog = serviceCatalog;
    const container = client ? client.root : $('modalBody');
    const section = element('div', 'field svc-section');
    const pending = new Map();

    const effective = id => client ? (client.ids.has(id) ? key : 'DIRECT') : pending.has(id) ? pending.get(id) : owner(id);
    const selected = id => effective(id) === key;
    const common = [
      ['AI', ['openai', 'anthropic', 'google-gemini', 'github-copilot', 'cursor', 'xai']],
      ['影音', ['youtube', 'netflix', 'spotify', 'bilibili', 'apple-music', 'tiktok']],
      ['通讯', ['telegram', 'discord', 'twitter']],
      ['平台与支付', ['microsoft', 'apple', 'google', 'github', 'paypal', 'onedrive']],
      ['游戏', ['steam', 'epicgames', 'nintendo']],
    ];
    const enabled = id => client || d.general.rule_profile !== 'minimal' || !['youtube', 'netflix', 'spotify'].includes(id);
    const all = catalog.flatMap(([, ids]) => ids).filter(enabled);
    const commonIds = new Set(common.flatMap(([, ids]) => ids));
    const summaries = [];
    const settings = element('details');
    const summary = element('summary');
    const pool = key.startsWith('pool:'),exit=key.startsWith('exit:');
    const describe = () => {
      summary.textContent = exit?'出口顺序 · '+$('pathFail').selectedOptions[0].textContent:pool
        ? '成员与策略  ·  ' + document.querySelector('#poolStrategy').selectedOptions[0].textContent
        : '全部落地池失效时  →  ' + (document.querySelector('#useReject').checked ? '直接拒绝' : '改走代理出口');
    };
    if (!client) {
      settings.append(summary, ...container.childNodes);
      container.append(settings);
      settings.open = true;
      settings.onchange = describe;
      describe();
    }
    container.append(section);
    const headline = element('strong', 'field-label');
    const tree = element('div');
    const note = element('div', 'field-hint change-note');
    note.setAttribute('aria-live', 'polite');
    if (!client) $('modalFoot').prepend(note);
    const tools = element('div', 'svc-tools');
    tools.append(headline);
    section.append(tools);
    if (pool)
      section.append(
        element('div', 'field-hint', '直接分给此池的服务只用池内节点，全池失效时跳过原组的回落或拒绝设置。'),
      );
    const exceptions = element('div', 'svc-exceptions');
    const saveButton = document.querySelector(exit?'#pathSave':pool ? '#poolSave' : '#useSave');
    note.before(exceptions);
    section.append(tree);
    if (!client) saveButton.addEventListener('click', () => {
      queueMicrotask(() => {
        if (settings.querySelector('.field-err:not([style*="display: none"])')) settings.open = true;
      });
    });
    function setOwner(id, value) {
      if (value === owner(id)) pending.delete(id);
      else pending.set(id, value);
    }
    function toggle(id, on) {
      if (client) { if (on) client.ids.add(id); else client.ids.delete(id); return; }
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
        const plan = await servicePlan(d,key,routes,'',pending.keys());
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
      if (client) { client.update(); return; }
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
    if (client) tools.append(button('清空选择', () => { client.ids.clear(); refresh(); }));
    else tools.append(undo, reset);
    tree.append(more);
    refresh();
    return (finalKey) => {
      for (const [id, value] of pending) {
        const to = value === 'pool:' ? finalKey : value;
        toggleRule(d.general,id,true);
        if (to === base(id)) delete d.service_routes[id];
        else d.service_routes[id] = to;
      }
    };
  }
  const media = { MEDIA_HK:'香港流媒体', MEDIA_TW:'台湾流媒体', MEDIA_JP:'日本流媒体' };
  const regionsOK = d => d.subs.length && d.general.rule_profile !== 'minimal';
  const businessDefaults={...serviceDefaults,'apple-cn':'DIRECT_FIRST','apple-update':'LOW_COST','win-update':'LOW_COST'};
  const defaults=d=>d.general.business_rules?businessDefaults:serviceDefaults;
  const parts = [
    ['downloads','大文件下载','LOW_COST'],['downloads_extra','补充下载','LOW_COST'],['apple_cdn','Apple CDN','DIRECT_FIRST'],
    ['ms_cdn','Microsoft CDN','DIRECT_FIRST'],['steam_cn','Steam 中国','DIRECT_FIRST']
  ];
  const sourceNames={sk_download:'Sukka 大文件下载',sk_download_extra:'Sukka 补充下载',sk_apple:'Apple CDN',sk_microsoft:'Microsoft CDN',sk_reject:'Sukka 广告拦截',steam_cn:'Steam 中国',ads:'广告拦截'};
  function sourceSummary(data,d){
    const rows=Object.values(data.sources||{});
    if(!rows.length)return '';
    const reasons={inactive:'已用自定义规则订阅，无需重复开启',shared:'共用一份下载和缓存，保留原规则',target:'出口不同，按优先级匹配',interval:'更新间隔不同，分别更新',format:'解析设置不同，分别加载',priority:'强制规则保留原解析方式'};
    const reason=x=>{
      const rule=d.custom_rules[x.index-1];
      if(x.reason!=='target'||!rule)return reasons[x.reason]||'请核对设置';
      const first=rule.priority==='force';
      return '出口不同，'+(first?'自定义规则':'内置规则')+'先匹配 → '+ruleTargetText(d,first?rule.target:x.target)+'。'+(first?'内置规则':'自定义规则')+' → '+ruleTargetText(d,first?x.target:rule.target);
    };
    return '<details open><summary>相同订阅源 · '+rows.length+'</summary>'+rows.map(x=>'<p>#'+esc(String(x.index))+' · '+esc(sourceNames[x.provider]||x.provider)+'<br>'+esc(reason(x))+'</p>').join('')+'</details>';
  }
  function memoryHint(mib,active){
    if(mib==null)return '可用内存未知，建议先保持现状';
    const hint=active?'已开启，内存紧张时可关闭':mib<112?'余量较小，建议暂不开启':'余量较充足，可按需开启';
    return '可用内存 '+mib+' MiB · '+hint+'。测试时峰值增加约 24 MiB。';
  }
  function dnsLabel(d,r){
    if(!r||!r.target||r.target==='REJECT')return '';
    const key=r.dns_target||r.target;
    return ['DIRECT','DIRECT_FIRST','CHINA'].includes(key)?'国内解析':ruleTargetText(d,key);
  }
  function routeText(d,r){
    if(!r?.target)return '出口待确认';
    const dns=d.general.layered_rules&&(!r.type||['DOMAIN','DOMAIN-SUFFIX'].includes(r.type))?dnsLabel(d,r):'';
    return ruleTargetText(d,r.target)+(dns?' · DNS '+dns:'');
  }
  const peerRule=(d,m)=>m.peer?d.custom_rules[m.peer-1]:m;
  const peerName=m=>m.peer?'规则 #'+m.peer:m.service?sourceNames[m.service]||serviceName(m.service):'内置规则';
  function explain(d,r,m){
    const other=peerRule(d,m);
    const name=peerName(m);
    const winner=m.earlier?name:'本条规则';
    const route=routeText(d,m.earlier?other:r);
    return (m.full?'按当前顺序，':'重叠部分，')+'先匹配 '+winner+' → '+route+'。'+(m.earlier?'你的规则排在后面':name+' 排在后面');
  }
  function business(d) {
    const g=d.general, routes=d.service_routes||{}, old=g.business_parts||{};
    const boxes=[
      ['常用服务', {HQ_IP:d.sensitive.hq_ip.pools.length?'google telegram':'', LOW_COST:'apple microsoft'}],
      ['扩充 AI 专用', {AI:d.sensitive.ai.pools.length?'google-gemini github-copilot perplexity xai cursor poe groq huggingface':''}],
      ['地区流媒体', regionsOK(d)?{MEDIA_HK:'mytvsuper viu',MEDIA_TW:'bahamut hamivideo kktv litv',MEDIA_JP:'abema niconico tver unext radiko'}:{}]
    ];
    const visibleParts=parts.filter(([id])=>id!=='downloads_extra'||hasCap('rule_switches'));
    const statusKeys={downloads:['sk_download'],downloads_extra:['sk_download_extra'],ms_cdn:['sk_microsoft'],apple_cdn:['sk_apple'],steam_cn:['steam_cn']};
    const fill=boxes.map(([,groups])=>Object.entries(groups).flatMap(([to,ids])=>ids.split(' ').filter(k=>k&&!routes[k]&&!off(d,k)).map(k=>[k,to])));
    const entries=fill.map((rows,i)=>!rows.length?'':'<label class="check-pill block"><input type="checkbox" id="preset'+i+'"><span>'+boxes[i][0]+'</span></label><div class="field-hint">'+
      [...new Set(rows.map(r=>r[1]))].map(t=>esc(rows.filter(r=>r[1]===t).map(r=>serviceName(r[0])).join('、')+' → '+ruleTargetText(d,t))).join('<br>')+'</div>').join('');
    openModal('业务分流',
      '<label class="check-pill block"><input type="checkbox" id="bizOn"'+(g.business_rules?' checked':'')+'>按用途分层</label>'+
      '<p class="field-hint">保留强制与个人例外。拦截 → AI 与指定更新 → 国内加速 → 大文件下载 → 常规服务。域名解析默认跟随出口。</p>'+
      (hasCap('rule_switches')?'<div class="field-hint">不启用时继续匹配后续规则，保留上次出口。拒绝连接会直接中止。</div>'+
        (g.rule_profile==='standard'||!g.rule_profile?'<label class="check-pill block"><input type="checkbox" id="basicAds"'+(off(d,'@ads')?'':' checked')+'>基础广告拦截</label>':'')+
        '<label class="check-pill block"><input type="checkbox" id="domesticApps"'+(off(d,'@domestic')?'':' checked')+'>国内常用应用直连</label>':'')+
      '<details id="bizParts"><summary>下载与加速</summary><div class="field-hint">Sukka · 下载和 CDN，MetaCubeX · Steam 中国。个人例外请在自定义规则中设为强制。</div>'+
        (g.rule_profile==='standard'||!g.rule_profile?'<label class="check-pill block"><input type="checkbox" id="skReject"'+(g.sukka_reject?' checked':'')+'>附加 Sukka 广告拦截</label><div class="field-hint" id="skAdvice"></div>':'')+visibleParts.map(([id,name,def])=>H.fieldLabel(id,name)+'<select class="select" id="'+id+'"><option value="">'+(id==='downloads_extra'?'跟随大文件下载':'默认 · '+esc(ruleTargetText(d,def)))+'</option>'+offOption(d,'@'+id)+
        ruleTargets(d).filter(t=>regionsOK(d)||!['STREAM','YOUTUBE','NETFLIX'].includes(t)).map(t=>'<option value="'+esc(t)+'"'+(t===old[id]&&!off(d,'@'+id)?' selected':'')+'>'+(t===old[id]&&off(d,'@'+id)?'恢复 · ':'')+esc(ruleTargetText(d,t))+'</option>').join('')+'</select>'+(g.business_rules&&!off(d,'@'+id)?'<div class="field-hint">'+esc(statusKeys[id].map(serviceTime).join(' / '))+'</div>':'')+'</div>').join('')+'</details>'+
      (entries?'<p>可选预设</p>'+entries+'<p class="field-hint">只补未指定出口的服务，关闭分层后保留这些选择。地区节点不可用时回落到流媒体组。</p>':''),
      H.saveButtons('bizPreview','预览变化'));
    const advice=$('skAdvice');
    if(advice){
      const show=st=>{if(advice.isConnected)advice.textContent=memoryHint(st?.mem_free_mib,g.business_rules&&g.sukka_reject);};
      show(S.status);
      H.api.getStatus().then(show,()=>show(null));
    }
    const update=()=>{if($('skReject'))$('skReject').disabled=!$('bizOn').checked;for(const [id] of visibleParts)$(id).disabled=!$('bizOn').checked;};
    $('bizOn').onchange=update;
    update();
    $('bizPreview').onclick=()=>{
      const on=$('bizOn').checked, sub={...routes}, values={};
      fill.forEach((rows,i)=>{if($('preset'+i)?.checked)Object.assign(sub,Object.fromEntries(rows));});

      const proposal={...d,service_routes:sub,general:{...g,layered_rules:on||!!g.layered_rules,business_rules:on,business_parts:on?values:old}};
      if(g.disabled_rules)proposal.general.disabled_rules={...g.disabled_rules};
      for(const [key,id] of [['@ads','basicAds'],['@domestic','domesticApps']])if($(id))toggleRule(proposal.general,key,$(id).checked);
      if(on)for(const [id] of visibleParts){
        const value=$(id).value;
        toggleRule(proposal.general,'@'+id,value!=='OFF');
        const route=value==='OFF'?old[id]:value;
        if(route)values[id]=route;
      }
      if(on&&$('skReject')&&($('skReject').checked||g.sukka_reject))proposal.general.sukka_reject=$('skReject').checked;
      switchOrder(d,proposal);
    };
  }
  function assignedServices(d) {
    return [...new Set([...Object.keys(defaults(d)), ...(d.general.business_rules?['google-play']:[]), 'onedrive', ...Object.keys(d.service_routes || {})])].map(id =>
      [id, serviceTitles[id] || id, defaults(d)[id] || '']);
  }
  function serviceSummary(d, target) {
    const names = assignedServices(d).filter(([id, , def]) => !off(d,id)&&(d.service_routes[id] || def) === target).map(row => row[1]);
    return names.length ? names.slice(0, 3).join('、') + (names.length > 3 ? ' 等 ' + names.length + ' 项' : '') : '未分配服务';
  }
  let checkedProviders = '';
  const providerStamp = () => serviceStatus?.available ? JSON.stringify(Object.entries(serviceStatus.providers || {}).sort()) : '';
  let sourceBaseline,serviceStatus, serviceEpoch = 0, serviceRead = 0, serviceBusy = false;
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
        if(serviceStatus?.available&&!sourceBaseline)sourceBaseline={...serviceStatus.providers};
        const stamp = providerStamp();
        if (stamp && checkedProviders && stamp !== checkedProviders && $('btnInspect')) {
          checkedProviders = '';
          $('btnInspect').textContent = '规则已更新 · 复查';
        }
        for (const [id] of assignedServices(S.draft)) {
          if(off(S.draft,id))continue;
          const el = $('serviceTime_' + id);
          if (el) el.innerHTML = serviceTimes(id);
        }
      }
    }
  }
  const rulePosition=(d,r)=>d.general.layered_rules?priorities[tier(r)]:r.late?'后置':'前置';
  // Parse only the generated table. Never render Markdown or trust report labels.
  function countReport(text){
    if(text.length>8192)throw Error();
    if(!text.trim())return {changes:[]};
    const lines=text.trim().split(/\r?\n/);
    const status=lines[2], pinned=status==="本次锁定的公开快照";
    if(lines[0]!=="## 重点服务域名变化"||lines[1]||lines[3]||lines[4]!=="| 服务 | 新增 | 移除 |"||lines[5]!=="|---|---:|---:|"||
        !pinned&&status!=="上游预览，服务目录及包含关系未变，本次未更新锁定快照"||
        lines.length<9||lines.at(-2)||lines.at(-1)!=="仅统计完整域名和域名后缀。请单独核对个人例外、出口及 DNS。")throw Error();
    const changes=lines.slice(6,-2).map(line=>{
      const [,id,a,b]=line.match(/^\| (\S+) \| (\d+) \| (\d+) \|$/);
      return {id,added:{count:+a,examples:[]},removed:{count:+b,examples:[]}};
    });
    return {changes,pinned};
  }
  // Compare a local release preview without submitting router data.
  function sourceImpact(d){
    const show=(label,items)=>items.length?'<p><strong>'+label+' · '+items.length+'</strong><br>'+esc(items.join('、'))+'</p>':'';
    const valid=id=>typeof id==='string'&&/^[a-z0-9][a-z0-9_.@+!-]{0,95}$/.test(id)&&!Object.prototype.hasOwnProperty.call(Object.prototype,id);
    const current=id=>{
      if(off(d,id)||d.general.rule_profile==='minimal'&&['youtube','netflix','spotify'].includes(id))return '不启用';
      const picked=d.service_routes[id],target=picked||defaults(d)[id];
      if(!target)return '未单独分流';
      const dns=dnsLabel(d,{target});
      return (picked?'已指定':'默认规则')+' · '+ruleTargetText(d,target)+(dns?' · DNS '+dns:'');
    };
    // A GEOSITE reference is known from the draft. Only explicit domain samples
    // can suggest a domain overlap. Neither proves which rule will win.
    const refs=new Map();
    d.custom_rules.forEach((r,i)=>{
      if(!r.disabled&&r.type==='GEOSITE'){
        const key=r.value.toLowerCase();
        if(!refs.has(key))refs.set(key,[]);
        refs.get(key).push('#'+(i+1)+' → '+routeText(d,r)+' · '+rulePosition(d,r));
      }
    });
    function domains(x,counts){
      const rows=x.changes,seen=new Set();
      if(!Array.isArray(rows)||rows.length>32||!counts&&[x.before,x.after].some(h=>typeof h!=='string'||!/^[a-f0-9]{64}$/.test(h)))throw Error();
      const html=rows.map(({id,added,removed})=>{
        if(!valid(id)||seen.has(id))throw Error();
        seen.add(id);
        const sample=({examples,count})=>{
          if(!Number.isSafeInteger(count)||count<0||!Array.isArray(examples)||examples.length>Math.min(10,count)||
              examples.some(s=>typeof s!=='string'||!/^[.=][a-z0-9_.-]{1,253}$/i.test(s)))throw Error();
          return examples;
        };
        const a=sample(added),b=sample(removed),all=a.concat(b);
        if(new Set(all.map(s=>s.toLowerCase())).size!==all.length)throw Error();
        if(!added.count&&!removed.count)return '';
        if(!counts&&x.before===x.after)throw Error();
        const overlaps=[];
        d.custom_rules.forEach((r,i)=>{
          if(!all.length||r.disabled||!['DOMAIN','DOMAIN-SUFFIX'].includes(r.type))return;
          const v=r.value.toLowerCase();
          const hit=s=>{
            const w=s.slice(1).toLowerCase();
            return w===v||s[0]==='.'&&v.endsWith('.'+w)||r.type==='DOMAIN-SUFFIX'&&w.endsWith('.'+v);
          };
          const plus=a.some(hit),minus=b.some(hit);
          if(plus||minus)overlaps.push([plus&&'新增',minus&&'移除','#'+(i+1)+' → '+routeText(d,r),rulePosition(d,r),
            d.general.layered_rules&&dnsLabel(d,r)&&(r.dns_target?'独立 DNS':'DNS 跟随出口')].filter(Boolean).join(' · '));
        });
        const direct=refs.get(id)||[];
        return '<details'+(direct.length||overlaps.length?' open':'')+'><summary>'+esc(serviceName(id)+' → '+current(id))+' · +'+added.count+' −'+removed.count+'</summary>'+
          show('直接引用',direct)+show('疑似重叠',overlaps)+show('新增',a)+show('移除',b)+
          (all.length<added.count+removed.count?'<p>未列出的域名无法核对个人例外</p>':'')+'</details>';
      }).join('');
      return html?'<p>'+(counts?(x.pinned?'锁定快照':'上游预览')+' · 仅有数量，无法判断域名重叠':'仅对照当前草稿和域名示例')+
        '，不代表最终匹配结果。</p>'+html:'暂无变化';
    }
    const name=id=>{
      const key=id==='telegram_ip'?'telegram':id.replace(/_domain$/,'');
      const part=({sk_download:'downloads',sk_download_extra:'downloads_extra',sk_apple:'apple_cdn',sk_microsoft:'ms_cdn',steam_cn:'steam_cn'})[key];
      const dest=part?d.general.business_parts?.[part]||parts.find(x=>x[0]===part)?.[2]:d.service_routes[key]||defaults(d)[key];
      return (sourceNames[id]||serviceName(key))+(off(d,part?'@'+part:key)?' · 不启用':dest?' → '+ruleTargetText(d,dest):'');
    };
    const a=sourceBaseline,b=serviceStatus?.available&&serviceStatus.providers;
    const diff=(l,r)=>Object.keys(l).filter(k=>!Object.prototype.hasOwnProperty.call(r,k)).map(name);
    const live=a&&b?show('新增',diff(b,a))+show('不再列出',diff(a,b))+show('更新时间变化',Object.keys(b).filter(k=>Object.prototype.hasOwnProperty.call(a,k)&&b[k]!==a[k]).map(name)):'';
    openModal('更新影响','<div class="field-hint">本次登录首次读取与最近一次刷新对比。更新时间变化不代表匹配内容变化。</div>'+
      (live||'<p>'+(a&&b?'暂无变化':'状态不可用')+'</p>')+
      '<label class="field"><span class="field-label">版本规则变更清单 · JSON / MD</span><input id="sourceFile" type="file" accept=".json,.md"></label>'+
      '<div class="field-hint">仅本地预览，不修改自定义规则或出口。</div><div id="sourceResult" role="status"></div>',
      '<button class="btn" data-close>返回</button>');
    const file=$('sourceFile'),box=$('sourceResult');
    file.onchange=async()=>{
      const f=file.files[0];if(!f)return;
      try{
        if(f.size>262144)throw Error();
        const text=await f.text();
        if(file.files[0]!==f)return;
        if(/\.md$/i.test(f.name)){box.innerHTML=domains(countReport(text),true);return;}
        const x=JSON.parse(text);
        if(x.version===2){box.innerHTML=domains(x);return;}
        const list=k=>{
          if(x.version!==1||!Array.isArray(x[k])||x[k].length>4096||new Set(x[k]).size!==x[k].length)throw Error();
          // Older family reports included the partial-coverage marker.
          const names=x[k].map(id=>k==='related'&&typeof id==='string'?id.replace(/^!(?=[a-z0-9])/,''):id);
          return [...new Set(names)].map(id=>{
            if(k==='related'&&(id==='@ads'||id==='@domestic')){
              const on=(!d.general.rule_profile||d.general.rule_profile==='standard')&&!off(d,id);
              return (id==='@ads'?'基础广告拦截':'国内常用应用直连')+' · '+(on?'开启':'不启用');
            }
            if(!valid(id))throw Error();
            return [serviceName(id),current(id),...(refs.get(id)||[])].join(' · ');
          });
        };
        box.innerHTML=show('新增服务',list('added'))+show('移除服务',list('removed'))+show('包含关系变化',list('related'))||'暂无变化';
      }catch(_){if(file.files[0]===f)box.textContent='清单无效，请使用版本准备生成的文件';}
    };
  }
  function serviceCard(d) {
    const routes = d.service_routes || {};
    return '<section class="card" id="cardServices"><div class="card-head"><div><h2 class="card-title">服务分流</h2>' +
      '<div class="card-sub">MetaCubeX/meta-rules-dat · jsDelivr · 每天检查，去重涉及的规则随版本更新</div></div>' +
      (hasCap('business_rules')?'<button class="btn sm" id="bizOpen">业务分流</button>':'')+
      '<button class="btn ghost sm" id="sourceImpact" type="button">更新影响</button><button class="btn ghost sm" id="serviceRefresh" type="button">刷新状态</button></div>' +
      '<div class="row-list">' + assignedServices(d).map(([id, name, def]) => {
        const inactive = d.general.rule_profile === 'minimal' && ['youtube', 'netflix', 'spotify'].includes(id);
        const options = ruleTargets(d).concat(hasCap("business_rules")&&regionsOK(d)?Object.keys(media):[]).filter(t => t === routes[id] || d.general.rule_profile !== 'minimal' || !['STREAM','YOUTUBE','NETFLIX'].includes(t));
        return '<div class="item-row"><div class="item-main"><div class="item-title">' + name +
          (inactive ? ' <span class="pill">精简模式未启用</span>' : '') + '</div><div class="item-meta" id="serviceTime_' + id + '">' +
          (off(d,id)?'继续匹配后续规则':serviceTimes(id)) + '</div></div><select class="select" style="width:auto" aria-label="' + name + '" data-service="' + id + '"' +
          (inactive && !routes[id] ? ' disabled' : '') + '><option value="">跟随默认 · ' + esc(def ? ruleTargetText(d, def) : id === 'onedrive' ? 'Microsoft' : id==='google-play'?'Google':'默认规则') + '</option>' + offOption(d,id) +
          options.map(t => '<option value="' + esc(t) + '"' + (routes[id] === t && !off(d,id)? ' selected' : '') + '>' + (off(d,id)&&routes[id]===t?'恢复 · ':'') +
          esc(ruleTargetText(d, t)) + '</option>').join('') + '</select></div>';
      }).join('') + '</div></section>';
  }
  const { symbol } = H;
  const paths={def:'M3 10L12 3L21 10V21H15V14H9V21H3Z',eco:'M12 3V16M6 10L12 16L18 10M3 16V21H21V16',ai:'M10 3Q10 11 2 12Q10 13 10 21Q11 13 18 12Q11 11 10 3ZM19 2V8M16 5H22',hq_ip:'M12 2L21 6V12Q21 18 12 22Q3 18 3 12V6ZM8 12L11 15L16 9'};
  function groupHead(label, hint, count, path) {
    return '<summary><span class="hubMark">' + symbol(path) + '</span><strong class="hubName">' + label +
      '</strong><span class="hubInfo">' + hint + '</span><span class="hubCount">' + count +
      '</span><span class="hubArrow">' + symbol('M9 5L16 12L9 19') + '</span></summary>';
  }

  function moreMenu(content) {
    return '<details class="morepop"><summary aria-label="更多操作">•••</summary><div>' + content + '</div></details>';
  }

  function configureRows() {
    H.all('.btn-edit-ap,.btn-edit-pool,.btn-edit-use').forEach(btn => {
      const row = btn.closest('.item-row');
      row.classList.add('clickable');
      row.onclick = e => {
        if (!e.target.closest('input,select,button,details,label,a,.sourceMore')) btn.click();
      };
    });
    H.all('.sourceToggle').forEach(btn => {
      btn.onclick = () => {
        const open = btn.closest('.item-row').classList.toggle('expanded');
        btn.textContent = open ? '收起详情' : '查看详情';
      };
    });
    H.all('.morepop button').forEach(btn => btn.addEventListener('click', () => {
      btn.closest('details').open = false;
    }));
    H.all('.shortcuts [data-jump]').forEach(btn => {
      btn.onclick = () => {
        const target = $(btn.dataset.jump);
        if (target.tagName === 'DETAILS') target.open = true;
        target.scrollIntoView();
      };
    });
    if ($('jumpLookup')) $('jumpLookup').onclick=H.lookup;
    if ($('jumpCheck')) $('jumpCheck').onclick = () => $('btnInspect')?.click();
  }

  function routeLinks(d) {
    return '<div class="shortcuts"><button data-jump="strategy">出口策略</button><button data-jump="poolList">落地池</button>' +
      (hasCap('service_routes') ? '<button data-jump="serviceDetails">服务分流</button>' : '') +
      '<button data-jump="ruleDetails">自定义规则</button>' +
      (hasCap('network_review')?'<button id="jumpLookup">分流查询</button>':'') +
      (hasCap('rule_inspection') && d.custom_rules.length ? '<button id="jumpCheck">规则体检</button>' : '') + '</div>';
  }

  function serviceLogos(d, key) {
    if (!hasCap('service_routes') || !['ai', 'hq_ip'].includes(key)) return '';
    const target = key === 'ai' ? 'AI' : 'HQ_IP';
    const ids = assignedServices(d).filter(([id, , base]) => !off(d,id)&&(d.service_routes[id] || base) === target);
    return '<span class="logos">' + ids.slice(0, 4).map(([id, label]) => brands[id]
      ? '<img alt="' + esc(label) + '" title="' + esc(label) + '" src="data:image/svg+xml;charset=utf-8,' + encodeURIComponent(brands[id]) + '">' : esc(label))
      .join('') + (ids.length > 4 ? '+' + (ids.length - 4) : '') + '</span>';
  }

  const mediaRegions={HK:'香港',TW:'台湾',JP:'日本',SG:'新加坡',US:'美国',KR:'韩国',GB:'英国',DE:'德国'};
  const streams={youtube:'YouTube',netflix:'Netflix',stream:'海外流媒体'};
  const memberUsed=(d,ref)=>Object.values(d.general.media_exits||{}).some(x=>x.members.some(m=>m===ref||m.startsWith(ref+':')));
  function exitName(d,ref){
    if(ref==='standard')return fronts.standard;
    const [kind,id,r]=ref.split(':');
    if(!id)return ref[0]==='#'?'节点 '+ref:({PROXY:'日常默认',LOW_COST:'成本优化',REJECT:'拒绝',DIRECT:'直连',SMART:'智能选择'})[ref]||ref;
    const items=kind==='sub'?d.subs:kind==='pool'?d.self_pools:d.self_nodes;
    const label=items.find(x=>x.id===id)?.label||id;
    if(kind==='pool'&&['成本优化','日常默认'].includes(label))return label+'（落地池）';
    return label+(kind==='sub'?' · '+(r?mediaRegions[r]||r:'全部'):'');
  }
  H.exitName=exitName;
  function exitSummary(d,k){
    const cfg=d.general.media_exits?.[k];
    return cfg?cfg.members.map(m=>exitName(d,m)).join(' → ')+(cfg.fail_closed?' · 断联拒绝':' · 回落日常默认')+(cfg.service_probe?' · 服务探活':''):'日常默认 / 成本优化';
  }
  H.exitSummary=exitSummary;
  const aliasFor=k=>k==='stream'?'spotify':k;
  function ownerNote(d,k){
    const id=aliasFor(k), name=k==='stream'?'Spotify':streams[k], t=d.service_routes[id];
    return off(d,id)?name+' 规则已关闭':t&&t!==k.toUpperCase()?name+' 已单独指定 '+ruleTargetText(d,t):'';
  }
  function pureChoices(d){
    const row=(id,name,extra)=>'<label class="field"><span class="field-label">'+esc(name)+'</span><select class="select" id="'+id+'"><option value="">请选择替代出口</option>'+extra+
      d.self_pools.map(p=>'<option value="pool:'+esc(p.id)+'">'+esc(p.label)+'</option>').join('')+'</select></label>';
    let html=d.general.default_landing_pool?'':row('psDefault','日常默认','');
    for(const [k,c] of Object.entries(d.general.media_exits||{})){
      if(!c.members.some(m=>m.startsWith('sub:')))continue;
      html+=row('ps_'+k,streams[k]+' · '+exitSummary(d,k),
        (c.members.some(m=>m.startsWith('pool:'))?'<option value="keep">只保留原落地池</option>':'')+'<option value="reset">恢复默认</option>');
    }
    const regions=Object.keys(d.service_routes).filter(id=>media[d.service_routes[id]]);
    if(regions.length)html+=row('psRegion',regions.map(serviceName).join('、'),'<option value="reset">恢复默认</option>');
    return html?'<div id="psChoices">'+html+'<p class="field-hint">替换订阅时保留原断联策略，重复落地池只保留第一次。恢复默认会移除该项独立设置。</p></div>':'';
  }
  function resolvePure(d){
    if(!d.self_nodes.length||!d.self_pools.length){toast('请先添加自建节点和落地池');return false;}
    const missing=[...H.all('#psChoices select')].find(s=>!s.value);
    if(missing){missing.focus();toast('请选择替代出口');return false;}
    if($('psDefault'))d.general.default_landing_pool=$('psDefault').value.slice(5);
    const exits=d.general.media_exits;
    for(const [k,c] of Object.entries(exits||{})){
      const v=$('ps_'+k)?.value;
      if(v==='reset')delete exits[k];
      else if(v)c.members=[...new Set(c.members.map(m=>m.startsWith('sub:')?v:m).filter(m=>m!=='keep'))];
    }
    if(exits&&!Object.keys(exits).length)delete d.general.media_exits;
    const region=$('psRegion')?.value;
    if(region)for(const id in d.service_routes)if(media[d.service_routes[id]]){
      if(region==='reset')delete d.service_routes[id];else d.service_routes[id]=region;
    }
    for(const n of d.self_nodes)if(n.mode==='relay'&&!n.via?.front_group){n.mode='direct';n.via=null;}
    return true;
  }
  function mediaExtras(d,k){
    return '<div class="field"><button type="button" class="btn sm" id="checkSite">检测 '+(k==='stream'?'Spotify':streams[k])+'</button> <span class="field-hint" id="siteResult" role="status">按当前生效规则访问，不检测播放权限</span></div>'+
      '<details id="copyExits"><summary>同步到其他策略组</summary><div class="field-hint">同时覆盖顺序和断联策略，不改变服务归属或定时探活</div>'+
      Object.keys(streams).filter(x=>x!==k).map(x=>'<label class="check-pill block"><input type="checkbox" value="'+x+'">'+streams[x]+' · '+esc(ownerNote(d,x)||exitSummary(d,x))+'</label>').join('')+'</details>';
  }
  const blockedState={__proto__:null,waiting:'等待首次探活，当前拒绝',reject:'策略已拒绝，等待探活恢复'};
  const probeErrors={__proto__:null,proxy:'代理拒绝连接',dns:'DNS 解析失败',timeout:'检测超时',tls:'站点握手失败',certificate:'证书校验失败',connect:'连接失败',busy:'路由器忙',unavailable:'暂时无法检测'};
  function siteResult(r){
    if(Number.isInteger(r.http)&&r.http>=100&&r.http<600)return 'HTTP '+r.http+(Number.isSafeInteger(r.ms)?' · '+r.ms+' ms':'')+' · '+(r.http>=200&&r.http<300?'站点可达':r.http>=300&&r.http<400?'站点重定向':'站点返回异常');
    if(blockedState[r.group_state])return blockedState[r.group_state];
    if(r.phase==='dns'&&r.dns==='resolved')return '请求解析失败，复查时 DNS 有应答';
    return [probeErrors[r.phase]||'未取得响应',r.dns==='resolved'?'DNS 有应答':r.dns==='no_answer'?'DNS 无有效应答':''].filter(Boolean).join(' · ');
  }
  async function checkSite(k){
    const btn=$('checkSite'),msg=$('siteResult');
    btn.disabled=true;msg.textContent='检测中…';
    const once=()=>H.api.query('network_review',{query:'service:'+k},{silent:true}).catch(e=>({phase:e?.code==='E_BUSY'?'busy':'unavailable'}));
    try{
      const first=await once();
      if(!btn.isConnected)return;
      msg.textContent=siteResult(first);
      // Retry just this explicit diagnostic, never the user's connection.
      if(first.group_state||first.phase==='certificate'||first.phase==='unavailable'||first.http&&first.http<500)return;
      msg.textContent+=' · 2.5 秒后复核';
      await new Promise(done=>setTimeout(done,2500));
      if(!btn.isConnected)return;
      const next=await once();
      msg.textContent=siteResult(first)+' → 复核 · '+siteResult(next);
    }finally{btn.disabled=false;}
  }
  function mediaBlock(d){
    if(!hasCap('media_exits')||d.general.rule_profile==='minimal')return '';
    return '<details id="mediaGroup"'+($('mediaGroup')?.open?' open':'')+'><summary>流媒体策略<span>3 个策略组</span></summary>'+
      Object.entries(streams).map(([k,name])=>{
        const logo=brands[k]?'<img alt="" src="data:image/svg+xml;charset=utf-8,'+encodeURIComponent(brands[k])+'">':symbol('M5 4L20 12L5 20Z');
        return '<button class="mediaLine" data-media="'+k+'"><span class="pico">'+logo+'</span><span><strong>'+name+'</strong><span class="item-meta">'+esc(ownerNote(d,k))+'</span><span class="item-meta">'+esc((JSON.stringify(d.general.media_exits?.[k])!==JSON.stringify(S.saved.general.media_exits?.[k])?'草稿 · ':'')+exitSummary(d,k))+'</span><span class="item-meta" id="live_'+k+'"></span><span class="item-meta" id="recent_'+k+'"></span></span><span>›</span></button>';
      }).join('')+'</details>';
  }
  // One read per rendered page. A monitor pass can hold the shared lock
  // for up to five seconds. Retry only contention, never a write or probe.
  let healthRead;
  function readHealth(el){
    const owner=$('poolRefresh')||el;
    if(healthRead?.owner===owner)return healthRead.job;
    const read=async()=>{
      for(const delay of [0,400,1200,2000,2300]){
        if(delay)await new Promise(done=>setTimeout(done,delay));
        if(!owner.isConnected)return;
        try{return (await H.api.review('')).health;}
        catch(e){if(e?.code!=='E_BUSY')return;}
      }
      return {busy:true};
    };
    const job=read().finally(()=>{if(healthRead?.owner===owner)healthRead=null;});
    healthRead={owner,job};
    return job;
  }
  function bindMedia(d){
    const root=$('mediaGroup');
    if(!root)return;
    let reading=false,health;
    const read=async()=>{
      if(!root.open||reading)return;
      reading=true;
      const h=await readHealth(root);
      reading=false;
      if(!root.isConnected)return;
      health=h;
      poolStatus(h);
      for(const k in streams){
        const code=k.toUpperCase(), a=h?.media?.[code], e=h?.switches?.[code];
        const cfg=S.saved.general.media_exits?.[k], list=cfg?.members||[], pos=list.indexOf(a?.[0]);
        const backup=pos<0?'':list[pos+1]||(cfg.fail_closed?'REJECT':'PROXY');
        const line=$('live_'+k);
        line.textContent=a?'内核当前 · '+a.map(t=>exitName(S.saved,t)).join(' → ')+(backup?'　备选 · '+exitName(S.saved,backup):''):'当前选择未知';
        if(!a)line.textContent=h?.busy?probeErrors.busy:h?.low_memory?'内存不足，等待复核':h?.media?'等待核实出口':'内核状态读取失败';
        const pin=h?.pins?.[code];
        if(pin)line.textContent+=' · '+(pin==='stale'?'固定选择已不在候选中':'手动固定');
        if(h?.blocked?.[code])line.textContent=blockedState[h.blocked[code]];
        if(cfg&&e?.recheck&&e.to===a?.[0]&&pos!==0){
          const status={site:'通用检测通过，站点检测未通过',checked:'复测通过，等待确认出口',unconfirmed:'尚未确认出口可用'}[e.recheck];
          if(status)line.textContent+=' · '+status;
        }
        const recent=$('recent_'+k);
        recent.textContent='';
        if(cfg&&e?.at&&e.from&&e.to===a?.[0]){
          const why=e.to==='REJECT'?'全部不可用，已拒绝':e.to==='PROXY'?'全部不可用，已回落':pos===0?'首选恢复':list.indexOf(e.from)<0||pos<list.indexOf(e.from)?'优先出口恢复':'优先出口不可用';
          recent.textContent=fmtAt(new Date(e.at*1000).toISOString()).slice(5)+' · '+why+' · '+exitName(S.saved,e.from)+' → '+exitName(S.saved,e.to);
        }
        if(e?.retry&&e.to===a?.[0])recent.textContent+=' · DNS 待复查';
      }
    };
    root.ontoggle=read;
    root.querySelectorAll('button').forEach(b=>b.onclick=()=>editMedia(d,b.dataset.media,health,read));
  }
  function poolChecks(h,ref){
    if(!ref?.startsWith('pool:'))return '';
    const id=ref.slice(5),p=S.saved.self_pools.find(x=>x.id===id);
    if(!p||H.healthHint(h)||h.pool_health?.[id]==null)return '';
    const ns=(p.front||p.front_group)?h.per_pool?.[id]:h.nodes;
    const row=(name,ok,at)=>esc(name)+' · '+(ok==null?'待复核':ok?'可用':'不可用')+' · '+(at?fmtAt(new Date(at*1000).toISOString()).slice(5):'检测时间未知');
    const list=[row(exitName(S.saved,ref),h.pool_health[id],h.pool_at?.[id]),...p.nodes.map(n=>row(exitName(S.saved,'node:'+n),ns?.[n]?.failures===1?null:ns?.[n]?.alive,ns?.[n]?.at))];
    return '<details class="field"><summary>池与节点记录</summary><p class="field-hint">'+list.join('<br>')+'<br>内核记录，不代表站点可用。</p></details>';
  }
  function recoveryHint(h,group){
    const e=h?.switches?.[group],now=h?.media?.[group]?.[0];
    if(!now||!e?.recheck||e.to!==now)return '';
    return {__proto__:null,front:'前置仍在拒绝',front_ok:'前置已测通，等待复核落地池',front_timeout:'前置复测超时',front_timeout_retry:'前置连续超时，将补测一次',timeout:'公网检测超时',timeout_retry:'公网检测连续超时，将补测一次',landing:'落地池复测未通过',checked:'复测通过，等待确认出口',unconfirmed:'尚未确认出口可用'}[e.recheck]||'';
  }
  function switchDetails(h,group,overview=false){
    const e=h?.switches?.[group],now=h?.media?.[group]?.[0];
    const summarized=overview&&(h?.recovery?.[group]||h?.pins?.[group]||h?.blocked?.[group]);
    const hint=!summarized&&recoveryHint(h,group);
    if(!e?.from||!e.at||!e.to)return overview&&hint?'<div class="field-hint">'+esc(ruleTargetText(S.saved,group))+' · '+esc(hint)+'</div>':'';
    const label=x=>esc(exitName(S.saved,x));
    const at=x=>fmtAt(new Date(x*1000).toISOString());
    const why=e.to==='REJECT'?'按设置拒绝连接':e.to==='PROXY'?'回落日常默认':e.to===S.saved.general.media_exits?.[group.toLowerCase()]?.members[0]?'首选恢复':'出口已切换';
    return '<details class="field"'+(overview?'':' id="switchDetails"')+'><summary>'+(overview?esc(ruleTargetText(S.saved,group))+' · ':'')+'最近切换 · '+why+'</summary><div class="field-hint">'+
      (e.previous&&e.previous<e.at?at(e.previous)+' · '+label(e.from)+' · 保持 '+(e.at-e.previous)+' 秒<br>':'')+
      at(e.at)+' · '+label(e.from)+' → '+label(e.to)+'<br>'+
      (e.to!==now?'历史记录，当前选择已变化或待核实<br>':summarized?'':(e.retry?'DNS 待复查':e.recheck==='site'?'通用检测通过，站点检测未通过':esc(hint||'实际解析路径请在分流查询中核对'))+'<br>')+
      '时间为内核选择的观察记录，不代表实际断网时长。</div></details>';
  }
  H.switchHistory=h=>['YOUTUBE','NETFLIX','STREAM','AI','HQ_IP',...(S.saved?.exit_groups||[]).filter(g=>g.fast_recovery).map(g=>'exit:'+g.id)].map(g=>switchDetails(h,g,true)).join('');
  function editMedia(d,k,h,refresh){
    const group=k.toUpperCase(),stale=h?.pins?.[group]==='stale';
    const cfg=d.general.media_exits?.[k], order=[...(cfg?.members||[])];
    const note=ownerNote(d,k), assigned=serviceSummary(d,k.toUpperCase());
    const option=(id,t)=>'<option value="'+esc(id)+'">'+esc(t)+'</option>';
    const options=(items,prefix)=>items.map(x=>option(prefix+x.id,x.label)).join('');
    openModal(streams[k]+' 出口',
      '<div class="field-hint">服务分流 · '+esc(assigned)+'</div>'+
      (note?'<p class="notice amber">'+esc(note)+'。本次只改策略组，请在「服务分流」恢复默认后再使用。</p>':'')+
      '<div class="field-hint">默认由内核在日常默认与成本优化中选择。添加出口后按顺序切换，DNS 跟随本组。</div>'+
      switchDetails(h,group)+poolChecks(h,h?.media?.[group]?.[0])+
      (stale?'<div class="notice amber" id="pinNote">旧的固定选择已不在本组。解除后按生效顺序自动选择，立即生效。 <button class="btn sm" id="unpinMedia" type="button">解除旧固定</button></div>':'')+
      '<div id="exitOrder"></div><div class="exitPick"><select class="select" aria-label="可用出口" id="exitAdd">'+option('','添加出口…')+
      (d.self_pools.length?'<optgroup label="自建落地池">'+options(d.self_pools,'pool:')+'</optgroup>':'')+
      (d.subs.length?'<optgroup label="上游订阅">'+options(d.subs,'sub:')+'</optgroup>':'')+'</select>'+
      '<select class="select" id="exitRegion" aria-label="订阅地区" hidden>'+option('','全部地区')+(S.enums?.regions||Object.keys(mediaRegions)).map(r=>option(r,mediaRegions[r]||r)).join('')+'</select>'+
      '<button class="btn" id="exitPlus" disabled>添加</button></div><div id="exitCount" class="field-hint" role="status"></div>'+
      '<div id="exitFail"><div class="field-label">全部出口不可用时</div><div class="failSwitch">'+
      [['reject','直接拒绝'],['proxy','回落日常默认']].map(([v,n])=>'<label class="check-pill block"><input type="radio" name="exitFail" value="'+v+'"'+((cfg?.fail_closed!==false)===(v==='reject')?' checked':'')+'>'+n+'</label>').join('')+'</div>'+
      '<label class="check-pill block"><input type="checkbox" id="siteAuto"'+(cfg?.service_probe?' checked':'')+'>用 '+(k==='stream'?'Spotify':streams[k])+' 定时探活</label>'+
      '<div class="field-hint" id="siteHint" hidden>应用后定期访问该站点，结果参与本组切换。增加少量流量，不检测播放权限。</div></div>'+mediaExtras(d,k),
      '<button class="btn ghost" id="exitReset">恢复默认</button><button class="btn primary" id="exitSave">保存到草稿</button>',()=>{
        $('checkSite').onclick=()=>checkSite(k);
        const btn=$('unpinMedia'),note=$('pinNote');
        if(btn){
          let confirm=false;
          btn.onclick=async()=>{
            if(!confirm){confirm=true;btn.textContent='确认解除';return;}
            btn.disabled=true;
            try{
              await H.api.mutate('media_unpin',{group,confirm:true});
              note.textContent='已解除旧固定';
            }catch(_){note.textContent='请刷新并核对固定选择';}
            refresh();
          };
        }
        const auto=$('siteAuto');
        auto.onchange=()=>{$('siteHint').hidden=!auto.checked;};
        auto.onchange();
        const pick=$('exitAdd'),region=$('exitRegion'),plus=$('exitPlus');
        const value=()=>pick.value+(pick.value.startsWith('sub:')&&region.value?':'+region.value:'');
        const update=()=>{
          region.hidden=!pick.value.startsWith('sub:');
          const current=region.selectedOptions[0];
          const empty=!region.hidden&&current.disabled;
          $('exitCount').textContent=region.hidden?'':empty?'该地区没有节点，请更换地区':current.dataset.hint||'暂无地区统计，仍可添加';
          plus.disabled=!pick.value||empty||order.length>=16||order.includes(value());
          $('exitSave').disabled=!!pick.value;
        };
        const draw=()=>{
          $('exitOrder').innerHTML=order.map((t,i)=>'<div class="item-row"><span class="pill accent">'+(i+1)+'</span><strong class="item-main">'+esc(exitName(d,t))+'</strong>'+
            '<button class="btn ghost sm" aria-label="上移" data-up="'+i+'"'+(!i?' disabled':'')+'>↑</button><button class="btn ghost sm" aria-label="移除" data-remove="'+i+'">×</button></div>').join('')||'<p class="notice">默认 · 日常默认 / 成本优化</p>';
          $('exitFail').hidden=$('copyExits').hidden=!order.length;
          if(!order.length){auto.checked=false;auto.onchange();}
          if(!order.length)H.all('#copyExits input').forEach(x=>x.checked=false);
          pick.value=region.value='';
          update();
        };
        const counts=()=>{
          const st=S.subStatus, sub=st?.available&&st.subs?.find(x=>!x.stale&&'sub:'+x.id===pick.value);
          for(const opt of region.options){
            const pair=opt.value?sub?.regions?.[opt.value]:sub&&[H.subOnline(sub),sub.nodes];
            opt.textContent=(opt.value?mediaRegions[opt.value]:'全部地区')+(pair?' · '+pair.join('/'):'');
            opt.disabled=pair?.[1]===0;
            opt.dataset.hint=pair?(typeof pair[0]==='string'?'状态不完整':pair[0]?'在线 / 总数 · 按最近探活统计':'暂无在线节点，可保留等待恢复'):'';
          }
          update();
        };
        region.addEventListener('refresh',counts);
        pick.onchange=()=>{region.value='';counts();};
        region.onchange=update;
        plus.onclick=()=>{order.push(value());draw();};
        $('exitOrder').onclick=e=>{
          const {up,remove}=e.target.dataset;
          if(up>0)order.splice(up-1,0,order.splice(up,1)[0]);
          else if(remove!=null)order.splice(remove,1);
          else return;
          draw();
        };
        $('exitReset').onclick=()=>{order.length=0;draw();};
        $('exitSave').onclick=()=>{
          const exits={...d.general.media_exits};
          if(order.length){
            const keys=[k,...Array.from(H.all('#copyExits input:checked'),x=>x.value)];
            const reject=document.querySelector('[name=exitFail]:checked').value==='reject';
            for(const key of keys){
              const enabled=key===k?auto.checked:exits[key]?.service_probe;
              exits[key]={members:[...order],fail_closed:reject};
              if(enabled)exits[key].service_probe=true;
            }
          }
          else delete exits[k];
          if(Object.keys(exits).length)d.general.media_exits=exits;
          else delete d.general.media_exits;
          closeModal();render();
        };
        draw();
      });
  }

  // Resolve dependencies in the draft. Never infer a live route from this graph.
  function affected(d,kind,id,links){
    const sub=kind==='sub'&&d.subs.find(a=>a.id===id), hit=new Set(), targets=new Set();
    const nodes=kind==='node'?(id instanceof Set?id:new Set([id])):null;
    const match=m=>nodes?m.startsWith('node:')&&nodes.has(m.slice(5)):sub&&(m==='sub:'+id||m.startsWith('sub:'+id+':'));
    const fronts=new Set();
    for(const g of d.front_groups||[]){
      if(!g.members.some(match)&&!(sub?.role==='standard'&&g.fallback==='standard'))continue;
      fronts.add(g.id);
      if(links){
        links.fronts.push(g.label||g.id);
        if(g.fallback==='reject'&&g.members.every(match))links.last.push(g.label||g.id);
      }else if(sub)hit.add('前置组 · '+(g.label||g.id));
    }
    for(const p of d.self_pools){
      if(links&&p.auto?.exclude?.some(n=>nodes.has(n)))links.excluded.push(p.label);
      const usesNode=pathNodes(d,p).some(node=>{
        const v=node.via;
        const front=p.front_group||(!p.front&&v?.front_group);
        if(nodes?.has(node.id)||fronts.has(front))return true;
        return sub&&!front&&!p.front&&node.mode==='relay'&&usesSource(v,sub);
      });
      if(kind==='pool'&&p.id===id||usesNode||sub&&(poolRole(p)===sub.role||p.front==='low_cost'&&sub.role==='standard'||!p.front&&p.mode==='relay'&&(p.via===id||p.via==='role:'+sub.role))){
        targets.add('pool:'+p.id);
        if(links)links.pools.push(p.label);
        else if(kind!=='pool')hit.add(p.label);
      }
    }
    if(sub)targets.add('PROXY');
    for(const [k,label] of USES){
      const key=({def:'PROXY',eco:'LOW_COST'})[k]||k.toUpperCase();
      if(usePools(d,k).some(p=>targets.has('pool:'+p))||targets.has(key)||targets.has('PROXY')&&(k==='eco'||d.sensitive?.[k]?.fail_closed===false)){
        targets.add(key);hit.add(label);
      }
    }
    for(const [k,name] of Object.entries(streams)){
      const c=d.general.media_exits?.[k];
      if(c?c.members.some(m=>targets.has(m)||sub&&m.split(':')[0]==='sub'&&m.split(':')[1]===id)||!c.fail_closed&&targets.has('PROXY'):targets.has('PROXY')||targets.has('LOW_COST')){
        targets.add(k.toUpperCase());hit.add(name);
      }
    }
    for(const g of d.exit_groups||[]){
      if(g.members.some(m=>targets.has(m)||sub&&(m==='sub:'+id||m.startsWith('sub:'+id+':')))||!g.fail_closed&&targets.has('PROXY')){
        targets.add('exit:'+g.id);hit.add(g.label||g.id);
      }
    }
    for(const [key,name,def] of assignedServices(d)){
      const t=d.service_routes[key]||def;
      if(!off(d,key)&&(targets.has(t)||sub&&media[t]))hit.add(name);
    }
    if(d.general.business_rules)for(const [key,name,def] of parts){
      const b=d.general.business_parts||{};
      if(!off(d,'@'+key)&&targets.has(b[key]||key==='downloads_extra'&&b.downloads||def))hit.add(name);
    }
    d.custom_rules.forEach((r,i)=>{
      if(r.disabled)return;
      if(targets.has(r.target)||targets.has(r.dns_target))hit.add('#'+(i+1)+(r.dns_target?' · DNS '+ruleTargetText(d,r.dns_target):''));
    });
    return [...hit];
  }
  function usesSource(v,sub){
    return v?.upstream?v.upstream===sub.id:v?.role?v.role===sub.role:!!v?.region;
  }
  H.nodeImpact=(d,ids)=>{
    const nodes=new Set(d.self_nodes.filter(n=>ids.some(id=>H.api.sameNode(n.id,id))).map(n=>n.id));
    const links={fronts:[],pools:[],last:[],excluded:[]};
    const hits=nodes.size?affected(d,'node',nodes,links):[];
    return [['无备用前置',links.last],['前置组',links.fronts],['受影响的落地池',links.pools],['可能影响',hits],['自动池排除',links.excluded]]
      .filter(([,names])=>names.length).map(([key,names])=>key+' · '+names.join('、'));
  };
  function impact(d,kind,id){
    const items=affected(d,kind,id);
    return items.length?'<details class="field"><summary>可能影响 · '+items.length+'</summary><p class="field-hint">'+esc(items.join('、'))+'<br>DNS 跟随对应出口，单独指定的 DNS 保持原设置。</p></details>':'';
  }
  H.affected=affected;
  H.routePath=(d,t)=>routeMap(d,t);
  // Compare the two configurations, never the transient controller selection.
  // Multiple services can share a path. Expand each target at most once.
  function routeMap(d,only){
    const g=d.general, entries=new Map(), cache=new Map();
    const names=refs=>refs.map(m=>exitName(d,m)).join(' → ');
    function front(p,n){
      const v=p.front?null:n.via;
      const f=d.front_groups.find(x=>x.id===(p.front_group||v?.front_group));
      if(f)return (f.label||f.id)+' ['+names(f.members)+' · '+pathTail(f)+']';
      if(p.front==='low_cost')return fronts.low_cost+' · '+pathFallback.standard;
      if(p.front==='low_cost_only')return fronts.low_cost+' · '+pathFallback.reject;
      if(!v)return fronts[p.front]||'直连';
      return [v.upstream?groupName(d.subs,v.upstream):fronts[v.role],v.region].filter(Boolean).join(' · ');
    }
    function pool(id){
      const p=d.self_pools.find(x=>x.id===id);
      if(!p)return id;
      const paths=pathNodes(d,p).map(n=>front(p,n)+' → '+n.label);
      return p.label+(p.strategy&&p.strategy!=='fallback'?' · '+STRAT_ZH[p.strategy]:'')+'（'+(paths.join(' / ')||'无匹配节点')+'）';
    }
    function route(t){
      if(cache.has(t))return cache.get(t);
      const key=t.toLowerCase(), k=({PROXY:'def',LOW_COST:'eco',AI:'ai',HQ_IP:'hq_ip'})[t];
      const cfg=t.startsWith('exit:')?d.exit_groups.find(x=>x.id===t.slice(5)):g.media_exits?.[key];
      let via='',fail='';
      if(cfg){
        via=cfg.members.map(m=>m.startsWith('pool:')?pool(m.slice(5)):exitName(d,m)).join(' / 备用 · ');
        fail=pathTail(cfg);
      }else if(k){
        via=usePools(d,k).map(pool).join(' → ');
        if(k==='def'&&d.subs.length){
          const subs=d.subs.map(x=>x.label).join(' → ');
          if(via)fail='回落 · '+subs;
          else via=subs;
        }else fail=useFail(d,k)[1];
      }else if(t.startsWith('pool:'))via=pool(t.slice(5));
      else if(streams[key])via='日常默认 / 成本优化';
      else if(media[t])fail='回落海外流媒体';
      const out=[ruleTargetText(d,t),via,fail];
      cache.set(t,out);
      return out;
    }
    if(only)return route(only);
    function add(id,name,t,dns,position,domain){
      if(dns&&dns===ruleTargetText(d,t))dns='跟随 · '+dns;
      const value=t?[...route(t),dns]:['不启用'];
      if(position)value.push(position);
      entries.set(id,{name,value,domain});
    }
    for(const [id,name,def] of assignedServices(d)){
      const skip=off(d,id)||g.rule_profile==='minimal'&&['youtube','netflix','spotify'].includes(id);
      const target=skip?'':d.service_routes[id]||def;
      if(target||skip)add(id,name,target,dnsLabel(d,{target}));
    }
    if(g.business_rules)for(const [id,name,def] of parts){
      const b=g.business_parts||{},target=off(d,'@'+id)?'':b[id]||id==='downloads_extra'&&b.downloads||def;
      add('@'+id,name,target,dnsLabel(d,{target}));
    }
    // The occurrence number prevents one rule silently replacing another.
    // Compare positions locally. The Go compiler alone decides the first hit.
    const counts=new Map();
    d.custom_rules.forEach((r,i)=>{
      if(r.disabled)return;
      const key='#'+r.type+' '+r.value;
      const nth=(counts.get(key)||0)+1;
      counts.set(key,nth);
      const domain=['DOMAIN','DOMAIN-SUFFIX'].includes(r.type);
      const dns=g.layered_rules&&domain?dnsLabel(d,r):'';
      const fixed=dns&&r.dns_target;
      const path=fixed&&dns!=='国内解析'?route(r.dns_target).filter(Boolean).join(' · '):dns;
      const level=rulePosition(d,r);
      add(key+'\0'+nth,'自定义规则 #'+(i+1),r.target,fixed?'指定 · '+path:dns,level+' · #'+(i+1),domain&&i+1);
    });
    return entries;
  }
  H.routeChanges=(old,d)=>{
    const a=routeMap(old),b=routeMap(H.api.routeView(d,old)),groups=new Map();
    for(const id of new Set([...a.keys(),...b.keys()])){
      const x=a.get(id),y=b.get(id), before=x?.value||[id[0]==='#'?'未启用':'跟随默认'], after=y?.value||[id[0]==='#'?'未启用':'跟随默认'];
      if(before.every((s,i)=>s===after[i])&&before.length===after.length)continue;
      const key=JSON.stringify([before,after]);
      if(!groups.has(key))groups.set(key,{names:[],ids:[],before,after});
      if(id[0]!=='#')groups.get(key).ids.push(id);
      else if((y||x).domain)groups.get(key).domain=(y?1:-1)*(y||x).domain;
      groups.get(key).names.push((y||x).name);
    }
    return [...groups.values()];
  };

  function poolStatus(h){
    for(const key of ['ai','hq_ip']){
      const el=$('use_'+key)?.querySelector('.item-main');
      if(!el)continue;
      el.querySelector('[data-recovery]')?.remove();
      const hint=!h?.busy&&recoveryHint(h,key.toUpperCase());
      if(hint){
        const line=document.createElement('div');
        line.className='item-meta';line.dataset.recovery='';line.textContent=hint;el.appendChild(line);
      }
    }
    if(h?.busy){
      for(const el of H.all('[data-path-live],[data-pool-health]'))el.textContent=probeErrors.busy;
      return;
    }
    const hint=H.healthHint(h);
    const find=(d,k,id)=>d?.[k]?.find(g=>g.id===id);
    const changed=(k,id)=>id&&S.draft&&JSON.stringify(find(S.saved,k,id))!==JSON.stringify(find(S.draft,k,id));
    for(const el of H.all('[data-path-live]')){
      const key=el.dataset.pathLive,ref=h?.paths?.[key],s=h?.front_checks?.[key];
      const [kind,id]=key.split(':'),field=kind+'_groups';
      if(hint||find(S.saved,field,id)&&changed(field,id)){el.textContent=hint||'尚未生效';continue;}
      el.textContent=ref?'当前选择 · '+exitName(S.saved,ref):h?.low_memory?'内存不足，等待复核':'等待复核';
      if(ref&&s?.to===ref&&s.recheck) el.textContent+=' · '+({target:'检测地址可能异常',landing:'前置正常，请检查落地',unconfirmed:'前置待确认'}[s.recheck]||'正在复核');
    }
    for(const el of H.all('[data-pool-health]')){
      const id=el.dataset.poolHealth,p=S.saved.self_pools.find(x=>x.id===id);
      if(!p||changed('self_pools',id)||changed('front_groups',p.front_group)||p.nodes.some(n=>
        changed('self_nodes',n)||!p.front&&!p.front_group&&changed('front_groups',find(S.saved,'self_nodes',n)?.via?.front_group))){
        el.textContent='尚未生效';continue;
      }
      const {selected,nodes,summary}=H.poolView(h,p);
      const stat=nodes?.[selected];
      el.textContent=!nodes?summary:['生效中',summary,
        selected?exitName(S.saved,'node:'+selected):'',stat?.alive&&stat.delay>0?stat.delay+' ms':'',
        stat?.front===false?'前置异常':stat?.front?'前置正常':''].filter(Boolean).join(' · ');
    }
  }
  function sortPools(d,cur){
    let order=[...cur];
    const box=$('useOrder');
    const draw=()=>{
      const checked=d.self_pools.filter(p=>$('useP_'+p.id).checked).map(p=>p.id);
      order=order.filter(id=>checked.includes(id)).concat(checked.filter(id=>!order.includes(id)));
      box.innerHTML=order.length<2?'':order.map((id,i)=>'<div class="item-row"><span class="pill accent">'+(i+1)+'</span><span class="item-main">'+esc(exitName(d,'pool:'+id))+'</span><button class="btn ghost sm" data-rank="'+i+'" aria-label="上移"'+(!i?' disabled':'')+'>↑</button></div>').join('');
    };
    for(const p of d.self_pools)$('useP_'+p.id).onchange=draw;
    box.onclick=e=>{const i=Number(e.target.dataset.rank);if(i>0){order.splice(i-1,0,order.splice(i,1)[0]);draw();}};
    draw();return ()=>order;
  }
  H.locateField=path=>{
    const [section,key]=String(path).split(/[.\[\]]+/), i=Number(key);
    const d=S.draft;
    const id=({subs:'btnAddSub',self_pools:'poolList',self_nodes:'routesNodesMore',custom_rules:'ruleDetails',service_routes:'serviceDetails',sensitive:'useList'})[section]||
      ({media_exits:'mediaGroup',default_landing_pool:'use_def',low_cost_pool:'use_eco'})[key]||'routesMore';
    const el=$(id)||$('strategy');
    if(!el)return;
    if(el.tagName==='DETAILS')el.open=true;
    el.scrollIntoView({block:'center'});
    if(id==='mediaGroup'){
      const k=path.split('.')[2];
      if($(id)&&Object.hasOwn(streams,k))editMedia(d,k);
    }else if(section==='self_pools'&&d.self_pools[i])openPool(d.self_pools[i].id);
    else if(section==='self_nodes'&&d.self_nodes[i])openNode(d.self_nodes[i].id);
    else if(section==='subs'){
      const sub=d.subs.find(a=>a.id===d.sub_primary);
      const index=d.subs.indexOf([sub,...d.subs.filter(a=>a!==sub)][i]);
      if(index>=0)openEditSub(index);
    }
    else if(section==='custom_rules'&&d.custom_rules[i])openRule(i);
    else if(section==='sensitive'&&['ai','hq_ip'].includes(key))openUse(key);
    else if(id==='use_def'||id==='use_eco')openUse(id.slice(4));
  };
  // Keep selection separate from transport. A front can never list a pool,
  // another group or a relay node. The backend rechecks references on save.
  const pathsEnabled=()=>hasCap('path_groups');
  const pathGroups=d=>[...(d.front_groups||[]),...(d.exit_groups||[])];
  const usesSub=(d,id)=>pathGroups(d).some(g=>g.members.some(m=>m.startsWith('sub:')&&(!id||m.split(':')[1]===id)));
  const groupName=(groups,id)=>groups?.find(x=>x.id===id)?.label||id;
  const groupFront=(d,id)=>groupName(d.front_groups,id);
  const groupOptions=(d,id)=>(d.front_groups||[]).map(g=>'<option value="front:'+esc(g.id)+'"'+(id===g.id?' selected':'')+'>'+esc(g.label||g.id)+'</option>').join('');
  const pathRegions=(d,pick)=>((S.enums&&S.enums.regions)||Object.keys(REGION_ZH)).map(r=>'<option value="'+esc(r)+'"'+(pick===r?' selected':'')+'>'+esc(mediaRegions[r]||r)+'</option>').join('');
  const autoIDs=(d,a)=>window.HomeNetApi.autoIDs(d.self_nodes,a);
  function pathNodes(d,p){
    const ids=p.auto?autoIDs(d,p.auto):p.nodes;
    return ids.map(id=>d.self_nodes.find(n=>n.id===id)).filter(Boolean);
  }
  function poolInfo(d,p){
    const ns=pathNodes(d,p);
    const routes=new Set(ns.map(n=>JSON.stringify(n.via||null)));
    const multi=routes.size>1;
    const pinned=ns.length&&ns.every(n=>n.via?.upstream&&n.via.upstream===ns[0].via.upstream);
    const special=!pinned&&(multi||ns.some(n=>n.via?.front_group||n.via?.region));
    const direct=ns.filter(n=>n.mode==='direct').length;
    const old=S.saved?.self_pools.find(x=>x.id===p.id);
    const drift=old&&p.mode===old.mode&&p.via===old.via&&
      (p.mode==='direct'?direct!==ns.length:p.mode==='relay'&&direct>0);
    const name=p.front_group?groupFront(d,p.front_group):p.front==='low_cost_only'?'仅低成本':fronts[p.front]||
      (drift||p.auto||special||p.mode==='mixed'?(!ns.length?'无匹配节点':direct===ns.length?'直连':direct?'混合 · 直连 '+direct+' / 中转 '+(ns.length-direct):multi?'多条中转':'经中转'):p.mode==='direct'?'直连':'经中转');
    return {name:(p.auto?'自动 · ':'')+name,locked:drift||special||p.auto||p.front_group||p.mode==='mixed',labels:ns.map(n=>n.label).join('、')};
  }
  function frontClash(d,id,nodes){
    return d.front_groups?.find(x=>x.id===id)?.members.some(m=>m.startsWith('node:')&&nodes.includes(m.slice(5)));
  }
  const pathFallback={reject:'拒绝连接',standard:'回落标准前置',direct:'直接连接落地节点'};
  const pathTail=g=>g.fallback?pathFallback[g.fallback]:g.fail_closed?'拒绝连接':'回落日常默认';
  function pathPanel(d){
    if(!pathsEnabled())return '';
    return '<details id="pathPanel"'+($('pathPanel')?.open?' open':'')+'><summary>自定义线路<span>前置组 '+d.front_groups.length+' <bdi>/ 出口组 '+d.exit_groups.length+'</bdi></span></summary>'+
      ['front_groups','exit_groups'].map(key=>{
        const front=key==='front_groups',title=front?'前置组':'出口组';
        return '<div class="item-row"><strong class="item-main">'+title+'</strong><button class="btn sm" data-path="'+key+'"'+(d[key].length>=8?' disabled':'')+'>'+(front?'+ 添加前置组':'+ 添加出口组')+'</button></div>'+
         d[key].map(g=>'<div class="item-row"><div class="item-main"><strong translate="no">'+esc(g.label||g.id)+'</strong><div class="item-meta">'+esc(g.members.map((x,i)=>(i?'备用 '+i:'首选')+' · '+exitName(d,x)).join('　'))+'</div><div class="item-meta">全部断联 · '+pathTail(g)+(g.fast_recovery?' · 快速恢复':'')+'</div><div class="item-meta" data-path-live="'+(front?'front:':'exit:')+esc(g.id)+'"></div></div><button class="btn sm" data-path="'+key+'" data-id="'+esc(g.id)+'">编辑</button></div>').join('');
      }).join('')+'</details>';
  }
  function pathEditor(d,key,g){
    const front=key==='front_groups', list=d[key],members=[...(g?.members||[])];
    const taken=new Set([...d.subs,...d.self_nodes,...d.self_pools,...pathGroups(d),...(d.tunnelIDs||[])].map(x=>x.id||x));
    let i=1,id=g?.id;
    if(!id){do{id=(front?'front_':'exit_')+i++;}while(taken.has(id));}
    const target='exit:'+id;
    const primary=front?d.self_nodes.filter(n=>n.mode==='direct'):d.self_pools;
    const title=front?(g?'编辑前置组':'添加前置组'):(g?'编辑出口组':'添加出口组');
    const options=primary.map(n=>(front?'node:':'pool:')+n.id).concat(d.subs.map(a=>'sub:'+a.id));
    const opts=options.map(x=>'<option value="'+esc(x)+'">'+esc(x.startsWith('sub:')?groupName(d.subs,x.slice(4)):exitName(d,x))+'</option>').join('');
    const foot=(g?'<button class="btn ghost danger-text" id="pathDelete">删除</button>':'')+H.saveButtons('pathSave','保存到草稿');
    openModal(title,
      H.fieldLabel('pathLabel','显示名称')+'<input class="input" maxlength="32" id="pathLabel" value="'+esc(g?.label||'')+'"></div>'+
      '<div class="field"><div class="field-label">'+(front?'前置顺序 · 仅直连节点和订阅':'出口顺序 · 落地池和订阅')+'</div><div id="pathList"></div>'+
      '<div class="exitPick"><select class="select" id="pathPick" aria-label="选择线路"><option value="">添加线路…</option>'+opts+'</select>'+
      '<select class="select" id="pathRegion" aria-label="订阅地区" hidden><option value="">不限地区</option>'+pathRegions(d)+'</select><button class="btn sm" id="pathAdd">添加</button></div></div>'+
      H.fieldLabel('pathFail','全部断联时')+'<select class="select" id="pathFail"><option value="reject">拒绝连接</option>'+
      (front?((d.subs.length?'<option value="standard">回落标准前置</option>':'')+'<option value="direct">直接连接落地节点</option>'):'<option value="proxy">回落日常默认</option>')+'</select></div>'+
      (front||hasCap('exit_recovery')?'<label class="check-pill block"><input id="pathFast" type="checkbox"'+(g?.fast_recovery?' checked':'')+'><span>快速恢复</span></label><div class="field-hint">平时保留低频检查，断联后按需复测，切换时重连相关 DNS。</div>':'')+
      '<div class="field-hint" id="pathHint"></div>',foot,()=>{
       const fail=$('pathFail'),pick=$('pathPick'),region=$('pathRegion');
       fail.value=g?.fallback||(g?.fail_closed===false?'proxy':'reject');
       pick.onchange=()=>{region.hidden=!pick.value.startsWith('sub:');region.value='';};
       const draw=()=>{
        $('pathList').innerHTML=members.map((m,j)=>'<div class="item-row path-member"><span class="item-main">'+(j+1)+' · '+esc(exitName(d,m))+'</span><button class="btn sm" aria-label="上移" data-pup="'+j+'"'+(!j?' disabled':'')+'>↑</button><button class="btn sm" aria-label="移除" data-pdel="'+j+'">×</button></div>').join('');
        for(const b of H.all('[data-pup]'))b.onclick=()=>{const j=+b.dataset.pup;members.splice(j-1,0,...members.splice(j,1));draw()};
        for(const b of H.all('[data-pdel]'))b.onclick=()=>{members.splice(+b.dataset.pdel,1);draw()};
        $('pathHint').textContent=fail.value==='direct'?'前置全部不可用时，路由器会直接连接落地节点。':front?'本组只负责第一跳，不能再经过其他前置。':'DNS 跟随本组出口。';
       };
       draw();fail.onchange=draw;
       $('pathAdd').onclick=()=>{
        const m=pick.value+(!region.hidden&&region.value?':'+region.value:'');
        if(!pick.value||members.includes(m)||members.length>=16)return toast('请选择未添加的线路，最多 16 条');
        members.push(m);pick.value="";pick.onchange();draw();
       };
       const services=front?null:mountServices(target);
       if(g)$('pathDelete').onclick=()=>{
        if(front?d.self_nodes.some(n=>n.via?.front_group===id)||d.self_pools.some(p=>p.front_group===id):
         [d.service_routes,d.general.business_parts].some(x=>Object.values(x||{}).includes(target))||d.custom_rules.some(r=>[r.target,r.dns_target].includes(target)))return toast('此组仍在使用，请先修改关联线路或规则');
        list.splice(list.indexOf(g),1);closeModal();render();
       };
       $('pathSave').onclick=()=>{
        if(pick.value)return toast('请先添加所选线路或清空选择');
        const label=$('pathLabel').value.trim();
        if(!label||!members.length||!fail.value)return toast('请填写名称、选择线路和断联策略');
        if(list.some(x=>x!==g&&x.label===label))return toast('名称已存在');
        if(front&&d.self_pools.some(p=>p.front_group===id&&pathNodes(d,p).some(n=>members.includes('node:'+n.id))))return toast('前置节点不能同时作为本池落地');
        const next={id,label,members,...(front?{fallback:fail.value}:{fail_closed:fail.value==='reject'})};
        if($('pathFast')?.checked)next.fast_recovery=true;
        if(g)list[list.indexOf(g)]=next;else list.push(next);
        if(services)services(target);closeModal();render();
       };
      });
  }
  function renderRoutes() {
    const rulesOpen = $('ruleDetails')?.open ?? S.rulesOpen;
    const servicesOpen = $('serviceDetails')?.open;
    const d = S.draft;
    const pureSelf = d.subs.length === 0;
    const pathOpen=!!$('pathPanel')?.open;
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
    const moreDirty = !!(S.saved && (H.diffCount({...d.general,media_exits:null}, {...S.saved.general,media_exits:null}) > 0 || H.diffCount(d.rule_sets, S.saved.rule_sets) > 0));
    const moreAuto = moreDirty || !!S.routesMoreErr;
    if (!moreAuto) S.routesMoreClosed = false;
    const moreOpen = S.routesMore || (moreAuto && !S.routesMoreClosed);

    $('viewHost').innerHTML =
      '<div class="stack">' + routeLinks(d) +
        '<section class="card sources"><div class="card-head"><div><div class="card-title-row">' +
            '<h2 class="card-title">上游订阅（' + d.subs.length + '/8）</h2>' +
            '<span class="pill ' + (pureSelf ? 'accent' : (d.subs.length === 1 ? 'accent' : 'green')) + '">' +
              (pureSelf ? '纯自建模式（无上游订阅）' : (d.subs.length === 1 ? '单订阅精简模式' : '多订阅主备模式')) + '</span></div>' +
            '<div class="card-sub">外部代理订阅用作中转前置与断网兜底 · 订阅链接只写不回显</div>' +
            (d.subs.length && (S.changedLinks.size || S.audit?.intent_drift) ?
              '<div class="field-hint">配置待生效，立即更新仅刷新运行中的来源。' +
              (S.changedLinks.size ? '' : '<button class="btn sm" id="applySaved">检查并生效</button>') + '</div>' : '') + '</div>' +
            '<div class="item-actions">' +
              (pureSelf ? '' : '<button type="button" class="btn ghost sm" id="btnPureSelf">切换为纯自建</button>') +
              '<button type="button" class="btn sm" id="btnAddSub"' + (d.subs.length >= 8 ? ' disabled' : '') + '>+ 添加订阅源</button>' +
            '</div></div>' +
          (pureSelf
            ? '<div class="notice"><span><strong>纯自建模式：</strong>未配置任何上游订阅。所有流量只走自建落地池；不生成订阅兜底组，自建全部离线时境外访问将中断（按设计 fail-closed）。可选直连自建节点作为前置。</span></div>'
            : '<div class="sourceHead"><span>订阅源</span><span>在线节点</span><span>已用流量</span><span>到期日期</span><span>操作</span></div>' +
              '<div class="row-list">' + d.subs.map((ap, i) => {
                const sec = secretOf(ap.subscription_ref);
                const duplicate=sec.fp&&d.subs.find(x=>x.id!==ap.id&&secretOf(x.subscription_ref).fp===sec.fp);
                return '<div class="item-row"><div class="sourceId"><div class="nameLine"><span translate="no">' + esc(ap.label) + '</span>' +
                  (d.sub_primary === ap.id ? '<span class="sourceBadge mainSource">主用</span>' : ap.role === 'fallback' ? '<span class="sourceBadge">备用</span>' : '') + '</div>' +
                  '<div class="sourceMeta">' + esc(ROLE_ZH[ap.role] || ap.role) + ' · 优先级 ' + esc(ap.priority)+(S.changedLinks.has(ap.subscription_ref)?' · 链接待生效':'')+(duplicate?' · 疑似重复 · '+esc(duplicate.label):'') + '</div></div>' +
                  '<div class="' + (sec.configured ? 'sourceMore' : 'sourceAlert') + '">' +
                  '<div class="item-meta">' + (sec.configured ? '已配置' + (sec.host_masked ? ' · ' + esc(sec.host_masked) : '') + (sec.fp ? ' · #' + esc(sec.fp) : '') : '<span style="color:var(--red);">未配置订阅链接</span>') +
                  (ap.regions.length ? ' · 地区：' + esc(ap.regions.map(r => REGION_ZH[r] || r).join('/')) : '') + '</div>' +
                  '</div>' + subLine(ap.id) +
                  '<div class="item-actions">' + (hasCap('sub_update') ? '<button type="button" class="btn ghost sm btn-sub-update" data-id="' + esc(ap.id) + '"' + (subBusy() ? ' disabled' : '') + '>立即更新</button>' : '') +
                  '<button type="button" class="btn ghost sm btn-edit-ap" data-idx="' + i + '">编辑</button>' +
                  moreMenu('<button class="btn ghost sm sourceToggle">查看详情</button>' +
                    '<button type="button" class="btn ghost danger-text sm btn-del-ap" data-idx="' + i + '">删除</button>') + '</div></div>';
              }).join('') + '</div>' + '<div class="item-meta field-hint" id="subStale" style="display:none;"></div>') +
        '</section>' +

        '<section class="card strategy" id="strategy"><div class="card-head"><div><h2 class="card-title">出口策略</h2>' +
            '<div class="card-sub">按用途选择出口，连接方式可在落地池中调整</div></div>' +
            '<div class="item-actions"><button type="button" class="btn sm" id="poolRefresh">查看状态</button><button type="button" class="btn sm" id="btnAddPool"' + (d.self_pools.length >= 16 || !d.self_nodes.length ? ' disabled' : '') + '>+ 添加落地池</button></div></div>' +
          usesBlock(d) + mediaBlock(d) + pathPanel(d) +
          '<h3 id="poolList" class="card-title sub-head">全部落地池（' + d.self_pools.length + '）</h3>' +
          (spof
            ? '<details class="notice amber risk"><summary>中转单点风险 · 查看详情</summary><span>所有「经中转」的落地池都经由同一个上游订阅（' +
                esc((d.subs.find(a => a.id === d.self_pools.find(p => p.mode === 'relay').via) || { label: '?' }).label) + '）。该订阅故障时所有中转线路会同时中断；建议把中转方式改为「自动」（多订阅故障切换）。应用前需要在确认弹窗中勾选知晓。</span></details>'
            : '') +
          '<div class="row-list">' + d.self_pools.map((p, i) =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span>' + esc(p.label) + '</span>' +
              '<span class="pill ' + ((!p.front_group&&(p.front||p.mode)==='direct'&&!poolInfo(d,p).locked) ? 'green' : 'accent') + '">' + esc(poolInfo(d,p).name) + '</span>' +
              poolUses(d, p.id).map(u => '<span class="pill">' + u + '</span>').join('') + '</div>' +
              '<div class="item-meta">节点：' + esc(poolInfo(d,p).labels) +
                (p.strategy && p.strategy !== 'fallback' ? ' · ' + esc(STRAT_ZH[p.strategy] || p.strategy) : '') + (Object.values(d.service_routes || {}).includes('pool:' + p.id) ? ' · ' + esc(serviceSummary(d, 'pool:' + p.id)) : '') + '</div><div class="item-meta" data-pool-health="'+esc(p.id)+'"></div></div>' +
              '<div class="item-actions">' +
                moreMenu('<button type="button" class="btn ghost sm btn-edit-pool" data-id="' + esc(p.id) + '">编辑</button>' +
                '<button type="button" class="btn ghost danger-text sm btn-del-pool" data-id="' + esc(p.id) + '"' + (poolInUse(d, p.id) ? ' disabled title="正在用作默认或成本优化落地"' : '') + '>删除</button>') +
                (p.front||sharedPool(d,p)||poolInfo(d,p).locked?'<button type="button" class="btn sm btn-front" data-id="'+esc(p.id)+'">本池前置</button>':
                '<select class="select sel-mode" data-idx="' + i + '" style="width:auto;"><option value="direct"' + (p.mode === 'direct' ? ' selected' : '') + '>直连</option>' +
                  '<option value="relay"' + (p.mode === 'relay' ? ' selected' : '') + (pureSelf ? ' disabled' : '') + '>经中转</option></select>' +
                (p.mode === 'relay'
                  ? '<select class="select sel-via" data-idx="' + i + '" style="width:auto;">' + viaOptions(d).map(o => '<option value="' + esc(o[0]) + '"' + (p.via === o[0] ? ' selected' : '') + '>' + esc(o[1]) + '</option>').join('') + '</select>'
                  : '')) +
              '</div></div>').join('') + '</div>' +
        '</section><section class="routeHub">' +
          '<details id="routesNodesMore"' + (S.routesNodesMore ? ' open' : '') + '>' +
          groupHead('自建节点', '查看节点、地区和连接方式', d.self_nodes.length + ' 个节点', 'M5 3H19Q21 3 21 5V9Q21 10 19 10H5Q3 10 3 9V5Q3 3 5 3ZM5 14H19Q21 14 21 16V19Q21 21 19 21H5Q3 21 3 19V16Q3 14 5 14ZM7 6.5H8M7 17.5H8') +
          (d.self_nodes.length?'<div class="btn-row"><button class="btn sm" id="batchNodes">批量管理节点</button></div>':'')+
          '<div class="row-list">' + d.self_nodes.map(n =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span>' + esc(n.label) + '</span>' +
              '<span class="pill">' + esc(REGION_ZH[n.region] || n.region) + '</span>' +
              '<span class="pill ' + (n.mode === 'direct' ? 'green' : 'accent') + '">' + (n.mode === 'direct' ? '直连' : '经中转') + '</span></div>' +
              '<div class="item-meta">' + (n.mode === 'relay' && n.via ? nodeViaText(d, n.via) : '直接连接') + '</div></div>' +
              '<div class="item-actions"><button type="button" class="btn ghost sm btn-edit-node" data-id="' + esc(n.id) + '">编辑</button></div></div>').join('') + '</div></details>' +
        (hasCap('service_routes') ? '<details id="serviceDetails"' + (servicesOpen ? ' open' : '') + '>' +
          groupHead('服务分流', '选择服务出口，查看规则更新', assignedServices(d).length + ' 项服务', 'M4 7H8Q11 7 11 10V14Q11 17 14 17H20M17 14L20 17L17 20M4 17H6Q8 17 8 15M14 7H20M17 4L20 7L17 10') + serviceCard(d) + '</details>' : '') +
        '<details id="ruleDetails"' + (rulesOpen ? ' open' : '') + '>' +
          groupHead('自定义规则', '调整匹配顺序，检查规则冲突', d.custom_rules.length + ' 条规则', 'M3 6L4.5 7.5L7 4.5M10 6H21M3 12L4.5 13.5L7 10.5M10 12H21M3 18L4.5 19.5L7 16.5M10 18H21') +
          rulesCard(d) + '</details>' +
        '<details id="routesMore"' + (moreOpen ? ' open' : '') + '>' +
          groupHead('更多设置', moreParts.join(' · '), moreDirty ? '<span class="pill amber" id="routesMoreDirty">有未生效修改</span>' : '', 'M3 6H7M11 6H21M3 12H13M17 12H21M3 18H6M10 18H21M7 6A2 2 0 1 0 11 6A2 2 0 1 0 7 6M13 12A2 2 0 1 0 17 12A2 2 0 1 0 13 12M6 18A2 2 0 1 0 10 18A2 2 0 1 0 6 18') +
          '<div class="maint-more-body">' +
          generalCard() +
          presetCard +
          (hasCap('rule_sets_inline') ? ruleSetsCard(d) : '') +
        '</div></details></section>' +
      '</div>';
    configureRows();
    const panel=$('pathPanel');
    if(panel){
      let wasOpen=pathOpen;
      panel.ontoggle=()=>{if(panel.isConnected&&panel.open&&!wasOpen&&pathGroups(d).length)$('poolRefresh')?.click();wasOpen=panel.open};
    }
    for(const b of H.all('[data-path]'))b.onclick=()=>pathEditor(d,b.dataset.path,d[b.dataset.path].find(g=>g.id===b.dataset.id));
    $('ruleDetails').ontoggle = e => {
      if (e.target.isConnected) S.rulesOpen = e.target.open;
    };

    if ($('cardServices')) {
      H.onClick('bizOpen',()=>business(d));
      H.onClick('sourceImpact',()=>sourceImpact(d));
      H.onClick('serviceRefresh', refreshServiceStatus);
      if (!serviceRead || Date.now() - serviceRead >= 60000) refreshServiceStatus();
      H.all('#cardServices select[data-service]').forEach(el => el.addEventListener('change', async () => {
        d.service_routes = d.service_routes || {};
        const id = el.dataset.service, to = el.value;
        if(to==='OFF'){toggleRule(d.general,id,false);render();return;}
        const owner = k => d.service_routes[k] || defaults(d)[k];
        const card = $('cardServices');
        const input = { ...d.service_routes, [id]: to };
        let plan = { conflicts: {}, take: {} };
        if (to) {
          const controls = [...card.querySelectorAll('select:not(:disabled)')];
          controls.forEach(c => { c.disabled = true; });
          el.value = off(d,id)?'OFF':d.service_routes[id] || '';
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
          toggleRule(d.general,id,true);
          if (to) d.service_routes[id] = to;
          else delete d.service_routes[id];
          if (take) Object.assign(d.service_routes, plan.take);
          render();
        };
        if (!conflicts.length) return apply(false);
        el.value = off(d,id)?'OFF':d.service_routes[id] || '';
        const rows = conflicts.map(k => esc(serviceName(k) + ' · ' + ruleTargetText(d, owner(k))+' → '+ruleTargetText(d,to)));
        openModal('是否一并接管？',
          '<p>' + esc(serviceName(id) + ' → ' + ruleTargetText(d, to)) + '</p><p>以下服务已有独立出口</p>' +
          rows.join('<br>') + '<p class="field-hint">保留例外会继续使用左侧出口。一并接管会把这些服务和 DNS 改到右侧出口。自定义规则与断联设置不变。</p>',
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
    bindMedia(d);
    H.onClick('btnGeneral', openGeneral);
    H.onClick('poolRefresh',async()=>{
      const btn=$('poolRefresh');
      btn.disabled=true;
      btn.textContent='正在复核';
      const info=await readHealth(btn);
      if(!btn.isConnected)return;
      poolStatus(info);
      btn.disabled=false;btn.textContent='刷新状态';
    });
    H.onClick('btnAddPool', () => openPool(null));
    H.all('.btn-edit-pool,.btn-front').forEach(b => b.addEventListener('click', () => openPool(b.dataset.id)));
    H.all('.btn-del-pool').forEach(b => b.addEventListener('click', () => {
      const i = d.self_pools.findIndex(p => p.id === b.dataset.id);
      if (i >= 0 && !poolInUse(d, b.dataset.id)) { d.self_pools.splice(i, 1); render(); }
    }));
    if($('batchNodes'))$('batchNodes').onclick=()=>batchNodes(d);
    H.all('.btn-edit-node').forEach(b => b.addEventListener('click', () => openNode(b.dataset.id)));
    H.all('.btn-edit-use').forEach(b => b.addEventListener('click', () => openUse(b.dataset.k)));
    H.all('.btn-edit-ap').forEach(b => b.addEventListener('click', () => openEditSub(Number(b.dataset.idx))));
    if ($('applySaved')) H.onClick('applySaved', () => {if(!subBusy()&&!S.submitting) H.openApplyModal();});
    H.all('.btn-sub-update').forEach(b => b.addEventListener('click', () => subUpdate(b.dataset.id)));
    if ($('btnOrder')) $('btnOrder').onclick=()=>switchOrder(d);
    if ($('btnInspect')) $('btnInspect').onclick = () => inspectRules(d);
    H.onClick('btnAddRule', () => openRule(-1));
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
    H.all('.btn-edit-rule').forEach(b => b.addEventListener('click', () => openRule(Number(b.dataset.idx))));
    H.all('.btn-del-rule').forEach(b => b.addEventListener('click', () => { d.custom_rules.splice(Number(b.dataset.idx), 1); render(); }));
    H.all('.btn-rule-up').forEach(b => b.addEventListener('click', () => {
      const i = Number(b.dataset.idx); if (i < 1) return;
      const r = d.custom_rules.splice(i, 1)[0]; d.custom_rules.splice(i - 1, 0, r); render();
    }));
    H.all('.btn-rule-down').forEach(b => b.addEventListener('click', () => {
      const i = Number(b.dataset.idx); if (i >= d.custom_rules.length - 1) return;
      const r = d.custom_rules.splice(i, 1)[0]; d.custom_rules.splice(i + 1, 0, r); render();
    }));
    H.all('input[name="preset"]').forEach(r => r.addEventListener('change', () => { d.general.network_preset = r.value; render(); }));
    const ps = $('btnPureSelf');
    /* v2.4.x: an explicit confirmation before the draft loses every subscription */
    if (ps) ps.addEventListener('click', () => openModal('切换为纯自建',
      '<div class="notice amber"><span>将在草稿中：</span><ul>' +
        '<li>删除全部上游订阅（当前 ' + d.subs.length + '）</li>' +
        '<li>经订阅中转的落地池全部改为直连</li>' +
        '<li>没有订阅兜底：自建节点全部不可用时，境外访问会中断（fail-closed），不会回落到订阅</li></ul></div>' +
        '<div class="field-hint" style="margin-top:10px;">只改草稿，「检查并生效」前不会影响路由器；可用「放弃修改」撤销。</div>'+pureChoices(d),
      '<button type="button" class="btn" data-close id="psCancel">取消</button><button type="button" class="btn danger" id="psGo">确认切换</button>',
      () => H.onClick('psGo', () => {
        if(usesSub(d)||d.front_groups?.some(g=>g.fallback==='standard'))return toast('请先移除前置组和出口组中的订阅及标准前置回落');
        if(!resolvePure(d))return;
        d.subs = []; d.sub_primary = '';
        d.self_pools.forEach(p => { if(p.front!=='direct')delete p.front; delete p.viaRole; if (p.mode === 'relay'&&!p.nodes.some(x=>d.self_nodes.find(n=>n.id===x)?.via?.front_group)) { p.mode = 'direct'; delete p.via; } });
        closeModal();
        toast('已切换为纯自建草稿，保留自建前置');
        render();
      })));
    H.onClick('btnAddSub', openAddSub);
    H.all('.btn-del-ap').forEach(b => b.addEventListener('click', () => {
      const ap = d.subs[Number(b.dataset.idx)];
      if(usesSub(d,ap.id)||d.subs.length===1&&d.front_groups?.some(g=>g.fallback==='standard'))return toast('请先更换前置组或出口组中的订阅');
      if(memberUsed(d,'sub:'+ap.id))return toast('请先从流媒体策略移除此订阅');
      if((d.subs.length===1&&Object.values(d.service_routes||{}).some(x=>media[x]))||frontInUse(d,ap))return toast('请先更换本池前置或地区流媒体出口');
      d.subs.splice(Number(b.dataset.idx), 1);
      d.self_pools.forEach(p => { if (p.mode === 'relay' && p.via === ap.id) { if (d.subs.length) p.via = hasCap('via_auto') ? 'role:standard' : d.subs[0].id; else { p.mode = 'direct'; delete p.via; } } });
      if (d.sub_primary === ap.id) d.sub_primary = d.subs.length ? d.subs[0].id : '';
      render();
    }));
    H.all('.sel-mode').forEach(s => s.addEventListener('change', () => {
      const p = d.self_pools[Number(s.dataset.idx)];
      p.mode = s.value;
      if (p.mode === 'relay') p.via = p.via || (hasCap('via_auto') ? 'role:standard' : d.subs[0] && d.subs[0].id); else delete p.via;
      render();
    }));
    H.all('.sel-via').forEach(s => s.addEventListener('change', () => { d.self_pools[Number(s.dataset.idx)].via = s.value; render(); }));
    subStale();
    if (Date.now() - (S.subReadAt || 0) >= SUB_POLL_MS) subRefresh();
  }

  /* ---------------------------------------------------------------- v1.5.0 F: custom rules (ordered; first match wins) */
  const RULE_TYPE_ZH = window.HomeNetMessages.RULE_TYPE_ZH;
  const RULE_IP = { 'IP-CIDR': 1, 'IP-CIDR6': 1, GEOIP: 1 };
  const TARGET_ZH = window.HomeNetMessages.TARGET_ZH;
  function ruleTargetText(d, t) {
    if(t.startsWith('exit:'))return '出口组 '+groupName(d.exit_groups,t.slice(5));
    if (t.indexOf('pool:') === 0) { const p = d.self_pools.find(x => x.id === t.slice(5)); return '落地池 ' + (p ? p.label : t.slice(5)); }
    return media[t] || TARGET_ZH[t] || t;
  }
  function ruleTargets(d) {
    const g = ((S.enums && S.enums.rule_targets) || ['DIRECT', 'REJECT', 'PROXY', 'LOW_COST']).filter(t => t !== 'pool:<id>');
    return g.concat(d.self_pools.map(p => 'pool:' + p.id),(d.exit_groups||[]).map(g=>'exit:'+g.id));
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
    H.onClick('btnRsAdd', () => openRuleSet(-1));
    H.onClick('btnRsBatch', openRuleSetBatch);
    H.all('.btn-rs-edit').forEach(b => b.addEventListener('click', () => openRuleSet(Number(b.dataset.idx))));
    H.all('.btn-rs-del').forEach(b => b.addEventListener('click', () => {
      const s = d.rule_sets[Number(b.dataset.idx)];
      d.rule_sets.splice(Number(b.dataset.idx), 1);
      d.custom_rules = (d.custom_rules || []).filter(r => !(r.type === 'RULE-SET' && r.value === s.id));
      render();
    }));
  }
  /* saves one set: a public URL inline, a private one via secret_set (ref rs_<id>) */
  function putRuleSet(items, d, i, id, url, beh, fmt, target, label, priv, late) {
    const cur = i >= 0 ? d.rule_sets[i] : null;
    const s = { id: id, label: label, behavior: beh, format: fmt, url: '', url_ref: '', interval_s: cur ? cur.interval_s : 0, host: '' };
    if (url) {
      if (priv) { items.push({ ref: 'rs_' + id, type: 'url', value: url }); s.url_ref = 'rs_' + id; }
      else s.url = url;
      s.host = (/^https:\/\/([^\/?#:]+)/.exec(url) || [])[1] || '';
    } else if (cur) { s.url = cur.url; s.url_ref = cur.url_ref; s.host = cur.host; }
    if (cur) d.rule_sets[i] = s; else d.rule_sets.push(s);
    d.custom_rules = d.custom_rules || [];
    const r = d.custom_rules.find(x => x.type === 'RULE-SET' && x.value === id);
    const n=r||{type:'RULE-SET',value:id};
    n.target=target;
    delete n.priority;delete n.late;
    if(d.general.layered_rules)n.priority=typeof late==='string'?late:late?'extra':'normal';
    else if(late)n.late=true;
    if(!r){if(beh==='ipcidr')n.no_resolve=true;d.custom_rules.push(n);}
  }
  function stagedSets(d) {
    return { general: d.general, rule_sets: d.rule_sets.slice(), custom_rules: (d.custom_rules || []).map(r => ({ ...r })) };
  }
  function commitSets(d, next) {
    d.rule_sets = next.rule_sets;
    d.custom_rules = next.custom_rules;
    closeModal(); render();
  }
  function openRuleSet(i) {
    const d = S.draft;
    d.rule_sets = d.rule_sets || [];
    const cur = i >= 0 ? d.rule_sets[i] : null;
    const r = cur ? (d.custom_rules || []).find(x => x.type === 'RULE-SET' && x.value === cur.id) : null;
    const opt = (id, list, v, text) => '<select class="select" id="' + id + '">' + list.map(x => '<option value="' + esc(x) + '"' + (x === v ? ' selected' : '') + '>' + esc(text(x)) + '</option>').join('') + '</select>';
    openModal(cur ? '编辑规则集' : '添加规则集',
      '<div class="field"><label class="field-label" for="rsUrl">链接' + (cur ? '（留空则保持现有链接）' : '') + '</label><input class="input mono" id="rsUrl" placeholder="https://…" spellcheck="false" autocomplete="off">' +
        H.errorSlot('rsUrlE') + '</div>' +
      '<label class="check-pill block"><input type="checkbox" id="rsPriv"' + (cur && cur.url_ref ? ' checked' : '') + '><span>私密链接（保存在凭据库，界面不回显）</span></label>' +
      H.fieldLabel('rsId', '标识') + '<input class="input mono" id="rsId" value="' + esc(cur ? cur.id : '') + '"' + (cur ? ' disabled' : '') + ' spellcheck="false">' +
        '<div class="field-hint">小写字母开头，可含数字和下划线</div>' + H.errorSlot('rsIdE') + '</div>' +
      H.fieldLabel('rsLabel', '显示名称（可选）') + '<input class="input" id="rsLabel" value="' + esc(cur ? cur.label : '') + '" maxlength="32"></div>' +
      H.fieldLabel('rsBeh', '内容类型') + opt('rsBeh', (S.enums && S.enums.rule_set_behaviors) || ['domain', 'ipcidr', 'classical'], cur ? cur.behavior : 'classical', x => (RS_BEH[x] || x) + ' · ' + x) + '</div>' +
      H.fieldLabel('rsFmt', '文件格式') + opt('rsFmt', (S.enums && S.enums.rule_set_formats) || ['text', 'yaml', 'mrs'], cur ? cur.format : 'text', x => x) + '</div>' +
      H.fieldLabel('rsTarget', '去向') + opt('rsTarget', ruleTargets(d), r ? r.target : 'PROXY', x => ruleTargetText(d, x)) + '</div>' +
      (d.general.layered_rules?priorityField('rsPriority',r):'<label class="check-pill block"><input type="checkbox" id="rsLate"' + (tier(r)==='extra' ? ' checked' : '') + '><span>排在国内直连之后（广告拦截等大列表建议勾选）</span></label>'),
      H.saveButtons('rsSave', '保存到草稿'),
      () => {
        $('rsUrl').addEventListener('input', () => { const u = $('rsUrl').value.trim(); if (!u) return; const g = rsGuess(u);
          $('rsBeh').value = g.behavior; $('rsFmt').value = g.format; $('rsPriv').checked = rsPrivate(u);
          if (!cur && !$('rsId').value) $('rsId').value = (u.replace(/[?#].*$/, '').split('/').pop() || '').toLowerCase().replace(/\.[a-z]+$/, '').replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+/, '').slice(0, 32); });
        H.onClick('rsSave', async () => {
          const u = $('rsUrl').value.trim(), id = cur ? cur.id : $('rsId').value.trim();
          let ok = fieldErr('rsUrl', !u && !cur ? '请输入链接' : (u && !H.validSecretURL(u) ? '请输入以 https 开头的链接' : ''));
          ok = fieldErr('rsId', !/^[a-z][a-z0-9_]{0,31}$/.test(id) ? '格式不正确' : (!cur && d.rule_sets.some(s => s.id === id) ? '该标识已存在' : '')) && ok;
          if (!ok) return;
          const priv = $('rsPriv').checked || (u && rsPrivate(u));
          await H.withSave('rsSave', async current => {
            const next = stagedSets(d), items = [];
            putRuleSet(items, next, i, id, u, $('rsBeh').value, $('rsFmt').value, $('rsTarget').value, $('rsLabel').value.trim(), priv, $('rsPriority')?.value || $('rsLate')?.checked);
            await H.api.saveSecrets(items);
            if (current()) commitSets(d, next);
          });
        });
      });
  }
  /* batch: one per line, "链接,去向[,标识]" or "标识,链接,去向" (the target may be its Chinese name); type / format guessed */
  function openRuleSetBatch() {
    const d = S.draft;
    d.rule_sets = d.rule_sets || [];
    openModal('批量导入规则集',
      H.fieldLabel('rsBatch', '每行一个规则集') + '<textarea class="input mono" id="rsBatch" rows="8" spellcheck="false" placeholder="https://…/reject.list,REJECT&#10;https://…/ai.list,AI,ai_list"></textarea>' +
        '<div class="field-hint">格式：链接,去向[,标识]；去向可写英文代号或中文名称，内容类型按链接自动判断</div>' +
        H.errorSlot('rsBatchE') + '</div>' +
      (d.general.layered_rules?priorityField('rsBatchPriority'): '<label class="check-pill block"><input type="checkbox" id="rsBatchLate"><span>拒绝类规则集排在国内直连之后</span></label>'),
      H.saveButtons('rsBatchSave', '导入到草稿'),
      () => {
        H.onClick('rsBatchSave', async () => {
          const tgs = ruleTargets(d), byText = {}; tgs.forEach(t => { byText[t.toLowerCase()] = t; byText[ruleTargetText(d, t).toLowerCase()] = t; });
          const rows = [], errs = [];
          $('rsBatch').value.split(/\r?\n/).forEach((ln, k) => {
            ln = ln.trim(); if (!ln || ln[0] === '#') return;
            const f = ln.split(',').map(x => x.trim());
            const ui = f.findIndex(x => x.toLowerCase().indexOf('https:') === 0);
            if (ui < 0) { errs.push((k + 1) + ': 缺少 https 链接'); return; }
            const u = f[ui], rest = f.filter((x, j) => j !== ui);
            if (!H.validSecretURL(u)) { errs.push((k + 1) + ': 请输入以 https 开头的链接'); return; }
            const tg = rest.map(x => byText[x.toLowerCase()]).find(Boolean);
            if (!tg) { errs.push((k + 1) + ': 去向不正确'); return; }
            let id = rest.find(x => /^[a-z][a-z0-9_]{0,31}$/.test(x) && !byText[x.toLowerCase()]) || (u.replace(/[?#].*$/, '').split('/').pop() || 'set').toLowerCase().replace(/\.[a-z]+$/, '').replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+/, '').slice(0, 32) || 'set';
            let n = 2; const base = id; while (d.rule_sets.some(s => s.id === id) || rows.some(r => r.id === id)) id = (base.slice(0, 29) + '_' + n++);
            rows.push({ id: id, url: u, target: tg });
          });
          if (!fieldErr('rsBatch', errs.length ? errs.slice(0, 4).join('；') : (!rows.length ? '没有可导入的行' : (d.rule_sets.length + rows.length > 64 ? '超过 64 个规则集上限' : '')))) return;
          const priority = $('rsBatchPriority')?.value, late = $('rsBatchLate')?.checked;
          await H.withSave('rsBatchSave', async current => {
            const next = stagedSets(d), items = [];
            for (const r of rows) {
              const g = rsGuess(r.url);
              putRuleSet(items, next, -1, r.id, r.url, g.behavior, g.format, r.target, '', rsPrivate(r.url), priority || (late && r.target === 'REJECT'));
            }
            await H.api.saveSecrets(items);
            if (!current()) return;
            commitSets(d, next);
            toast('已导入 ' + rows.length + ' 个规则集到草稿');
          });
        });
      });
  }

  /* v2.1.0: long lists: search + target filter; lists over 12 rows start collapsed */
  const RF = { q: '', t: '', open: false };
  function ruleMatch(d, r) {
    const q = RF.q.trim().toLowerCase();
    return (!RF.t || r.target === RF.t) && (!q || (r.value + ' ' + r.type + ' ' + ruleTargetText(d, r.target)).toLowerCase().indexOf(q) >= 0);
  }
  const priorities = {force:'强制',normal:'普通',extra:'补充'};
  const tier = r => r?.priority || (r?.late ? 'extra' : 'normal');
  function priorityField(id, r) {
    return H.fieldLabel(id,'优先级')+'<select class="select" id="'+id+'">'+
      Object.entries(priorities).map(([k,v])=>'<option value="'+k+'"'+(k===tier(r)?' selected':'')+'>'+v+'</option>').join('')+
      '</select><div class="field-hint">强制在广告之前，普通在指定服务之后，补充在默认服务之后。同级按列表顺序。</div></div>';
  }
  async function switchOrder(d,proposal) {
    if (H.diffCount(d.rule_sets, S.saved.rule_sets)) return toast('请先保存规则集变更，再用本地缓存体检');
    const next=proposal?proposal.general.layered_rules:!d.general.layered_rules, snapshot=JSON.stringify(d);
    if(!next&&d.custom_rules.some(r=>r.dns_target))return toast('请先将独立 DNS 改回跟随出口');
    openModal('匹配顺序预览','<div id="orderDiff">正在核对规则顺序和本地缓存…</div>',
      '<button class="btn" data-close>取消</button><button class="btn primary" id="orderApply" disabled>保存到草稿</button>');
    const box=$('orderDiff'), apply=$('orderApply');
    try{
      const prev=inspectionPlan(d), plan=inspectionPlan(proposal||d);
      if(hasCap('business_rules')){
        if(!next)plan.business=false;
        plan.previous={disabled:prev.disabled,sukka_reject:prev.sukka_reject,layered:prev.layered,business:prev.business,parts:prev.parts,routes:prev.routes};
      }
      const data=await inspectQuery({...plan,layered:next,compare:true});
      if(!box.isConnected)return;
      if(!data.moves||!Array.isArray(data.inspection)||typeof data.dns_changed!=='boolean')throw Error();
      const moves=Object.entries(data.moves).sort((a,b)=>a[1][1]-b[1][1]);
      const conflicts=data.inspection.filter(x=>x.kind==='conflict');
      const impact=(x,m)=>{
        const a=ruleTargetText(d,d.custom_rules[x.index-1].target), b=m.target&&ruleTargetText(d,m.target);
        if(!m.reordered||!b||a===b)return conflictText(proposal||{...d,general:{...d.general,layered_rules:next}},d.custom_rules[x.index-1],m);
        return (m.peer?'#'+m.peer:name(m.service==='ads'?'@ads':m.service))+' · 可能变化 · '+(m.earlier?a+' → '+b:b+' → '+a);
      };
      const name=k=>k==='@ads'?'广告拦截':k.startsWith('#')?k:serviceName(k);
      const mode=x=>x.general.business_rules?'按用途分层':x.general.layered_rules?'分层匹配':'原有顺序';
      const exitLabel=t=>t?ruleTargetText(d,t):'跟随原有规则';
      const changes=Object.entries(data.exits||{}).map(([id,[a,b]])=>{
        const key=id.replace(/^part:/,'@');
        const label=id.startsWith('part:')?parts.find(p=>p[0]===id.slice(5))?.[1]:serviceName(id);
        return '<div class="item-row"><span>'+esc(label||id)+'</span><strong>'+esc((prev.disabled?.[key]?'不启用':exitLabel(a))+' → '+(plan.disabled?.[key]?'不启用':exitLabel(b)))+'</strong></div>';
      });
      for(const [k,n] of [['@ads','基础广告拦截'],['@domestic','国内常用应用直连']])if(prev.disabled?.[k]!==plan.disabled?.[k])changes.push('<div>'+n+' → '+(plan.disabled?.[k]?'不启用':'开启')+'</div>');
      if(!!(prev.business&&prev.sukka_reject)!==!!(plan.business&&plan.sukka_reject))changes.push('<div>'+ (plan.business&&plan.sukka_reject?'开启附加拦截':'关闭附加拦截')+'</div>');
      box.innerHTML='<strong>'+(proposal?mode(d)+' → '+mode(proposal):d.general.business_rules?'按用途分层 → 原有顺序':next?'原有顺序 → 分层匹配':'分层匹配 → 原有顺序')+'</strong>'+
        sourceSummary(data,proposal||d)+(data.exits?'<details open><summary>出口变化 · '+changes.length+'</summary>'+changes.join('')+'</details>':'')+
        '<p class="field-hint">'+(plan.business?'强制 → 个人直连 → 国内敏感服务 → 拦截 → AI 与指定更新 → 加速 → 下载 → 指定服务 → 普通 → 默认服务 → 补充':next?'系统与内网 → 强制 → 个人直连 → 广告 → 指定服务 → 普通 → 默认服务 → 补充 → 国内与兜底':'强制与普通恢复前置，补充恢复后置。自定义域名不再单独生成 DNS 策略。')+'</p>'+
        '<p class="notice amber">'+(plan.business?'业务分流使用内置规则，自定义规则沿用分层优先级。':next?'请核对内网例外和广告白名单。原前置规则转为普通，原后置规则转为补充。':'请核对内网例外和广告白名单。')+
        (data.partial?'仅部分规则可判定，结果仅供参考。':'')+'</p>'+
        '<p>DNS 策略 · '+(data.dns_changed?'有变化':'无变化')+'</p>'+
        (conflicts.length?'<strong>分流与 DNS 冲突</strong>'+conflicts.map(x=>'<p>#'+x.index+' · '+(x.matches||[]).map(m=>esc(impact(x,m))).join('<br>')+'</p>').join(''):'')+
        '<details'+(changes.length?'':' open')+'><summary>规则位置变化 · '+moves.length+'</summary><div class="field-hint">序号不计私有名单，位置变化不一定改变出口。</div>'+
        moves.map(([id,[a,b]])=>'<div class="item-row"><span>'+esc(name(id))+'</span><strong>'+(a||'—')+' → '+(b||'—')+'</strong></div>').join('')+'</details>';
      apply.disabled=false;
      apply.onclick=()=>{
        if(d!==S.draft || snapshot!==JSON.stringify(d))return toast('配置已变化，请重新检查');
        if(proposal)Object.assign(d,proposal);
        d.general.layered_rules=next;
        if(!next)delete d.general.business_rules;
        closeModal();render();
      };
    }catch(e){if(box.isConnected)box.textContent=e.code==='E_BUSY'?window.HomeNetMessages.ERR_ZH.E_BUSY:'无法核对优先级，请先保存其他配置后重试';}
  }

  async function checkNewRule(d,i,r,commit) {
    const save=$('ruleSave'),snap=JSON.stringify(d),plan=inspectionPlan(d);
    const index=i<0?plan.rules.length:i;
    plan.rules=plan.rules.slice();plan.rules[index]=r;
    const current=()=>save.isConnected && d===S.draft && snap===JSON.stringify(d);
    const form=$('modalBody');
    const inputs=[...form.querySelectorAll('input,select')].filter(x=>!x.disabled);
    const lock=disabled=>{save.disabled=disabled;for(const x of inputs)x.disabled=disabled;};
    lock(true);
    try{
      const result=await inspectQuery(plan), row=result.inspection?.[index];
      if(!current() || !row)throw Error();
      if(row.kind!=='conflict')return commit();
      const hits=(row.matches||[]).filter(m=>m.target!==r.target||m.dns_conflict);
      if(!hits.length)return commit();
      const earlier=hits.filter(m=>m.earlier);
      const heading=$('modalTitle'),titleBefore=heading.textContent;
      const fields=[...form.children,save].map(el=>[el,el.style.display]);
      const back=()=>{
        notice.remove();actions.remove();
        fields.forEach(([el,display])=>{el.style.display=display;});
        heading.textContent=titleBefore;lock(false);$('ruleTarget').focus();
      };
      const actions=element('div','btn-row');
      actions.style.marginTop='12px';
      const notice=element('div','notice amber');
      const lines=element('div','');
      lines.append(element('strong','',r.value),element('p','','你的设置 → '+routeText(d,r)));
      const top=earlier.length?earlier:hits;
      top.slice(0,2).forEach(m=>lines.append(element('p','',conflictText(d,r,m))));
      if(top.length>2||result.partial||row.limited)lines.append(element('p','','仅显示部分结果，请用规则体检复核'));
      const canForce=r.priority!=='force'&&earlier.length>0;
      if(canForce)lines.append(element('div','field-hint','想让这个域名优先使用你的设置，请选「设为强制例外」。系统规则和更早的强制规则仍然优先。'));
      if(r.priority==='force'&&earlier.length)lines.append(element('div','field-hint','强制规则之间按列表顺序匹配。'));
      notice.append(lines);
      const choose=(label,fn,primary=false)=>{
        const b=button(label,()=>{if(current())fn();});
        if(primary)b.className='btn primary sm';
        actions.append(b);
      };
      choose('保留顺序并保存',commit,true);
      if(canForce)choose('设为强制例外',()=>{r.priority='force';commit();});
      const services=[...new Set(hits.filter(m=>!m.peer&&m.service && (serviceTitles[m.service]||serviceDefaults[m.service])).map(m=>m.service))];
      if(!r.dns_target && services.length===1 && hits.every(m=>m.service===services[0]) && !row.limited && !hits.some(m=>m.peer) && (r.type==='DOMAIN'||hits.every(m=>m.full))){
        const id=services[0];
        choose('改用整个服务 · '+serviceName(id),async()=>{
          actions.inert=true;
          try{
            const p=await servicePlan(d,r.target,{...d.service_routes,[id]:r.target},id);
            if(!current())return;
            const children=Object.keys(p.conflicts);
            notice.textContent=serviceName(id)+' → '+ruleTargetText(d,r.target)+' · '+
              (i>=0?'将移除当前域名规则':'不再添加域名规则')+(children.length?' · '+children.map(serviceName).join(' / '):'');
            actions.replaceChildren();
            const assign=all=>{
              toggleRule(d.general,id,true);d.service_routes[id]=r.target;
              if(all)Object.assign(d.service_routes,p.take);
              if(i>=0)d.custom_rules.splice(i,1);
              closeModal();render();
            };
            choose('保留原设置',closeModal);
            choose(children.length?'保留例外':'保存到草稿',()=>assign(false));
            if(children.length)choose('一并接管',()=>assign(true));
          }catch(_){if(current())toast('服务接管检查失败，已保留原设置');}
          finally{actions.inert=false;}
        });
      }
      choose('返回编辑',back);
      heading.textContent='多条规则匹配同一域名';
      fields.forEach(([el])=>{el.style.display='none';});
      form.append(notice,actions);actions.firstElementChild.focus();

    }catch(e){
      if(!save.isConnected)return;
      lock(false);fieldErr('ruleValue',e.code==='E_BUSY'?window.HomeNetMessages.ERR_ZH.E_BUSY:'无法核对优先级，请先保存其他配置后重试');
    }
  }
  function inspectionPlan(d) {
    return { inspect: true, ...(hasCap('rule_switches')?{disabled:d.general.disabled_rules||{}}:{}), ...(hasCap('business_rules')?{sukka_reject:!!d.general.sukka_reject,business:!!d.general.business_rules,parts:d.general.business_parts||{}}:{}), ...(hasCap("layered_rules")?{layered:!!d.general.layered_rules}:{}), rules: d.custom_rules || [], routes: d.service_routes || {},
      profile: d.general.rule_profile || 'standard' };
  }
  const inspectQuery = plan => H.api.query('service_rules', { plan }, { silent: true });
  const inspectionLabels = window.HomeNetMessages.inspectionLabels;
  function conflictText(d,r,m) {
    const labels=[];
    if(m.target&&m.target!==r.target)labels.push('出口不同');
    if(m.dns_conflict)labels.push('DNS 不同');
    return labels.length?labels.join(' · ')+' · '+explain(d,r,m):overlapText(d,m);
  }
  function overlapText(d, m) {
    const name=peerName(m);
    return (m.earlier ? '先匹配 ' : '后匹配 ') + name + (m.target ? ' → ' + ruleTargetText(d, m.target) : '') +
      (m.full ? ' · 覆盖全部已比对域名' : m.count ? ' · 重叠 ' + m.count + ' 项' : '');
  }
  async function inspectRules(d) {
    if (H.diffCount(d.rule_sets, S.saved.rule_sets)) return toast('请先保存规则集变更，再用本地缓存体检');
    const snapshot = JSON.stringify(inspectionPlan(d));
    const current = () => S.draft === d && snapshot === JSON.stringify(inspectionPlan(d));
    openModal('规则体检', '<div class="card-sub" id="inspectWait">正在核对规则顺序和本地缓存…</div>',
      '<button class="btn" data-close>取消</button>');
    const wait = $('inspectWait');
    try {
      const data = await inspectQuery(JSON.parse(snapshot));
      if (!wait.isConnected) return;
      if (!current() || !Array.isArray(data.inspection)) throw new Error();
      checkedProviders = providerStamp();
      if ($('btnInspect')) $('btnInspect').textContent = '规则体检';
      const rows = data.inspection.filter(x => inspectionLabels[x.kind]);
      const counters = data.inspection.filter(x => Number.isSafeInteger(x.hits)).map(x => {
        const attempts = x.hits + (x.misses || 0);
        return '#' + x.index + ' · ' + x.hits + ' 次命中' + (attempts ? ' · ' + (100 * x.hits / attempts).toFixed(1) + '%' : '');
      });
      const renderFinding = x => {
        const rule = d.custom_rules[x.index - 1];
        const safe = x.suggest === true;
        const matches = x.matches || [];
        const label = x.kind==='conflict' && matches.some(m=>m.dns_conflict) && !matches.some(m=>m.target && m.target!==rule.target)
          ? 'DNS 不同' : inspectionLabels[x.kind];
        const details = matches.map(m => esc(x.kind==='conflict'?conflictText(d,rule,m):overlapText(d,m))).join('<br>');
        return '<div class="item-row"><div class="item-main"><label class="check-pill block">' +
          '<input class="inspect-pick" type="checkbox" value="' + x.index + '"' + (safe ? ' checked' : '') +
          (x.kind === 'unchecked' ? ' disabled' : '') + '><span>#' + x.index + ' · ' + label +
          ' · ' + esc(rule.value) + '</span></label><div class="item-meta">当前 → ' + esc(ruleTargetText(d, rule.target)) + (rule.dns_target?' · DNS → '+esc(ruleTargetText(d,rule.dns_target)):'')+
          (x.total > 1 ? ' · 已比对 ' + x.total + ' 项' : '') + (x.limited ? ' · 结果不完整' : '') +
          (details ? '<br>' + details : '') + '</div></div></div>';
      };
      const html = sourceSummary(data,d)+['可直接清理','分流与 DNS 冲突','覆盖与重叠']
        .map((label, i) => {
          const group = rows.filter(x => (x.suggest===true?0:x.kind==='conflict'?1:2)===i);
          return group.length ? '<details class="review-group grp' + i + '"' + (i === 1 ? ' open' : '') + '><summary>' +
            label + '<span>' + group.length + ' 项</span></summary>' + group.map(renderFinding).join('') + '</details>' : '';
        }).join('');
      openModal('规则体检', '<div class="card-sub">勾选要移除的规则。仅预选经核实的等效规则。重叠不代表可以删除，实际出口按顺序匹配。</div>' +
        (data.low_memory ? '<p class="field-hint">可用内存较低，内置列表仅参考本地 GeoSite，可能与实际加载的规则不同。</p>' :
          data.partial ? '<p class="field-hint">部分缓存缺失、格式不支持或已达分析上限，结果不完整。</p>' : '') +
        '<div class="row-list">' + (html || '已比对范围内没有发现重复或冲突') + '</div>' +
        (counters.length ? '<details class="field-hint"><summary>本次运行命中统计</summary>按到达每条规则的请求统计，重载可能清零。<br>' + counters.join('<br>') + '</details>' : '') +
        '<p class="field-hint" role="status" id="inspectSummary"></p><div id="inspectEffects" class="field-hint"></div>',
        '<button class="btn ghost" data-close>取消</button><button class="btn primary" id="inspectNext">预览移除</button>', () => {
          const next = $('inspectNext'), summary = $('inspectSummary');
          const choices = [...H.all('#modalBody .inspect-pick')];
          const selected = () => choices.filter(c => c.checked).map(c => Number(c.value));
          let version = 0, ready = false;
          function update() {
            version++; ready = false;
            $('inspectEffects').textContent = '';
            const n = selected().length;
            next.disabled = !n;
            next.textContent = '预览移除';
            summary.textContent = '已选 ' + n + ' 条 · 优化后 ' + (d.custom_rules.length - n) + ' 条';
          }
          choices.forEach(c => { c.onchange = update; });
          update();
          next.onclick = async () => {
            if (!current()) { closeModal(); toast('草稿已变化，请重新体检'); return; }
            const remove = selected();
            if (ready) {
              d.custom_rules = d.custom_rules.filter((_, i) => !remove.includes(i + 1));
              closeModal(); render(); toast('已更新草稿，保存并应用后生效'); return;
            }
            const token = ++version;
            next.disabled = true;
            try {
              const res = await inspectQuery({ ...JSON.parse(snapshot), remove });
              if (!next.isConnected || token !== version) return;
              if (res.remaining !== d.custom_rules.length - remove.length || typeof res.dns_changed !== 'boolean') throw new Error();
              const risky = rows.filter(x => remove.includes(x.index) && !x.suggest&&!['disabled','duplicate'].includes(x.kind));
              summary.textContent = d.custom_rules.length + ' → ' + res.remaining + ' 条 · DNS 策略' +
                (res.dns_changed ? '会变化' : '不变') + (risky.length ? ' · ' + risky.length + ' 条可能改变分流，请核对剩余规则。' : '') +
                ' 仅改草稿，规则集来源保留。';
              $('inspectEffects').innerHTML = risky.map(x => {
                const remaining = (x.matches || []).filter(m => !remove.includes(m.peer));
                const targets = remaining.map(m => (m.peer ? '#' + m.peer : serviceName(m.service || '内置')) +
                  (m.target ? ' · ' + ruleTargetText(d, m.target) : ''));
                return '#' + x.index + ' ' + esc(ruleTargetText(d, d.custom_rules[x.index - 1].target)) +
                  ' → ' + esc(targets.length ? '可能匹配 ' + targets.join('、') : '后续出口未确定');
              }).join('<br>');
              next.textContent = '移入草稿';
              ready = true;
            } catch (_) {
              if (token === version) summary.textContent = '预览失败，未修改草稿。请检查规则引用后重试。';
            } finally { if (token === version) next.disabled = false; }
          };
        });
    } catch (_) { if (wait.isConnected) wait.textContent = '体检未完成，未修改草稿。请检查当前配置和后端版本。'; }
  }
  function rulesCard(d) {
    const rs = d.custom_rules || [];
    const shown = rs.map((r, i) => [r, i]).filter(x => ruleMatch(d, x[0]));
    const collapsed = rs.length > 12 && !RF.open && !RF.q && !RF.t;
    const tgs = []; rs.forEach(r => { if (tgs.indexOf(r.target) < 0) tgs.push(r.target); });
    return '<section class="card" id="cardRules"><div class="card-head"><div><h2 class="card-title">自定义规则（' + rs.length + '/256）</h2>' +
        '<div class="card-sub">'+(d.general.layered_rules?'同级按列表顺序，完整域名与后缀的 DNS 跟随出口':'按顺序匹配，先匹配者生效；默认位于内置分流规则之前')+'</div></div>' +
        '<div class="item-actions">' + (hasCap('layered_rules')?'<button type="button" class="btn ghost sm" id="btnOrder">'+(d.general.business_rules?'按用途分层':d.general.layered_rules?'分层匹配':'原有顺序')+'</button>':'')+(hasCap('rule_inspection') && rs.length ? '<button type="button" class="btn ghost sm" id="btnInspect">规则体检</button>' : '') + '<button type="button" class="btn sm" id="btnAddRule"' + (rs.length >= 256 ? ' disabled' : '') + '>+ 添加规则</button></div></div>' +
      (rs.length ? '' : '<div class="card-sub">尚无自定义规则。</div>') +
      (rs.length > 6 ? '<div class="list-tools"><input class="input" id="ruleQ" type="search" placeholder="搜索域名、类型或去向" value="' + esc(RF.q) + '">' +
        '<select class="select" id="ruleT" aria-label="按去向筛选"><option value="">全部去向</option>' + tgs.map(t => '<option value="' + esc(t) + '"' + (RF.t === t ? ' selected' : '') + '>' + esc(ruleTargetText(d, t)) + '</option>').join('') + '</select>' +
        '<span class="card-sub" id="ruleCount">显示 ' + (collapsed ? Math.min(12, shown.length) : shown.length) + ' / ' + rs.length + '</span></div>' : '') +
      '<div class="row-list">' + (collapsed ? shown.slice(0, 12) : shown).map(x => { const r = x[0], i = x[1];
        return '<div class="item-row rule-row' + (r.disabled ? ' muted' : '') + '"><div class="item-main"><div class="item-title"><span class="pill">' + (i + 1) + '</span><span class="mono">' + esc(r.value) + '</span>' +
            (r.disabled ? '<span class="pill">已停用</span>' : '') + (d.general.layered_rules?'<span class="pill accent">'+priorities[tier(r)]+'</span>':tier(r)==='extra' ? '<span class="pill accent">排在国内直连之后</span>' : '') + '</div>' +
          '<div class="item-meta">' + esc(RULE_TYPE_ZH[r.type] || r.type) + ' ⟶ ' + esc(ruleTargetText(d, r.target)) + (r.dns_target?' · DNS → '+esc(ruleTargetText(d,r.dns_target)):'') + (r.no_resolve ? ' · 不解析域名' : '') + '</div></div>' +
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
      const eligible=['DOMAIN','DOMAIN-SUFFIX'].includes(t)&&$('ruleTarget').value!=='REJECT';
      const dns=$('ruleDNSExit');
      if(dns){dns.options[0].textContent=eligible?'跟随出口 · '+dnsLabel(d,{target:$('ruleTarget').value}):'跟随出口';dns.disabled=!eligible;dns.closest('.field').hidden=!eligible;}
      if($('ruleDNS'))$('ruleDNS').textContent=!eligible?'此规则不单独指定 DNS':dns?.value?'仅此规则命中时指定解析出口，连接去向不变':'DNS 跟随出口，直连优先使用国内解析';
      $('ruleNoResolve').disabled = !RULE_IP[t];
      if (!RULE_IP[t]) $('ruleNoResolve').checked = false;
      fieldErr('ruleType', t === 'PROCESS-NAME' && procOff ? '提示：「按进程匹配」已关闭，此规则不会生效（可在「更多设置 → 常规设置」中开启）' : '');
    };
    openModal(cur ? '编辑规则' : '添加规则',
      H.fieldLabel('ruleType', '匹配类型') + '<select class="select" id="ruleType">' + types.map(t =>
        '<option value="' + esc(t) + '"' + ((cur ? cur.type : 'DOMAIN-SUFFIX') === t ? ' selected' : '') + '>' + esc((RULE_TYPE_ZH[t] || t) + ' · ' + t) + '</option>').join('') + '</select>' +
        H.errorSlot('ruleTypeE') + '</div>' +
      H.fieldLabel('ruleValue', '匹配内容') + '<input class="input mono" id="ruleValue" value="' + esc(cur ? cur.value : '') + '" spellcheck="false" maxlength="256">' +
        H.errorSlot('ruleValueE') + '</div>' +
      H.fieldLabel('ruleTarget', '去向') + '<select class="select" id="ruleTarget">' + targets.map(t =>
        '<option value="' + esc(t) + '"' + ((cur ? cur.target : 'DIRECT') === t ? ' selected' : '') + '>' + esc(ruleTargetText(d, t)) + '</option>').join('') + '</select></div>' +
      '<label class="check-pill block"><input type="checkbox" id="ruleNoResolve"' + (cur && cur.no_resolve ? ' checked' : '') + '><span>不解析域名（仅 IP 类规则）</span></label>' +
      (hasCap('rule_sets_inline') ? (d.general.layered_rules ? priorityField('rulePriority',cur)+
        (hasCap('business_rules')?H.fieldLabel('ruleDNSExit','DNS 出口')+'<select id="ruleDNSExit" class="select"><option value="">跟随出口</option>'+
         targets.filter(v=>!['REJECT','DIRECT_FIRST','CHINA'].includes(v)&&(d.general.rule_profile!=='minimal'||!['STREAM','YOUTUBE','NETFLIX'].includes(v))).map(v=>'<option value="'+esc(v)+'"'+(v===cur?.dns_target?' selected':'')+'>'+esc(v==='DIRECT'?'国内解析':ruleTargetText(d,v))+'</option>').join('')+'</select></div>':'')+'<div class="field-hint" id="ruleDNS"></div>' : '<label class="check-pill block"><input type="checkbox" id="ruleLate"' + (tier(cur)==='extra' ? ' checked' : '') + '><span>排在国内直连之后（适合广告拦截等大列表）</span></label>') +
        '<label class="check-pill block"><input type="checkbox" id="ruleOff"' + (cur && cur.disabled ? ' checked' : '') + '><span>暂时停用（保留在列表中）</span></label>' : ''),
      H.saveButtons('ruleSave', '保存到草稿'),
      () => {
        draw();
        $('ruleType').addEventListener('change', draw);
        $('ruleTarget').addEventListener('change',draw);
        $('ruleDNSExit')?.addEventListener('change',draw);
        if (hasCap('rule_inspection')) {
          const hint = element('div', 'field-hint');
          $('ruleValue').after(hint);
          const warn = () => {
            const value = $('ruleValue').value.trim().toLowerCase();
            const peer = d.custom_rules.findIndex((r, j) => j !== i && !r.disabled && r.type === $('ruleType').value && r.value.toLowerCase() === value);
            hint.textContent = peer < 0 ? '' : '与规则 #' + (peer + 1) + ' 匹配内容相同，保存到草稿后可用规则体检核对优先级。';
          };
          $('ruleValue').addEventListener('input', warn);
          $('ruleType').addEventListener('change', warn);
          warn();
        }
        H.onClick('ruleSave', () => {
          const t = $('ruleType').value;
          let v = $('ruleValue').value.trim();
          if (t === 'DOMAIN' || t === 'DOMAIN-SUFFIX') v = v.toLowerCase();
          let ok = fieldErr('ruleValue', ruleValueErr(t, v));
          if (!ok) return;
          if (t === 'IP-CIDR') { const [a, n] = v.split('/'); const m = n === '0' ? 0 : (~0 << (32 - +n)) >>> 0; const ip = a.split('.').reduce((x, o) => (x << 8) + +o, 0) >>> 0; const net = (ip & m) >>> 0; v = [24, 16, 8, 0].map(s => (net >>> s) & 255).join('.') + '/' + n; }
          const r = { type: t, value: v, target: $('ruleTarget').value };
          if ($('ruleDNSExit')?.value&&!$('ruleDNSExit').disabled)r.dns_target=$('ruleDNSExit').value;
          if (RULE_IP[t] && $('ruleNoResolve').checked) r.no_resolve = true;
          if ($('ruleLate') && $('ruleLate').checked) r.late = true;
          if ($('ruleOff') && $('ruleOff').checked) r.disabled = true;
          const commit=()=>{if(cur)d.custom_rules[i]=r;else d.custom_rules.push(r);closeModal();render();};
          if(d.general.layered_rules){
            r.priority=$('rulePriority').value;
            if(!r.disabled && ['DOMAIN','DOMAIN-SUFFIX'].includes(t))return checkNewRule(d,i,r,commit);
          }
          commit();
        });
      });
  }

  /* ---------------------------------------------------------------- v1.5.0 E: pool / node / subscription editors */
  const STRAT_ZH = window.HomeNetMessages.STRAT_ZH;
  function poolInUse(d, id) {
    return d.exit_groups?.some(g=>g.members.includes('pool:'+id))||memberUsed(d,'pool:'+id)||Object.values(d.general.business_parts||{}).includes('pool:'+id)||d.custom_rules.some(r=>r.target==='pool:'+id||r.dns_target==='pool:'+id) || Object.values(d.service_routes || {}).includes('pool:' + id) || d.general.default_landing_pool === id || d.general.low_cost_pool === id ||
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
  const USE_TITLE = window.HomeNetMessages.USE_TITLE;
  function usePools(d, k) {
    if (k === 'def') return d.general.default_landing_pool ? [d.general.default_landing_pool] : [];
    if (k === 'eco') return d.general.low_cost_pool ? [d.general.low_cost_pool] : [];
    return d.sensitive ? d.sensitive[k].pools : [];
  }
  function poolUses(d, id) { return USES.filter(u => usePools(d, u[0]).indexOf(id) >= 0).map(u => u[1]); }
  function useFail(d, k) {
    if (k === 'def') return d.subs.length?['amber', '失效改走上游订阅']:['green','失效即拒绝'];
    if (k === 'eco') return ['amber', '失效改走日常默认'];
    return d.sensitive[k].fail_closed ? ['green', '失效即拒绝'] : ['amber', '失效改走代理'];
  }
  function usesBlock(d) {
    return '<div class="row-list" id="useList">' + USES.filter(u => u[0] === 'def' || u[0] === 'eco' || d.sensitive).map(u => {
      const ids = usePools(d, u[0]), f = useFail(d, u[0]);
      const caption = ['ai', 'hq_ip'].includes(u[0]) ? serviceSummary(d, u[0] === 'ai' ? 'AI' : 'HQ_IP') : u[2];
      const names = ids.map(id => (d.self_pools.find(p => p.id === id) || { label: id }).label);
      return '<div class="item-row" id="use_' + u[0] + '"><span class="pico">' + symbol(paths[u[0]]) + '</span><div class="item-main"><div class="item-title"><span>' + u[1] + '</span>' +
          '<span class="pill ' + f[0] + '">' + f[1] + '</span></div>' +
        '<div class="item-meta" title="' + esc(caption) + '">' + esc(names.length ? names.join(' → ') : '未指定') + serviceLogos(d, u[0]) + '</div></div>' +
        '<div class="item-actions"><button type="button" class="btn ghost sm btn-edit-use" aria-label="' + esc(USE_TITLE[u[0]]) + '" data-k="' + u[0] + '">›</button></div></div>'; }).join('') + '</div>';
  }
  function openUse(k) {
    const d = S.draft, u = USES.find(x => x[0] === k), multi = k === 'ai' || k === 'hq_ip', cur = usePools(d, k);
    const pick = multi
      ? '<div class="field"><span class="field-label">使用的落地池（可多选，按顺序故障切换）</span>' +
          d.self_pools.map(p => '<label class="check-pill block"><input type="checkbox" id="useP_' + esc(p.id) + '"' + (cur.indexOf(p.id) >= 0 ? ' checked' : '') + '><span>' + esc(p.label) + '</span></label>').join('') + '</div>'
      : H.fieldLabel('useSel', '使用的落地池') + '<select class="select" id="useSel">' +
          (k === 'eco' ? '<option value="">不指定（直接用日常默认）</option>' : '') +
          d.self_pools.map(p => '<option value="' + esc(p.id) + '"' + (cur[0] === p.id ? ' selected' : '') + '>' + esc(p.label) + '</option>').join('') + '</select></div>';
    const fail = multi
      ? '<div class="field"><span class="field-label">落地池全部失效时</span><div class="failSwitch">' +
          '<label class="check-pill block"><input type="radio" name="useMode" id="useReject"' + (d.sensitive[k].fail_closed ? ' checked' : '') + '><span>直接拒绝</span></label>' +
          '<label class="check-pill block"><input type="radio" name="useMode" id="useProxy"' + (d.sensitive[k].fail_closed ? '' : ' checked') + '><span>改走代理出口</span></label></div><div class="field-hint" id="policyNote"></div></div>' +
        (hasCap('fast_recovery')?'<label class="check-pill block"><input id="useFast" type="checkbox"'+(d.sensitive[k].fast_recovery?' checked':'')+'><span>快速恢复</span></label>'+
        '<div class="field-hint">平时保留低频检查，断联后按需复测。弱网下也可用。前置拒绝时先复核前置。旧连接需由应用重连。</div>':'')
      : '<div class="field"><span class="field-label">落地池失效时</span><div class="card-sub">' +
          (k === 'def' ? (d.subs.length?'自动改走上游订阅，保证日常上网不中断':'失效即拒绝') : '自动改走日常默认') + '</div></div>';
    openModal(USE_TITLE[k], '<div class="card-sub" style="margin-bottom:10px;">' + esc(multi ? serviceSummary(d, k === 'ai' ? 'AI' : 'HQ_IP') : u[2]) + '</div>' + pick + (multi?'<div id="useOrder"></div>':'')+ fail + H.errorSlot('useE'),
      '<button type="button" class="btn" id="useCancel">取消</button><button type="button" class="btn primary" id="useSave">保存到草稿</button>',
      () => {
        const ordered=multi?sortPools(d,cur):null;
        const saveServices = multi ? mountServices(k === 'ai' ? 'AI' : 'HQ_IP') : null;
        if (multi) {
          const note = () => { $('policyNote').textContent = $('useReject').checked ? '全部离线时停止连接，避免出口 IP 改变。' : '全部离线时改走代理，出口 IP 可能变化。'; };
          $('useReject').onchange = $('useProxy').onchange = note;
          note();
        }
        H.onClick('useCancel', closeModal);
        H.onClick('useSave', () => {
          if (!multi) {
            const v = $('useSel').value;
            if (k === 'def') d.general.default_landing_pool = v; else d.general.low_cost_pool = v || null;
          } else {
            const pools=ordered();
            if (!pools.length && $('useReject').checked && !fieldErr('use', '未选择落地池时「直接拒绝」会拒绝全部这类流量；请至少选择一个落地池，或改为「改走代理出口」')) return;
            saveServices();
            if($('useFast')){
              if($('useFast').checked)d.sensitive[k].fast_recovery=true;
              else delete d.sensitive[k].fast_recovery;
            }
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
    if(via.front_group)return '经中转 · '+esc(groupFront(d,via.front_group));
    if (via.role) return '经中转 · 自动：' + (ROLE_ZH[via.role] || via.role)+(via.region?' · '+(REGION_ZH[via.region]||via.region):'');
    if (via.region && !via.upstream) return '经中转 · 自动：' + (REGION_ZH[via.region] || via.region) + '地区（多订阅故障切换）';
    const ap = d.subs.find(a => a.id === via.upstream);
    return '经中转 · ' + esc(ap ? ap.label : via.upstream) + (via.region ? ' · ' + esc(REGION_ZH[via.region] || via.region) : '');
  }
  function fieldErr(id, msg) { const e = $(id + 'E'); if (e) { e.style.display = msg ? '' : 'none'; e.textContent = msg || ''; } return !msg; }
  const poolRole=p=>p?.front==='low_cost_only'?'low_cost':p?.front;
  const frontInUse=(d,a)=>(d.self_pools.some(p=>poolRole(p)===a.role)||d.self_nodes.some(n=>n.via?.role===a.role&&n.via?.region))&&!d.subs.some(b=>b!==a&&b.role===a.role);
  const fronts={direct:'直连', standard:'标准前置',low_cost:'低成本前置'};
  const sharedPool=(d,p)=>hasCap('business_rules')&&d.self_pools.some(q=>q!==p&&pathNodes(d,p).some(n=>pathNodes(d,q).includes(n)))||p.nodes.some(id=>d.front_groups?.some(g=>g.members.includes('node:'+id)));
  function autoFields(d,cur){
    if(!pathsEnabled())return '';
    const a=cur?.auto;
    return '<label class="check-pill block"><input type="checkbox" id="autoPool"'+(a?' checked':'')+'>按地区和连接方式自动分组</label>'+
    '<div id="autoFields"><div class="grid-2"><select class="select" aria-label="落地地区" id="autoRegion"><option value="">全部地区</option>'+pathRegions(d,a?.region)+'</select>'+
    '<select class="select" aria-label="节点连接方式" id="autoMode"><option value="">全部连接方式</option><option value="direct"'+(a?.mode==='direct'?' selected':'')+'>直连</option><option value="relay"'+(a?.mode==='relay'?' selected':'')+'>中转</option></select></div>'+
    '<div class="field-hint">按节点原始连接方式筛选。取消勾选可排除节点。</div></div>';
  }
  function poolPreview(d,cur){
    const enabled=$('autoPool'),reg=$('autoRegion'),mode=$('autoMode'),front=$('poolFront');
    if(!enabled)return ()=>null;
    const boxes=d.self_nodes.map(n=>$('poolM_'+n.id));
    let pinned=boxes.map(x=>x.checked);
    const excluded=new Set(cur?.auto?.exclude||[]);
    function value(){
      if(!enabled.checked)return null;
      const a={};
      if(reg.value)a.region=reg.value;
      if(mode.value)a.mode=mode.value;
      if(excluded.size)a.exclude=[...excluded];
      return a;
    }
    function update(){
      const a=value(),filter=a&&autoIDs(d,{...a,exclude:[]});
      $('autoFields').hidden=!a;
      const paths=[];
      d.self_nodes.forEach((n,i)=>{
        const box=boxes[i],available=!a||filter.includes(n.id);
        box.parentElement.style.display=available?'':'none';box.disabled=!available;
        box.checked=a?available&&!excluded.has(n.id):pinned[i];
        if(!box.checked)return;
        const f=front?.value;
        const via=f?.startsWith('front:')?f.slice(6):!f?n.via?.front_group:'';
        const group=d.front_groups.find(g=>g.id===via);
        const source=group?esc(group.members.map(x=>exitName(d,x)).join(' / '))+'（'+pathTail(group)+'）':
          f?esc(fronts[f]):n.via?nodeViaText(d,n.via):'直连';
        paths.push(source+' → '+esc(n.label));
      });
      $('poolPreview').innerHTML=paths.join('<br>')||'暂无匹配节点';
    }
    boxes.forEach((b,i)=>b.onchange=()=>{
     const id=d.self_nodes[i].id;
     if(enabled.checked){if(b.checked)excluded.delete(id);else excluded.add(id);}
     else pinned[i]=b.checked;
     update();
    });
    for(const el of [enabled,reg,mode,front])el?.addEventListener('change',update);
    update();return value;
  }
  function openPool(id) {
    const d = S.draft;
    const cur = id ? d.self_pools.find(p => p.id === id) : null;
    const strategies = (S.enums && S.enums.pool_strategies) || ['fallback', 'url-test', 'load-balance'];
    openModal(cur ? '编辑落地池' : '添加落地池', (cur?impact(d,'pool',id):'')+
      H.fieldLabel('poolId', '标识') + '<input class="input mono" id="poolId" value="' + esc(cur ? cur.id : '') + '"' + (cur ? ' disabled' : '') + ' spellcheck="false">' +
        '<div class="field-hint">小写字母开头，可含数字和下划线，最多 16 个字符</div>' + H.errorSlot('poolIdE') + '</div>' +
      H.fieldLabel('poolLabel', '显示名称') + '<input class="input" id="poolLabel" value="' + esc(cur && cur.label !== cur.id ? cur.label : '') + '" maxlength="32"></div>' +
      autoFields(d,cur)+'<div class="field"><span class="field-label">成员节点</span><div class="check-stack">' + d.self_nodes.map(n =>
        '<label class="check-pill block"><input type="checkbox" id="poolM_' + esc(n.id) + '" value="' + esc(n.id) + '"' + (cur && cur.nodes.indexOf(n.id) >= 0 ? ' checked' : '') + '><span>' + esc(n.label) + ' · ' + esc(REGION_ZH[n.region] || n.region) + '</span></label>').join('') +
        '</div>' + H.errorSlot('poolMembersE') + '</div>' +
      ((hasCap('business_rules')&&d.subs.length||pathsEnabled()&&(d.front_groups.length||cur?.front))?H.fieldLabel('poolFront','本池前置')+'<select class="select" id="poolFront"><option value="">跟随节点</option>'+
        groupOptions(d,cur?.front_group)+Object.keys(fronts).filter(k=>k==='direct'||d.subs.some(a=>a.role===k)||k===poolRole(cur)).map(k=>'<option value="'+k+'"'+(k===poolRole(cur)?' selected':'')+'>'+fronts[k]+'</option>').join('')+'</select>'+
        '<label class="check-pill block"><input type="checkbox" id="poolFallback"'+(cur?.front==='low_cost_only'?'':' checked')+'>断联时回落到标准前置</label>'+
        '<div class="field-hint">仅影响本池，不改共享节点和其他池。</div></div>':'')+
      '<div id="poolPreview" class="field-hint" aria-live="polite"></div>'+H.fieldLabel('poolStrategy', '选择策略') + '<select class="select" id="poolStrategy">' + strategies.map(s =>
        '<option value="' + esc(s) + '"' + ((cur ? cur.strategy || 'fallback' : 'fallback') === s ? ' selected' : '') + '>' + esc(STRAT_ZH[s] || s) + '</option>').join('') + '</select></div>',
      H.saveButtons('poolSave', '保存到草稿'),
      () => {
        const front=$('poolFront'), fallback=$('poolFallback');
        if(front){
          const show=()=>{ fallback.parentElement.style.display=front.value==='low_cost'?'':'none'; };
          front.addEventListener('change',show);
          show();
        }
        const auto=poolPreview(d,cur);
        const saveServices = mountServices('pool:' + (id || ''));
        H.onClick('poolSave', () => {
          const pid = cur ? cur.id : $('poolId').value.trim();
          const checked = d.self_nodes.map(n => n.id).filter(nid => $('poolM_' + nid).checked);
          const members = cur && !cur.auto && !auto() && checked.length === cur.nodes.length && cur.nodes.every(nid => checked.includes(nid)) ? cur.nodes : checked;
          let ok = fieldErr('poolId', !/^[a-z][a-z0-9_]{0,15}$/.test(pid) ? '格式不正确' : (!cur && d.self_pools.some(p => p.id === pid) ? '该标识已存在' : ''));
          ok = fieldErr('poolMembers', !members.length ? '至少选择一个节点' : (members.length > 16 ? '最多 16 个节点' : '')) && ok;
          if (!ok) return;
          if(front?.value.startsWith('front:')&&frontClash(d,front.value.slice(6),members))return toast('前置节点不能同时作为本池落地');
          const label = $('poolLabel').value.trim() || pid;
          const strategy = $('poolStrategy').value;
          saveServices('pool:' + pid);
          if (cur) { cur.label = label; cur.nodes = members; cur.strategy = strategy; }
          else d.self_pools.push({ id: pid, label: label, mode: 'direct', nodes: members, strategy: strategy });
          const pool=cur||d.self_pools.at(-1);
          if(auto()){pool.auto=auto();pool.nodes=members;}else delete pool.auto;
          if(front){
            delete pool.front_group;delete pool.front;
            if(front.value.startsWith('front:'))pool.front_group=front.value.slice(6);
            else if(front.value)pool.front=front.value==='low_cost'&&!fallback.checked?'low_cost_only':front.value;
            else delete pool.front;
          }
          closeModal(); render();
        });
      });
  }
  // Explicit membership is editable. An automatic pool is always derived
  // from its filter and exclusions; never pin it as part of a replacement.
  function nodeLinks(d,id){
    const links=[];
    d.self_pools.forEach((p,i)=>{
      const excluded=p.auto?.exclude?.includes(id);
      if(excluded||pathNodes(d,p).some(n=>n.id===id))
        links.push({i,group:p,auto:!!p.auto,name:(excluded?'自动池排除':p.auto?'自动落地池':'落地池')+' · '+p.label});
    });
    d.front_groups.forEach((g,i)=>{
      if(g.members.includes('node:'+id))links.push({i,group:g,front:true,name:'前置组 · '+(g.label||g.id)});
    });
    return links;
  }
  function nodePanel(d,n,links){
    const hits=affected(d,'node',n.id).filter(x=>!links.some(l=>l.group.label===x));
    if(!links.length&&!hits.length)return '';
    const choices=d.self_nodes.filter(x=>!H.api.sameNode(x.id,n.id));
    const edit=choices.length&&links.some(x=>!x.auto);
    return '<details class="field" id="nodeLinks"><summary>关联与替换 · '+links.length+'</summary>'+
      (hits.length?'<p class="field-hint">可能影响 · '+esc(hits.join('、'))+'</p>':'')+
      links.map((x,i)=>edit&&!x.auto?'<label class="check-pill block"><input type="checkbox" checked data-link="'+i+'">'+esc(x.name)+'</label>':'<p>'+esc(x.name)+'</p>').join('')+
      (links.some(x=>x.auto)?'<p class="field-hint">自动池按筛选条件计算，不参与替换。</p>':'')+
      (edit?'<select class="select" id="nodeReplace" aria-label="替换引用"><option value="">保留现有引用</option>'+
        choices.map(x=>'<option value="'+esc(x.id)+'">'+esc(x.label+' · '+x.region+' · '+(x.mode==='direct'?'直连':'经中转'))+'</option>').join('')+
        '</select><div class="field-hint" role="status" id="linkHint"></div>':'')+'</details>';
  }
  function nodePlan(d,n,links){
    const id=$('nodeReplace')?.value;
    if(!id)return {};
    const source=d.self_nodes.find(x=>x.id===id);
    const items=Array.from(H.all('#nodeLinks input:checked'),el=>links[+el.dataset.link]);
    if(!source||!items.length)return {error:'请选择要替换的关联'};
    const next={...d,self_pools:d.self_pools.slice(),front_groups:d.front_groups.slice()};
    for(const {i,group,front} of items){
      const arr=front?next.front_groups:next.self_pools;
      const key=front?'members':'nodes',prefix=front?'node:':'';
      if(arr[i]!==group||!group[key].includes(prefix+n.id))return {error:'关联已变化，请重新打开'};
      if(group[key].some(m=>m.startsWith(prefix)&&H.api.sameNode(m.slice(prefix.length),id)))return {error:'节点已在组内 · '+group.label};
      // A pending mode toggle would rewrite the replacement node on save.
      const old=!front&&S.saved.self_pools.find(p=>p.id===group.id);
      if(old&&!group.front&&!group.front_group&&group.mode!=='mixed'&&(old.mode!==group.mode||old.via!==group.via))return {error:'请先保存落地池的连接方式'};
      arr[i]={...group,[key]:group[key].map(m=>m===prefix+n.id?prefix+id:m)};
    }
    return {next,text:n.label+' → '+source.label+' · '+items.length+' 处，仅替换引用，保留原节点和凭据'};
  }
  function invalidLinks(d){
    const contains=(f,id)=>d.front_groups.find(g=>g.id===f)?.members.some(m=>m.startsWith('node:')&&H.api.sameNode(m.slice(5),id));
    for(const n of d.self_nodes){
      if(n.mode!=='direct'&&d.front_groups.some(g=>g.members.includes('node:'+n.id)))return '该节点正在充当前置，不能再中转';
      if(n.via?.front_group&&contains(n.via.front_group,n.id))return '前置节点不能同时作为本池落地';
    }
    if(d.self_pools.some(p=>p.front_group&&pathNodes(d,p).some(n=>contains(p.front_group,n.id))))return '前置节点不能同时作为本池落地';
  }
  function batchNodes(d) {
    const list=d.self_nodes, pools=id=>nodeLinks(d,id);
    const names=xs=>xs.map(p=>p.name).join(' / ');
    const choices=list.map((n,i)=>'<label class="check-pill block"><input type="checkbox" value="'+i+'"><span>'+esc(n.label)+' · '+esc(names(pools(n.id))||'未加入池')+'</span></label>').join('');
    openModal('批量管理节点', '<div id="batchList">'+choices+'</div>'+
      H.fieldLabel('batchName','名称前缀')+'<input id="batchName" class="input" maxlength="24" placeholder="留空则不改名"></div>'+
      H.fieldLabel('batchRegion','节点地区')+'<select class="select" id="batchRegion"><option value="">保持原样</option>'+
        ((S.enums&&S.enums.regions)||Object.keys(REGION_ZH)).map(r=>'<option value="'+esc(r)+'">'+esc(REGION_ZH[r]||r)+'</option>').join('')+'</select></div>'+
      '<label class="check-pill block"><input type="checkbox" id="batchDrop">仅移除未加入池的选中节点</label>'+
      '<div class="field-hint">只修改路由器草稿，保留服务器和凭据。改地区可能改变自动前置。</div><div id="batchPreview" role="status"></div>',
      '<button class="btn" data-close>取消</button><button class="btn primary" id="batchApply" disabled>保存到草稿</button>');
    const selected=()=>Array.from($('batchList').querySelectorAll('input:checked'),e=>list[Number(e.value)]);
    const name=$('batchName'),region=$('batchRegion'),drop=$('batchDrop'),go=$('batchApply'),out=$('batchPreview');
    const preview=()=>{
      const picked=selected(),prefix=name.value.trim(),used=new Set(list.filter(n=>!picked.includes(n)).map(n=>n.label));
      name.disabled=region.disabled=drop.checked;
      const labels=picked.map((n,i)=>prefix?prefix+' '+String(i+1).padStart(2,'0'):n.label);
      const conflict=drop.checked?picked.some(n=>pools(n.id).length):prefix&&labels.some(l=>used.has(l));
      go.disabled=!picked.length||!!conflict||(!drop.checked&&!prefix&&!region.value);
      out.textContent=conflict?(drop.checked?'请取消选择仍被落地池引用的节点':'名称已存在，请更换前缀'):picked.map((n,i)=>n.label+' → '+(drop.checked?'移除':labels[i]+' · '+(region.value||n.region))).join(' / ');
      return {picked,labels};
    };
    $('modalBody').oninput=$('modalBody').onchange=preview;
    go.onclick=()=>{
      const {picked,labels}=preview();
      if(go.disabled||S.draft!==d||d.self_nodes!==list)return;
      if(drop.checked)d.self_nodes=list.filter(n=>!picked.includes(n));
      else picked.forEach((n,i)=>{n.label=labels[i];if(region.value)n.region=region.value;});
      closeModal();render();
    };
  }
  function openNode(id) {
    const d = S.draft;
    const n = d.self_nodes.find(x => x.id === id);
    if (!n) return;
    const regions = (S.enums && S.enums.regions) || Object.keys(REGION_ZH);
    const via = n.via || {};
    const canRelay=d.subs.length||d.front_groups.length;
    const curVia=via.front_group?'front:'+via.front_group:via.role?'role:'+via.role:via.upstream||(via.region&&pathsEnabled()?'any':hasCap('via_auto')?'role:standard':d.subs[0]?.id);
    const choices=d.subs.length?viaOptions(d):[];
    if(pathsEnabled()&&d.subs.length)choices.push(['any','自动 · 跨订阅同地区']);
    const draw=()=>{
      const relay=$('nodeMode').value==='relay',sel=$('nodeVia');
      sel.disabled=!relay||!canRelay;
      $('nodeViaRegion').disabled=sel.disabled||sel.value.startsWith('front:');
    };
    const links=nodeLinks(d,id);
    openModal('编辑自建节点',nodePanel(d,n,links)+
      H.fieldLabel('nodeLabel', '显示名称') + '<input class="input" id="nodeLabel" value="' + esc(n.label !== n.id ? n.label : '') + '" maxlength="32"></div>' +
      H.fieldLabel('nodeRegion', '节点地区') + '<select class="select" id="nodeRegion">' + regions.map(r =>
        '<option value="' + esc(r) + '"' + (n.region === r ? ' selected' : '') + '>' + esc((REGION_ZH[r] || r) + ' · ' + r) + '</option>').join('') + '</select></div>' +
      H.fieldLabel('nodeMode', '连接方式') + '<select class="select" id="nodeMode">' +
        '<option value="direct"' + (n.mode === 'direct' ? ' selected' : '') + '>直连</option>' +
        '<option value="relay"' + (n.mode === 'relay' ? ' selected' : '') + (canRelay ? '' : ' disabled') + '>经中转</option></select>' +
        (canRelay ? '' : '<div class="field-hint">请先创建自建前置组或添加订阅</div>') + '</div>' +
      H.fieldLabel('nodeVia', '中转上游') + '<select class="select" id="nodeVia">' + groupOptions(d,via.front_group)+choices.map(o =>
        '<option value="' + esc(o[0]) + '"' + (curVia === o[0] ? ' selected' : '') + '>' + esc(o[1]) + '</option>').join('') + '</select>' +
        '<div class="field-hint">指定地区时只用该角色的同地区线路。如需所有订阅，选择跨订阅同地区。自建前置组只允许一跳。</div></div>' +
      H.fieldLabel('nodeViaRegion', '中转地区（可选）') + '<select class="select" id="nodeViaRegion"><option value="">不限</option>' + regions.map(r =>
        '<option value="' + esc(r) + '"' + (via.region === r ? ' selected' : '') + '>' + esc((REGION_ZH[r] || r) + ' · ' + r) + '</option>').join('') + '</select></div>',
      H.saveButtons('nodeSave', '保存到草稿'),
      () => {
        const plan=()=>{
          const p=nodePlan(d,n,links);
          if(p.next)p.error=invalidLinks(H.api.routeView(p.next,S.saved));
          if($('linkHint'))$('linkHint').textContent=p.error||p.text||'可将勾选的引用一起替换到其他节点';
          return p;
        };
        if($('nodeLinks')){$('nodeLinks').onchange=plan;plan();}
        draw();
        $('nodeMode').addEventListener('change', draw);$('nodeVia').onchange=draw;
        H.onClick('nodeSave', () => {
          if(S.draft!==d||!d.self_nodes.includes(n))return toast('关联已变化，请重新打开');
          const p=plan();
          if(p.error)return toast(p.error);
          const relay = $('nodeMode').value === 'relay' && canRelay;
          const sel=$('nodeVia').value,reg=$('nodeViaRegion').value;
          if(relay){
            if((p.next||d).front_groups.some(g=>g.members.includes('node:'+n.id)))return toast('该节点正在充当前置，不能再中转');
            if(sel==='any'&&!reg)return toast('请选择中转地区');
            if(sel.startsWith('role:')&&reg&&pathsEnabled()&&!d.subs.some(a=>a.role===sel.slice(5)))return toast('该角色没有可用订阅');
          }
          const region=reg?{region:reg}:{};
          const updated={...n,label:$('nodeLabel').value.trim()||n.id,region:$('nodeRegion').value,mode:relay?'relay':'direct',
            via:!relay?null:sel.startsWith('front:')?{front_group:sel.slice(6)}:
            sel==='any'?region:sel.startsWith('role:')?(reg&&!pathsEnabled()?region:{role:sel.slice(5),...region}):{upstream:sel,...region}};
          const proposal={...(p.next||d),self_nodes:d.self_nodes.map(x=>x===n?updated:x)};
          const error=invalidLinks(H.api.routeView(proposal,S.saved));
          if(error)return toast(error);
          Object.assign(d,proposal);
          closeModal(); render();
        });
      });
  }
  function openEditSub(i) {
    const d = S.draft;
    const ap = d.subs[i];
    if (!ap) return;
    const roles = (S.enums && S.enums.roles) || Object.keys(ROLE_ZH);
    const refs=[...(d.front_groups||[]),...(d.exit_groups||[]),...Object.values(d.general.media_exits||{})];
    const areas=new Set(refs.flatMap(g=>g.members||[]).filter(m=>m.startsWith('sub:'+ap.id+':')).map(m=>m.split(':')[2]));
    for(const n of d.self_nodes)if(n.via?.region&&usesSource(n.via,ap))areas.add(n.via.region);
    for(const [key,t] of Object.entries(d.service_routes))if(media[t]&&!off(d,key))areas.add(t.slice(6));
    const fixed=d.self_nodes.filter(n=>n.via?.upstream===ap.id).map(n=>n.label);
    const areaNote='<div id="replacementAreas" class="field-hint" hidden>请核对固定选择和地区'+
      (areas.size?'<br>更换前请确认新订阅包含以下地区 · '+esc([...areas].join(' / ')):'')+
      (fixed.length?'<br>固定 · '+esc(fixed.join('、')):'')+'</div>';
    openModal('编辑上游订阅',impact(d,'sub',ap.id)+areaNote+
      H.fieldLabel('apLabel', '显示名称') + '<input class="input" id="apLabel" value="' + esc(ap.label !== ap.id ? ap.label : '') + '" maxlength="32"></div>' +
      H.fieldLabel('apRole', '角色') + '<select class="select" id="apRole">' + roles.map(r =>
        '<option value="' + esc(r) + '"' + (ap.role === r ? ' selected' : '') + '>' + esc(ROLE_ZH[r] || r) + '</option>').join('') + '</select></div>' +
      H.fieldLabel('apUrl', '更换订阅链接（可选，只写不回显）') + '<input class="input" id="apUrl" type="password" autocomplete="off" placeholder="留空则保持现有链接">' +
        H.errorSlot('apUrlE') + '</div>',
      H.saveButtons('apEditSave', '保存到草稿'),
      () => {
        $('apUrl').oninput=()=>{
          const hint=$('modalBody').querySelector('details');
          if(hint&&$('apUrl').value)hint.open=true;
          $('replacementAreas').hidden=!$('apUrl').value.trim();
        };
        H.onClick('apEditSave', async () => {
          const url = $('apUrl').value.trim(), label = $('apLabel').value.trim() || ap.id, role = $('apRole').value;
          if (!fieldErr('apUrl', url && !H.validSecretURL(url) ? '请输入有效的订阅链接' : '')) return;
          if (role !== ap.role && frontInUse(d, ap)) return toast('请先更换本池前置或地区流媒体出口');
          await H.withSave('apEditSave', async current => {
            if (url) {
              await H.api.mutate('secret_set', { ref: ap.subscription_ref, type: 'url', value: url });
              if (!current()) return;
              S.changedLinks = new Set(S.changedLinks).add(ap.subscription_ref);
              $('apUrl').value = '';
              if(S.subNotes)delete S.subNotes[ap.id];
              try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
            }
            if (!current()) return;
            Object.assign(ap, { label, role });
            closeModal(); render();
          });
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
      H.fieldLabel('inpApLabel', '显示名称') + '<input class="input" id="inpApLabel" placeholder="例如：备用订阅" maxlength="32"></div>' +
      H.fieldLabel('inpApUrl', '订阅链接（只写，保存后不回显）') + '<input class="input" id="inpApUrl" type="password" placeholder="以 https 开头的订阅链接（sub.example.invalid）" autocomplete="off">' +
        '<div class="field-hint">保存后仅写入路由器凭据库；界面只显示主机名掩码与指纹前缀。</div>' + H.errorSlot('apErr') + '</div>',
      '<button type="button" class="btn" id="apCancel">取消</button><button type="button" class="btn primary" id="apSave">保存到草稿</button>',
      () => {
        H.onClick('apCancel', closeModal);
        H.onClick('apSave', async () => {
          const v = $('inpApUrl').value.trim();
          if (!H.validSecretURL(v)) { const e = $('apErr'); e.style.display = 'block'; e.textContent = '请输入有效的订阅链接'; return; }
          const label = $('inpApLabel').value.trim() || id;
          await H.withSave('apSave', async current => {
            await H.api.mutate('secret_set', { ref: ref, type: 'url', value: v });
            if (!current()) return;
            $('inpApUrl').value = '';
            d.subs.push({ id: id, label, priority: n + 1, role: 'standard', regions: [], subscription_ref: ref });
            if (!d.sub_primary) d.sub_primary = id;
            closeModal();
            try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
            render();
          });
        });
      });
  }


  Object.assign(H, { ruleTargetText, mountServices, renderRoutes, subRefresh, subInvalidate, subRecordRead, subResetReads, subPollStart, subPollStop });
})();
