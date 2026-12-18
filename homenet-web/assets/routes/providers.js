/* SPDX-License-Identifier: GPL-3.0-or-later */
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
  function subResult(snap){
    const r=snap.wire_result,ok=snap.state==='ok';
    const pending = !ok && r?.diagnostic === 'unverified';
    const diff=ok&&Number.isInteger(r?.added)&&Number.isInteger(r?.removed)?'新增 '+r.added+' · 移出 '+r.removed:'';
    const note=pending?'更新请求已发送，节点列表待核实':ok?diff:subscriptionError(snap,r);
    return {ok,pending,note};
  }
  function subUpdate(id) {
    const ap = S.draft.subs.find(a => a.id === id) || { label: id };
    runTask('更新订阅 ' + ap.label, 'task_start_sub_update', { sub: id }, {
      onDone:snap=>{
        const {ok,pending,note}=subResult(snap);
        (S.subNotes||={})[id]={text:note,error:!ok,at:S.subStatus?.subs?.find(x=>x.id===id)?.updated_at};
        if(!ok&&S.activeTask){S.activeTask.phase=note;S.activeTask.caution=pending;}
        if(pending)return toast(note+' · '+ap.label);
        toast((ok?'订阅已更新':'订阅更新失败')+' · '+ap.label+(ok&&note?' · '+note:''));
      }
    }).catch(showError);
  }
