/* SPDX-License-Identifier: GPL-3.0-or-later */
/* HomeNet web console · page-routes.js: the routes page (v2.1.2 split of app.js).
   Shared helpers and state come from window.HomeNetUI (app.js, loaded first); this file
   registers its own entry points there. Behaviour is unchanged from the single file. */
(function () {
  'use strict';
  const H = window.HomeNetUI;
  const { $, PRESETS, REGION_ZH, ROLE_ZH, S, capList, closeModal, esc, fieldHtml, fmtAt, fmtBytes, fmtDay, formRead, hasCap, openModal, relaySpof, render, runTask, secretOf, showError, toast } = H;

  // @include routes/providers.js

  // @include routes/services.js
  // @include routes/sources.js
  // @include routes/groups.js
  // @include routes/media.js

  // @include routes/impact.js

  // @include routes/paths.js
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

  // @include routes/rule-sets.js

  // @include routes/rules.js

  // @include routes/pools.js
  // @include routes/nodes.js
  // @include routes/provider-editor.js


  Object.assign(H, { subResult, ruleTargetText, mountServices, renderRoutes, subRefresh, subInvalidate, subRecordRead, subResetReads, subPollStart, subPollStop });
})();
