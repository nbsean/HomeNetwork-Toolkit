/* SPDX-License-Identifier: GPL-3.0-or-later */
/* HomeNet web console · page-overview.js: the overview page (v2.1.2 split of app.js).
   Shared helpers and state come from window.HomeNetUI (app.js, loaded first); this file
   registers its own entry points there. Behaviour is unchanged from the single file. */
(function () {
  'use strict';
  const H = window.HomeNetUI;
  const { $, ROLE_ZH, S, auditState, capList, driftLines, esc, findingText, hasCap, openAttribution, render, runTask, showError, taskRunning, techDetails, toast } = H;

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
    if (!pool) return '<span class="flow-chip">' + H.mark('device') + '<span>家庭设备</span></span><span aria-hidden="true" class="flow-arrow">→</span><span class="flow-chip primary">' + H.mark('cloud') + '<span>上游订阅兜底</span></span>';
    const via = pool.front ? (pool.front==="direct"?null:{label:pool.front==='low_cost_only'?'仅低成本':ROLE_ZH[pool.front]}) : pool.mode !== 'relay' ? null : pool.viaRole ? { label: ROLE_ZH[pool.viaRole] || pool.viaRole }
      : pool.via ? (it.subs.find(a => a.id === pool.via) || { label: pool.via }) : null;
    return '<span class="flow-chip">' + H.mark('device') + '<span>家庭设备</span></span><span aria-hidden="true" class="flow-arrow">→</span>' +
      (via ? '<span class="flow-chip">' + H.mark('cloud') + '<span>' + esc(via.label) + '</span>' + '</span><span aria-hidden="true" class="flow-arrow">→</span>' : '') +
      '<span class="flow-chip primary">' + H.mark('server') + '<span>' + esc(pool.label) + '</span>' + '</span><span aria-hidden="true" class="flow-arrow">→</span><span class="flow-chip">' + H.mark('world') + '<span>目标网站</span></span>';
  }

  function attributionCard() {
    const f = S.lastFailure;
    if (!f) return '';
    return '<section class="card" style="border-color:var(--red-border);">' +
      '<div class="card-head"><div><div class="card-title-row"><h2 class="card-title">上次应用失败 · 已退回上次配置</h2><span class="pill red">已自动回滚</span></div>' +
      '<div class="card-sub">'+(f.network_state==='verified'?'日常出口和 DNS 已验证。':f.network_state==='restricted'?'专用组仍拒绝或未确认，已保留断联策略':'尚未确认网络恢复，请检查出口和 DNS。')+' <span class="mono">' + esc(f.restored_generation) + '</span>，草稿保留未丢失</div></div>' +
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
    /* v2.4.x: below 48 MiB free an alpha / Smart core may skip its capability check; below 24 MiB it is critical */
    const memCls = !memKnown ? '' : (st.mem_free_mib < 24 ? ' red' : (st.mem_free_mib < 48 ? ' amber' : ''));
    const au = auditState();
    const scopes = capList('probe_scope');
    const preset = hasCap('network_preset') ? (it.general.network_preset || 'standard') : '';
    const pureSelf = it.subs.length === 0;

    const coreLabel = st.core || st.device || '';
    const oomHtml = st.oom_known
      ? (st.oom_count > 0 ? '<span class="pill red">' + st.oom_count + ' 次内存溢出</span>' : '无内存溢出')
      : '内存溢出记录不可读';
    $('viewHost').innerHTML =
      '<div class="stack overviewGrid">' +
        attributionCard() +
        '<section class="metrics-grid">' +
          '<div class="metric-card systemStatus"><span class="metric-label">' + H.mark('status') + '运行状态</span>' +
            '<div class="runtimeLine"><div class="metric-val"><span class="dot ' + (st.running ? 'green' : 'red') + '"></span>' + esc(st.running ? '运行中' : (st.runtime_state === 'failed' ? '启动失败' : st.runtime_state === 'stopped' ? '未运行' : '未知')) + '</div>' +
            '<span class="metric-meta" id="hnUptime">' + (st.running ? '已运行 ' + Math.floor(st.uptime_s / 86400) + ' 天 ' + Math.floor(st.uptime_s % 86400 / 3600) + ' 小时' : '代理内核未运行') + '</span></div>' +
            (coreLabel ? '<span class="metric-meta" id="hnCore">' + esc(coreLabel) + '</span>' : '') +
            (st.version ? '<span class="metric-meta" id="hnVersion">HomeNet ' + esc(st.version) + '</span>' : '') + '</div>' +
          '<div class="metric-card"><span class="metric-label">' + H.mark('memory') + '路由器内存</span>' +
            '<div class="metric-val">' + (memKnown ? '<strong>' + st.mem_free_mib + '</strong> / ' + st.mem_total_mib + ' MiB 可用' : '未知') + '</div>' +
            '<div class="bar-track"><div class="bar-fill' + memCls + '" id="memBar" style="width:' + memPct + '%;"></div></div>' +
            (memCls ? '<span class="metric-meta" id="memNote">可用内存低于 48 MiB：测试版 / Smart 内核可能跳过能力预检</span>' : '') +
            '<span class="metric-meta" id="hnOom">' + oomHtml + '</span>' +
            (preset ? '<span class="metric-meta">网络预设：' + (preset === 'weak' ? '弱网' : '标准') + '</span>' : '') + '</div>' +
          '<div class="metric-card"><span class="metric-label">' + H.mark('check') + '当前生效版本</span>' +
            '<details class="generation"><summary>查看配置编号</summary><div class="metric-val mono">' + esc(S.generation || '尚未生成') + '</div></details>' +
            driftLines().map(l => '<span class="metric-meta drift-line" id="' + l.id + '"><span class="dot ' + l.cls + '"></span>' + esc(l.text) + '</span>').join('') + '</div>' +
        '</section>' +

        '<section class="card">' +
          '<div class="card-head"><div><div class="card-title-row"><h2 class="card-title">当前流量走向</h2>' +
            (pureSelf ? '<span class="pill accent">纯自建模式 · 无上游订阅</span>' : '') + '</div>' +
            '<div class="card-sub">按当前已生效策略自动分流 · 修改「线路与分流」并应用后同步</div></div><a class="btn sm" href="#/routes">管理出口策略</a></div>' +
          '<div class="row-list">' +
            '<div class="flow-row"><div><div class="flow-title">' + H.mark('world') + '日常海外访问</div><div class="flow-sub">默认落地池 · ' + (pureSelf ? '纯自建：故障时无订阅兜底' : '断线自动切上游订阅兜底') + '</div></div>' +
              '<div class="flow-chain">' + chainHtml(def, it) + '</div></div>' +
            '<div class="flow-row"><div><div class="flow-title">' + H.mark('down') + '下载与省流通道</div><div class="flow-sub">优先低成本落地，故障时回落默认出口</div></div>' +
              '<div class="flow-chain">' + chainHtml(eco, it) + '</div></div>' +
          '</div>' +
          '<div class="btn-row" style="margin-top:16px;padding-top:14px;border-top:1px solid var(--border);">' +
            (scopes.length
              ? '<select class="select" id="selProbeScope" style="width:auto;">' + scopes.map(s => '<option value="' + esc(s) + '"' + (S.probeScope === s ? ' selected' : '') + '>' +
                  ({ all: '探活范围：全部线路', active: '探活范围：常用出口组' }[s] || s) + '</option>').join('') + '</select>'
              : '') +
            '<button type="button" class="btn primary" id="btnProbeNow">立即探活</button>' +
            (hasCap('network_review')?'<button class="btn" id="networkHealth">网络诊断</button><button class="btn" id="routeLookup">分流查询</button>':'') +
            '<button type="button" class="btn" id="btnToggleAudit">' + (S.auditOpen ? '收起安全审计明细' : '展开安全审计明细') +
              (au.error ? '（不可用）' : ((au.fail || au.warn) ? '（' + [au.fail ? au.fail + ' 项失败' : '', au.warn ? au.warn + ' 项告警' : ''].filter(Boolean).join(' · ') + '）' : '')) +
              /* v2.4.x: the audit result as a badge on the button */
              ' <span class="pill ' + (au.error ? '' : (au.fail ? 'red' : (au.warn ? 'amber' : 'green'))) + '" id="auditBadge">' + (au.error ? '未知' : (au.fail ? '失败' : (au.warn ? '告警' : '通过'))) + '</span></button>' +
          '</div>' +
          '<div class="notice amber" id="probeCdNote" style="margin-top:12px;display:none;"><span>路由器限制探活频率：60 秒内仅允许一次，冷却倒计时以路由器返回时间为准。</span></div>' +
        '</section>' +

        (S.auditOpen
          ? '<section class="card"><div class="card-head"><div><h3 class="card-title">策略安全审计明细</h3><div class="card-sub">只读核验报告 · 按严重度排序</div></div>' +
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
    H.onClick('btnProbeNow', () => {
      const p = scopes.length ? { scope: S.probeScope } : {};
      runTask('立即探活', 'task_start_probe', p).catch((e) => {
        if (e.code === 'E_RATE_LIMIT' && e.retry_after_s) { startCooldown(e.retry_after_s); toast('探活冷却中，' + e.retry_after_s + ' 秒后可再次探活'); }
        else showError(e);
      });
    });
    if ($('networkHealth')) { H.onClick('networkHealth',H.diagnose); H.onClick('routeLookup',H.lookup); }
    H.onClick('btnToggleAudit', () => { S.auditOpen = !S.auditOpen; render(); });
    const sa = $('btnShowAttr'); if (sa) sa.addEventListener('click', () => openAttribution(S.lastFailure));
    const da = $('btnDismissAttr'); if (da) da.addEventListener('click', () => { S.lastFailure = null; render(); });
    syncProbeBtn();
    if (cooldownLeft() > 0 && !cooldownTimer) cooldownTimer = setInterval(syncProbeBtn, 1000);
  }


  Object.assign(H, { renderOverview });
})();
