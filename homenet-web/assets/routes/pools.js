/* SPDX-License-Identifier: GPL-3.0-or-later */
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
