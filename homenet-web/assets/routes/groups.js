/* SPDX-License-Identifier: GPL-3.0-or-later */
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
