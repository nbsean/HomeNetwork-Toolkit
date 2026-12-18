/* SPDX-License-Identifier: GPL-3.0-or-later */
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
