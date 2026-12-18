/* SPDX-License-Identifier: GPL-3.0-or-later */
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
