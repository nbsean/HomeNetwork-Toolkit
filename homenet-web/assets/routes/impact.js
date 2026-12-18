/* SPDX-License-Identifier: GPL-3.0-or-later */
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
      const target=partExit(d,key,def);
      if(target&&targets.has(target))hit.add(name);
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
      const target=partExit(d,id,def);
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
