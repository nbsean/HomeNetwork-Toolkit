/* SPDX-License-Identifier: GPL-3.0-or-later */
(function(H){
  'use strict';
  const {S,$,esc,openModal,showError,copyText}=H;
  const observationLabels={__proto__:null,memory:'内存保护已跳过连接观察',table:'连接表超过观察上限',unavailable:'未读取到连接记录',generation:'生效版本未确认',no_match:'未捕获本次连接'};
  H.observationText=key=>observationLabels[key];
  const row=(k,v)=>'<div class="item-row"><div class="item-main">'+esc(k)+'</div><strong>'+esc(v)+'</strong></div>';
  const health=x=>x===true?'正常':x===false?'异常':'未知';
  const title=(items,id)=>items.find(n=>n.id===id)?.label||id||'—';
  const target=(d,t)=>t?H.ruleTargetText(d,t):'未知';
  function namedDNS(d,x){
    const key=x.stale_group;
    if(typeof key!=='string'||x.path?.group!==key||!key.startsWith('exit:'))return '';
    const g=d.exit_groups?.find(g=>'exit:'+g.id===key),from=x.observed_member,to=x.current_member;
    const known=ref=>g?.members?.includes(ref)||ref===(g?.fail_closed===false?'PROXY':'REJECT');
    if(!g||!from||!to||from===to||!known(from)||!known(to)||from==='REJECT')return '';
    return row('观察到的解析出口',H.exitName(d,from))+row('当前选择',H.exitName(d,to))+
      '<p class="field-hint">自建出口组仅提示旧解析路径，不会断开已有连接。</p>';
  }
  const changed=(a,b)=>JSON.stringify(a)!==JSON.stringify(b);
  function changes(old,d){
    const out=[];
    const flows=H.routeChanges(old,d);
    if(flows.length)out.push(['分流变化',flows]);
    const add=(k,a,b)=>{if(a!==b)out.push([k,(a??'—')+' → '+(b??'—')]);};
    add('按用途分层',old.general.business_rules?'开启':'关闭',d.general.business_rules?'开启':'关闭');
    add('匹配顺序',old.general.layered_rules?'分层匹配':'原有顺序',d.general.layered_rules?'分层匹配':'原有顺序');
    for(const id of new Set([...Object.keys(old.service_routes),...Object.keys(d.service_routes),...Object.keys(old.general.disabled_rules||{}),...Object.keys(d.general.disabled_rules||{})])){
      if(id.startsWith('@')){const enabled=x=>x.general.disabled_rules?.[id]?'不启用':'开启';add(({'@ads':'基础广告拦截','@domestic':'国内常用应用直连','@downloads':'大文件下载','@downloads_extra':'补充下载','@ms_cdn':'Microsoft CDN','@apple_cdn':'Apple CDN','@steam_cn':'Steam 中国'})[id]||id,enabled(old),enabled(d));continue;}
      if(flows.some(f=>f.ids.includes(id)))continue;
      const show=x=>x.general.disabled_rules?.[id]?'不启用':x.service_routes[id]?target(x,x.service_routes[id]):'跟随默认';
      add(id,show(old),show(d));
    }
    for(const [k,n] of Object.entries({youtube:'YouTube',netflix:'Netflix',stream:'海外流媒体'})){
      const a=old.general.media_exits?.[k],b=d.general.media_exits?.[k];
      if(!changed(a,b))continue;
      const shown=flows.some(f=>f.before[0]===n&&f.after[0]===n);
      if(!shown)add(n,H.exitSummary(old,k),H.exitSummary(d,k));
      else if(!!a?.service_probe!==!!b?.service_probe)add(n+' · 服务探活',a?.service_probe?'开启':'关闭',b?.service_probe?'开启':'关闭');
    }
    for(const k of ['ai','hq_ip']){
      const describe=x=>{const s=x.sensitive[k];return s.pools.map(p=>title(x.self_pools,p)).join(' / ')+(s.fail_closed?' · 拒绝':' · 回落');};
      add(k==='ai'?'AI 专用':'高质量 IP',describe(old),describe(d));
      const speed=x=>x.sensitive[k].fast_recovery?'快速恢复':'常规探测';
      add(k==='ai'?'AI 探测':'高质量 IP 探测',speed(old),speed(d));
    }
    for(const [k,label] of [['default_landing_pool','日常默认'],['low_cost_pool','成本优化']])
      add(label,title(old.self_pools,old.general[k]),title(d.self_pools,d.general[k]));
    for(const [k,label] of [['front_groups','前置组'],['exit_groups','自定义出口组'],['custom_rules','自定义规则'],['self_nodes','自建节点'],['self_pools','落地池'],['subs','上游订阅'],['rule_sets','自定义规则集']]){
      const a=old[k]||[],b=d[k]||[];
      if(changed(a,b))out.push([label,a.length===b.length?'内容或顺序有变化':a.length+' → '+b.length]);
    }
    for(const [k,label] of [['general','常规设置'],['inbound','外部回连'],['nezha','面板设置']]){
      if(k==='general'){
        const {media_exits:prev,...a}=old.general,{media_exits:next,...b}=d.general;
        if(changed(a,b))out.push([label,'已修改']);
      }else if(changed(old[k],d[k]))out.push([label,'已修改']);
    }
    const impact=new Set();
    for(const [k,kind] of [['self_nodes','node'],['self_pools','pool'],['subs','sub']]){
      for(const id of new Set([...old[k],...d[k]].map(x=>x.id))){
        if(changed(old[k].find(x=>x.id===id),d[k].find(x=>x.id===id)))
          for(const v of [old,d])for(const name of H.affected(v,kind,id))impact.add(name);
      }
    }
    if(impact.size)out.push(['可能影响',[...impact].join('、')],['DNS 策略','DNS 跟随对应出口，单独指定的 DNS 保持原设置。']);
    return out;
  }
  function flowRow({names,before,after,domain},i,preview){
    const fields=['出口','前置 → 落地 / 成员','断联','DNS','匹配位置'];
    const line=(k,v)=>'<div class="field-hint">'+k+' · '+esc(v||'—')+'</div>';
    return '<details class="field"'+(!i?' open':'')+'><summary>'+esc(names.join('、'))+'</summary>'+
      fields.map((label,j)=>{
        const a=before[j],b=after[j];
        if(!a&&!b||!j&&a===b&&a===names.join('、'))return '';
        if(a===b)return line(label,a);
        return '<div class="item-row"><div class="item-main"><strong>'+label+'</strong>'+line('原来',a)+line('草稿',b)+'</div></div>';
      }).join('')+(preview&&domain&&H.hasCap('network_review')?
        '<button class="btn sm" data-hit="'+domain+'">核对域名首条命中</button><div role="status"></div>':'')+'</details>';
  }
  const renderRows=(lines,preview=false)=>lines.map(([k,v])=>Array.isArray(v)?'<h3>'+k+'</h3>'+v.map((x,i)=>flowRow(x,i,preview)).join(''):row(k,v)).join('');
  H.recordChanges=(a,d)=>{
    const rows=changes(a,d);
    if(rows.length)S.changeLog=[{at:new Date().toLocaleString(),rows},...(S.changeLog||[])].slice(0,5);
  };
  H.previewChanges=()=>{
    const {saved,draft}=S;
    openModal('变更预览',renderRows(changes(saved,draft),true)+
    '<p class="field-hint">对比本页草稿与已保存配置，最终影响以预检为准。</p>',
    '<button class="btn" data-close>返回</button>',()=>{
      // On demand only. Domain suffixes use their base name, never a wildcard.
      // Compare these exact two documents, not a later saved generation.
      for(const btn of H.all('#modalBody [data-hit]'))btn.onclick=async()=>{
        const pos=Number(btn.dataset.hit),out=btn.nextElementSibling;
        const rule=(pos>0?draft:saved).custom_rules[Math.abs(pos)-1];
        const label=rule.type==='DOMAIN-SUFFIX'?'仅核对此后缀本身':'仅核对此域名';
        const inspect=async d=>{
          if(saved!==S.saved||draft!==S.draft)throw Error();
          const {preview:p}=await H.api.review(rule.value,d);
          return [p.index?'#'+p.index:p.service||p.kind||'未知',target(d,p.target),'DNS '+target(d,p.dns),p.partial?'结果仅供参考':''].filter(Boolean).join(' · ');
        };
        btn.disabled=true;
        out.textContent='正在核对规则顺序和本地缓存…';
        try{
          const a=await inspect(saved);
          if(!out.isConnected)return;
          const b=await inspect(draft);
          if(saved!==S.saved||draft!==S.draft)throw Error();
          out.innerHTML='<div class="field-hint">'+label+'</div>'+row('原来',a)+row('草稿',b);
        }catch(e){out.textContent=e.code==='E_BUSY'?window.HomeNetMessages.ERR_ZH.E_BUSY:'无法核对，请重新打开预览';}
        finally{btn.disabled=false;}
      }
    });
  };
  H.recentChanges=()=>openModal('保存记录',
    '<p class="field-hint">仅本次登录，最近五次保存。生效状态请查看概览。</p>'+
    (S.changeLog||[]).map(x=>'<details><summary>'+esc(x.at)+'</summary>'+renderRows(x.rows)+'</details>').join('')+
    '<h3>快照与回滚</h3>'+S.snapshots.map(x=>row(x.at,H.fmtBytes(x.size))).join(''),
    '<button class="btn" data-close>返回</button>');
  function routeResult(d,r){
    const p=r.preview,verified=r.state==='applied',m=verified&&r.live?.match;
    const lines=[['匹配规则',p.kind?(p.index?'#'+p.index+' · ':'')+p.kind:'未知'],['服务分流',p.service||'—'],['预计出口',target(d,p.target)],['DNS 策略',target(d,p.dns)]];
    if(p.index){
      const rule=d.custom_rules[p.index-1];
      if(rule)lines.push(['匹配位置',d.general.layered_rules?({force:'强制',normal:'普通',extra:'补充'})[rule.priority||(rule.late?'extra':'normal')]:rule.late||rule.priority==='extra'?'后置':'前置']);
    }
    if(p.partial)lines.push(['预测限制',r.low_memory?'低内存模式，规则集仅供参考':'部分规则需要连接上下文或本地缓存']);
    if(['AI','HQ_IP'].includes(p.target)){
      const route=d.sensitive[p.target==='AI'?'ai':'hq_ip'];
      if(route.pools.length)lines.push(['落地池',route.pools.map(id=>title(d.self_pools,id)).join(' / ')],['断联策略',route.fail_closed?'直接拒绝':'回落代理']);
    }
    if(p.target){
      const [,via,fail]=H.routePath(d,p.target);
      if(via)lines.push(['前置 → 落地 / 成员',via]);
      if(fail&&!['AI','HQ_IP'].includes(p.target))lines.push(['断联策略',fail]);
    }
    const state=({applied:'已核对上次应用',pending:'有待应用',drift:'发布文件有变化'})[r.state]||'未知';
    const staged=({ready:'已生成待应用',stale:'生成结果已过期'})[r.stage];
    lines.push(['已保存配置',staged?state+' · '+staged:state],
      ['内核规则预计出口',verified&&r.active?.kind?target(S.saved,r.active.target)+(r.active.partial?' · 结果仅供参考':''):'未知']);
    const live=!verified?'生效版本未确认':m?[m.rule,m.service,m.target&&target(S.saved,m.target),m.pool&&title(S.saved.self_pools,m.pool),m.node&&title(S.saved.self_nodes,m.node),m.exit==='direct'?'直连':'策略节点'].filter(Boolean).join(' → '):
      !r.live?'未知':r.live.mixed?'多条路径':'暂无活跃回包';
    return (p.partial?'<div class="notice amber">仅部分规则可判定，结果仅供参考</div>':'')+renderRows(lines)+row('实际回包路径',live);
  }
  function addDNSCheck(box,q,expected){
    if(!H.hasCap('dns_evidence')||!q.includes('.')||/^[.0-9]+$|:/.test(q))return;
    const btn=document.createElement('button'),out=document.createElement('div');
    btn.className='btn sm';btn.textContent='实测 DNS';
    out.className='field-hint';
    out.textContent='点击后由运行内核向当前解析器查询此域名。';
    const ipv6=btn.cloneNode(false);
    ipv6.textContent='IPv6 DNS';
    box.append(btn);
    if(H.hasCap('dns_aaaa'))box.append(ipv6);
    box.append(out);
    btn.onclick=ipv6.onclick=async ev=>{
      if(btn.disabled)return;
      const v6=ev.currentTarget===ipv6;
      ipv6.disabled=btn.disabled=true;
      out.textContent='正在检查环境…';
      try{
        const d=S.saved;
        const {dns:x}=await H.api.query('network_review',{query:v6?'aaaa:'+q:q,dns_probe:true},{silent:true});
        if(!out.isConnected)return;
        if(d!==S.saved){out.textContent='路由器上的配置已变化';return;}
        const p=x.path;
        const via=p?[p.group&&target(d,p.group),p.fallback&&'回落代理',p.pool&&title(d.self_pools,p.pool),p.node&&title(d.self_nodes,p.node),p.exit==='direct'?'直连':'策略节点'].filter(Boolean).join(' → '):
          x.mixed?'多条路径':x.result==='resolved'?'可能命中缓存或连接已结束':'未观察到新增回包';
        out.innerHTML=(v6?'IPv6':'IPv4')+row('解析结果',x.result==='resolved'?'已解析':x.result==='no_answer'?'未返回地址':'未知')+
          row('预计 DNS',target(d,expected))+
          row('同期 DNS 回包',x.incomplete?'连接记录不完整':via)+
          (p&&typeof x.reused==='boolean'?row('连接记录',x.reused?'已有连接继续收发':'新增连接有回包'):'')+
          (x.stale_group?row('复查建议','旧解析路径仍有流量')+namedDNS(d,x):'')+'<p>只统计本次查询期间的加密 DNS 流量。缓存和并发查询会影响判断。</p>';
        if(['AI','HQ_IP','YOUTUBE','NETFLIX','STREAM'].includes(x.stale_group)){
          const reset=document.createElement('button');
          reset.className='btn sm';reset.textContent='重建此组 DNS 连接';
          const note=document.createElement('p');
          note.textContent=target(d,x.stale_group)+(['AI','HQ_IP'].includes(x.stale_group)?' · 落地池已恢复，加密 DNS 仍有回落流量。仅关闭此组的备用解析连接，可能中断正在解析的请求。':' · 加密 DNS 仍在使用切换前的出口。仅关闭本组旧解析连接，可能中断正在解析的请求。');
          let confirmed=false;
          reset.onclick=async()=>{
            if(!confirmed){confirmed=true;reset.textContent='确认重建';return;}
            reset.disabled=ipv6.disabled=btn.disabled=true;
            try{
              const r=await H.api.mutate('dns_reconnect',{group:x.stale_group,confirm:true});
              note.textContent=r.complete?'已关闭旧解析连接，请重新实测':'仅部分连接已关闭，请重新实测';
            }catch(_){note.textContent='状态已变化或连接不可用，请重新实测';}
            finally{reset.remove();ipv6.disabled=btn.disabled=false;}
          };
          out.append(note,reset);
        }
      }catch(e){out.textContent=e.code==='E_BUSY'?window.HomeNetMessages.ERR_ZH.E_BUSY:'无法实测，请核对域名与内核状态';}
      finally{ipv6.disabled=btn.disabled=false;}
    };
  }
  H.lookup=()=>{
    openModal('分流查询',
      '<div class="field"><label class="field-label" for="routeQuery">域名或 IP</label><input class="input" id="routeQuery" maxlength="253" autocomplete="off" placeholder="example.org"></div>'+
      '<div class="btn-row"><select class="select" style="width:auto" id="routeBasis"><option value="saved">已保存配置</option><option value="draft">当前草稿</option></select><button class="btn primary" id="routeGo">查询</button></div>'+
      '<p class="field-hint">按目标模拟普通连接，不发起访问。实际路径仅统计内核中仍有回包的连接。</p><div id="routeResult" role="status"></div>',
      '<button class="btn" data-close>返回</button>');
    const go=$('routeGo'),input=$('routeQuery'),basis=$('routeBasis'),box=$('routeResult');
    input.oninput=basis.onchange=()=>{box.textContent='';};
    input.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing)go.click();};
    go.onclick=async()=>{
      const q=input.value.trim(),draft=basis.value==='draft';
      if(!q||/[\s/?#@]/.test(q)){box.textContent='请仅填写域名或 IP';return;}
      input.disabled=basis.disabled=go.disabled=true;
      box.textContent='正在核对规则顺序和本地缓存…';
      try{
        const saved=S.saved,d=draft?S.draft:saved;
        const r=await H.api.review(q,draft?d:null);
        if(saved!==S.saved){box.textContent='路由器上的配置已变化';return;}
        if(box.isConnected){box.innerHTML=routeResult(d,r);if(!draft)addDNSCheck(box,q,r.preview?.dns);}
      }catch(e){box.textContent=e.code==='E_BUSY'?window.HomeNetMessages.ERR_ZH.E_BUSY:'查询失败，请检查配置和目标';}
      finally{go.disabled=input.disabled=basis.disabled=false;}
    };
  };
  const signals={__proto__:null,
    stalled:'疑似断流，仍在等待回包',checked:'落地池复测通过，仍需核对实际访问',
    failed:'落地池复测未通过',timeout:'落地池复测超时',unconfirmed:'复测结果未确认',
    front:'前置仍在拒绝',front_timeout:'前置复测超时',site:'通用检测通过，站点检测未通过',dns:'DNS 待复查'};
  const legacy={__proto__:null,front_ok:'前置已测通，等待复核落地池',target:'检测地址可能异常',
    timeout_retry:signals.timeout,front_timeout_retry:signals.front_timeout,landing:signals.failed};
  const traffic={__proto__:null,both:'旧连接仍在接收，新连接已有收发',old:'旧连接仍在接收',new:'切换后新连接已有收发'};
  const count=n=>Number.isSafeInteger(n)&&n>=0;
  function historyCache(c){
    if(!c)return '';
    const fields=[['已验证备份','verified_bytes'],['保留供回退','parked_bytes'],['旧版备份','legacy_bytes'],['其他','other_bytes']];
    const partial=c.partial||!count(c.total_bytes)||fields.some(([,k])=>!count(c[k]));
    return '<details><summary>订阅历史缓存 · '+(partial?'统计未完成':H.fmtBytes(c.total_bytes))+'</summary>'+
      fields.map(([name,k])=>row(name,count(c[k])?H.fmtBytes(c[k]):'未知')).join('')+
      '<p class="field-hint">仅统计私有备份目录，不含运行副本。</p></details>';
  }
  H.subOnline=s=>!count(s.alive)?'未知':s.unknown?s.alive?s.alive+'+':'未知':s.alive;
  H.healthHint=h=>!h?.recovery_state||h.recovery_state==='applied'?'':h.recovery_state==='pending'?'有待应用':h.recovery_state==='drift'?'发布文件有变化':'未知';
  H.poolView=(h,p)=>{
    const state=H.healthHint(h);
    if(state)return {summary:state};
    const id=p.id,pending=h?.pool_pending?.[id];
    const nodes=(p.front||p.front_group)?h?.per_pool?.[id]:h?.nodes;
    if(pending!=null||!nodes)return {summary:pending?'尚未生效':h?.low_memory?'内存不足，等待复核':'等待核实出口'};
    const selected=h.selected?.[id],up=p.nodes.filter(n=>nodes[n]?.alive&&nodes[n].delay>0&&nodes[n].front!==false).length;
    const missing=p.nodes.some(n=>nodes[n]?.alive==null||nodes[n].alive&&!nodes[n].delay||nodes[n].failures===1);
    const summary=[h.smart_pools?.[id]?(selected?'Smart':'Smart 智能选择'):'',missing?'状态不完整':'最近探测通过 '+up+' / '+p.nodes.length,
      h.pool_health?.[id]===true?(up?'池状态可用':'池状态可用，节点记录待复核'):h.pool_health?.[id]===false?'池状态不可用':''].filter(Boolean).join(' · ');
    return {selected,nodes,summary};
  };
  function recovery(h,d){
    if(!h?.recovery_state)return '';
    if(H.healthHint(h))return row('快速恢复','暂停复核 · '+H.healthHint(h));
    const items=[];
    let timing=false;
    const limit=({__proto__:null,memory:'内存保护中，暂不采样连接',table:'连接表超出后台断流采样上限',unavailable:'未取得完整连接记录'})[h.observation_limit];
    if(limit)items.push(row('连接观察',limit));
    // A switch, its budget and live traffic can describe the same group.
    // Drop obsolete evidence if the core has already changed its selection.
    for(const id of ['AI','HQ_IP','YOUTUBE','NETFLIX','STREAM',...(d.front_groups||[]).map(g=>'front:'+g.id),...(d.exit_groups||[]).filter(g=>g.fast_recovery).map(g=>'exit:'+g.id),...(d.self_pools||[]).map(p=>'pool:'+p.id).filter(k=>h.recovery?.[k])]){
      const front=id.startsWith('front:'),live=front?h.paths?.[id]:h.media?.[id]?.[0];
      const ev=(front?h.front_checks:h.switches)?.[id];
      const current=!ev?.to||!live||live===ev.to;
      const pin=h.pins?.[id],fixed=pin==='fixed'?'手动固定':pin==='stale'?'固定选择已不在候选中':'';
      const waiting=h.blocked?.[id]==='waiting';
      const rejected=live==='REJECT'||h.blocked?.[id]==='reject'||(!live&&ev?.to==='REJECT');
      const parts=[fixed,waiting?'等待首次探活，当前拒绝':rejected?(fixed?'当前拒绝':'按策略拒绝'):''];
      const b=current&&!fixed&&!waiting&&h.recovery?.[id];
      if(b){
        const old=ev?.recheck;
        const hint=typeof b.signal==='string'&&signals[b.signal]||
          (front&&old==='landing'?'前置正常，请检查落地':typeof old==='string'&&(legacy[old]||signals[old]));
        if(hint)parts.push(hint);
        if(ev?.retry===true&&hint!==signals.dns)parts.push(signals.dns);
        if(!hint&&!ev?.retry&&!rejected)parts.push(count(b.wait)?'等待复核':signals.unconfirmed);
        if(rejected&&count(b.rejected_for))parts.push('已观察拒绝 '+b.rejected_for+' s');
        if(count(b.attempts)&&b.attempts)parts.push('已复核 '+b.attempts+' 次');
        if(count(b.wait))parts.push('下次复核最早 '+b.wait+' s');
      }
      const flow=current&&traffic[h.traffic?.[id]];
      if(front&&current&&live&&ev?.from&&!fixed&&!rejected&&h.traffic){
        parts.push('当前选择 · '+H.exitName(d,live),flow||traffic[h.traffic['landing:'+id]]);
        if(!flow&&!limit)parts.push('实际前置未确认');
      }else if(!front&&flow)parts.push(flow);
      const udp=current&&!fixed&&!waiting&&!rejected&&h.datagrams?.[id];
      if(udp){
        const family=[udp.v4?'IPv4':'',udp.v6?'IPv6':''].filter(Boolean).join('/');
        parts.push(['UDP',family,udp.reply?'已有双向流量':'仍在发送，尚未观察到回包'].filter(Boolean).join(' · '));
      }
      if(current&&!front&&!fixed&&!waiting&&!b&&!limit&&ev?.from&&live&&live!=='REJECT'&&h.traffic&&!flow&&!udp)
        parts.push('出口已切换，等待业务回包');
      if(b&&!count(b.wait)&&b.attempts>=4&&!ev?.retry&&!front)parts.push('等待内核新记录');
      if(current&&live&&!fixed&&!waiting&&!rejected&&ev?.from&&ev.to===live&&ev.from!==live&&count(ev.at)&&ev.at>0&&ev.at<8640000000000){
        const at=new Date(ev.at*1000);
        parts.push('观察到切换 '+H.fmtAt(at.toISOString()).slice(5)+':'+String(at.getSeconds()).padStart(2,'0'));
        const age=(key,label)=>{
          if(count(key)&&key>0){parts.push(label+' +'+key+' s');timing=true;}
        };
        const stage=h.observed_after?.[id];
        if(!limit&&!ev.retry&&h.traffic){
          if(!stage?.dns||!stage?.tcp)parts.push('已切换，恢复待确认');
          else parts.push(front?'前置和 DNS 已有收发':'DNS 和新连接已有收发，业务结果待确认');
        }
        if(h.traffic && !limit && !ev.retry && !stage?.dns)parts.push('切换后 DNS 未确认');
        if(h.traffic && !limit && h.traffic[id]==='old')parts.push('仍待新连接回包');
        if(ev.retry&&!b)parts.push(signals.dns);
        age(stage?.dns,'加密 DNS');
        age(stage?.tcp,front?'前置连接':'业务连接');
        if(front){
          const landed=h.observed_after?.['landing:'+id];
          if(!limit&&flow&&traffic[h.traffic?.['landing:'+id]])parts.push('落地 · '+traffic[h.traffic['landing:'+id]]);
          age(landed?.dns,'落地 DNS');
          age(landed?.tcp,'落地连接');
        }
      }
      const text=parts.filter(Boolean).join(' · ');
      if(text)items.push(row(front?title(d.front_groups,id.slice(6)):target(d,id),text));
    }
    return items.length?'<details><summary>快速恢复 · '+items.length+'</summary>'+items.join('')+
      '<p class="field-hint">'+(timing?'间隔按仍可见且已有收发的最早连接建立时间计算，无法确认首个请求成功时间。':'时间以本次读取为准。切回后仍需核对实际访问。')+'</p></details>':'';
  }
  // This explicit check is separate from opening, refreshing or copying the panel.
  // Use the actual socket match for attribution, never the saved service owner.
  function wireTrace(root,report,d){
    const btn=$('checkTLS'),dest=$('traceResult');
    if(!btn)return;
    const errors={__proto__:null,tls:'站点握手失败',certificate:'证书校验失败',proxy:'代理拒绝连接',dns:'DNS 解析失败',connect:'连接失败',timeout:'检测超时',busy:'路由器忙'};
    btn.onclick=async()=>{
      btn.disabled=true;
      report.checks=[];
      // Per-click ordinals preserve equality across the two checks. Never copy
      // device identifiers or controller strings into the exported report.
      const refs=new Map();
      const ref=id=>id?(refs.get(id)||refs.set(id,refs.size+1).size):0;
      dest.textContent='正在检测…';
      const rows=[];
      for(const key of ['connectivity','telegram']){
        const r=await H.api.query('network_review',{query:'service:'+key},{silent:true}).catch(e=>({phase:e?.code==='E_BUSY'?'busy':'unavailable'}));
        if(!root.isConnected)return;
        const label=key==='telegram'?'Telegram':'HTTPS 204';
        const phase=typeof r.phase==='string'&&errors[r.phase]?r.phase:undefined;
        const status=count(r.http)&&r.http?'HTTP '+r.http:(errors[phase]||'暂时无法检测');
        const x=r.match;
        // Compare only selectors tied to the matched socket. Missing evidence
        // on either side cannot demonstrate a change.
        const before=[],after=[];
        const compare=(field,id)=>{
          const a=r.before?.[field]?.[id],b=r.after?.[field]?.[id];
          if(!id||!a||!b)return;
          before.push(ref(JSON.stringify(a)));after.push(ref(JSON.stringify(b)));
        };
        compare('media',x?.target);
        compare('paths',x?.target);
        compare('paths',x?.front);
        compare('selected',x?.pool);
        const moved=before.length?changed(before,after):null;
        const evidence=H.observationText(r.observation);
        const path=x?[x.exit==='direct'?'直连':target(d,x.target),x.pool&&title(d.self_pools,x.pool),x.node&&title(d.self_nodes,x.node)].filter(Boolean).join(' → '):'实际路径未确认'+(evidence?' · '+evidence:'');
        const times=(k,v)=>count(v)?k+' '+v+' ms':'';
        const note=[r.dns==='resolved'?'DNS 有应答':r.dns==='no_answer'?'DNS 无有效应答':'',times('DNS',r.dns_ms),times('TCP',r.tcp_ms),count(r.connect)&&r.connect?'CONNECT '+r.connect:'',times('TLS',r.tls_ms),times('合计',r.ms)].filter(Boolean);
        rows.push(row(label,status)+'<p class="field-hint">'+esc([path,moved?'检测期间选择有变化':'',...note].filter(Boolean).join(' · '))+'</p>');
        dest.innerHTML=rows.join('');
        // No names, identifiers, raw controller responses, URLs or headers.
        report.checks.push({key,phase,http:count(r.http)?r.http:0,connect:count(r.connect)?r.connect:0,ms:count(r.ms)?r.ms:null,matched:!!x,moved,observation:evidence?r.observation:undefined,
          path:x?[ref(x.target&&'group:'+x.target),ref(x.pool&&'pool:'+x.pool),ref(x.node&&'node:'+x.node)]:[],
          before,after,dns:r.dns==='resolved'||r.dns==='no_answer'?r.dns:'unknown',
          dns_ms:count(r.dns_ms)?r.dns_ms:null,tcp_ms:count(r.tcp_ms)?r.tcp_ms:null,tls_ms:count(r.tls_ms)?r.tls_ms:null});
      }
      btn.disabled=false;
    };
  }
  H.diagnose=async()=>{
    openModal('网络诊断','<div id="networkReview">正在检查环境…</div>',
      '<button class="btn" data-close>关闭</button><button class="btn sm" id="reviewCopy" disabled>复制脱敏报告</button>');
    const root=$('networkReview'),copy=$('reviewCopy');
    try{
      const st=await H.api.getStatus();
      if(!root.isConnected)return;
      await H.loadVPS?.();
      if(!root.isConnected)return;
      const fetchPart=k=>k==='access_manage'&&info.access_missing?null:H.api.query(k,k==='access_manage'?{request:{action:'status'}}:{},{silent:true}).catch(e=>k==='access_manage'&&e?.code==='E_BUSY'?{busy:true}:null);
      const low=st.mem_free_mib==null||st.mem_free_mib<80;
      const info=await H.api.review(H.hasCap('recovery_traffic')?'recovery:':'').catch(e=>({busy:e?.code==='E_BUSY'}));
      if(!root.isConnected)return;
      const parts=[];
      if(low){
        for(const k of ['audit_v4','sub_status','access_manage']){
          if(!root.isConnected)return;
          parts.push(await fetchPart(k));
        }
      }else parts.push(...await Promise.all(['audit_v4','sub_status','access_manage'].map(fetchPart)));
      const [au,sub,ts]=parts;
      if(!root.isConnected)return;
      const h=info.health,d=S.saved,subs=sub?.available&&!sub.incomplete?.length?sub.subs:null;
      const audit=!au||au.error?null:au.pass;
      const access=info.access_missing || ts?.state==='missing' ? '未安装接入组件' : ts?.busy ? '路由器忙' :
        ts?.state!=='running' ? '未确认在线' : ts.reason ? '需核对' : !ts.advertised ? '在线' : ts.approved ? '出口已获批准' : '已发布，待批准';
      const online=subs&&H.subOnline({alive:subs.reduce((a,s)=>a+s.alive,0),unknown:subs.some(s=>s.unknown)});
      const lines=[['运行状态',health(st.running)],['路由器内存',st.mem_free_mib==null?'未知':st.mem_free_mib+' MiB'],['安全审计',health(audit)],['服务器在线',S.nezha?.vps?.length?S.nezha.vps.filter(v=>v.status==='online').length+' / '+S.nezha.vps.length:'—'],['上游订阅',subs?online+' / '+subs.reduce((a,s)=>a+s.nodes,0):'未知'],['Tailscale',access]];
      const report={running:st.running,freeMiB:st.mem_free_mib,audit,subscriptions:subs?.length,pools:d.self_pools.length,nodes:d.self_nodes.length,down:h?.nodes&&!H.healthHint(h)?Object.values(h.nodes).filter(x=>x.alive===false&&x.failures>1).length:null};
      let html=renderRows(lines)+historyCache(info.sub_cache)+(info.busy?row('快速恢复','任务忙，请稍后复查'):recovery(h,d));
      if(!h?.recovery_state||h.recovery_state==='applied')html+=H.switchHistory(h);
      if(st.mem_free_mib!=null&&st.mem_free_mib<48)html+='<p class="notice amber">可用内存较低</p>';
      if(!st.running||audit===false)html+='<p class="notice amber">请先检查内核状态和安全审计明细</p>';
      if(h?.incident&&signals[h.incident.result]) html+=row('最近断流记录',h.incident.age+' 秒前 · '+signals[h.incident.result]);
      if(H.hasCap('service_trace'))html+='<div class="field"><button class="btn sm" id="checkTLS">检测 HTTPS 与 Telegram</button><div class="field-hint">按需检查，DNS 单独查询。耗时为累计值。默认拒绝客户端 UDP/443，支持回退的应用可改用 TCP。</div><div id="traceResult" role="status"></div></div>';
      html+='<h3>落地池健康</h3><p class="field-hint">仅显示内核最近探测。单次失败不能确认节点断联。</p>';
      for(const pool of d.self_pools){
        const {selected,nodes,summary}=H.poolView(h,pool);
        const shared=pool.nodes.filter(id=>d.self_pools.some(other=>other!==pool&&other.nodes.includes(id))).length;
        const members=pool.nodes.map(id=>{
          const x=nodes?.[id];
          const status=x?.alive==null?'暂无测速记录':x.alive&&x.failures?'待复核':x.failures===1?'单次失败，待复核':x.failures>1?'连续失败 '+x.failures:!x.alive?'不可用':x.delay>0?x.delay+' ms':'暂无测速记录';
          return row((id===selected?'✓ ':'')+title(d.self_nodes,id),[status,x?.front!==undefined?'前置 '+health(x.front):'',x?.at?H.fmtAt(new Date(x.at*1000).toISOString()).slice(5):''].filter(Boolean).join(' · '));
        });
        html+='<details open><summary>'+esc(pool.label)+' · '+esc(summary)+(shared?' · 共享节点 '+shared:'')+(pool.nodes.length===1?' · 单节点':'')+'</summary>'+members.join('')+(nodes&&h?.groups?.[pool.id]?'<label class="check-pill"><input type="checkbox" value="'+esc(pool.id)+'">选择探活</label>':'')+'</details>';
      }
      if(!H.healthHint(h)&&Object.keys(h?.groups||{}).length)html+='<button class="btn sm" disabled id="probePools">检测选中落地池</button>';
      root.innerHTML=html+'<p class="field-hint">✓ 表示内核当前选择。连接诊断请进入外部回连。</p>';
      wireTrace(root,report,d);
      const test=$('probePools');
      if(test){
        const checked=()=>Array.from(root.querySelectorAll('input:checked'),el=>h.groups[el.value]);
        root.onchange=()=>{test.disabled=!checked().length||checked().length>4||H.taskRunning();if(checked().length>4)H.toast('最多选择四个落地池');};
        test.onclick=()=>{
          const groups=checked().join(',');
          if(!groups||checked().length>4)return;
          H.closeModal();
          H.runTask('立即探活','task_start_probe',{groups}).catch(showError);
        };
      }
      copy.disabled=false;copy.onclick=()=>copyText(JSON.stringify(report,null,2));
    }catch(e){root.textContent='读取失败，请刷新重试';}
  };
})(window.HomeNetUI);
