/* SPDX-License-Identifier: GPL-3.0-or-later */
  function mediaExtras(d,k){
    return '<div class="field"><button type="button" class="btn sm" id="checkSite">检测 '+(k==='stream'?'Spotify':streams[k])+'</button> <span class="field-hint" id="siteResult" role="status">按当前生效规则访问，不检测播放权限</span></div>'+
      '<details id="copyExits"><summary>同步到其他策略组</summary><div class="field-hint">同时覆盖顺序和断联策略，不改变服务归属或定时探活</div>'+
      Object.keys(streams).filter(x=>x!==k).map(x=>'<label class="check-pill block"><input type="checkbox" value="'+x+'">'+streams[x]+' · '+esc(ownerNote(d,x)||exitSummary(d,x))+'</label>').join('')+'</details>';
  }
  const blockedState={__proto__:null,waiting:'等待首次探活，当前拒绝',reject:'策略已拒绝，等待探活恢复'};
  const probeErrors={__proto__:null,proxy:'代理拒绝连接',dns:'DNS 解析失败',timeout:'检测超时',tls:'站点握手失败',certificate:'证书校验失败',connect:'连接失败',busy:'路由器忙',unavailable:'暂时无法检测'};
  function siteResult(r){
    return [siteStatus(r),H.observationText(r.observation)].filter(Boolean).join(' · ');
  }
  function siteStatus(r){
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
