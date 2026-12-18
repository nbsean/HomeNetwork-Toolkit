/* SPDX-License-Identifier: GPL-3.0-or-later */
  /* v2.1.0: long lists: search + target filter; lists over 12 rows start collapsed */
  const RF = { q: '', t: '', open: false };
  function ruleMatch(d, r) {
    const q = RF.q.trim().toLowerCase();
    return (!RF.t || r.target === RF.t) && (!q || (r.value + ' ' + r.type + ' ' + ruleTargetText(d, r.target)).toLowerCase().indexOf(q) >= 0);
  }
  const priorities = {force:'强制',normal:'普通',extra:'补充'};
  const tier = r => r?.priority || (r?.late ? 'extra' : 'normal');
  function priorityField(id, r) {
    return H.fieldLabel(id,'优先级')+'<select class="select" id="'+id+'">'+
      Object.entries(priorities).map(([k,v])=>'<option value="'+k+'"'+(k===tier(r)?' selected':'')+'>'+v+'</option>').join('')+
      '</select><div class="field-hint">强制在广告之前，普通在指定服务之后，补充在默认服务之后。同级按列表顺序。</div></div>';
  }
  async function switchOrder(d,proposal) {
    if (H.diffCount(d.rule_sets, S.saved.rule_sets)) return toast('请先保存规则集变更，再用本地缓存体检');
    const next=proposal?proposal.general.layered_rules:!d.general.layered_rules, snapshot=JSON.stringify(d);
    if(!next&&d.custom_rules.some(r=>r.dns_target))return toast('请先将独立 DNS 改回跟随出口');
    openModal('匹配顺序预览','<div id="orderDiff">正在核对规则顺序和本地缓存…</div>',
      '<button class="btn" data-close>取消</button><button class="btn primary" id="orderApply" disabled>保存到草稿</button>');
    const box=$('orderDiff'), apply=$('orderApply');
    try{
      const prev=inspectionPlan(d), plan=inspectionPlan(proposal||d);
      if(hasCap('business_rules')){
        if(!next)plan.business=false;
        plan.previous={disabled:prev.disabled,sukka_reject:prev.sukka_reject,layered:prev.layered,business:prev.business,parts:prev.parts,routes:prev.routes};
      }
      const data=await inspectQuery({...plan,layered:next,compare:true});
      if(!box.isConnected)return;
      if(!data.moves||!Array.isArray(data.inspection)||typeof data.dns_changed!=='boolean')throw Error();
      const moves=Object.entries(data.moves).sort((a,b)=>a[1][1]-b[1][1]);
      const conflicts=data.inspection.filter(x=>x.kind==='conflict');
      const impact=(x,m)=>{
        const a=ruleTargetText(d,d.custom_rules[x.index-1].target), b=m.target&&ruleTargetText(d,m.target);
        if(!m.reordered||!b||a===b)return conflictText(proposal||{...d,general:{...d.general,layered_rules:next}},d.custom_rules[x.index-1],m);
        return (m.peer?'#'+m.peer:name(m.service==='ads'?'@ads':m.service))+' · 可能变化 · '+(m.earlier?a+' → '+b:b+' → '+a);
      };
      const name=k=>k==='@ads'?'广告拦截':k.startsWith('#')?k:serviceName(k);
      const mode=x=>x.general.business_rules?'按用途分层':x.general.layered_rules?'分层匹配':'原有顺序';
      const exitLabel=t=>t?ruleTargetText(d,t):'跟随原有规则';
      const changes=Object.entries(data.exits||{}).map(([id,[a,b]])=>{
        const key=id.replace(/^part:/,'@');
        const label=id.startsWith('part:')?parts.find(p=>p[0]===id.slice(5))?.[1]:serviceName(id);
        return '<div class="item-row"><span>'+esc(label||id)+'</span><strong>'+esc((prev.disabled?.[key]?'不启用':exitLabel(a))+' → '+(plan.disabled?.[key]?'不启用':exitLabel(b)))+'</strong></div>';
      });
      for(const [k,n] of [['@ads','基础广告拦截'],['@domestic','国内常用应用直连']])if(prev.disabled?.[k]!==plan.disabled?.[k])changes.push('<div>'+n+' → '+(plan.disabled?.[k]?'不启用':'开启')+'</div>');
      if(!!(prev.business&&prev.sukka_reject)!==!!(plan.business&&plan.sukka_reject))changes.push('<div>'+ (plan.business&&plan.sukka_reject?'开启附加拦截':'关闭附加拦截')+'</div>');
      box.innerHTML='<strong>'+(proposal?mode(d)+' → '+mode(proposal):d.general.business_rules?'按用途分层 → 原有顺序':next?'原有顺序 → 分层匹配':'分层匹配 → 原有顺序')+'</strong>'+
        sourceSummary(data,proposal||d)+(data.exits?'<details open><summary>出口变化 · '+changes.length+'</summary>'+changes.join('')+'</details>':'')+
        '<p class="field-hint">'+(plan.business?'强制 → 个人直连 → 国内敏感服务 → 拦截 → AI 与指定更新 → 加速 → 下载 → 指定服务 → 普通 → 默认服务 → 补充':next?'系统与内网 → 强制 → 个人直连 → 广告 → 指定服务 → 普通 → 默认服务 → 补充 → 国内与兜底':'强制与普通恢复前置，补充恢复后置。自定义域名不再单独生成 DNS 策略。')+'</p>'+
        '<p class="notice amber">'+(plan.business?'业务分流使用内置规则，自定义规则沿用分层优先级。':next?'请核对内网例外和广告白名单。原前置规则转为普通，原后置规则转为补充。':'请核对内网例外和广告白名单。')+
        (data.partial?'仅部分规则可判定，结果仅供参考。':'')+'</p>'+
        '<p>DNS 策略 · '+(data.dns_changed?'有变化':'无变化')+'</p>'+
        (conflicts.length?'<strong>分流与 DNS 冲突</strong>'+conflicts.map(x=>'<p>#'+x.index+' · '+(x.matches||[]).map(m=>esc(impact(x,m))).join('<br>')+'</p>').join(''):'')+
        '<details'+(changes.length?'':' open')+'><summary>规则位置变化 · '+moves.length+'</summary><div class="field-hint">序号不计私有名单，位置变化不一定改变出口。</div>'+
        moves.map(([id,[a,b]])=>'<div class="item-row"><span>'+esc(name(id))+'</span><strong>'+(a||'—')+' → '+(b||'—')+'</strong></div>').join('')+'</details>';
      apply.disabled=false;
      apply.onclick=()=>{
        if(d!==S.draft || snapshot!==JSON.stringify(d))return toast('配置已变化，请重新检查');
        if(proposal)Object.assign(d,proposal);
        d.general.layered_rules=next;
        if(!next)delete d.general.business_rules;
        closeModal();render();
      };
    }catch(e){if(box.isConnected)box.textContent=e.code==='E_BUSY'?window.HomeNetMessages.ERR_ZH.E_BUSY:'无法核对优先级，请先保存其他配置后重试';}
  }

  async function checkNewRule(d,i,r,commit) {
    const save=$('ruleSave'),snap=JSON.stringify(d),plan=inspectionPlan(d);
    const index=i<0?plan.rules.length:i;
    plan.rules=plan.rules.slice();plan.rules[index]=r;
    const current=()=>save.isConnected && d===S.draft && snap===JSON.stringify(d);
    const form=$('modalBody');
    const inputs=[...form.querySelectorAll('input,select')].filter(x=>!x.disabled);
    const lock=disabled=>{save.disabled=disabled;for(const x of inputs)x.disabled=disabled;};
    lock(true);
    try{
      const result=await inspectQuery(plan), row=result.inspection?.[index];
      if(!current() || !row)throw Error();
      if(row.kind!=='conflict')return commit();
      const hits=(row.matches||[]).filter(m=>m.target!==r.target||m.dns_conflict);
      if(!hits.length)return commit();
      const earlier=hits.filter(m=>m.earlier);
      const heading=$('modalTitle'),titleBefore=heading.textContent;
      const fields=[...form.children,save].map(el=>[el,el.style.display]);
      const back=()=>{
        notice.remove();actions.remove();
        fields.forEach(([el,display])=>{el.style.display=display;});
        heading.textContent=titleBefore;lock(false);$('ruleTarget').focus();
      };
      const actions=element('div','btn-row');
      actions.style.marginTop='12px';
      const notice=element('div','notice amber');
      const lines=element('div','');
      lines.append(element('strong','',r.value),element('p','','你的设置 → '+routeText(d,r)));
      const top=earlier.length?earlier:hits;
      top.slice(0,2).forEach(m=>lines.append(element('p','',conflictText(d,r,m))));
      if(top.length>2||result.partial||row.limited)lines.append(element('p','','仅显示部分结果，请用规则体检复核'));
      const canForce=r.priority!=='force'&&earlier.length>0;
      if(canForce)lines.append(element('div','field-hint','想让这个域名优先使用你的设置，请选「设为强制例外」。系统规则和更早的强制规则仍然优先。'));
      if(r.priority==='force'&&earlier.length)lines.append(element('div','field-hint','强制规则之间按列表顺序匹配。'));
      notice.append(lines);
      const choose=(label,fn,primary=false)=>{
        const b=button(label,()=>{if(current())fn();});
        if(primary)b.className='btn primary sm';
        actions.append(b);
      };
      choose('保留顺序并保存',commit,true);
      if(canForce)choose('设为强制例外',()=>{r.priority='force';commit();});
      const services=[...new Set(hits.filter(m=>!m.peer&&m.service && (serviceTitles[m.service]||serviceDefaults[m.service])).map(m=>m.service))];
      if(!r.dns_target && services.length===1 && hits.every(m=>m.service===services[0]) && !row.limited && !hits.some(m=>m.peer) && (r.type==='DOMAIN'||hits.every(m=>m.full))){
        const id=services[0];
        choose('改用整个服务 · '+serviceName(id),async()=>{
          actions.inert=true;
          try{
            const p=await servicePlan(d,r.target,{...d.service_routes,[id]:r.target},id);
            if(!current())return;
            const children=Object.keys(p.conflicts);
            notice.textContent=serviceName(id)+' → '+ruleTargetText(d,r.target)+' · '+
              (i>=0?'将移除当前域名规则':'不再添加域名规则')+(children.length?' · '+children.map(serviceName).join(' / '):'');
            actions.replaceChildren();
            const assign=all=>{
              toggleRule(d.general,id,true);d.service_routes[id]=r.target;
              if(all)Object.assign(d.service_routes,p.take);
              if(i>=0)d.custom_rules.splice(i,1);
              closeModal();render();
            };
            choose('保留原设置',closeModal);
            choose(children.length?'保留例外':'保存到草稿',()=>assign(false));
            if(children.length)choose('一并接管',()=>assign(true));
          }catch(_){if(current())toast('服务接管检查失败，已保留原设置');}
          finally{actions.inert=false;}
        });
      }
      choose('返回编辑',back);
      heading.textContent='多条规则匹配同一域名';
      fields.forEach(([el])=>{el.style.display='none';});
      form.append(notice,actions);actions.firstElementChild.focus();

    }catch(e){
      if(!save.isConnected)return;
      lock(false);fieldErr('ruleValue',e.code==='E_BUSY'?window.HomeNetMessages.ERR_ZH.E_BUSY:'无法核对优先级，请先保存其他配置后重试');
    }
  }
  function inspectionPlan(d) {
    return { inspect: true, ...(hasCap('rule_switches')?{disabled:d.general.disabled_rules||{}}:{}), ...(hasCap('business_rules')?{sukka_reject:!!d.general.sukka_reject,business:!!d.general.business_rules,parts:d.general.business_parts||{}}:{}), ...(hasCap("layered_rules")?{layered:!!d.general.layered_rules}:{}), rules: d.custom_rules || [], routes: d.service_routes || {},
      profile: d.general.rule_profile || 'standard' };
  }
  const inspectQuery = plan => H.api.query('service_rules', { plan }, { silent: true });
  const inspectionLabels = window.HomeNetMessages.inspectionLabels;
  function conflictText(d,r,m) {
    const labels=[];
    if(m.target&&m.target!==r.target)labels.push('出口不同');
    if(m.dns_conflict)labels.push('DNS 不同');
    return labels.length?labels.join(' · ')+' · '+explain(d,r,m):overlapText(d,m);
  }
  function overlapText(d, m) {
    const name=peerName(m);
    return (m.earlier ? '先匹配 ' : '后匹配 ') + name + (m.target ? ' → ' + ruleTargetText(d, m.target) : '') +
      (m.full ? ' · 覆盖全部已比对域名' : m.count ? ' · 重叠 ' + m.count + ' 项' : '');
  }
  async function inspectRules(d) {
    if (H.diffCount(d.rule_sets, S.saved.rule_sets)) return toast('请先保存规则集变更，再用本地缓存体检');
    const snapshot = JSON.stringify(inspectionPlan(d));
    const current = () => S.draft === d && snapshot === JSON.stringify(inspectionPlan(d));
    openModal('规则体检', '<div class="card-sub" id="inspectWait">正在核对规则顺序和本地缓存…</div>',
      '<button class="btn" data-close>取消</button>');
    const wait = $('inspectWait');
    try {
      const data = await inspectQuery(JSON.parse(snapshot));
      if (!wait.isConnected) return;
      if (!current() || !Array.isArray(data.inspection)) throw new Error();
      checkedProviders = providerStamp();
      if ($('btnInspect')) $('btnInspect').textContent = '规则体检';
      const rows = data.inspection.filter(x => inspectionLabels[x.kind]);
      const counters = data.inspection.filter(x => Number.isSafeInteger(x.hits)).map(x => {
        const attempts = x.hits + (x.misses || 0);
        return '#' + x.index + ' · ' + x.hits + ' 次命中' + (attempts ? ' · ' + (100 * x.hits / attempts).toFixed(1) + '%' : '');
      });
      const renderFinding = x => {
        const rule = d.custom_rules[x.index - 1];
        const safe = x.suggest === true;
        const matches = x.matches || [];
        const label = x.kind==='conflict' && matches.some(m=>m.dns_conflict) && !matches.some(m=>m.target && m.target!==rule.target)
          ? 'DNS 不同' : inspectionLabels[x.kind];
        const details = matches.map(m => esc(x.kind==='conflict'?conflictText(d,rule,m):overlapText(d,m))).join('<br>');
        return '<div class="item-row"><div class="item-main"><label class="check-pill block">' +
          '<input class="inspect-pick" type="checkbox" value="' + x.index + '"' + (safe ? ' checked' : '') +
          (x.kind === 'unchecked' ? ' disabled' : '') + '><span>#' + x.index + ' · ' + label +
          ' · ' + esc(rule.value) + '</span></label><div class="item-meta">当前 → ' + esc(ruleTargetText(d, rule.target)) + (rule.dns_target?' · DNS → '+esc(ruleTargetText(d,rule.dns_target)):'')+
          (x.total > 1 ? ' · 已比对 ' + x.total + ' 项' : '') + (x.limited ? ' · 结果不完整' : '') +
          (details ? '<br>' + details : '') + '</div></div></div>';
      };
      const html = sourceSummary(data,d)+['可直接清理','分流与 DNS 冲突','覆盖与重叠']
        .map((label, i) => {
          const group = rows.filter(x => (x.suggest===true?0:x.kind==='conflict'?1:2)===i);
          return group.length ? '<details class="review-group grp' + i + '"' + (i === 1 ? ' open' : '') + '><summary>' +
            label + '<span>' + group.length + ' 项</span></summary>' + group.map(renderFinding).join('') + '</details>' : '';
        }).join('');
      openModal('规则体检', '<div class="card-sub">勾选要移除的规则。仅预选经核实的等效规则。重叠不代表可以删除，实际出口按顺序匹配。</div>' +
        (data.low_memory ? '<p class="field-hint">可用内存较低，内置列表仅参考本地 GeoSite，可能与实际加载的规则不同。</p>' :
          data.partial ? '<p class="field-hint">部分缓存缺失、格式不支持或已达分析上限，结果不完整。</p>' : '') +
        '<div class="row-list">' + (html || '已比对范围内没有发现重复或冲突') + '</div>' +
        (counters.length ? '<details class="field-hint"><summary>本次运行命中统计</summary>按到达每条规则的请求统计，重载可能清零。<br>' + counters.join('<br>') + '</details>' : '') +
        '<p class="field-hint" role="status" id="inspectSummary"></p><div id="inspectEffects" class="field-hint"></div>',
        '<button class="btn ghost" data-close>取消</button><button class="btn primary" id="inspectNext">预览移除</button>', () => {
          const next = $('inspectNext'), summary = $('inspectSummary');
          const choices = [...H.all('#modalBody .inspect-pick')];
          const selected = () => choices.filter(c => c.checked).map(c => Number(c.value));
          let version = 0, ready = false;
          function update() {
            version++; ready = false;
            $('inspectEffects').textContent = '';
            const n = selected().length;
            next.disabled = !n;
            next.textContent = '预览移除';
            summary.textContent = '已选 ' + n + ' 条 · 优化后 ' + (d.custom_rules.length - n) + ' 条';
          }
          choices.forEach(c => { c.onchange = update; });
          update();
          next.onclick = async () => {
            if (!current()) { closeModal(); toast('草稿已变化，请重新体检'); return; }
            const remove = selected();
            if (ready) {
              d.custom_rules = d.custom_rules.filter((_, i) => !remove.includes(i + 1));
              closeModal(); render(); toast('已更新草稿，保存并应用后生效'); return;
            }
            const token = ++version;
            next.disabled = true;
            try {
              const res = await inspectQuery({ ...JSON.parse(snapshot), remove });
              if (!next.isConnected || token !== version) return;
              if (res.remaining !== d.custom_rules.length - remove.length || typeof res.dns_changed !== 'boolean') throw new Error();
              const risky = rows.filter(x => remove.includes(x.index) && !x.suggest&&!['disabled','duplicate'].includes(x.kind));
              summary.textContent = d.custom_rules.length + ' → ' + res.remaining + ' 条 · DNS 策略' +
                (res.dns_changed ? '会变化' : '不变') + (risky.length ? ' · ' + risky.length + ' 条可能改变分流，请核对剩余规则。' : '') +
                ' 仅改草稿，规则集来源保留。';
              $('inspectEffects').innerHTML = risky.map(x => {
                const remaining = (x.matches || []).filter(m => !remove.includes(m.peer));
                const targets = remaining.map(m => (m.peer ? '#' + m.peer : serviceName(m.service || '内置')) +
                  (m.target ? ' · ' + ruleTargetText(d, m.target) : ''));
                return '#' + x.index + ' ' + esc(ruleTargetText(d, d.custom_rules[x.index - 1].target)) +
                  ' → ' + esc(targets.length ? '可能匹配 ' + targets.join('、') : '后续出口未确定');
              }).join('<br>');
              next.textContent = '移入草稿';
              ready = true;
            } catch (_) {
              if (token === version) summary.textContent = '预览失败，未修改草稿。请检查规则引用后重试。';
            } finally { if (token === version) next.disabled = false; }
          };
        });
    } catch (_) { if (wait.isConnected) wait.textContent = '体检未完成，未修改草稿。请检查当前配置和后端版本。'; }
  }
  function rulesCard(d) {
    const rs = d.custom_rules || [];
    const shown = rs.map((r, i) => [r, i]).filter(x => ruleMatch(d, x[0]));
    const collapsed = rs.length > 12 && !RF.open && !RF.q && !RF.t;
    const tgs = []; rs.forEach(r => { if (tgs.indexOf(r.target) < 0) tgs.push(r.target); });
    return '<section class="card" id="cardRules"><div class="card-head"><div><h2 class="card-title">自定义规则（' + rs.length + '/256）</h2>' +
        '<div class="card-sub">'+(d.general.layered_rules?'同级按列表顺序，完整域名与后缀的 DNS 跟随出口':'按顺序匹配，先匹配者生效；默认位于内置分流规则之前')+'</div></div>' +
        '<div class="item-actions">' + (hasCap('layered_rules')?'<button type="button" class="btn ghost sm" id="btnOrder">'+(d.general.business_rules?'按用途分层':d.general.layered_rules?'分层匹配':'原有顺序')+'</button>':'')+(hasCap('rule_inspection') && rs.length ? '<button type="button" class="btn ghost sm" id="btnInspect">规则体检</button>' : '') + '<button type="button" class="btn sm" id="btnAddRule"' + (rs.length >= 256 ? ' disabled' : '') + '>+ 添加规则</button></div></div>' +
      (rs.length ? '' : '<div class="card-sub">尚无自定义规则。</div>') +
      (rs.length > 6 ? '<div class="list-tools"><input class="input" id="ruleQ" type="search" placeholder="搜索域名、类型或去向" value="' + esc(RF.q) + '">' +
        '<select class="select" id="ruleT" aria-label="按去向筛选"><option value="">全部去向</option>' + tgs.map(t => '<option value="' + esc(t) + '"' + (RF.t === t ? ' selected' : '') + '>' + esc(ruleTargetText(d, t)) + '</option>').join('') + '</select>' +
        '<span class="card-sub" id="ruleCount">显示 ' + (collapsed ? Math.min(12, shown.length) : shown.length) + ' / ' + rs.length + '</span></div>' : '') +
      '<div class="row-list">' + (collapsed ? shown.slice(0, 12) : shown).map(x => { const r = x[0], i = x[1];
        return '<div class="item-row rule-row' + (r.disabled ? ' muted' : '') + '"><div class="item-main"><div class="item-title"><span class="pill">' + (i + 1) + '</span><span class="mono">' + esc(r.value) + '</span>' +
            (r.disabled ? '<span class="pill">已停用</span>' : '') + (d.general.layered_rules?'<span class="pill accent">'+priorities[tier(r)]+'</span>':tier(r)==='extra' ? '<span class="pill accent">排在国内直连之后</span>' : '') + '</div>' +
          '<div class="item-meta">' + esc(RULE_TYPE_ZH[r.type] || r.type) + ' ⟶ ' + esc(ruleTargetText(d, r.target)) + (r.dns_target?' · DNS → '+esc(ruleTargetText(d,r.dns_target)):'') + (r.no_resolve ? ' · 不解析域名' : '') + '</div></div>' +
          '<div class="item-actions">' +
            '<button type="button" class="btn ghost sm btn-rule-up" data-idx="' + i + '" aria-label="上移"' + (i === 0 ? ' disabled' : '') + '>↑</button>' +
            '<button type="button" class="btn ghost sm btn-rule-down" data-idx="' + i + '" aria-label="下移"' + (i === rs.length - 1 ? ' disabled' : '') + '>↓</button>' +
            '<button type="button" class="btn ghost sm btn-edit-rule" data-idx="' + i + '">编辑</button>' +
            '<button type="button" class="btn ghost danger-text sm btn-del-rule" data-idx="' + i + '">删除</button></div></div>'; }).join('') + '</div>' +
      (collapsed ? '<button type="button" class="btn ghost sm" id="btnRulesMore">展开全部 ' + rs.length + ' 条</button>' : '') + '</section>';
  }
  function openRule(i) {
    const d = S.draft;
    d.custom_rules = d.custom_rules || [];
    const cur = i >= 0 ? d.custom_rules[i] : null;
    const types = (S.enums && S.enums.rule_types) || Object.keys(RULE_TYPE_ZH);
    const targets = ruleTargets(d);
    const procOff = (d.general.find_process_mode || 'off') === 'off';
    const draw = () => {
      const t = $('ruleType').value;
      const eligible=['DOMAIN','DOMAIN-SUFFIX'].includes(t)&&$('ruleTarget').value!=='REJECT';
      const dns=$('ruleDNSExit');
      if(dns){dns.options[0].textContent=eligible?'跟随出口 · '+dnsLabel(d,{target:$('ruleTarget').value}):'跟随出口';dns.disabled=!eligible;dns.closest('.field').hidden=!eligible;}
      if($('ruleDNS'))$('ruleDNS').textContent=!eligible?'此规则不单独指定 DNS':dns?.value?'仅此规则命中时指定解析出口，连接去向不变':'DNS 跟随出口，直连优先使用国内解析';
      $('ruleNoResolve').disabled = !RULE_IP[t];
      if (!RULE_IP[t]) $('ruleNoResolve').checked = false;
      fieldErr('ruleType', t === 'PROCESS-NAME' && procOff ? '提示：「按进程匹配」已关闭，此规则不会生效（可在「更多设置 → 常规设置」中开启）' : '');
    };
    openModal(cur ? '编辑规则' : '添加规则',
      H.fieldLabel('ruleType', '匹配类型') + '<select class="select" id="ruleType">' + types.map(t =>
        '<option value="' + esc(t) + '"' + ((cur ? cur.type : 'DOMAIN-SUFFIX') === t ? ' selected' : '') + '>' + esc((RULE_TYPE_ZH[t] || t) + ' · ' + t) + '</option>').join('') + '</select>' +
        H.errorSlot('ruleTypeE') + '</div>' +
      H.fieldLabel('ruleValue', '匹配内容') + '<input class="input mono" id="ruleValue" value="' + esc(cur ? cur.value : '') + '" spellcheck="false" maxlength="256">' +
        H.errorSlot('ruleValueE') + '</div>' +
      H.fieldLabel('ruleTarget', '去向') + '<select class="select" id="ruleTarget">' + targets.map(t =>
        '<option value="' + esc(t) + '"' + ((cur ? cur.target : 'DIRECT') === t ? ' selected' : '') + '>' + esc(ruleTargetText(d, t)) + '</option>').join('') + '</select></div>' +
      '<label class="check-pill block"><input type="checkbox" id="ruleNoResolve"' + (cur && cur.no_resolve ? ' checked' : '') + '><span>不解析域名（仅 IP 类规则）</span></label>' +
      (hasCap('rule_sets_inline') ? (d.general.layered_rules ? priorityField('rulePriority',cur)+
        (hasCap('business_rules')?H.fieldLabel('ruleDNSExit','DNS 出口')+'<select id="ruleDNSExit" class="select"><option value="">跟随出口</option>'+
         targets.filter(v=>!['REJECT','DIRECT_FIRST','CHINA'].includes(v)&&(d.general.rule_profile!=='minimal'||!['STREAM','YOUTUBE','NETFLIX'].includes(v))).map(v=>'<option value="'+esc(v)+'"'+(v===cur?.dns_target?' selected':'')+'>'+esc(v==='DIRECT'?'国内解析':ruleTargetText(d,v))+'</option>').join('')+'</select></div>':'')+'<div class="field-hint" id="ruleDNS"></div>' : '<label class="check-pill block"><input type="checkbox" id="ruleLate"' + (tier(cur)==='extra' ? ' checked' : '') + '><span>排在国内直连之后（适合广告拦截等大列表）</span></label>') +
        '<label class="check-pill block"><input type="checkbox" id="ruleOff"' + (cur && cur.disabled ? ' checked' : '') + '><span>暂时停用（保留在列表中）</span></label>' : ''),
      H.saveButtons('ruleSave', '保存到草稿'),
      () => {
        draw();
        $('ruleType').addEventListener('change', draw);
        $('ruleTarget').addEventListener('change',draw);
        $('ruleDNSExit')?.addEventListener('change',draw);
        if (hasCap('rule_inspection')) {
          const hint = element('div', 'field-hint');
          $('ruleValue').after(hint);
          const warn = () => {
            const value = $('ruleValue').value.trim().toLowerCase();
            const peer = d.custom_rules.findIndex((r, j) => j !== i && !r.disabled && r.type === $('ruleType').value && r.value.toLowerCase() === value);
            hint.textContent = peer < 0 ? '' : '与规则 #' + (peer + 1) + ' 匹配内容相同，保存到草稿后可用规则体检核对优先级。';
          };
          $('ruleValue').addEventListener('input', warn);
          $('ruleType').addEventListener('change', warn);
          warn();
        }
        H.onClick('ruleSave', () => {
          const t = $('ruleType').value;
          let v = $('ruleValue').value.trim();
          if (t === 'DOMAIN' || t === 'DOMAIN-SUFFIX') v = v.toLowerCase();
          let ok = fieldErr('ruleValue', ruleValueErr(t, v));
          if (!ok) return;
          if (t === 'IP-CIDR') { const [a, n] = v.split('/'); const m = n === '0' ? 0 : (~0 << (32 - +n)) >>> 0; const ip = a.split('.').reduce((x, o) => (x << 8) + +o, 0) >>> 0; const net = (ip & m) >>> 0; v = [24, 16, 8, 0].map(s => (net >>> s) & 255).join('.') + '/' + n; }
          const r = { type: t, value: v, target: $('ruleTarget').value };
          if ($('ruleDNSExit')?.value&&!$('ruleDNSExit').disabled)r.dns_target=$('ruleDNSExit').value;
          if (RULE_IP[t] && $('ruleNoResolve').checked) r.no_resolve = true;
          if ($('ruleLate') && $('ruleLate').checked) r.late = true;
          if ($('ruleOff') && $('ruleOff').checked) r.disabled = true;
          const commit=()=>{if(cur)d.custom_rules[i]=r;else d.custom_rules.push(r);closeModal();render();};
          if(d.general.layered_rules){
            r.priority=$('rulePriority').value;
            if(!r.disabled && ['DOMAIN','DOMAIN-SUFFIX'].includes(t))return checkNewRule(d,i,r,commit);
          }
          commit();
        });
      });
  }
