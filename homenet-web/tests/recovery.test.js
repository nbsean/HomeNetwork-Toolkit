// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the diagnostic modal with the local RPC adapter replaced by fixtures.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const source = require('../assets/read-source.cjs');
const scripts = ['review.js', 'page-routes.js'].map(f => new vm.Script(source(f), {filename:f}));

async function diagnose(health, trace, cache) {
  const calls = [], root = {isConnected:true}, copy = {}, checkTLS={}, traceResult={};
  const saved = {
    general:{}, exit_groups:[{id:'music',label:'Music',fast_recovery:true}], front_groups:[{id:'f',label:'Local front'}], self_nodes:[{id:'n',label:'Local node'}],
    self_pools:[{id:'p',label:'Local pool',nodes:['n']}]
  };
  const ui = {
    S:{saved}, $:id=>({networkReview:root,reviewCopy:copy,checkTLS,traceResult})[id], esc:String, fmtAt:String,fmtBytes:x=>x+' B',
    openModal(){}, copyText:JSON.parse, hasCap:k=>k==='recovery_traffic'||trace&&k==='service_trace',
    api:{
      getStatus:async()=>({running:true,mem_free_mib:64}),
      review:async q=>{calls.push(q);return {sub_cache:cache,health:{recovery_state:'applied',...health}};},
      query:async (k,p)=>{calls.push(k);return k==='network_review'?trace[p.query]:{};}
    }
  };
  const ctx = vm.createContext({HomeNetUI:ui, HomeNetMessages:JSON.parse(source('messages.json')),
    HomeNetServiceData:{serviceCatalog:[],brands:{}},addEventListener(){},setInterval(){}});
  ctx.document = ctx.window = ctx;
  for (const script of scripts) script.runInContext(ctx);
  if(typeof trace==='function')return trace(ui,ctx);
  await ui.diagnose();
  assert.deepEqual(calls,['recovery:','audit_v4','sub_status','access_manage']);
  assert.equal(copy.disabled,false,root.textContent);
  if(trace){
    await checkTLS.onclick();
    assert.deepEqual(calls.slice(4),['network_review','network_review']);
    return {checks:copy.onclick().checks,html:traceResult.innerHTML};
  }
  if(!health.nodes)assert.deepEqual(copy.onclick(),{running:true,freeMiB:64,pools:1,nodes:1,down:null});
  return root.innerHTML;
}

test('incomplete subscription data never implies that all members failed',()=>diagnose({},ui=>{
  assert.equal(ui.subOnline({unknown:2,alive:0}),'未知');
  assert.equal(ui.subOnline({unknown:1,alive:1}),'1+');
  assert.equal(ui.subOnline({alive:0}),0);
  assert.equal(ui.subOnline({}),'未知');
}));

test('pool summaries distinguish missing, changed and failed members',async()=>{
  const h={nodes:{n:{alive:true,delay:42}},selected:{p:'n'}};
  assert.match(await diagnose(h),/最近探测通过 1 \/ 1.*✓ Local node/);
  for(const [state,hint] of [['pending','有待应用'],['drift','发布文件有变化'],['unknown','未知']]){
    const html=await diagnose({...h,groups:{p:'safe-group'},recovery_state:state});
    assert.match(html,new RegExp('Local pool · '+hint));
    assert.doesNotMatch(html,/✓ Local node|42 ms|选择探活|检测选中落地池/);
  }
  const pending=await diagnose({...h,pool_pending:{p:true}});
  assert.match(pending,/尚未生效/);
  assert.doesNotMatch(pending,/✓ Local node|42 ms/);
  const missing=await diagnose({nodes:{n:{}},smart_pools:{p:true}});
  assert.match(missing,/Smart 智能选择 · 状态不完整/);
  assert.doesNotMatch(missing,/最近探测通过 0/);
  assert.match(await diagnose({nodes:{n:{alive:false,failures:2}}}),/最近探测通过 0 \/ 1.*连续失败 2/);
});

test('first hop evidence distinguishes configured selector and actual traffic',async()=>{
  const h={paths:{'front:f':'node:n'},front_checks:{'front:f':{from:'standard',to:'node:n'}},traffic:{'landing:front:f':'both'}};
  assert.match(await diagnose(h),/当前选择 · Local node · 旧连接仍在接收，新连接已有收发 · 实际前置未确认/);
  assert.doesNotMatch(await diagnose({...h,traffic:{'front:f':'both'}}),/实际前置未确认/);
  assert.doesNotMatch(await diagnose({...h,pins:{'front:f':'fixed'}}),/旧连接/);
  assert.doesNotMatch(await diagnose({...h,paths:{'front:f':'standard'}}),/旧连接/);
  assert.doesNotMatch(await diagnose({...h,observation_limit:'memory',traffic:{}}),/实际前置未确认|旧连接/);
});

test('manual TLS trace compares only the current socket and exports timings without names',async()=>{
  const before={media:{NETFLIX:['private.host'],HQ_IP:['pool:p']},paths:{'front:f':'node:n'},selected:{p:'n'}};
  const after={...before,media:{...before.media,NETFLIX:['NEW']}};
  const check={match:{target:'HQ_IP',pool:'p',node:'n',front:'front:f'},before,after,tcp_ms:20,tls_ms:77,dns:'resolved',dns_ms:9};
  const run=(a,b)=>diagnose({}, {'service:connectivity':a,'service:telegram':b});
  const {checks,html}=await run({...check,after:{...after,paths:{'front:f':'standard'}}},check);
  assert.deepEqual(checks.map(c=>c.moved),[true,false]);
  assert.equal(html.match(/检测期间选择有变化/g)?.length,1);
  assert.deepEqual(checks.map(c=>[c.dns,c.dns_ms,c.tcp_ms,c.tls_ms]),Array(2).fill(['resolved',9,20,77]));
  assert.doesNotMatch(JSON.stringify(checks),/private|node:|pool:|front:|NETFLIX|HQ_IP|Local/);
  const no=await run({...check,match:null,dns:'private',tcp_ms:'private'}, {...check,after:null});
  assert.deepEqual(no.checks.map(c=>c.moved),[null,null]);
  assert.doesNotMatch(JSON.stringify(no.checks),/private/);
  const switched=await run({...check,after:{...after,selected:{p:'NEW'}}},{...check,after:{media:{HQ_IP:['PROXY']}}});
  assert.deepEqual(switched.checks.map(c=>c.moved),[true,true]);
});

test('signal-only observations do not assert outage, recovery or an invented wait',async()=>{
  for (const [signal,label] of Object.entries({
    stalled:'疑似断流，仍在等待回包',checked:'落地池复测通过，仍需核对实际访问',
    timeout:'落地池复测超时',failed:'落地池复测未通过',unconfirmed:'复测结果未确认',
    front:'前置仍在拒绝',front_timeout:'前置复测超时',site:'通用检测通过，站点检测未通过',dns:'DNS 待复查'
  })) {
    const html=await diagnose({recovery:{AI:{signal}}});
    assert.ok(html.includes(label),signal);
    assert.doesNotMatch(html,/已断网|已恢复|等待复核|已复核|下次复核/);
  }
});

test('one row keeps rejection, cause, DNS, timing and traffic separate from switch history',async()=>{
  const html=await diagnose({
    media:{AI:['REJECT'],YOUTUBE:['pool:p']},
    recovery:{AI:{signal:'front_timeout',attempts:2,wait:0,rejected_for:9},YOUTUBE:{signal:'site'}},
    switches:{AI:{from:'pool:p',to:'REJECT',at:123,recheck:'landing',retry:true},YOUTUBE:{to:'pool:p',recheck:'site'}},
    traffic:{YOUTUBE:'both'}
  });
  assert.match(html,/快速恢复 · 2/);
  assert.match(html,/按策略拒绝 · 前置复测超时 · DNS 待复查 · 已观察拒绝 9 s · 已复核 2 次 · 下次复核最早 0 s/);
  assert.match(html,/站点检测未通过 · 旧连接仍在接收，新连接已有收发/);
  assert.match(html,/最近切换/);
  assert.doesNotMatch(html,/落地池复测未通过/);
  assert.equal(html.match(/DNS 待复查/g).length,1);
});

test('legacy rechecks show once, and new selections drop obsolete evidence',async()=>{
  const html=await diagnose({
    paths:{'front:f':'node:n'},front_checks:{'front:f':{to:'node:n',recheck:'landing'}},
    media:{AI:['REJECT'],HQ_IP:['pool:p']},
    switches:{AI:{to:'REJECT',recheck:'landing'},HQ_IP:{to:'REJECT',recheck:'front'}},
    recovery:{'front:f':{attempts:1},AI:{wait:3},HQ_IP:{signal:'stalled',wait:8}},traffic:{HQ_IP:'new'}
  });
  assert.match(html,/Local front.*前置正常，请检查落地/);
  assert.match(html,/按策略拒绝 · 落地池复测未通过/);
  assert.equal(html.match(/落地池复测未通过/g).length,1);
  assert.doesNotMatch(html,/疑似断流|前置仍在拒绝|8 s|新连接已有收发/);
});

test('fixed, obsolete pins and first checks are distinguished from automatic failures',async()=>{
  const html=await diagnose({
    pins:{YOUTUBE:'fixed',STREAM:'stale'},blocked:{NETFLIX:'waiting'},
    recovery:{YOUTUBE:{signal:'failed'},NETFLIX:{signal:'failed',wait:8}},
    switches:{YOUTUBE:{to:'REJECT',recheck:'front'},NETFLIX:{to:'REJECT',recheck:'front'}}
  });
  assert.match(html,/手动固定/);
  assert.match(html,/固定选择已不在候选中/);
  assert.match(html,/等待首次探活，当前拒绝/);
  assert.doesNotMatch(html,/前置仍在拒绝|复测未通过|按策略拒绝|下次复核/);
});

test('pending configuration, unknown codes, malformed counters and raw IDs never become evidence',async()=>{
  const health={
    recovery:{AI:{signal:'private.host',attempts:'private.host',wait:-2},HQ_IP:{signal:'constructor'},
      'front:private.host':{signal:'failed'},'private.host':{signal:'stalled'}},
    switches:{AI:{to:'REJECT',recheck:'__proto__'}},media:{AI:['REJECT']},
    traffic:{YOUTUBE:'toString',STREAM:'private.host'}
  };
  assert.doesNotMatch(await diagnose(health),/private|constructor|object Object|function|疑似断流|复测未通过|下次复核|已复核/);
  const paused=await diagnose({...health,recovery_state:'pending',switches:{AI:{to:'REJECT',recheck:'front'}}});
  assert.match(paused,/暂停复核 · 有待应用/);
  assert.doesNotMatch(paused,/拒绝/);
});

test('shared landing evidence uses the saved pool label and ignores unknown references',async()=>{
  const html=await diagnose({recovery:{'pool:p':{signal:'stalled'},'pool:private':{signal:'failed'}}});
  assert.match(html,/快速恢复 · 1/);
  assert.match(html,/落地池 Local pool/);
  assert.match(html,/疑似断流/);
  assert.doesNotMatch(html,/private|复测未通过/);
});

test('recovery of opted-in exits separates resource limits, exhausted evidence and traffic',async()=>{
  const route={media:{'exit:music':['pool:p']},switches:{'exit:music':{to:'pool:p',from:'REJECT',at:1}},traffic:{}};
  const mem=await diagnose({...route,observation_limit:'memory'});
  assert.match(mem,/内存保护中/);
  assert.doesNotMatch(mem,/等待业务回包/);
  assert.match(await diagnose({...route,observation_limit:'table'}),/采样上限/);
  assert.match(await diagnose(route),/Music.*等待业务回包/);
  assert.match(await diagnose({...route,recovery:{'exit:music':{attempts:4}}}),/等待内核新记录/);
  assert.doesNotMatch(await diagnose({...route,pins:{'exit:music':'fixed'}}),/等待业务回包/);
  assert.doesNotMatch(await diagnose({...route,observation_limit:'private-data'}),/private-data/);
});

test('UDP evidence stays separate from TCP recovery and rejection',async()=>{
  const route={media:{'exit:music':['pool:p']},switches:{'exit:music':{to:'pool:p',from:'REJECT',at:1}},traffic:{}};
  const datagrams={'exit:music':{reply:true,v6:true}};
  const both=await diagnose({...route,datagrams});
  assert.match(both,/UDP · IPv6 · 已有双向流量/);
  assert.doesNotMatch(both,/等待业务回包/);
  const sent=await diagnose({...route,datagrams:{'exit:music':{reply:false,v4:true}}});
  assert.match(sent,/UDP · IPv4 · 仍在发送，尚未观察到回包/);
  assert.doesNotMatch(sent,/已断联|复测未通过/);
  for(const shift of [{media:{'exit:music':['REJECT']}},{pins:{'exit:music':'fixed'}},{media:{'exit:music':['pool:q']}}])
    assert.doesNotMatch(await diagnose({...route,datagrams,...shift}),/已有双向流量/);
});

test('history cache is optional, local to diagnostics and reports partial counts honestly',async()=>{
  assert.doesNotMatch(await diagnose({}),/订阅历史缓存/);
  const cache={total_bytes:33,verified_bytes:10,parked_bytes:8,legacy_bytes:12,other_bytes:3};
  assert.match(await diagnose({},null,cache),/订阅历史缓存 · 33 B.*已验证备份.*10 B.*保留供回退.*8 B.*旧版备份.*12 B.*其他.*3 B/);
  const partial=await diagnose({},null,{...cache,partial:true,legacy_bytes:'private'});
  assert.match(partial,/订阅历史缓存 · 统计未完成.*旧版备份.*未知/);
  assert.doesNotMatch(partial,/private|33 B/);
});

test('switch observations show connection starts only for matching selectors',async()=>{
  const h={media:{'exit:music':['pool:p']},paths:{'front:f':'node:n'},traffic:{},
    front_checks:{'front:f':{from:'REJECT',to:'node:n',at:100}},
    switches:{'exit:music':{from:'REJECT',to:'pool:p',at:100}},
    observed_after:{'exit:music':{dns:2,tcp:4},'front:f':{tcp:1},'landing:front:f':{dns:3,tcp:5}}};
  const html=await diagnose(h);
  assert.match(html,/Local front.*观察到切换.*前置连接 \+1 s · 落地 DNS \+3 s · 落地连接 \+5 s/);
  assert.match(html,/Music.*观察到切换.*加密 DNS \+2 s · 业务连接 \+4 s/);
  assert.match(html,/无法确认首个请求成功时间/);
  const paused=await diagnose({...h,observation_limit:'memory',observed_after:null});
  assert.match(paused,/内存保护中.*观察到切换/);
  assert.doesNotMatch(paused,/\+\d+ s|等待业务回包/);
  for(const shift of [{pins:{'front:f':'fixed','exit:music':'fixed'}},{recovery_state:'pending'},
    {paths:{'front:f':'standard'},media:{'exit:music':['REJECT']}}])
    assert.doesNotMatch(await diagnose({...h,...shift}),/观察到切换|\+\d+ s/);
});

test('named DNS advice shows saved members, honors rejection and never adds a reconnect action',()=>diagnose({},async(ui,ctx)=>{
  const elems=[],box={isConnected:true,append:x=>elems.push(x)};
  const ids={routeQuery:{value:'test.invalid'},routeGo:{},routeBasis:{value:'saved'},routeResult:box};
  const g=ui.S.saved.exit_groups[0];
  g.members=['pool:p'];g.fail_closed=false;
  ui.$=id=>ids[id];
  // review.js closed over the original lookup. Supply a minimal DOM for this modal.
  ctx.createElement=()=>({isConnected:true,cloneNode:()=>({})});
  new vm.Script(source('review.js')).runInContext(ctx);
  ui.hasCap=k=>k==='dns_evidence';
  ui.api.review=async()=>({preview:{},state:'applied'});
  const dns={result:'resolved',path:{group:'exit:music'},stale_group:'exit:music',observed_member:'pool:p',current_member:'PROXY'};
  let reads=0;
  ui.api.query=async(k,p)=>{reads++;assert.equal(k,'network_review');assert.equal(p.dns_probe,true);return {dns};};
  ui.lookup();
  await ids.routeGo.onclick();
  const [btn,out]=elems;
  const query=async()=>{await btn.onclick({currentTarget:btn});return out.innerHTML;};
  assert.match(await query(),/观察到的解析出口.*Local pool.*当前选择.*日常默认.*不会断开已有连接/);
  g.fail_closed=true;dns.current_member='REJECT';
  assert.match(await query(),/当前选择.*拒绝/);
  dns.current_member='node:private';
  assert.doesNotMatch(await query(),/private|观察到的解析出口/);
  assert.equal(reads,3);assert.equal(elems.length,2);
}));
