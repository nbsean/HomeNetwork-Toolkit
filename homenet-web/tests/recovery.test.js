// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the diagnostic modal with the local RPC adapter replaced by fixtures.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { PKG } = require('./paths.js');
const source = f => fs.readFileSync(PKG + '/assets/' + f, 'utf8');
const scripts = ['review.js', 'page-routes.js'].map(f => new vm.Script(source(f), {filename:f}));

async function diagnose(health) {
  const calls = [], root = {isConnected:true}, copy = {};
  const saved = {
    general:{}, exit_groups:[{id:'music',label:'Music',fast_recovery:true}], front_groups:[{id:'f',label:'Local front'}], self_nodes:[{id:'n',label:'Local node'}],
    self_pools:[{id:'p',label:'Local pool',nodes:['n']}]
  };
  const ui = {
    S:{saved}, $:id=>({networkReview:root,reviewCopy:copy})[id], esc:String, fmtAt:String,
    openModal(){}, copyText:JSON.parse, hasCap:k=>k==='recovery_traffic',
    api:{
      getStatus:async()=>({running:true,mem_free_mib:64}),
      review:async q=>{calls.push(q);return {health:{recovery_state:'applied',...health}};},
      query:async k=>{calls.push(k);return {};}
    }
  };
  const ctx = vm.createContext({HomeNetUI:ui, HomeNetMessages:JSON.parse(source('messages.json')),
    HomeNetServiceData:{serviceCatalog:[],brands:{}},addEventListener(){},setInterval(){}});
  ctx.document = ctx.window = ctx;
  for (const script of scripts) script.runInContext(ctx);
  await ui.diagnose();
  assert.deepEqual(calls,['recovery:','audit_v4','sub_status','access_manage']);
  assert.equal(copy.disabled,false,root.textContent);
  assert.deepEqual(copy.onclick(),{running:true,freeMiB:64,pools:1,nodes:1,down:null});
  return root.innerHTML;
}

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
