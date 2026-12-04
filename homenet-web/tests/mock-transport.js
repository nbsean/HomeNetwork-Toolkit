/* SPDX-License-Identifier: GPL-3.0-or-later */
/* homenet-web TEST-ONLY mock transport (moved out of the shipped api.js).
   Never staged into the IPK: build-ipk.sh refuses a payload that names it.
   Usage (node): const { createMockTransport } = require('./mock-transport.js')(HomeNetApi.ApiError); */
'use strict';
module.exports = function (ApiError) {
  /* ------------------------------------------------------------------
     Mock transport: full offline simulation (TEST-NET / example.* only)
     ------------------------------------------------------------------ */
  function createMockTransport() {
    const CAPS_V13 = {
      vps_protocols: ['hy2', 'vless-reality', 'vless-ws-cdn', 'vless-xhttp-cdn'],
      vps_cleanup: true,
      acme: true,
      probe_scope: ['all', 'self', 'airports'],
      network_preset: ['standard', 'weak'],
      ca_fingerprint: true,
      envelope_v3: true
    };
    let sid = null;
    let fault = null;           // one-shot simulated fault
    let backend = 'v13';
    let latency = 160;
    let lastProbeAt = -Infinity;
    let taskSeq = 0;
    const tasks = {};
    let pendingTx = null;
    let generation = 'gen-20261201-03';
    let genCounter = 3;

    const secrets = {
      'sub_a.subscription': { configured: true, fp: 'fp-aa11', host_masked: 'sub-a.example.com' },
      'sub_b.subscription': { configured: true, fp: 'fp-bb22', host_masked: 'sub-b.example.com' },
      'nezha.panel': { configured: true, fp: 'fp-cc33', host_masked: 'nezha.example.com' },
      'nezha.pat_ro': { configured: true, fp: 'fp-dd44', scopes: ['server.list', 'server.get'] },
      'nezha.ca_fingerprint': { configured: true, fp: null }
    };

    let intent = {
      general: { network_preset: 'standard', ipv6: true, health_interval_s: 300, geodata_loader: 'memconservative',
        default_landing_pool: 'hk_self', low_cost_pool: 'hk_relay' },
      airports: [
        { id: 'sub_a', label: '订阅 A', priority: 1, role: 'standard', regions: ['HK', 'JP', 'SG'], subscription_ref: 'sub_a.subscription' },
        { id: 'sub_b', label: '订阅 B', priority: 2, role: 'fallback', regions: ['HK', 'US'], subscription_ref: 'sub_b.subscription' }
      ],
      airport_primary: 'sub_a',
      self_nodes: [
        { id: 'vps1_hy2', vps_id: 11, protocol: 'hy2', server: '203.0.113.10', port: 8443, sni: 'static.example.com' },
        { id: 'vps1_reality', vps_id: 11, protocol: 'vless-reality', server: '203.0.113.10', port: 443 },
        { id: 'vps2_cdn', vps_id: 12, protocol: 'vless-ws-cdn', server: 'edge.example.com', port: 443 }
      ],
      self_pools: [
        { id: 'hk_self', label: '香港自建 · 直连', mode: 'direct', nodes: ['vps1_hy2', 'vps1_reality'] },
        { id: 'hk_relay', label: '香港自建 · 中转', mode: 'relay', via: 'sub_a', nodes: ['vps2_cdn'] },
        { id: 'jp_relay', label: '日本自建 · 中转', mode: 'relay', via: 'sub_b', nodes: ['vps1_reality'] }
      ],
      inbound: {
        enabled: true, lan_allow: ['192.0.2.0/25'],
        listeners: [
          { id: 'home_ss', label: '手机回家 · SS2022', mode: 'public', protocol: 'shadowsocks', bind: '*', port: 20443,
            routing: 'split_isolated', endpoint_masked: 'home.example.com', wan_port: 'open' },
          { id: 'lan_mixed', label: '内网调试 · Mixed', mode: 'local', protocol: 'mixed', bind: '192.0.2.1', port: 7899,
            routing: 'home_only', endpoint_masked: '', wan_port: 'n/a' }
        ]
      }
    };

    const nezha = {
      vps: [
        { id: 11, name: 'vps-hk-01', status: 'online', load: '0.12 · 内存 31%', ip_masked: '203.0.113.x', managed: ['hy2', 'vless-reality'] },
        { id: 12, name: 'vps-edge-02', status: 'online', load: '0.05 · 内存 22%', ip_masked: '198.51.100.x', managed: ['vless-ws-cdn'] },
        { id: 13, name: 'vps-lab-03', status: 'offline', load: '—', ip_masked: '192.0.2.x', managed: [] }
      ],
      lkg_at: '2026-12-03 10:41'
    };

    const acme = {
      domain: 'edge.example.com', issuer: 'ACME 测试 CA（占位）', challenge: 'http-01',
      last_renewal: '2026-11-02 03:17', expires: '2027-01-31 03:17', next_timer: '2026-12-04 03:00',
      days_left: 59, last_result: 'ok'
    };

    function wait(ms) { return new Promise(r => setTimeout(r, ms)); }
    function clone(o) { return JSON.parse(JSON.stringify(o)); }
    function now() { return Date.now(); }

    function takeFault(method) {
      if (!fault) return null;
      if (fault === 'APPLY_FAILED_RESTORED') return null; // consumed by apply task
      const f = fault; fault = null;
      if (f === 'E_AUTH') return new ApiError('E_AUTH', 'access denied or session expired');
      const map = {
        E_BUSY: ['另一个任务正在运行', { task: 'task_start_sync' }],
        E_PENDING_TX: ['存在未提交的事务，请先完成或回滚', { tx: 'tx-demo-01' }],
        E_RATE_LIMIT: ['请求过于频繁', { retry_after_s: 42 }],
        E_VALIDATION: ['字段校验失败', { path: 'self_pools[1].via' }],
        E_INVALID_PARAM: ['参数非法', { param: 'params' }],
        E_NOT_FOUND: ['对象不存在', { ref: method }],
        E_CONFIRM: ['需要显式确认', { need: 'confirm' }]
      };
      const m = map[f];
      return m ? new ApiError(f, m[0], m[1]) : null;
    }

    function status() {
      const s = {
        contract: 2, running: true, kernel: 'mihomo', generation_id: generation,
        uptime_s: 311040, mem_free_mib: 156, mem_total_mib: 378, oom_count: 0,
        pending_tx: !!pendingTx, network_preset: intent.general.network_preset,
        device: 'OpenWrt 21.02 (LuCI 1 / fw3)', last_probe: { at: '2026-12-03 10:40', ok: 7, fail: 0 }
      };
      if (backend === 'v13') {
        s.contract_max = 3;
        s.capabilities = clone(CAPS_V13);
        s.acme = clone(acme);
      } else {
        delete s.network_preset;
      }
      return s;
    }

    function auditFindings(it) {
      const f = [
        { id: 'graph_acyclic', status: 'pass', detail: '策略依赖图三色 DFS 校验通过，零环路' },
        { id: 'front_self_leak', status: 'pass', detail: '前置组可达集合零自建节点泄漏' },
        { id: 'inbound_isolation', status: 'pass', detail: '入站绑定独立 sub-rules，管理口全端口封禁' }
      ];
      if (relaySpof(it)) f.unshift({ id: 'relay_spof', status: 'warn', detail: '全部中转池仅经由同一个订阅源，单点故障会同时中断所有中转线路' });
      if (!it.airports.length) f.push({ id: 'self_only', status: 'pass', detail: '纯自建模式：airports = 0，无全局兜底组' });
      return f;
    }

    function relaySpof(it) {
      const relays = it.self_pools.filter(p => p.mode === 'relay');
      if (!relays.length) return false;
      const vias = {};
      relays.forEach(p => { vias[p.via] = 1; });
      return Object.keys(vias).length === 1;
    }

    function newTask(method, params, plan) {
      const id = 'task-' + String(++taskSeq).padStart(4, '0');
      tasks[id] = { id, method, params, plan, started: now(), done: false };
      return id;
    }

    function taskSnapshot(id) {
      const t = tasks[id];
      if (!t) throw new ApiError('E_NOT_FOUND', 'unknown task', { ref: id });
      const el = now() - t.started;
      const steps = t.plan.steps;
      const per = t.plan.duration_ms / steps.length;
      const idx = Math.min(steps.length - 1, Math.floor(el / per));
      const finished = el >= t.plan.duration_ms;
      const scale = t.plan.sim_scale || 1;
      const snap = {
        task_id: id, method: t.method,
        state: finished ? (t.plan.final || 'ok') : 'running',
        phase: finished ? (t.plan.final_phase || '完成') : steps[idx].phase,
        percent: finished ? 100 : Math.min(95, Math.round(((idx + 1) / (steps.length + 0.3)) * 100)),
        elapsed_s: Math.round((finished ? t.plan.duration_ms : el) / 1000 * scale),
        timeout_s: t.plan.timeout_s,
        log_tail: steps.slice(0, idx + 1).map(s => s.log)
      };
      if (finished) {
        snap.result = t.plan.result ? t.plan.result() : {};
        if (!t.done) { t.done = true; if (t.plan.onDone) t.plan.onDone(); }
      }
      return snap;
    }

    const PLANS = {
      task_start_sync: () => ({ duration_ms: 1800, timeout_s: 120, steps: [
        { phase: '保存意图并校验 Schema', log: '[sync] schema ok · secret refs resolved' },
        { phase: '拓扑检环与前置零自建复验', log: '[sync] dfs acyclic · front_self_leak=0' },
        { phase: '内核语法预检', log: '[sync] kernel -t ok' }],
        result: () => ({ candidate: 'gen-20261203-' + String(genCounter + 1).padStart(2, '0'), warnings: relaySpof(intent) ? ['relay_spof'] : [] }) }),
      task_start_apply: (p) => {
        const failRestore = fault === 'APPLY_FAILED_RESTORED';
        if (failRestore) fault = null;
        const cand = 'gen-20261203-' + String(genCounter + 1).padStart(2, '0');
        pendingTx = 'tx-' + cand;
        return { duration_ms: 6400, timeout_s: 300, sim_scale: 5,
          steps: [
            { phase: '核对候选代际并创建快照', log: '[apply] snapshot created · candidate=' + cand },
            { phase: '写入配置产物', log: '[apply] config written (0600)' },
            { phase: '重启内核（断网窗口）', log: '[apply] restarting kernel … expected downtime 26–38 s' },
            { phase: '健康检查', log: failRestore ? '[apply] health check FAILED: dns 0/3, proxy 0/4' : '[apply] health check ok: dns 3/3, proxy 4/4' },
            failRestore
              ? { phase: '自动回滚至上一代际', log: '[apply] restoring ' + generation + ' · restart …' }
              : { phase: '提交事务', log: '[apply] committed ' + cand }],
          final: failRestore ? 'failed' : 'ok',
          final_phase: failRestore ? '应用失败 · 已自动恢复' : '应用完成',
          result: () => failRestore ? {
            code: 'APPLY_FAILED_RESTORED', candidate: cand, restored_generation: generation,
            attribution: { stage: 'health_check', check: 'dns_upstream', detail: 'DNS 上游 3/3 超时（198.51.100.53:53）', changed_keys: ['general.network_preset', 'self_pools[1].via'],
              likely_cause: '弱网预设缩短了健康检查超时，现网 DNS 上游在新超时内无响应', restore_s: 16, downtime_s: 47 }
          } : { generation_id: cand, downtime_s: 31 },
          onDone: () => {
            pendingTx = null;
            if (!failRestore) { genCounter++; generation = cand; }
          } };
      },
      task_start_rollback: (p) => ({ duration_ms: 3600, timeout_s: 180, sim_scale: 5, steps: [
        { phase: '载入快照', log: '[rollback] snapshot ' + (p.snapshot || 'latest') },
        { phase: '重启内核（断网窗口 13–19 s）', log: '[rollback] restarting kernel' },
        { phase: '健康检查', log: '[rollback] health ok' }], final_phase: '回滚完成',
        result: () => ({ generation_id: p.snapshot || generation, downtime_s: 15 }) }),
      task_start_probe: (p) => ({ duration_ms: 1600, timeout_s: 60, steps: [
        { phase: '探测自建节点', log: '[probe] scope=' + (p.scope || 'all') + ' self 3/3 ok' },
        { phase: '探测订阅源节点', log: '[probe] upstream 4/4 ok' }], final_phase: '探活完成',
        result: () => ({ ok: 7, fail: 0 }) }),
      task_start_nezha_pull: () => ({ duration_ms: 1400, timeout_s: 60, steps: [
        { phase: '读取白名单服务器', log: '[nezha] server.list 3 · whitelist 3' },
        { phase: '刷新缓存', log: '[nezha] lkg cache updated' }], final_phase: '拉取完成',
        result: () => ({ servers: 3 }), onDone: () => { nezha.lkg_at = '2026-12-03 11:02'; } }),
      task_start_vps_deploy: (p) => ({ duration_ms: 4200, timeout_s: 600, sim_scale: 20, steps: [
        { phase: '校验参数与一次性 PAT', log: '[deploy] vps=#' + p.vps_id + ' protocol=' + p.protocol },
        { phase: p.acme ? '签发 ACME 证书' : '准备 TLS / Reality 参数', log: p.acme ? '[deploy] acme http-01 for ' + (p.domain || 'example.invalid') + ' ok' : '[deploy] tls params ready' },
        { phase: '安装并启动服务', log: '[deploy] service active' },
        { phase: '回读候选节点', log: '[deploy] candidate node ready (not applied)' }],
        final_phase: '部署完成（未自动应用）', result: () => ({ candidate_node: 'vps' + p.vps_id + '_' + p.protocol }) }),
      task_start_vps_cleanup: (p) => ({ duration_ms: 3000, timeout_s: 300, sim_scale: 10, steps: [
        { phase: '核对 VPS ID 与模式', log: '[cleanup] vps=#' + p.vps_id + ' mode=' + p.mode },
        { phase: p.mode === 'uninstall' ? '停止并卸载服务与二进制' : '停止服务并移除配置', log: '[cleanup] ' + p.mode + ' done' },
        { phase: '回读状态', log: '[cleanup] firewall untouched · router nodes untouched' }],
        final_phase: '清理完成', result: () => ({ removed: true, router_nodes_left: ['vps' + p.vps_id + '_*'] }),
        onDone: () => { const v = nezha.vps.find(x => x.id === p.vps_id); if (v) v.managed = []; } }),
      task_start_acme_renew: () => ({ duration_ms: 2400, timeout_s: 180, sim_scale: 10, steps: [
        { phase: 'HTTP-01 质询', log: '[acme] challenge for ' + acme.domain },
        { phase: '安装证书并重载', log: '[acme] cert installed · reload ok' }],
        final_phase: '续期完成', result: () => ({ expires: '2027-03-03 11:05' }),
        onDone: () => { acme.last_renewal = '2026-12-03 11:05'; acme.expires = '2027-03-03 11:05'; acme.days_left = 90; } })
    };

    const READS = {
      status: () => status(),
      intent_get: () => ({ generation_id: generation, intent: clone(intent) }),
      audit: () => ({ ok: true }),
      audit_v4: () => {
        // wire shape (code / severity / path), as the real audit_v4 sends it
        const sev = { pass: 'info', warn: 'warn', fail: 'fail' };
        const fs = auditFindings(intent).map(f => ({ code: f.id, severity: sev[f.status] || 'fail', path: f.detail }));
        const sum = { fail: 0, warn: 0, info: 0 };
        fs.forEach(f => { sum[f.severity]++; });
        return { mode: 'v4', pass: !sum.fail, intent_drift: false, generation_id: generation, findings: fs, summary: sum };
      },
      snapshots: () => ({ items: [
        { id: generation, at: '2026-12-01 21:14', note: '当前运行' },
        { id: 'gen-20261201-02', at: '2026-12-01 20:02', note: '' },
        { id: 'gen-20261128-07', at: '2026-11-28 18:40', note: '' }] }),
      secret_list: () => ({ items: Object.keys(secrets).map(k => ({ ref: k, configured: secrets[k].configured,
        fp: secrets[k].fp, host_masked: secrets[k].host_masked, scopes: secrets[k].scopes })) }),
      render_report: () => ({ airports: intent.airports.length, self_nodes: intent.self_nodes.length,
        self_pools: intent.self_pools.length, listeners: intent.inbound.listeners.length,
        warnings: relaySpof(intent) ? ['relay_spof'] : [] }),
      nezha_status: () => clone(nezha),
      task_status: (p) => taskSnapshot(p.task_id)
    };

    const MUTATIONS = {
      intent_set: (p) => {
        if (pendingTx) throw new ApiError('E_PENDING_TX', '存在未提交的事务', { tx: pendingTx });
        if (p.expected_generation && p.expected_generation !== generation) throw new ApiError('E_CONFIRM', '运行代际已变化，请刷新后重试', { need: 'refresh' });
        intent = clone(p.intent);
        return { saved: true, warnings: relaySpof(intent) ? ['relay_spof'] : [] };
      },
      secret_set: (p) => {
        if (!p.ref || typeof p.value !== 'string' || !p.value) throw new ApiError('E_INVALID_PARAM', '缺少 ref 或 value', { param: 'value' });
        secrets[p.ref] = Object.assign(secrets[p.ref] || {}, { configured: true });
        return { ref: p.ref, configured: true };
      },
      secret_delete: (p) => { if (secrets[p.ref]) secrets[p.ref].configured = false; return { ref: p.ref, configured: false }; },
      inbound_rotate: (p) => {
        if (p.confirm !== p.listener) throw new ApiError('E_CONFIRM', '需要输入 listener ID 确认', { need: 'listener' });
        return { listener: p.listener, rotated: true, needs_apply: true };
      },
      inbound_export: (p) => {
        const ln = intent.inbound.listeners.find(l => l.id === p.listener);
        if (!ln) throw new ApiError('E_NOT_FOUND', 'listener 不存在', { ref: p.listener });
        const host = p.host || ln.endpoint_masked || 'home.example.com';
        const port = p.port || ln.port;
        return {
          uri: 'hnqa' + '://export/' + host + ':' + port + '#HomeNet-' + ln.id,
          client_yaml: 'proxies:\n  - name: HomeNet-' + ln.id + '\n    type: ss\n    server: ' + host + '\n    port: ' + port +
            '\n    cipher: 2022-blake3-aes-128-gcm\n    password: "<demo-placeholder>"\n',
          export_path: '/tmp/homenet/export/' + ln.id + '.yaml'
        };
      },
      nezha_import: (p) => ({ imported: p.nodes || [] })
    };

    function requireCap(method, params) {
      if (backend === 'v13') return;
      const v13only = { task_start_vps_cleanup: 1, task_start_acme_renew: 1 };
      if (v13only[method]) throw new ApiError('E_NOT_FOUND', 'method not found on this backend', { ref: method });
      if (method === 'task_start_vps_deploy' && /cdn/.test(params.protocol || '')) throw new ApiError('E_INVALID_PARAM', 'protocol not supported', { param: 'protocol' });
      if (method === 'secret_set' && params.ref === 'nezha.ca_fingerprint') throw new ApiError('E_INVALID_PARAM', 'unknown ref', { param: 'ref' });
    }

    return {
      kind: 'mock',
      setFault(code) { fault = code || null; },
      getFault() { return fault; },
      setBackend(b) { backend = b === 'v12' ? 'v12' : 'v13'; },
      setLatency(ms) { latency = ms; },
      /* deep-link helpers (prototype only) */
      mutateIntentForDemo(fn) { fn(intent); },
      async login(username, password) {
        await wait(latency);
        if (!password || password === 'wrong') throw new ApiError('E_AUTH', '用户名或密码错误');
        sid = 'mock-session-' + (++taskSeq);
        return { expires: 300 };
      },
      async logout() { await wait(60); sid = null; },
      isAuthed() { return !!sid; },
      async invoke(method, params) {
        params = params || {};
        await wait(method === 'task_status' ? 20 : latency);
        if (!sid) throw new ApiError('E_AUTH', 'no session');
        if (method !== 'task_status') {
          const f = takeFault(method);
          if (f) { if (f.code === 'E_AUTH') sid = null; throw f; }
        }
        requireCap(method, params);
        if (READS[method]) return READS[method](params);
        if (MUTATIONS[method]) return MUTATIONS[method](params);
        if (PLANS[method]) {
          if (method === 'task_start_probe') {
            const since = (now() - lastProbeAt) / 1000;
            if (since < 60) throw new ApiError('E_RATE_LIMIT', '探活冷却中', { retry_after_s: Math.ceil(60 - since) });
            lastProbeAt = now();
          }
          if (method === 'task_start_apply') {
            if (Array.isArray(params.ack) === false && relaySpof(intent)) throw new ApiError('E_CONFIRM', '存在 relay_spof 告警，需要 ack', { need: 'ack', warnings: ['relay_spof'] });
            if (relaySpof(intent) && params.ack.indexOf('relay_spof') < 0) throw new ApiError('E_CONFIRM', '需要确认 relay_spof', { need: 'ack', warnings: ['relay_spof'] });
          }
          if (method === 'task_start_vps_cleanup' && String(params.confirm) !== String(params.vps_id)) {
            throw new ApiError('E_CONFIRM', '确认的 VPS ID 不一致', { need: 'vps_id' });
          }
          if (Object.keys(tasks).some(k => !tasks[k].done && now() - tasks[k].started < tasks[k].plan.duration_ms)) {
            throw new ApiError('E_BUSY', '另一个任务正在运行');
          }
          return { task_id: newTask(method, params, PLANS[method](params)) };
        }
        throw new ApiError('E_NOT_FOUND', 'method not found', { ref: method });
      }
    };
  }
  return { createMockTransport };
};
