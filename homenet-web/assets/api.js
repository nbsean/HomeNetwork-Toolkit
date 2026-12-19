/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ==========================================================================
   HomeNet web console · api.js (homenet-web, Route A)

   The ONLY file that knows about the wire. Views (app.js) talk to the
   apiClient below and never see JSON-RPC, ubus objects or session ids.

   Layers
     transport  -> { kind, login(user, pass), logout(), isAuthed(),
                     invoke(method, params), [subscribe(taskId, onEvent)] }
                   Route A: createRpcTransport() -> same-origin POST /ubus
                   JSON-RPC 2.0, object "homenet". session.login returns the
                   ubus_rpc_session, kept ONLY in the closure variable `sid`
                   (never storage, never a URL). -32002 with a dead session
                   => E_AUTH => apiClient asks the view to log in again and
                   retries reads once. Never resubmit a save or accepted task.
                   -32002 with a live
                   session (ACL refusal) => E_DENIED, no login prompt.
                   logout => session.destroy.
                   Route B (future): an in-memory bearer token and a fetch()
                   SSE stream implement the same interface; views do not
                   change.
     adapter    -> converts backend replies into the view model and view
                   requests into backend parameters (status, intent, tasks,
                   snapshots, secrets, node status, deploy / cleanup / renew).
     apiClient  -> login, logout, isAuthed, getStatus, getIntent, setIntent,
                   startTask, subscribeTask, query, mutate.

   Errors are ApiError with a code: business codes from the backend
   (E_VALIDATION, E_CONFLICT, E_BUSY, E_PENDING_TX, E_RATE_LIMIT, ...) or
   E_AUTH, E_DENIED, E_NOT_FOUND, E_TRANSPORT.
   ========================================================================== */
(function (g) {
  'use strict';

  function ApiError(code, message, extra) {
    this.name = 'ApiError';
    this.code = code;
    this.message = message || code;
    if (extra) Object.keys(extra).forEach(k => { this[k] = extra[k]; });
  }
  ApiError.prototype = Object.create(Error.prototype);

  function clone(o) { return o == null ? o : JSON.parse(JSON.stringify(o)); }
  function uniq(a) { return a.filter((x, i) => a.indexOf(x) === i); }

  /* ------------------------------------------------------------------
     Route A transport: same-origin /ubus JSON-RPC
     ------------------------------------------------------------------ */
  function createRpcTransport(opts) {
    opts = opts || {};
    const endpoint = opts.endpoint || '/ubus';
    const doFetch = opts.fetch || ((u, i) => g.fetch(u, i));
    const NULL_SID = '00000000000000000000000000000000';
    let sid = null;          // ubus_rpc_session: closure memory only
    /* v1.5.0 embedded (LuCI 2): the host page's session is read on every call
       from opts.session() (memory only, never stored, never in a URL) */
    const hostSid = typeof opts.session === 'function' ? opts.session : null;
    if (hostSid) sid = hostSid() || null;
    let seq = 0;

    async function raw(session, object, method, params) {
      const body = { jsonrpc: '2.0', id: ++seq, method: 'call', params: [session, object, method, params || {}] };
      let res, j;
      try {
        res = await doFetch(endpoint, {
          method: 'POST', credentials: 'same-origin', cache: 'no-store',
          headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
        });
        j = await res.json();
      } catch (e) { throw new ApiError('E_TRANSPORT', 'network error'); }
      return j || {};
    }

    /* true when session s is still alive (the -32002 was an ACL refusal) */
    async function sessionAlive(s) {
      if (!s || s === NULL_SID) return false;
      try {
        const j = await raw(s, 'session', 'access', { scope: 'ubus', object: 'homenet', 'function': 'status' });
        return !j.error && Array.isArray(j.result) && j.result[0] === 0;
      } catch (_) { return false; }
    }

    async function rpc(object, method, params, silent) {
      if (hostSid) sid = hostSid() || null;
      const s = sid || NULL_SID;
      const j = await raw(s, object, method, params);
      if (j.error) {
        if (j.error.code === -32002) {
          if (await sessionAlive(s)) throw new ApiError('E_DENIED', 'access denied by ACL', { ref: method });
          if (!silent && sid === s) sid = null;
          throw new ApiError('E_AUTH', 'session expired');
        }
        throw new ApiError('E_TRANSPORT', j.error.message || 'rpc error', { rpc_code: j.error.code });
      }
      const r = Array.isArray(j.result) ? j.result : [];
      if (r[0] === 3) throw new ApiError('E_NOT_FOUND', 'method not found', { ref: method });
      if (r[0] === 6) throw new ApiError('E_DENIED', 'permission denied', { ref: method });
      if (r[0] !== 0) throw new ApiError('E_TRANSPORT', 'ubus status ' + r[0], { ubus_status: r[0] });
      const data = r[1] || {};
      return checkReply(data);
    }

    return {
      kind: 'rpc',
      embedded: !!hostSid,
      async login(username, password) {
        const j = await raw(NULL_SID, 'session', 'login', { username: username || 'root', password: password || '' });
        const r = Array.isArray(j.result) ? j.result : [];
        if (j.error || r[0] !== 0 || !r[1] || !r[1].ubus_rpc_session) throw new ApiError('E_AUTH', 'login failed');
        sid = r[1].ubus_rpc_session;
        return { expires: r[1].expires };
      },
      async logout() {
        if (!sid || hostSid) return; /* the host page owns an embedded session */
        try { await raw(sid, 'session', 'destroy', {}); } finally { sid = null; }
      },
      isAuthed() { return !!sid; },
      invoke(method, params, opts) { return rpc('homenet', method, params, !!(opts && opts.silent)); }
    };
  }

  /* ------------------------------------------------------------------
     Route B transport: homenet-serve REST + SSE, one Bearer token kept in
     closure memory only (never storage, never the URL)
     ------------------------------------------------------------------ */
  function createRestTransport(opts) {
    opts = opts || {};
    const base = opts.base || 'api/v1/';
    const doFetch = opts.fetch || ((u, i) => g.fetch(u, i));
    let token = null;

    async function call(method, params, silent) {
      const t = token;
      if (!t) throw new ApiError('E_AUTH', 'not logged in');
      let res, data;
      try {
        res = await doFetch(base + 'call/' + encodeURIComponent(method), {
          method: 'POST', credentials: 'omit', cache: 'no-store',
          headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + t }, body: JSON.stringify(params || {})
        });
        data = await res.json();
      } catch (e) { throw new ApiError('E_TRANSPORT', 'network error'); }
      if (res.status === 401) { if (!silent && token === t) token = null; throw new ApiError('E_AUTH', 'token rejected'); }
      if (!data || typeof data !== 'object') throw new ApiError('E_MALFORMED', 'malformed reply');
      return checkReply(data);
    }

    /* SSE read over fetch: the browser's built-in SSE client cannot send an Authorization header */
    function subscribe(taskId, onUpdate) {
      let stopped = false;
      const ctl = typeof AbortController === 'function' ? new AbortController() : null;
      const t0 = Date.now();
      (async () => {
        try {
          const res = await doFetch(base + 'tasks/' + encodeURIComponent(taskId) + '/events', {
            method: 'GET', credentials: 'omit', cache: 'no-store', headers: { Authorization: 'Bearer ' + token }, signal: ctl ? ctl.signal : undefined
          });
          if (res.status === 401) { token = null; throw new ApiError('E_AUTH', 'token rejected'); }
          if (!res.ok || !res.body) throw new ApiError('E_TRANSPORT', 'stream ' + res.status);
          const rd = res.body.getReader(), dec = new TextDecoder();
          let buf = '';
          for (;;) {
            const { value, done } = await rd.read();
            if (stopped) break;
            if (done) throw new ApiError('E_TRANSPORT', 'stream ended early');
            buf += dec.decode(value, { stream: true });
            let i;
            while ((i = buf.indexOf('\n\n')) >= 0) {
              const ev = buf.slice(0, i); buf = buf.slice(i + 2);
              const line = ev.split('\n').find(l => l.indexOf('data: ') === 0);
              if (!line || stopped) continue;
              const r = JSON.parse(line.slice(6));
              if (r.ok === false) throw new ApiError(r.code || 'E_UNKNOWN', 'task_status failed');
              const s = viewTask(r, t0);
              if (s.state !== 'running') stopped = true;
              onUpdate(s, null);
            }
          }
        } catch (e) {
          if (!stopped && !(e && e.name === 'AbortError')) onUpdate(null, e instanceof ApiError ? e : new ApiError('E_TRANSPORT', 'stream error'));
        }
      })();
      return function unsubscribe() { stopped = true; if (ctl) ctl.abort(); };
    }

    return {
      kind: 'rest',
      async login(_username, password) {
        const t = String(password || '').trim();
        if (t.length < 32) throw new ApiError('E_AUTH', 'login failed');
        token = t;
        try { await call('status', {}); } catch (e) { token = null; throw e.code === 'E_AUTH' ? e : new ApiError('E_AUTH', 'login failed'); }
        return {};
      },
      async logout() { token = null; },
      isAuthed() { return !!token; },
      invoke(method, params, opts) { return call(method, params, !!(opts && opts.silent)); },
      subscribe: subscribe
    };
  }

  /* Route detection: homenet-serve answers api/v1/health with route "b";
     uhttpd (Route A) has no such path. */
  async function detectRoute(fetchImpl) {
    const f = fetchImpl || ((u, i) => g.fetch(u, i));
    try {
      const ctl = typeof AbortController === 'function' ? new AbortController() : null;
      const tm = ctl ? setTimeout(() => ctl.abort(), 1500) : null;
      const res = await f('api/v1/health', { cache: 'no-store', credentials: 'omit', signal: ctl ? ctl.signal : undefined });
      if (tm) clearTimeout(tm);
      const j = res.ok ? await res.json() : null;
      return j && j.ok === true && j.route === 'b' ? 'b' : 'a';
    } catch (_) { return 'a'; }
  }

  /* ------------------------------------------------------------------
     adapter: backend <-> view model
     ------------------------------------------------------------------ */
  var SUB_KEY = 'airports'; // intent.json data-layer key (v2.1 schema), never rendered
  var VIA_SUB_KEY = 'airport'; // intent.json data-layer key (v2.1 schema), never rendered

  function viewCaps(c) {
    if (!c || typeof c !== 'object') return null;
    const v = clone(c);
    if (v.probe_scope === true) v.probe_scope = ['active', 'all'];
    if (v.network_preset === true) v.network_preset = ['standard', 'weak'];
    return v;
  }

  function num(x) { const n = parseInt(x, 10); return isFinite(n) ? n : null; }

  /* contract 3 envelope (contracts/envelope.schema.json): mandatory on every
     reply; a reply without a well-formed envelope that agrees with `ok` is
     malformed. */
  function envelopeOf(r) {
    const e = r && r.envelope;
    if (!e || typeof e !== 'object' || e.v !== 1 || typeof e.ok !== 'boolean' || typeof e.code !== 'string') return null;
    return e.ok === (r.ok !== false) ? e : null;
  }
  /* one reply -> data, or an ApiError from code / detail_code / errors */
  function checkReply(data) {
    const env = envelopeOf(data);
    if (!env) throw new ApiError('E_MALFORMED', 'reply without a contract 3 envelope');
    if (data.ok !== false) return data;
    const code = typeof data.code === 'string' && data.code ? data.code : env.code;
    const errs = Array.isArray(data.errors) ? data.errors.filter(e => e && typeof e.path === 'string') : [];
    throw new ApiError(code, typeof env.detail_code === 'string' ? env.detail_code : code, {
      detail_code: typeof env.detail_code === 'string' ? env.detail_code : undefined,
      path: errs.length ? errs[0].path.replace(SUB_KEY, 'subs') : undefined, errors: errs,
      retry_after_s: typeof data.retry_after_s === 'number' ? Math.ceil(data.retry_after_s) : undefined,
      in_use_by: Array.isArray(data.in_use_by) ? data.in_use_by : undefined
    });
  }

  /* v2.0.0: status.data_refresh -> { scheduled, last: { at, geo, lgbm, reason } | null } */
  function viewRefresh(d) {
    if (!d || typeof d !== 'object') return null;
    const l = d.last && typeof d.last === 'object' ? d.last : null;
    return { scheduled: d.scheduled === true, last: l ? { at: String(l.at || ''), geo: l.geo || 'skipped', lgbm: l.lgbm || 'skipped', reason: l.reason || '' } : null };
  }

  function coreLabel(c) {
    if (!c) return '';
    const v = typeof c.version === 'string' && /^v\d+\.\d+\.\d+$/.test(c.version) ? c.version : '';
    const f = { meta: '正式版', alpha: '测试版', alpha_smart: 'Smart 测试版' }[c.flavor] || '';
    return v ? 'Mihomo ' + v + (f && c.flavor !== 'meta' ? '（' + f + '）' : '（正式版）') : (f ? 'Mihomo ' + f + '（版本号未知）' : '');
  }
  function viewStatus(r) {
    const rt = r.runtime || {}, mem = r.memory || {}, oom = r.oom || {}, tx = r.tx || {}, uci = r.uci || {};
    const tot = num(mem.total_kb), av = num(mem.available_kb), oomNum = num(oom.count), oomKnown = oom.state === 'loaded' && oomNum !== null;
    return {
      contract: r.contract, contract_max: r.contract_max,
      capabilities: viewCaps(r.capabilities), wire_capabilities: clone(r.capabilities) || null,
      running: rt.state === 'running',
      runtime_state: typeof rt.state === 'string' ? rt.state : 'unknown',
      uptime_s: num(rt.uptime_seconds) || 0,
      mem_total_mib: tot == null ? null : Math.round(tot / 1024),
      mem_free_mib: av == null ? null : Math.round(av / 1024),
      oom_known: oomKnown,
      oom_count: oomKnown ? oomNum : null,
      pending_tx: !!tx.pending_present, generation_id: tx.generation_id || '',
      data_refresh: viewRefresh(r.data_refresh),
      version: typeof r.homenet_version === 'string' ? r.homenet_version : '',
      device: uci.core_type ? '内核 ' + uci.core_type : '',
      /* v2.4.0: the detected proxy core (status env.core: vX.Y.Z or null, flavor meta / alpha / alpha_smart / unknown) */
      core: coreLabel(r.env && r.env.core),
      last_probe: null
    };
  }

  /* one listener: display fields plus `raw`, the exact wire object (kept
     byte-for-byte unless the listener is edited) */
  function listenerView(l, hostOf) {
    return {
      id: l.id, label: l.id, mode: l.mode, has_cred: !!l.cred_ref, protocol: l.protocol, bind: l.listen, port: l.port,
      routing: l.route_mode || 'split_isolated', endpoint_masked: l.endpoint_ref ? hostOf(l.endpoint_ref) : '', wan_port: 'unknown',
      raw: clone(l)
    };
  }

  function hostOfURL(u) { const m = /^https:\/\/([^\/?#:]+)/.exec(u || ''); return m ? m[1] : ''; }

  /* the intent view: pools carry mode / via derived from their member nodes */
  function autoIDs(nodes,a){
    return nodes.filter(n=>(!a.mode||n.mode===a.mode)&&(!a.region||n.region===a.region)&&!a.exclude?.includes(n.id)).map(n=>n.id);
  }
  function viewIntent(doc, secrets) {
    const d = doc || {};
    const hostOf = (ref) => { const s = (secrets || []).find(x => x.ref === ref); return s ? (s.host_masked || '') : ''; };
    const subs = (d[SUB_KEY] || []).slice().sort((a, b) => (a.priority || 0) - (b.priority || 0));
    const nodes = d.self_nodes || [];
    const byId = {};
    nodes.forEach(n => { byId[n.id] = n; });
    const pools = (d.self_pools || []).map(p => {
      const ids=p.auto?autoIDs(nodes,p.auto):(p.members||[]);
      const ms = ids.map(id => byId[id]).filter(Boolean);
      const relays = ms.filter(n => n.mode === 'relay');
      const vias = uniq(relays.map(n => (n.via && n.via[VIA_SUB_KEY]) || '').filter(Boolean));
      const roles = uniq(relays.map(n => (n.via && n.via.role) || ''));
      const mode = relays.length ? (ms.length===relays.length?'relay':'mixed') : 'direct';
      const v = { id: p.id, label: p.label || p.id, mode: mode, nodes: ids.slice(), strategy: p.strategy };
      if (p.front) v.front = p.front;
      if(p.auto)v.auto=clone(p.auto);
      if(p.front_group)v.front_group=p.front_group;
      if (mode === 'relay') v.via = vias[0] || '';
      /* v1.6.0: all members relay by one front role (adopted pools) -> show the role, not an empty upstream */
      if (mode === 'relay' && !vias.length && roles.length === 1 && roles[0]) { v.viaRole = roles[0]; v.via = 'role:' + roles[0]; }
      return v;
    });
    const ib = d.inbound || { enabled: false, lan_allow: [], listeners: [] };
    const out = {
      general: clone(d.general) || {},
      self_nodes: nodes.map(n => ({ id: n.id, region: n.region, mode: n.mode, label: n.label || n.id, via: viewVia(n.via) })),
      self_pools: pools, front_groups:clone(d.front_groups||[]), exit_groups:clone(d.exit_groups||[]),
      service_routes: clone(d.service_routes || {}),
      custom_rules: clone(d.custom_rules || []),
      tunnelIDs: (d.tunnels || []).map(t => t.id),
      /* v2.1.1: AI / high-quality IP split: bound pools and what happens when they all fail */
      sensitive: ['ai', 'hq_ip'].reduce((o, k) => { const s = (d.sensitive && d.sensitive[k]) || {};
        o[k] = { pools: (s.pools || []).slice(), fail_closed: s.fail_closed !== false || s.fallback !== "PROXY", ...(s.fast_recovery?{fast_recovery:true}:{}) }; return o; }, {}),
      /* v2.1.0: custom rule sets (public url inline, or a vault ref for private links) */
      rule_sets: (d.rule_sets || []).map(s => ({ id: s.id, label: s.label || '', behavior: s.behavior, format: s.format, url: s.url || '', url_ref: s.url_ref || '',
        interval_s: s.interval_s || 0, host: s.url ? hostOfURL(s.url) : hostOf(s.url_ref) })),
      inbound: {
        enabled: !!ib.enabled, lan_allow: (ib.lan_allow || []).slice(),
        listeners: (ib.listeners || []).map(l => listenerView(l, hostOf))
      },
      /* v1.4 B3: the intent nezha section (non-secret refs; the URL and token live in the vault) */
      nezha: (() => {
        const n = d.nezha || {};
        return { enabled: !!n.enabled, panel_ref: n.panel_ref || '', pat_ref: n.pat_ref || '',
          vps_whitelist: Array.isArray(n.vps_whitelist) ? n.vps_whitelist.slice() : [], tools: Array.isArray(n.tools) ? n.tools.slice() : null };
      })()
    };
    out.subs = subs.map(a => ({ id: a.id, label: a.label || a.id, priority: a.priority, role: a.role, regions: [], subscription_ref: a.subscription_ref }));
    out.sub_primary = subs.length ? subs[0].id : '';
    return out;
  }

  /* v1.5.0 E: node relay target in neutral view words (upstream id / region / role); wire key mapping stays here */
  function viewVia(v) {
    if (!v || typeof v !== 'object') return null;
    const o = {};
    if(v.front_group)return {front_group:v.front_group};
    if (v[VIA_SUB_KEY]) o.upstream = v[VIA_SUB_KEY];
    if (v.region) o.region = v.region;
    if (v.role) o.role = v.role;
    return o;
  }
  function wireVia(o) {
    if (!o) return null;
    const v = {};
    if(o.front_group)return {front_group:o.front_group};
    if (o.role) { v.role = o.role; if(o.region)v.region=o.region; return v; }
    if (o.region && !o.upstream) { v.region = o.region; return v; } /* v2.1.0: cross-subscription region failover */
    if (o.upstream) v[VIA_SUB_KEY] = o.upstream;
    if (o.region) v.region = o.region;
    return v;
  }

  // A retained draft can predate the tunnel recorded by its last save.
  // Rule sets have a separate namespace in the backend.
  function intentIDs(d, saved = []) {
    const groups = ['subs','self_nodes','self_pools','front_groups','exit_groups'];
    return new Set([...saved, ...(d.tunnelIDs || []), ...groups.flatMap(k => (d[k] || []).map(x => x.id)),
      ...(d.inbound?.listeners || []).map(l => l.id)]);
  }
  function freeID(ids, prefix) {
    let n = 1;
    while (ids.has(prefix + n)) n++;
    return prefix + n;
  }

  /* view -> backend document; only what the views can edit is written back */
  function wireIntent(view, rawDoc, origView) {
    const d = clone(rawDoc) || {};
    d.general = Object.assign({}, rawDoc.general || {}, view.general || {});
    if (!Object.keys(view.general.media_exits||{}).length)delete d.general.media_exits;
    if (!view.general.disabled_rules)delete d.general.disabled_rules;
    if (!view.general.business_rules) delete d.general.business_rules;
    if (!Object.keys(view.general.business_parts||{}).length)delete d.general.business_parts;
    if (d.general.network_preset === undefined) delete d.general.network_preset;
    if (!view.general || view.general.smart_core === undefined) delete d.general.smart_core; /* v1.5.0: unset = keep router settings */
    const rawSubs = {};
    (rawDoc[SUB_KEY] || []).forEach(a => { rawSubs[a.id] = a; });
    const order = view.subs.slice().sort((a, b) => (a.id === view.sub_primary ? -1 : 0) - (b.id === view.sub_primary ? -1 : 0));
    d[SUB_KEY] = order.map((a, i) => {
      const x = Object.assign({}, rawSubs[a.id] || { id: a.id, role: a.role || 'standard', subscription_ref: a.subscription_ref });
      x.priority = i + 1;
      if (a.label && a.label !== a.id) x.label = a.label;
      if (a.role) x.role = a.role; /* v1.5.0 E: editable role */
      return x;
    });
    if(origView&&Array.isArray(view.self_nodes)&&view.self_nodes.length<origView.self_nodes.length){
      const ids=new Set(view.self_nodes.map(n=>n.id));
      d.self_nodes=d.self_nodes.filter(n=>ids.has(n.id));
    }
    const nodes = {};
    (d.self_nodes || []).forEach(n => { nodes[n.id] = n; });
    changedPools(view, origView).forEach(p => {
      (p.nodes || []).forEach(id => {
        const n = nodes[id]; if (!n) return;
        if (p.mode === 'relay' && p.via) { n.via = nextVia(n, p.via); n.mode = 'relay'; } else { n.mode = 'direct'; n.via = null; }
      });
    });
    /* v2.1.0: rule sets are written only when edited (the view keeps url or url_ref) */
    if (view.rule_sets && origView && JSON.stringify(view.rule_sets) !== JSON.stringify(origView.rule_sets)) {
      d.rule_sets = view.rule_sets.map(s => { const x = { id: s.id, behavior: s.behavior, format: s.format };
        if (s.url_ref) x.url_ref = s.url_ref; else x.url = s.url;
        if (s.interval_s) x.interval_s = s.interval_s; if (s.label) x.label = s.label; return x; });
      if (!d.rule_sets.length) delete d.rule_sets;
    }
    /* v2.1.1: the AI / high-quality IP split is written only when edited */
    if (view.sensitive && origView && JSON.stringify(view.sensitive) !== JSON.stringify(origView.sensitive)) {
      d.sensitive = Object.assign({}, rawDoc.sensitive || {});
      ['ai', 'hq_ip'].forEach(k => { const v = view.sensitive[k], o = origView.sensitive[k];
        if (JSON.stringify(v) === JSON.stringify(o)) return;
        const x = Object.assign({}, d.sensitive[k] || {}); x.pools = v.pools.slice();
        if (v.fast_recovery) x.fast_recovery=true; else delete x.fast_recovery;
        if(v.fail_closed!==o.fail_closed){
          if (v.fail_closed) { x.fail_closed = true; x.fallback = 'REJECT'; } else { x.fail_closed = false; x.fallback = 'PROXY'; }
        }
        d.sensitive[k] = x; });
    }
    /* v1.5.0 F: custom rules (ordered) are written only when edited */
    if (view.service_routes && origView && JSON.stringify(view.service_routes) !== JSON.stringify(origView.service_routes)) {
      if (Object.keys(view.service_routes).length) d.service_routes = clone(view.service_routes); else delete d.service_routes;
    }
    if (view.custom_rules && origView && JSON.stringify(view.custom_rules) !== JSON.stringify(origView.custom_rules)) d.custom_rules = clone(view.custom_rules);
    /* v1.5.0 E: node edits (mode / via / region / label) override the pool-level change of the same node */
    const ovn = {};
    ((origView && origView.self_nodes) || []).forEach(n => { ovn[n.id] = n; });
    (view.self_nodes || []).forEach(v => {
      const o = ovn[v.id], n = nodes[v.id];
      if (!o || !n || JSON.stringify([v.mode, v.region, v.label, v.via]) === JSON.stringify([o.mode, o.region, o.label, o.via])) return;
      n.mode = v.mode; n.region = v.region;
      n.via = v.mode === 'relay' ? wireVia(v.via) : null;
      if (v.label && v.label !== v.id) n.label = v.label; else delete n.label;
    });
    /* v1.5.0 E: pools are rewritten only when a pool was added, removed or edited (id / label / members / strategy) */
    for(const key of ['front_groups','exit_groups'])if(origView&&JSON.stringify(view[key])!==JSON.stringify(origView[key])){
      if(view[key]?.length)d[key]=clone(view[key]);else delete d[key];
    }
    const poolKey = (ps) => JSON.stringify((ps || []).map(p => [p.id, p.label, p.nodes, p.front, p.auto,p.front_group,p.strategy || 'fallback']));
    if (origView && poolKey(view.self_pools) !== poolKey(origView.self_pools)) {
      const rawPools = {};
      (rawDoc.self_pools || []).forEach(p => { rawPools[p.id] = p; });
      d.self_pools = view.self_pools.map(p => {
        const x = Object.assign({}, rawPools[p.id] || { id: p.id });
        x.members = p.auto?[]:p.nodes.slice();
        for(const k of ['auto','front_group'])if(p[k])x[k]=clone(p[k]);else delete x[k];
        if(p.front)x.front=p.front;else delete x.front;
        if (p.strategy && p.strategy !== 'fallback') x.strategy = p.strategy; else if (x.strategy !== undefined && x.strategy !== 'fallback') delete x.strategy;
        if (p.label && p.label !== p.id) x.label = p.label; else delete x.label;
        return x;
      });
    }
    if (d.inbound && view.inbound) {
      d.inbound.enabled = !!view.inbound.enabled;
      /* lan_allow / listeners are written only when edited, so an untouched document round-trips byte-for-byte */
      const oi = (origView && origView.inbound) || {};
      if (JSON.stringify(view.inbound.lan_allow) !== JSON.stringify(oi.lan_allow)) d.inbound.lan_allow = view.inbound.lan_allow.slice();
      // Register only a consented VPN host, never the surrounding LAN.
      let used;
      for (const l of view.inbound.listeners) {
        if (!l.quickCIDR || l.raw.mode !== 'local' || l.quickCIDR.split('/')[0] !== l.raw.listen) continue;
        const tunnels = d.tunnels || (d.tunnels = []);
        if (tunnels.some(t => t.cidrs.includes(l.quickCIDR))) continue;
        if (!used) used = intentIDs(view, tunnels.map(t => t.id));
        const id = freeID(used, 'vpn');
        used.add(id);
        tunnels.push({ id, cidrs: [l.quickCIDR], fake_ip_filter: [] });
      }
      const raws = view.inbound.listeners.map(l => l.raw);
      if (JSON.stringify(raws) !== JSON.stringify((oi.listeners || []).map(l => l.raw))) d.inbound.listeners = clone(raws);
    }
    /* nezha: only the edited keys are written (tools is read-only in the console) */
    if (view.nezha && origView && origView.nezha) {
      const on = origView.nezha, vn = view.nezha;
      const keys = ['enabled', 'panel_ref', 'pat_ref', 'vps_whitelist'].filter(k => JSON.stringify(vn[k]) !== JSON.stringify(on[k]));
      if (keys.length) {
        d.nezha = Object.assign({}, rawDoc.nezha || {});
        keys.forEach(k => { d.nezha[k] = (k === 'panel_ref' || k === 'pat_ref') ? (vn[k] || null) : clone(vn[k]); });
      }
    }
    return d;
  }

  /* pools whose mode / upstream differ from the loaded (saved) view */
  function changedPools(view, origView) {
    const orig = {};
    ((origView && origView.self_pools) || []).forEach(p => { orig[p.id] = p; });
    /* v1.5.0 E: a newly added pool (no saved counterpart) never re-moded its member nodes */
    return (view.self_pools || []).filter(p => { const o = orig[p.id]; return o && !p.front && !p.front_group && !p.auto && p.mode!=="mixed" && !(o.mode === p.mode && (o.via || '') === (p.via || '')); });
  }
  /* A3: an upstream change copies the node's existing via and changes only
     the upstream id, so a pinned relay region survives. role selects an
     upstream by role and is mutually exclusive with an explicit upstream
     (intent schema), so an explicit pick replaces it (reported by viaRisks). */
  function nextVia(n, upstream) {
    if (upstream.indexOf('role:') === 0) return { role: upstream.slice(5) }; /* v2.1.0: auto failover front */
    const v = (n.mode === 'relay' && n.via && typeof n.via === 'object') ? clone(n.via) : {};
    delete v.role;delete v.front_group;
    v[VIA_SUB_KEY] = upstream;
    return v;
  }
  /* relay nodes whose pinned region (or role) is affected by an upstream
     change. Neither intent_get nor any read method exposes which regions an
     upstream serves, so every kept region pin is reported; the backend
     intent_set / sync stays authoritative. */
  function viaRisks(view, rawDoc, origView) {
    const nodes = {};
    ((rawDoc && rawDoc.self_nodes) || []).forEach(n => { nodes[n.id] = n; });
    const out = [];
    changedPools(view, origView).forEach(p => {
      if (!(p.mode === 'relay' && p.via)) return;
      (p.nodes || []).forEach(id => {
        const n = nodes[id];
        if (!n || n.mode !== 'relay' || !n.via || typeof n.via !== 'object') return;
        const region = n.via.region || '', role = n.via.role || '';
        if (region || role) out.push({ node: id, label: n.label || id, region: region, role: role, to: p.via });
      });
    });
    return out;
  }

  const TASK_STATE = { queued: 'running', running: 'running', succeeded: 'ok' };
  const STATE_ZH = { queued: '排队中', running: '执行中', succeeded: '完成', failed: '失败', recovered: '失败 · 已退回上次配置',
    recovery_failed: '失败 · 自动恢复未成功', timed_out: '超时' };

  function viewTask(t, startedAt) {
    const running = t.state === 'queued' || t.state === 'running';
    const logs = Array.isArray(t.log_tail) ? t.log_tail : [];
    const deadline = t.deadline_seconds || 0;
    const elapsed = Math.max(0, Math.round((Date.now() - startedAt) / 1000));
    const s = {
      task_id: t.task_id, action: t.action, wire_state: t.state,
      state: TASK_STATE[t.state] || 'failed',
      phase: running ? (logs.length ? String(logs[logs.length - 1]).replace(/^\[[^\]]*\]\s*/, '') : STATE_ZH[t.state]) : STATE_ZH[t.state] || t.state,
      list_stage_ms: t.list_stage_ms || [], elapsed_s: elapsed, timeout_s: deadline, log_tail: logs,
      result_code: t.result_code || null, reason: t.reason || null, generation_id: t.generation_id || null,
      wire_result: t.result || null
    };
    if (running && t.stale === true) {
      s.state = 'failed'; s.wire_state = 'failed'; s.stale = true;
      s.phase = '执行进程已退出，结果待核对';
    } else if (!running) {
      if (t.action === 'apply' && t.state === 'recovered') {
        const at = (t.result && t.result.attribution) || t.attribution || {};
        const info = t.result || {};
        const why = ({reload_request:'内核未接受重载请求',controller:'控制器未就绪',rule_provider:'规则集加载不完整',core_changed:'内核进程发生变化',policy_drift:'加载后的策略与预期不符',egress_dns:'日常出口或 DNS 检查失败'})[info.network_issue];
        s.result = {
          code: 'APPLY_FAILED_RESTORED', candidate: t.generation_id || '', restored_generation: at.restored_snapshot || '', network_state: info.network_state || 'unverified',
          rollback_issue: info.rollback_issue,
          attribution: {
            stage: '应用配置', check: why || '生效检查',
            detail: info.source_issue || (at.egress_chain || []).join(' → ') || why || '未记录具体检查项',
            likely_cause: (info.network_issue === 'rule_provider' ? '请检查规则来源和本地缓存' : '') || (at.providers || []).filter(p => p.status !== 'ok').map(p => p.name + '：' + p.status).join('；') || why || '请查看任务日志',
            changed_keys: [], downtime_s: null, restore_s: null
          }
        };
      } else {
        s.result = Object.assign({ candidate: t.generation_id || '', generation_id: t.generation_id || '' }, t.result || {});
      }
    }
    return s;
  }

  function viewNezha(n) {
    return {
      configured: n.configured !== false, lkg_at: n.pulled_at || '', warnings: n.warnings || [],
      vps: (n.vps || []).map(v => ({
        /* v2.3.2: unknown (the pull could not read the VPS) is not offline */
        id: v.vps_id, name: '', status: v.status === 'online' || v.status === 'offline' ? v.status : 'unknown', reason: v.reason || '',
        load: v.last_ok_at || '', fresh:v.export_fresh, ip_masked: '',
        managed: uniq(((v.export && v.export.nodes) || []).map(x => x.protocol).filter(Boolean)),
        hosts: uniq(((v.export && v.export.nodes) || []).filter(x => x.protocol === 'vless-ws-tls' && x.host).map(x => x.host)),
        /* v2.3.2: exported nodes (name, protocol, port, imported) for the list shown before the VPS reports its node list */
        export: v.export ? { nodes: (v.export.nodes || []).map(x => ({ name: x.name, protocol: x.protocol, port: x.port, imported: !!x.imported })) } : null,
        /* v2.2.0: nodes found by 识别已有节点 (names, protocols, ports, imported flag only) */
        discovered: v.discovered ? { at: v.discovered.generated_at || '', nodes: (v.discovered.nodes || []).map(x => ({
          name: x.name, region: x.region, protocol: x.protocol, port: x.port, imported: !!x.imported })) } : null,
        /* v2.3.0: every node of the VPS (status.v1.json v2 merged with the router's import state; no credential) */
        nodes: v.nodes && v.nodes.version === 2 ? v.nodes : null
      }))
    };
  }

  /* backend mtime is `date` style (`2026-12-04 11:25:27.197742078 +0000`): show seconds precision in UTC */
  function shortTime(t) {
    const m = String(t || '').match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?\s*(?:\+0000|Z|UTC)?$/);
    return m ? m[1] + ' ' + m[2] + ' UTC' : String(t || '');
  }
  function viewSnapshots(r) {
    return { items: (r.snapshots || []).map(s => ({ id: s.name, at: shortTime(s.mtime), size: s.size })) };
  }
  function viewSecrets(r) {
    return { items: (r.secrets || []).map(s => ({ ref: s.ref, type: s.type, configured: !!s.configured,
      fp: s.fingerprint ? String(s.fingerprint).slice(0, 8) : '', host_masked: s.host_masked || '', in_use_by: s.in_use_by || [] })) };
  }
  /* A1/A2: fail closed. An unknown severity counts as a failure, a
     malformed body is reported as unavailable, and mode / intent_drift /
     not_applied are kept for the saved-vs-running line. */
  function viewAudit(r) {
    const sev = { fail: 'fail', warn: 'warn', info: 'pass' };
    if (!r || !Array.isArray(r.findings)) return { error: 'E_MALFORMED' };
    const findings = r.findings.map(f => ({ id: f.code, status: sev[f.severity] || 'fail', detail: f.path || '' }));
    const n = (k) => findings.filter(f => f.status === k).length;
    const sm = r.summary || {};
    return {
      mode: r.mode || '', generation_id: r.generation_id || '', pass: r.pass === true, intent_drift: r.intent_drift === true,
      not_applied: r.findings.some(f => f.code === 'not_applied'),
      summary: { fail: Math.max(n('fail'), sm.fail || 0), warn: Math.max(n('warn'), sm.warn || 0), pass: n('pass') },
      findings: findings
    };
  }

  /* ------------------------------------------------------------------
     apiClient: the only surface views use
     ------------------------------------------------------------------ */
  function createApiClient(transport, hooks) {
    hooks = hooks || {};
    let reloginInFlight = null;
    let rawDoc = null, revision = 0, origView = null, secretsCache = [];
    let lastDraftCounts = null;

    async function withAuth(fn, retry = true) {
      try {
        return await fn();
      } catch (e) {
        if (!(e instanceof ApiError) || e.code !== 'E_AUTH' || typeof hooks.onAuthRequired !== 'function') throw e;
        if (!reloginInFlight) {
          reloginInFlight = Promise.resolve(hooks.onAuthRequired()).finally(() => { reloginInFlight = null; });
        }
        await reloginInFlight;
        if (!retry) throw e;
        return fn();                   // retry a read exactly once
      }
    }
    const invoke = (m, p) => withAuth(() => transport.invoke(m, p || {}),
      m === 'task_start_probe' || !/^(task_start_|intent_set$|secret_(set|batch|delete)$|inbound_rotate$|nezha_import$|web_config_set$)/.test(m));

    let readSeq = 0;
    async function getIntent() {
      const seq = ++readSeq;
      const ig = await invoke('intent_get');
      // Keep the credential metadata and the document on the same snapshot.
      const secrets = Array.isArray(ig.secrets_meta) ? ig.secrets_meta : (await invoke('secret_list')).secrets || [];
      const view = viewIntent(ig.intent || {}, secrets);
      /* v2.4.x: only the newest read updates the cache the next save is based on (an older answer
         arriving late would put an old revision and document back) */
      if (seq === readSeq) { secretsCache = secrets; rawDoc = ig.intent || {}; revision = ig.revision || 0; origView = view; }
      return { recovery: ig.config_recovery, revision: ig.revision || 0, intent: clone(view), secrets: viewSecrets({ secrets }), enums: ig.enums || {}, contract_max: ig.contract_max };
    }

    const READ = {
      audit_v4: (r) => viewAudit(r),
      snapshots: (r) => viewSnapshots(r),
      secret_list: (r) => { secretsCache = r.secrets || []; return viewSecrets(r); },
      nezha_status: (r) => viewNezha(r),
      render_report: (r) => {
        const c = lastDraftCounts || {};
        return Object.assign({}, c, {
          generation_id: r.generation_id || '', can_apply: r.can_apply !== false, diff: r.diff || null,
          findings: r.findings || [], warnings: (r.findings || []).filter(f => f.severity === 'warn').map(f => f.code)
        });
      }
    };

    function wireMutation(method, p) {
      switch (method) {
        case 'inbound_export':
          return { listener_id: p.listener };
        case 'inbound_rotate': {
          if (p.ref) return p.ss_cipher ? { ref: p.ref, protocol: p.protocol, ss_cipher: p.ss_cipher } : { ref: p.ref, protocol: p.protocol }; // new / re-typed listener
          const l = ((rawDoc && rawDoc.inbound && rawDoc.inbound.listeners) || []).find(x => x.id === p.listener);
          if (!l || !l.cred_ref) throw new ApiError('E_NOT_FOUND', 'listener has no credential', { ref: p.listener });
          return { ref: l.cred_ref, protocol: l.protocol };
        }
        default:
          return p;
      }
    }
    function viewMutation(method, r) {
      if (method === 'inbound_export') {
        const b = r.export_bundle || {};
        return { uri: b.uri || '', node: b.clash_node_yaml, name: b.client_json?.name, probe: b.probe_url, client_yaml: b.clash_portable_yaml || b.clash_node_yaml || '', notice: b.notice || '' };
      }
      return r;
    }
    function wireTask(method, p) {
      p = p || {};
      switch (method) {
        case 'task_start_apply': {
          const o = p.generation_id ? { generation_id: p.generation_id } : {};
          if (p.confirm_window === '1') o.confirm_window = '1'; // v1.6.0 PR H
          return o;
        }
        case 'task_start_vps_discover': return { vps_id: p.vps_id, region: p.region, deploy_pat: p.pat }; // v2.2.0
        case 'task_start_vps_nodes': return { vps_id: p.vps_id, action: p.action, options: p.options || {}, deploy_pat: p.pat }; // v2.3.0
        case 'task_start_acme_renew': {
          const o = { vps_id: p.vps_id, deploy_pat: p.pat };
          if (p.host) o.host = p.host;
          return o;
        }
        default: return p;
      }
    }

    let statusRead=null;
    const getStatus=()=>{
      if(!statusRead){
        const pending=invoke('status').then(viewStatus).finally(()=>{if(statusRead===pending)statusRead=null;});
        statusRead=pending;
      }
      return statusRead;
    };
    return {
      transportKind: transport.kind,
      login: (username, password) => {statusRead=null;return transport.login(username || 'root', password);},
      logout: () => {++readSeq; statusRead=null;rawDoc=null;return transport.logout();},
      isAuthed: () => transport.isAuthed(),
      getStatus,
      getIntent: getIntent,
      review: (query, draft) => invoke('network_review', Object.assign({query}, draft ? {draft:wireIntent(draft,rawDoc,origView)} : {})).then(r=>{
        if (query==='recovery:' ? !r?.health : query && !query.startsWith('snapshot:') && !r?.preview) throw new Error('Invalid review');
        return r;
      }),
      // Use the save adapter for pending pool-mode edits. Never expose raw
      // connection records or change the document while previewing.
      routeView(view, base) {
        if(!rawDoc || !changedPools(view,base).length)return view;
        const doc=wireIntent(view,rawDoc,base);
        return {...view,self_nodes:viewIntent(doc,[]).self_nodes};
      },
      sameNode(a,b) {
        const ref=id=>rawDoc?.self_nodes?.find(n=>n.id===id)?.node_ref;
        return a===b || !!ref(a)&&ref(a)===ref(b);
      },
      viaRisks: (view) => (rawDoc ? viaRisks(view, rawDoc, origView) : []),
      /* v2.0.0 fresh setup: the first intent of an unmanaged router (base
         revision 0, including the subscription in the same commit). */
      createIntent: async (sub) => {
        const ap = { id: sub.id, role: 'standard', priority: 1, subscription_ref: sub.ref };
        if (sub.label && sub.label !== sub.id) ap.label = sub.label.slice(0, 32);
        const doc = { schema_version: 1 };
        doc[SUB_KEY] = [ap];
        const r = await invoke('secret_batch', { items: [{ ref: sub.ref, type: 'url', value: sub.url }], initial: doc });
        if (typeof r.revision === 'number') revision = r.revision;
        rawDoc = clone(doc);
        origView = viewIntent(rawDoc, secretsCache);
        return r;
      },
      setIntent: async (view, checkOnly = false) => {
        if (!rawDoc) throw new ApiError('E_CONFLICT', 'intent not loaded');
        const doc = checkOnly ? rawDoc : wireIntent(view, rawDoc, origView);
        lastDraftCounts = {
          subs: (doc[SUB_KEY] || []).length, self_nodes: (doc.self_nodes || []).length,
          self_pools: (doc.self_pools || []).length, listeners: ((doc.inbound && doc.inbound.listeners) || []).length
        };
        if (checkOnly) {
          const base = revision;
          const fresh = await invoke('intent_get');
          if (!fresh.present || !fresh.valid || fresh.revision !== base) throw new ApiError('E_CONFLICT','saved intent changed');
          return;
        }
        const seq = readSeq;
        statusRead=null;
        const r = await invoke('intent_set', { base_revision: revision, intent: doc });
        if (seq !== readSeq) return r;
        if (typeof r.revision === 'number') revision = r.revision;
        rawDoc = doc;
        origView = viewIntent(rawDoc, secretsCache);
        return r;
      },
      startTask: (method, params) => {
        statusRead=null;
        if (!/^task_start_/.test(method)) return Promise.reject(new ApiError('E_INVALID_PARAM', 'not a task method', { param: 'method' }));
        let wire;
        try { wire = wireTask(method, params); } catch (e) { return Promise.reject(e); }
        return invoke(method, wire);
      },
      /* read-only methods: audit_v4, snapshots, secret_list, render_report, nezha_status, sub_status */
      query: (method, params, opts) => (opts && opts.silent ? transport.invoke(method, params || {}, opts) : invoke(method, params)).then(r => (READ[method] ? READ[method](r) : r)),
      // Never downgrade a multi-write to sequential calls, even on an older backend.
      saveSecrets: async (items, rotate) => {
        statusRead = null;
        if (!items.length) {
          if (rotate) await invoke('inbound_rotate', rotate);
        } else if (items.length === 1 && !rotate) await invoke('secret_set', items[0]);
        else await invoke('secret_batch', { items, rotate });
      },
      /* non-task admin methods: secret_set / secret_delete, inbound_rotate / inbound_export, nezha_import */
      mutate: (method, params) => {
        statusRead=null;
        let wire;
        try { wire = wireMutation(method, params || {}); } catch (e) { return Promise.reject(e); }
        if (method === 'secret_set' && wire.type === 'url' && (wire.fields?.add || wire.fields?.replace))
          wire = {...wire, fields:{...wire.fields,base:String(revision)}};
        return invoke(method, wire).then(r => viewMutation(method, r));
      },
      subscribeTask(taskId, onUpdate, opts) {
        const every = (opts && opts.interval_ms) || 1000;
        const t0 = Date.now();
        let stopped = false;
        let timer = null;
        const page = typeof document === 'undefined' ? null : document;
        let pending = false, stream, failures = 0;
        function stop() {
          stopped = true;
          if (stream) stream();
          clearTimeout(timer);
          if (page) page.removeEventListener('visibilitychange', visibilityChanged);
        }
        function schedule() {
          if (!stopped) timer = setTimeout(tick, page && page.hidden ? Math.max(2000, every) : every);
        }
        function visibilityChanged() {
          clearTimeout(timer);
          if (pending || stopped) return;
          if (page.hidden) schedule();
          else tick();
        }
        function receive(s, e) {
          if (stopped) return;
          if (!e && s.task_id !== taskId) e = new ApiError('E_MALFORMED','wrong task');
          if (e) {
            if (e.code !== 'E_TRANSPORT') stop();
            else if (++failures >= 12) {
              stop(); e = new ApiError('E_UNAVAILABLE', 'task status unavailable');
            }
          } else {
            failures = 0;
            if (s.state !== 'running') stop();
          }
          onUpdate(e ? null : s, e);
        }
        async function tick() {
          if (stopped || pending) return;
          pending = true;
          try {
            const s = viewTask(await invoke('task_status', { task_id: taskId }), t0);
            receive(s, null);
          } catch (e) {
            receive(null, e);
          } finally {
            pending = false;
            schedule();
          }
        }
        function poll() {
          if (page) page.addEventListener('visibilitychange', visibilityChanged);
          tick();
        }
        if (!opts?.poll && typeof transport.subscribe === 'function') {
          stream = transport.subscribe(taskId, (s,e) => {
            receive(s,e);
            if (!stopped && e) poll();
          });
        } else poll();
        return stop;
      }
    };
  }

  g.HomeNetApi = { intentIDs, freeID, autoIDs, ApiError, createApiClient, createRpcTransport, createRestTransport, detectRoute, listenerView,
    _adapter: { viewCaps, viewStatus, viewIntent, wireIntent, viaRisks, viewAudit, viewTask, viewNezha, envelopeOf, checkReply } };
})(typeof window !== 'undefined' ? window : globalThis);
