/* SPDX-License-Identifier: GPL-3.0-or-later */
/* HomeNet web console · page-vps.js: the VPS nodes of the maintenance page (v2.3.0: split out of
   page-maintenance.js). One node list per VPS rendered from what the VPS reports, the new-node /
   edit / remove / takeover / restore / upgrade dialogs, discovery, import. Every action carries a
   one-time PAT, kept in memory only. Shared helpers come from window.HomeNetUI (app.js); the entry
   points used by page-maintenance.js are registered there. */
(function () {
  'use strict';
  const H = window.HomeNetUI;
  const { $, REGION_ZH, S, closeModal, esc, hasCap, openModal, refreshAfterTask, runTask, showError, toast } = H;
  /* ---------------------------------------------------------------- one-time PAT field and region codes */
  /* HK TW JP SG US KR GB DE, in the order of REGION_ZH */
  const REGION_CODES = Object.keys(REGION_ZH);
  function patField(id, val) {
    return '<div class="field"><label class="field-label" for="' + id + '">一次性部署 PAT（仅内存直传，不落盘）</label>' +
      '<input class="input" id="' + id + '" type="password" autocomplete="off" value="' + esc(val || '') + '" placeholder="临时 PAT，任务结束即可在面板吊销"></div>';
  }
  function patOk(v) { return /^nzp_[A-Za-z0-9_-]{16,256}$/.test(v || ''); }

  /* ---------------------------------------------------------------- v2.2.0: discover existing nodes
     识别已有节点 pushes a read-only discovery script to the VPS (one-time PAT, same safeguards as the
     ). It reads the proxies already running there (third-party scripts, hand-made
     services, Docker containers) and exports only their client side; private keys never leave the
     VPS. The nodes found appear in the node list below; importing them is a separate, explicit step. */
  const NODE_PROTO_ZH = { 'vless-reality': 'VLESS-Reality', anytls: 'AnyTLS', hysteria2: 'Hysteria2', 'vless-ws-tls': 'VLESS + TLS（WS / XHTTP）', vmess: 'VMess', 'vmess-ws': 'VMess（WS）', ss2022: 'Shadowsocks 2022' };
  function openDiscover(vpsId) {
    patModal('识别已有节点 · 服务器 ' + '#' + vpsId,
      '在服务器上运行一次只读识别：查找第三方脚本、手工部署和 Docker 容器里正在运行的 Xray / sing-box 节点，只导出客户端连接信息（服务端私钥不离开服务器），不修改服务器上的任何服务、容器或防火墙。识别后再选择要导入的节点。',
      '<div class="field"><label class="field-label" for="dsRegion">节点地区</label><select class="select" id="dsRegion">' +
        REGION_CODES.map(r => '<option value="' + r + '"' + (r === 'US' ? ' selected' : '') + '>' + esc(REGION_ZH[r] || r) + '</option>').join('') + '</select></div>',
      () => ({ ok: true, options: { region: $('dsRegion').value } }),
      (o, pat) => runTask('识别已有节点 · 服务器 ' + '#' + vpsId, 'task_start_vps_discover', { vps_id: vpsId, region: o.region, pat: pat }, {
        onDone: (snap) => {
          const n = snap.result ? snap.result.exported : null;
          toast(snap.state === 'ok' ? (n ? '识别到 ' + n + ' 个可用节点，可在列表中导入' : '没有识别到可导入的节点') : '识别未成功');
        }
      }).catch(showError),
      { id: 'ds', label: '开始识别' });
  }
  /* ---------------------------------------------------------------- v2.3.0: one node list per VPS
     Everything below is rendered from what the VPS reports (status.v1.json version 2 through
     nezha_status): each node's source (Docker / host / third party), state, the actions it offers
     and why an action is not available, the groups of third-party nodes, and the forms of the
     new-node and edit dialogs (typed fields with zh / en labels). New protocols, deploy methods or
     rules on the VPS need no change here. Every action runs node-manager.sh with a one-time PAT. */
  const SRC_ZH = { docker: 'Docker', host: '宿主机', third: '第三方' };
  const STATE_ZH = { cleanup_failed: '清理未完成', running: '运行中', active: '运行中', exited: '已停止', stopped: '已停止', inactive: '已停止', disabled: '已停用',
    restarting: '重启中', created: '未启动', missing: '缺失', failed: '失败', unknown: '未知' };
  const STATE_RED = { cleanup_failed: 1, failed: 1 };
  const ACT_ZH = { edit: '编辑', remove: '删除', takeover: '接管到 Docker', restore: '还原', ignore: '忽略记录', archive: '归档' };
  /* v3.0.x: the three kinds of removal say what they do instead of a bare 删除 */
  function actLabel(n, a) {
    if (a !== 'remove') return ACT_ZH[a];
    if (n.source !== 'third') return '删除节点';
    return n.state === 'disabled' ? '移除记录' : '停用服务／整组';
  }
  const WHY_ZH = { cleanup_failed: '首次启动失败且没有清理干净，先删除它', multiple_users: '这个节点有多个用户，接管后只能保留一个，所以只能停用', disabled: '已停用，先还原', rediscover: '请重新识别已有节点', group_has_unsupported_inbounds: '同一进程中还有不支持的节点，只能整体停用',
    variant_not_supported: '这种写法不能托管，只能停用', stopped: '已停止，可接管或忽略记录' };
  function T(l) { return l ? (window.HomeNetI18n && window.HomeNetI18n.lang() === 'en' ? l.en : l.zh) : ''; }
  function nodeView(v) { return v.nodes && v.nodes.version === 2 ? v.nodes : null; }
  function nodesBlock(v) {
    if (!hasCap('vps_nodes')) return '';
    const s = nodeView(v);
    if (!s) {
      /* v2.3.2: no node list from the VPS yet (node management has not run there): show what the
         router already has, the one-click export and the discovery result, each importable */
      const seen = {};
      const rows = [].concat(
        ((v.export && v.export.nodes) || []).map(n => Object.assign({ from: 'export', src: '宿主机' }, n)),
        ((v.discovered && v.discovered.nodes) || []).map(n => Object.assign({ from: 'discovered', src: '第三方' }, n))
      ).filter(n => !seen[n.name] && (seen[n.name] = true)).map(n =>
        '<div class="item-meta mn-row" data-name="' + esc(n.name) + '"><div class="mn-meta"><span class="pill">' + esc(n.src) + '</span> <span class="mono">' + esc(n.name) + '</span> · ' +
        esc(NODE_PROTO_ZH[n.protocol] || n.protocol) + ' · ' + esc(n.port) + '</div><div class="mn-btns">' + (n.imported ? '<span class="pill green">已导入</span>'
          : '<button type="button" class="btn ghost sm btn-mn-imp" data-id="' + esc(v.id) + '" data-name="' + esc(n.name) + '" data-from="' + esc(n.from) + '">导入</button>') + '</div></div>').join('');
      return '<div class="item-meta mn-head">' + (rows ? '已知节点（服务器还没上报完整节点列表，编辑、删除等操作需先「立即拉取状态」或新建一个节点）' : '节点列表：请先「立即拉取状态」或在下方「新建节点」') + '</div>' + rows +
        '<div class="item-meta mn-actions"><button type="button" class="btn sm btn-mn-add" data-id="' + esc(v.id) + '">+ 新建节点</button></div>';
    }    const rows = s.nodes.map(n => {
      const ok = n.state === 'running' || n.state === 'active';
      const btns = ['edit', 'remove', 'takeover', 'restore', 'ignore', 'archive'].filter(a => n.actions.indexOf(a) >= 0 || (n.blocked && n.blocked[a]))
        .map(a => n.actions.indexOf(a) >= 0
          ? '<button type="button" class="btn ghost sm btn-mn-act' + (a === 'remove' ? ' danger-text' : '') + '" data-id="' + esc(v.id) + '" data-name="' + esc(n.name) + '" data-act="' + a + '">' + esc(actLabel(n, a)) + '</button>'
          : '<button type="button" class="btn ghost sm" disabled title="' + esc(WHY_ZH[n.blocked[a]] || n.blocked[a]) + '">' + esc(actLabel(n, a)) + '</button>').join('');
      const imp = n.imported ? '<span class="pill green">已导入</span>'
        : (n.import_from ? '<button type="button" class="btn ghost sm btn-mn-imp" data-id="' + esc(v.id) + '" data-name="' + esc(n.name) + '" data-from="' + esc(n.import_from) + '">导入</button>' : '');
      /* v2.4.x: meta on the left, actions on the right (below on narrow screens) */
      return '<div class="item-meta mn-row" data-name="' + esc(n.name) + '"><div class="mn-meta"><span class="pill ' + (ok ? 'green' : (STATE_RED[n.state] ? 'red' : 'amber')) + '">' + esc(STATE_ZH[n.state] || n.state) + '</span> ' +
        '<span class="pill">' + esc(SRC_ZH[n.source] || n.source) + '</span> <span class="mono">' + esc(n.name) + '</span> · ' + esc(NODE_PROTO_ZH[n.protocol] || n.protocol) +
        ' · ' + esc(n.port) + '/' + esc(n.transport) + (n.shared ? ' · 共享' : '') +
        (n.version ? ' · ' + esc(n.engine) + ' ' + esc(n.version === 'outdated' ? '待升级' : n.version) : '') +
          (n.group ? ' · 同组节点 ' + esc(groupOf(s, n.group).members.length) : '') +
          /* v2.5.0: a disabled third-party node explains itself instead of only a hover title */
          (n.state === 'disabled' ? '<span class="field-hint mn-why">已停用（原程序已停止）：可还原，或移除这条记录</span>' : '') +
          '</div><div class="mn-btns">' + imp + btns + '</div></div>';
    }).join('');
    const outdated = s.nodes.some(n => (n.source === 'docker' || n.source === 'host') && n.version === 'outdated');
    return '<div class="item-meta mn-head">节点（共享端口 ' + esc(s.front_port) + '/tcp，防火墙 ' + esc(s.firewall) + '）</div>' + rows + archivesBlock(v, s) + candBlock(s) +
      '<div class="item-meta mn-actions"><button type="button" class="btn sm btn-mn-add" data-id="' + esc(v.id) + '">+ 新建节点</button>' +
      (outdated ? '<button type="button" class="btn ghost sm btn-mn-up" data-id="' + esc(v.id) + '">升级内核</button>' : '') + '</div>';
  }
  const CAND_WHY_ZH = { shared_config: '同一配置被多个程序使用', stopped_container: '容器已停止，配置不可读',
    config_not_accessible: '配置不在可见路径', no_runtime_or_owner_evidence: '只有配置文件，没有运行与归属证据',
    too_many_nodes: '超出在线节点上限', explicit_subdir_required: '需要显式选定子目录' };
  function candBlock(s) {
    const lb = s.labels || {};
    const cs = (s.candidates || []).slice(0, 16);
    if (!cs.length) return '';
    return '<div class="item-meta mn-head">' + esc(T(lb.candidates_title)) + '</div>' + cs.map(c => '<div class="item-meta mn-row"><div class="mn-meta"><span class="pill amber">' + esc(T(lb.candidate)) + '</span> <span class="mono">' + esc(c.file || c.name || '') + '</span>' + (c.protocol ? ' · ' + esc(NODE_PROTO_ZH[c.protocol] || c.protocol) + ' · ' + esc(c.port) : '') + ' · ' + esc(T(c.reason_text) || c.reason || '') + '</div></div>').join('');
  }
  function archivesBlock(v, s) {
    const lb = s.labels || {};
    const as = s.archives || [];
    if (!as.length) return '';
    const rows = as.map(a => '<div class="item-meta mn-row"><div class="mn-meta"><span class="pill amber">' + esc(T(lb.archive)) + '</span> <span class="mono">' + esc(a.id) + '</span> ' + esc((a.members || []).join('、')) + ' · ' + esc(T(lb.files)) + ' ' + esc(a.files) + '</div><div class="mn-btns"><button type="button" class="btn ghost sm btn-mn-unarchive" data-id="' + esc(v.id) + '" data-aid="' + esc(a.id) + '">' + esc(T(lb.restore_archive)) + '</button></div></div>').join('');
    return '<div class="item-meta mn-head">' + esc(T(lb.archives_title)) + '</div>' + rows;
  }
  function groupOf(s, gid) { return (s.groups || []).find(g => g.id === gid) || { members: [], others: [], type: '' }; }
  /* v2.4.0: kernel upgrade summary, and the nodes whose upgrade and rollback both failed */
  function upCount(d, k) {
    const e = (d.events || []).find(x => /^upgrade_summary /.test(x));
    const m = e && new RegExp(k + '=(\\d+)').exec(e);
    return m ? Number(m[1]) : 0;
  }
  function upSum(d) {
    if (!(d.events || []).some(x => /^upgrade_summary /.test(x))) return '';
    return '；已升级：' + upCount(d, 'upgraded') + (upCount(d, 'rolled_back') ? '，升级失败已回到原版本：' + upCount(d, 'rolled_back') : '');
  }
  /* a failed task carries no result: the VPS lines are in the task log. The last line
     "homenet-nodes: error: upgrade_failed_nodes a,b[,+N]" names every node (it survives the log
     tail); the per-node lines are a fallback */
  function upFail(snap) {
    const logs = snap.log_tail || [];
    let bad = [];
    for (const l of logs) {
      const m = /homenet-nodes: error: upgrade_failed_nodes ([a-z0-9_,+]{1,200})/.exec(l);
      if (m) bad = m[1].split(',').map(x => /^\+\d+$/.test(x) ? '其余节点数：' + x.slice(1) : x);
    }
    if (!bad.length) bad = logs.map(l => /homenet-nodes: node ([a-z0-9_]{1,24}) upgrade_failed_(?:rollback_failed|no_previous_image)\b/.exec(l)).filter(Boolean).map(m => m[1]);
    return bad.length ? '：' + bad.join('、') + ' 升级失败且没能回到原版本，节点现在没有运行，请检查服务器' : '';
  }
  function runNodes(vpsId, title, action, options, pat) {
    return runTask(title, 'task_start_vps_nodes', { vps_id: vpsId, action: action, options: options, pat: pat }, {
      onDone: (snap) => {
        const d = snap.result || {};
        const hint = (d.cloud_firewall_hint || []).length ? '；如有云厂商安全组，请放行 ' + d.cloud_firewall_hint.join('、') : '';
        const rm = d.router_nodes_removed || {};
        const kept = Object.keys(rm).filter(k => rm[k] === 'in_pool');
        const gone = Object.keys(rm).filter(k => rm[k] === 'removed');
        const cdn = (d.notices || []).filter(x => /^reality_target_cdn /.test(x)).map(x => x.split(' ')[2]);
        const cdnHint = cdn.length ? '；伪装目标由 CDN 提供（' + cdn.join('、') + '），服务器可能被人借去中转该 CDN 的其他网站，建议换一个不走 CDN 的网站' : '';
        const sync = d.router_synced === false ? '；服务器已完成，路由器还没拉取到最新结果，请稍后点「立即拉取状态」' : '';
        toast(snap.state === 'ok' ? title + '完成' + sync + hint + cdnHint + (gone.length ? '；路由器上的 ' + gone.join('、') + ' 已删除，请检查并生效' : '') +
          (kept.length ? '；' + kept.join('、') + ' 仍在落地池中，已保留' : '') + upSum(d)
          : title + '未成功' + upFail(snap));
        /* v2.4.x: the same conclusions stay in the task banner until it is closed */
        const cut = (x) => x.replace(/^[；：]/, '');
        H.setTaskNote([
          { text: cut(upFail(snap)), bad: true },
          { text: cut(sync), warn: true }, { text: cut(hint) }, { text: cut(cdnHint), warn: true },
          { text: gone.length ? '路由器上的 ' + gone.join('、') + ' 已删除，请检查并生效' : '' },
          { text: kept.length ? kept.join('、') + ' 仍在落地池中，已保留' : '' },
          { text: cut(upSum(d)) }
        ], snap.task_id);
      }
    }).catch(showError);
  }
  /* One-time PAT dialog (v2.3.0): intro, optional fields, the PAT input (memory only, cleared on
     submit and on close) and a confirm button enabled only by a well-formed PAT. ids: <px>Pat,
     <px>Go, <px>Err; read() returns { ok, options } or { ok: false, err }; go(options, pat). */
  function patModal(title, intro, bodyHtml, read, go, o) {
    const px = (o && o.id) || 'mn', label = (o && o.label) || '确定';
    let pat = '';
    openModal(title,
      (intro ? '<div class="notice' + (o && o.warn ? ' amber' : '') + '" style="margin-bottom:12px;"><span>' + intro + '</span></div>' : '') + (bodyHtml || '') + patField(px + 'Pat', '') +
      '<div class="field-err" id="' + px + 'Err" style="display:none;"></div>',
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="' + px + 'Go" disabled>' + esc(label) + '</button>',
      () => {
        if (o && o.bind) o.bind();
        $(px + 'Pat').addEventListener('input', (e) => { pat = e.target.value; $(px + 'Go').disabled = !patOk(pat); });
        $(px + 'Go').addEventListener('click', () => {
          const r = read ? read() : { ok: true, options: {} };
          if (!r.ok) {
            const e = $(px + 'Err'); e.style.display = ''; e.textContent = r.err;
            if (r.focus) { const f = $(r.focus); if (f) { f.focus(); if (f.select) f.select(); } }  /* keep the value */
            return;
          }
          const p = pat; pat = '';
          closeModal();
          go(r.options, p);
        });
      }, () => { pat = ''; });
  }
  /* typed fields (the closed set the router checks: name region port host dest path enum flag) */
  function fieldInput(f, idp, edit) {
    const id = idp + f.key;
    if (f.type === 'region') return '<select class="select" id="' + id + '">' +
      (edit ? '<option value="" selected>保持原地区</option>' : '') +
      REGION_CODES.map(r => '<option value="' + r + '"' + (!edit && r === 'US' ? ' selected' : '') + '>' + esc(REGION_ZH[r] || r) + '</option>').join('') + '</select>';
    if (f.type === 'enum') return '<select class="select" id="' + id + '">' + f.options.map(x => '<option value="' + esc(x) + '">' + esc(x) + '</option>').join('') + '</select>';
    if (f.type === 'flag') return '<label class="check-pill block"><input type="checkbox" id="' + id + '"><span>' + esc(T(f.label)) + '</span></label>';
    return '<input class="input' + (f.type === 'port' ? '' : ' mono') + '" id="' + id + '"' + (f.type === 'port' ? ' inputmode="numeric"' : '') + ' autocomplete="off">';
  }
  function fieldsHtml(fields, idp, edit) {
    return fields.map(f => f.type === 'flag' ? '<div class="field">' + fieldInput(f, idp, edit) + '</div>'
      : '<div class="field"><label class="field-label" for="' + idp + f.key + '">' + esc(T(f.label)) + (f.required ? '' : '（可选）') + '</label>' + fieldInput(f, idp, edit) + '</div>').join('');
  }
  const FIELD_RE = { name: /^[a-z0-9_]{1,24}$/, host: /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/,
    dest: /^[A-Za-z0-9.-]{3,128}:[1-9][0-9]{0,4}$/, path: /^\/[A-Za-z0-9._/-]{0,63}$/ };
  function readFields(fields, idp, edit) {
    const o = {};
    for (const f of fields) {
      const el = $(idp + f.key);
      if (!el) continue;
      const v = f.type === 'flag' ? (el.checked ? 'yes' : '') : String(el.value || '').trim();
      if (!v) { if (f.required && !(edit && f.type === 'region')) return { ok: false, err: '请填写' + T(f.label), focus: idp + f.key }; continue; }
      if (f.type === 'port') {                       /* the router accepts 443 or 1024-65535 */
        const n = Number(v);
        if (!(n === 443 || (n >= 1024 && n <= 65535))) return { ok: false, err: '请输入 443 或 1024–65535', focus: idp + f.key };
        o[f.key] = v;
        continue;
      }
      if (FIELD_RE[f.type] && !FIELD_RE[f.type].test(v)) return { ok: false, err: T(f.label) + '格式不正确', focus: idp + f.key };
      o[f.key] = v;
    }
    return { ok: true, options: o };
  }
  function openNodeAdd(vpsId) {
    const v = (S.nezha.vps || []).find(x => x.id === vpsId);
    const s = v && nodeView(v);
    const methods = s && s.forms ? s.forms.methods : [];
    if (!methods.length) {
      /* v2.4.0: a VPS that node management never ran on has no status file yet, so no form: run
         the read-only `list` action there with the one-time PAT (it writes the status file and
         the forms), then open the form from the refreshed status */
      patModal('准备新建节点 · 服务器 ' + '#' + vpsId, '这台服务器还没有运行过节点管理，先在服务器上读取一次节点情况和支持的协议（不会改动任何节点），完成后自动打开新建表单。', '', null,
        (o, pat) => runTask('读取服务器节点情况', 'task_start_vps_nodes', { vps_id: vpsId, action: 'list', options: {}, pat: pat }, {
          onDone: (snap) => { if (snap.state !== 'ok') toast('读取服务器节点情况未成功'); },
          /* after the refresh, only while this task is still the current one: S.nezha has the forms */
          onRefreshed: (snap) => {
            if (snap.state !== 'ok') return;
            const v2 = (S.nezha.vps || []).find(x => x.id === vpsId);
            const s2 = v2 && nodeView(v2);
            if (s2 && s2.forms && s2.forms.methods.length) openNodeAdd(vpsId);
            else toast('服务器已完成，路由器还没拉取到最新结果，请稍后点「立即拉取状态」再新建');
          }
        }).catch(showError), { label: '读取' });
      return;
    }
    let mi = 0, pi = 0;
    function body() {
      const m = methods[mi], p = m.protocols[Math.min(pi, m.protocols.length - 1)];
      return '<div class="field"><label class="field-label" for="mnMethod">部署方式</label><select class="select" id="mnMethod">' +
          methods.map((x, i) => '<option value="' + i + '"' + (i === mi ? ' selected' : '') + '>' + esc(T(x.label)) + '</option>').join('') + '</select>' +
          '<div class="field-hint">' + esc(T(m.note)) + '</div></div>' +
        '<div class="field"><label class="field-label" for="mnProto">协议</label><select class="select" id="mnProto">' +
          m.protocols.map((x, i) => '<option value="' + i + '"' + (i === pi ? ' selected' : '') + '>' + esc(T(x.label)) + '</option>').join('') + '</select></div>' +
        '<div id="mnFields">' + fieldsHtml(p.fields, 'mnF_') + '</div>';
    }
    function rebind() {
      $('mnMethod').addEventListener('change', (e) => { mi = Number(e.target.value); pi = 0; $('mnBody').innerHTML = body(); rebind(); });
      $('mnProto').addEventListener('change', (e) => { pi = Number(e.target.value); $('mnBody').innerHTML = body(); rebind(); });
    }
    patModal('新建节点 · 服务器 ' + '#' + vpsId, '', '<div id="mnBody">' + body() + '</div>', () => {
      const m = methods[mi], p = m.protocols[pi];
      const r = readFields(p.fields, 'mnF_');
      if (!r.ok) return r;
      return { ok: true, options: Object.assign({ method: m.id, proto: p.id }, r.options) };
    }, (o, pat) => runNodes(vpsId, '新建节点', 'add', o, pat), { bind: rebind });
  }
  function groupWarning(s, n, what) {
    const g = groupOf(s, n.group);
    const others = g.members.filter(m => m !== n.name);
    return '这不是 HomeNet 部署的节点（第三方面板、脚本或手工部署）。' + what +
      (others.length ? '它和以下节点由同一个' + ({ systemd: '服务', docker: '容器', process: '进程' }[g.type] || '程序') + '运行，会一起处理：' + esc(others.join('、')) + '。' : '') +
      (g.others && g.others.length ? '该程序里还有不能托管的节点（' + g.others.length + '），也会一起停止。' : '') +
      '原有文件不会删除，可随时「还原」；如果是面板管理的节点，面板可能会把它重新拉起。';
  }
  function openNodeAct(vpsId, name, act) {
    const v = (S.nezha.vps || []).find(x => x.id === vpsId);
    const s = v && nodeView(v);
    const n = s && s.nodes.find(x => x.name === name);
    if (!n) return;
    const title = actLabel(n, act) + ' ' + name;
    if (act === 'edit') {
      const fields = (s.forms && s.forms.edit && s.forms.edit[n.protocol]) || [];
      const intro = n.source === 'third' ? groupWarning(s, n, '编辑前会先把它接管进 Docker（沿用原端口、原凭据）再修改。')
        : (n.source === 'host' ? '直接修改宿主机上的服务；新设置起不来时自动恢复原设置。' : '');
      patModal(title, intro, fieldsHtml(fields, 'mnE_', true), () => {
        const r = readFields(fields, 'mnE_', true);
        if (!r.ok) return r;
        if (!Object.keys(r.options).length) return { ok: false, err: '没有要修改的内容' };
        return { ok: true, options: Object.assign({ name: name }, r.options) };
      }, (o, pat) => runNodes(vpsId, '编辑节点', 'edit', o, pat), { warn: n.source === 'third' || (n.source === 'host' && n.actions.indexOf('takeover') >= 0) });
      return;
    }
    const intro = {
      remove: n.source === 'third' && n.state === 'disabled'
        ? '这条记录对应的程序已经停用（不会启动它，也不会删除任何文件）：只移除这条停用记录。路由器上已导入的同名节点若仍被落地池引用，会保留并提示。移除这一组的最后一条记录后，界面上不再有它；需要它时先在服务器上启动原程序，再重新识别即可。'
        : n.source === 'third' ? groupWarning(s, n, '删除会停用运行它的程序（不删除任何文件）。')
        : (n.source === 'host' ? '停止并删除这个宿主机服务及其配置，并关闭只为它放行的端口；路由器上导入的同名节点一并删除（仍在落地池中的会保留并提示）。' : '删除服务器上的容器与配置，并关闭只为它放行的端口；路由器上导入的同名节点一并删除（仍在落地池中的会保留并提示）。'),
      takeover: n.source === 'third' ? groupWarning(s, n, '接管会先停止原程序，再用原端口、原凭据在 Docker 里重建，期间节点会短暂中断；新容器起不来时会自动恢复原程序。')
        : '先停止原服务，再用原端口、原凭据在 Docker 里重建，期间节点会短暂中断；新容器起不来时会自动恢复原服务。之后可随时还原。',
      restore: '删除托管容器（如有），重新启用并启动原来的服务、容器或进程。',
      ignore: '只从本列表隐藏这条已停止的记录，不启动、停止或删除任何东西；下次重新识别时若组件仍在，它会再次出现。',
      archive: '停止它，把独占的配置与 unit 文件移入可恢复归档；共享文件、证书、镜像、卷与容器本体保留，可随时还原。' 
    }[act];
    if (act === 'archive') {
      const pv = n.archive_preview;
      if (!pv) return;
      const lb = s.labels || {};
      patModal(title, groupWarning(s, n, T(lb.archive_hint)) +
        '<div><strong>' + esc(T(lb.files)) + '：</strong><span class="mono">' + esc((pv.files || []).join('、') || '—') + '</span></div>' +
        (pv.unit ? '<div><strong>unit：</strong><span class="mono">' + esc(pv.unit) + '</span></div>' : '') +
        (pv.container ? '<div><strong>container：</strong><span class="mono">' + esc(pv.container) + '</span></div>' : '') +
        ((pv.warnings || []).length ? '<div class="notice amber"><span class="mono">' + esc((pv.warnings || []).join('；')) + '</span></div>' : ''),
        '', null, (o, pat) => runNodes(vpsId, '归档节点', 'archive', { name: name, confirm: pv.id }, pat), { warn: true });
      return;
    }
    patModal(title, intro, '', null, (o, pat) => runNodes(vpsId, title, act, { name: name }, pat), { warn: act !== 'restore' && n.source !== 'docker' });
  }
  function openNodeUpgrade(vpsId) {
    patModal('升级内核 · 服务器 ' + '#' + vpsId, '逐个以本版本固定的镜像重建容器、换上固定版本的宿主机内核，并检查端口；失败的节点回到原版本。', '', null,
      (o, pat) => runNodes(vpsId, '升级内核', 'upgrade', {}, pat));
  }
  async function importNode(vpsId, name, from) {
    try {
      await H.api.mutate('nezha_import', from === 'discovered' ? { vps_id: vpsId, nodes: [name], source: 'discovered' } : { vps_id: vpsId, nodes: [name] });
      toast('已导入 ' + name + '；请在「线路与分流」放入落地池后检查并生效');
      await refreshAfterTask();
    } catch (e) { showError(e); }
  }
  function openUnarchive(vpsId, aid) {
    const v = (S.nezha.vps || []).find(x => x.id === vpsId);
    const lb = (v && nodeView(v) && v.nodes.labels) || {};
    patModal((T(lb.restore_archive) || 'Restore') + ' ' + aid, T(lb.restore_hint), '', null,
      (o, pat) => runNodes(vpsId, 'unarchive', 'unarchive', { id: aid }, pat), { warn: true });
  }
  function bindNodes() {
    document.querySelectorAll('.btn-mn-add').forEach(b => b.addEventListener('click', () => openNodeAdd(Number(b.dataset.id))));
    document.querySelectorAll('.btn-mn-act').forEach(b => b.addEventListener('click', () => openNodeAct(Number(b.dataset.id), b.dataset.name, b.dataset.act)));
    document.querySelectorAll('.btn-mn-up').forEach(b => b.addEventListener('click', () => openNodeUpgrade(Number(b.dataset.id))));
    document.querySelectorAll('.btn-mn-imp').forEach(b => b.addEventListener('click', () => importNode(Number(b.dataset.id), b.dataset.name, b.dataset.from)));
    document.querySelectorAll('.btn-mn-unarchive').forEach(b => b.addEventListener('click', () => openUnarchive(Number(b.dataset.id), b.dataset.aid)));
  }

  Object.assign(H, { REGION_CODES, patField, patOk, patModal, NODE_PROTO_ZH, nodesBlock, bindNodes, openNodeAdd, openDiscover });
})();
