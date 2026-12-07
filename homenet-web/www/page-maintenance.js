/* SPDX-License-Identifier: GPL-3.0-or-later */
/* HomeNet web console · page-maintenance.js: the maintenance and onboarding page (v2.1.2 split of app.js).
   Shared helpers and state come from window.HomeNetUI (app.js, loaded first); this file
   registers its own entry points there. Behaviour is unchanged from the single file. */
(function () {
  'use strict';
  const H = window.HomeNetUI;
  const { $, PROTO_ZH, REGION_ZH, ROLE_ZH, S, capList, caps, closeModal, errNotice, errText, esc, fieldHtml, fieldRead, fmtAt, formRead, freeRef, hasCap, openApplyModal, openModal, reasonText, refreshAfterTask, render, runTask, secretOf, showError, techDetails, toast } = H;

  /* ---------------------------------------------------------------- 13. validators (mirror the deploy script) */
  /* Client-side hint only; the backend validator is authoritative. */
  const NON_NEUTRAL = ['proxy', 'vpn', 'hy2', 'hysteria', 'vless', 'vmess', 'trojan', 'v2ray', 'xray', 'clash', 'shadowsocks', 'gfw', 'tunnel'];
  function validateHost(s, opts) {
    const errs = [];
    if (!s) return ['必填'];
    if (s !== s.toLowerCase()) errs.push('必须全部小写');
    const lo = s.toLowerCase();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(lo) || lo.indexOf(':') >= 0 || /^\[/.test(lo)) errs.push('不能是 IP 地址，必须是域名');
    if (lo.length > 253) errs.push('总长度不能超过 253 个字符');
    const labels = lo.split('.');
    if (labels.length < 2) errs.push('至少包含两级标签（如 a.example）');
    labels.forEach(l => {
      if (l.length < 1 || l.length > 63) errs.push('每级标签长度须为 1–63 个字符');
      else if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l)) errs.push('标签「' + l + '」只能含 a–z、0–9、-，且不能以 - 开头或结尾');
    });
    if (opts && opts.neutral) {
      const hit = NON_NEUTRAL.filter(w => lo.indexOf(w) >= 0);
      if (hit.length) errs.push('包含非中性词「' + hit.join('、') + '」，容易被识别，请换成普通站点名');
    }
    return errs.filter((x, i, a) => a.indexOf(x) === i);
  }
  function validatePath(p) {
    if (!p) return ['必填'];
    if (p[0] !== '/') return ['必须以 / 开头'];
    if (p.length < 2 || p.length > 64) return ['长度须为 2–64 个字符'];
    if (!/^\/[A-Za-z0-9._~\/-]+$/.test(p)) return ['只能含字母、数字与 . _ ~ / -'];
    return [];
  }
  function errList(errs) { return errs.length ? '<div class="field-err">' + errs.map(esc).join('<br>') + '</div>' : ''; }

  /* ---------------------------------------------------------------- 14. VPS deploy (hy2 / reality + v1.3 CDN) */
  /* HK TW JP SG US KR GB DE, in the order of REGION_ZH */
  const REGION_CODES = Object.keys(REGION_ZH);
  function patField(id, val) {
    return '<div class="field"><label class="field-label" for="' + id + '">一次性部署 PAT（仅内存直传，不落盘）</label>' +
      '<input class="input" id="' + id + '" type="password" autocomplete="off" value="' + esc(val || '') + '" placeholder="临时 PAT，任务结束即可在面板吊销"></div>';
  }
  function patOk(v) { return /^nzp_[A-Za-z0-9_-]{16,256}$/.test(v || ''); }

  /* ---------------------------------------------------------------- v2.2.0: discover existing nodes
     识别已有节点 pushes a read-only discovery script to the VPS (one-time PAT, same safeguards as the
     one-click deploy). It reads the proxies already running there (third-party scripts, hand-made
     services, Docker containers) and exports only their client side; private keys never leave the
     VPS. The nodes found are listed here; importing them is a separate, explicit step. */
  const NODE_PROTO_ZH = { 'vless-reality': 'VLESS-Reality', anytls: 'AnyTLS', hysteria2: 'Hysteria2', 'vless-ws-tls': 'VLESS + TLS（WS / XHTTP）', vmess: 'VMess', 'vmess-ws': 'VMess（WS）', ss2022: 'Shadowsocks 2022' };
  function discSource(name) { return /^dk_/.test(name) ? 'Docker' : '宿主机'; }
  function discoveredBlock(v) {
    const d = v.discovered;
    if (!d || !d.nodes.length) return '';
    const left = d.nodes.filter(n => !n.imported).length;
    return '<div class="item-meta disc-list" id="disc_' + esc(v.id) + '">已识别 ' + d.nodes.length + ' 个节点' + (left ? '（' + left + ' 个未导入）' : '（均已导入）') + '：' +
      d.nodes.map(n => '<span class="pill' + (n.imported ? ' green' : '') + '">' + esc((NODE_PROTO_ZH[n.protocol] || n.protocol) + ' · ' + n.port + ' · ' + discSource(n.name)) + '</span>').join(' ') +
      (left ? ' <button type="button" class="btn ghost sm btn-disc-imp" data-id="' + esc(v.id) + '">导入</button>' : '') + '</div>';
  }
  function openDiscover(vpsId) {
    patModal('识别已有节点 · VPS #' + vpsId,
      '在 VPS 上运行一次只读识别：查找第三方脚本、手工部署和 Docker 容器里正在运行的 Xray / sing-box 节点，只导出客户端连接信息（服务端私钥不离开 VPS），不修改 VPS 上的任何服务、容器或防火墙。识别后再选择要导入的节点。',
      '<div class="field"><label class="field-label" for="dsRegion">节点地区</label><select class="select" id="dsRegion">' +
        REGION_CODES.map(r => '<option value="' + r + '"' + (r === 'US' ? ' selected' : '') + '>' + esc(REGION_ZH[r] || r) + '</option>').join('') + '</select></div>',
      () => ({ ok: true, options: { region: $('dsRegion').value } }),
      (o, pat) => runTask('识别已有节点 · VPS #' + vpsId, 'task_start_vps_discover', { vps_id: vpsId, region: o.region, pat: pat }, {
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
  const STATE_ZH = { running: '运行中', active: '运行中', exited: '已停止', stopped: '已停止', inactive: '已停止', disabled: '已停用',
    restarting: '重启中', created: '未启动', missing: '缺失', failed: '失败', unknown: '未知' };
  const ACT_ZH = { edit: '编辑', remove: '删除', takeover: '接管到 Docker', restore: '还原' };
  const WHY_ZH = { disabled: '已停用，先还原', rediscover: '请重新识别已有节点', group_has_unsupported_inbounds: '同一进程中还有不支持的节点，只能整体停用',
    variant_not_supported: '这种写法不能托管，只能停用' };
  function T(l) { return l ? (window.HomeNetI18n && window.HomeNetI18n.lang() === 'en' ? l.en : l.zh) : ''; }
  function nodeView(v) { return v.nodes && v.nodes.version === 2 ? v.nodes : null; }
  function nodesBlock(v) {
    if (!hasCap('vps_nodes')) return '';
    const s = nodeView(v);
    if (!s) return '<div class="item-meta mn-head">节点列表：请先「立即拉取状态」或在下方「新建节点」</div>' +
      '<div class="item-meta mn-actions"><button type="button" class="btn sm btn-mn-add" data-id="' + esc(v.id) + '">+ 新建节点</button></div>';
    const rows = s.nodes.map(n => {
      const ok = n.state === 'running' || n.state === 'active';
      const btns = ['edit', 'remove', 'takeover', 'restore'].filter(a => n.actions.indexOf(a) >= 0 || (n.blocked && n.blocked[a]))
        .map(a => n.actions.indexOf(a) >= 0
          ? '<button type="button" class="btn ghost sm btn-mn-act' + (a === 'remove' ? ' danger-text' : '') + '" data-id="' + esc(v.id) + '" data-name="' + esc(n.name) + '" data-act="' + a + '">' + ACT_ZH[a] + '</button>'
          : '<button type="button" class="btn ghost sm" disabled title="' + esc(WHY_ZH[n.blocked[a]] || n.blocked[a]) + '">' + ACT_ZH[a] + '</button>').join('');
      const imp = n.imported ? '<span class="pill green">已导入</span>'
        : (n.import_from ? '<button type="button" class="btn ghost sm btn-mn-imp" data-id="' + esc(v.id) + '" data-name="' + esc(n.name) + '" data-from="' + esc(n.import_from) + '">导入</button>' : '');
      return '<div class="item-meta mn-row" data-name="' + esc(n.name) + '"><span class="pill ' + (ok ? 'green' : 'amber') + '">' + esc(STATE_ZH[n.state] || n.state) + '</span> ' +
        '<span class="pill">' + esc(SRC_ZH[n.source] || n.source) + '</span> <span class="mono">' + esc(n.name) + '</span> · ' + esc(NODE_PROTO_ZH[n.protocol] || n.protocol) +
        ' · ' + esc(n.port) + '/' + esc(n.transport) + (n.shared ? ' · 共享' : '') +
        (n.source === 'docker' ? ' · ' + esc(n.engine) + ' ' + esc(n.version === 'outdated' ? '待升级' : n.version) : '') +
        (n.group ? ' · 同组节点 ' + esc(groupOf(s, n.group).members.length) : '') + ' ' + imp + btns + '</div>';
    }).join('');
    const outdated = s.nodes.some(n => n.source === 'docker' && n.version === 'outdated');
    return '<div class="item-meta mn-head">节点（共享端口 ' + esc(s.front_port) + '/tcp，防火墙 ' + esc(s.firewall) + '）</div>' + rows +
      '<div class="item-meta mn-actions"><button type="button" class="btn sm btn-mn-add" data-id="' + esc(v.id) + '">+ 新建节点</button>' +
      (outdated ? '<button type="button" class="btn ghost sm btn-mn-up" data-id="' + esc(v.id) + '">升级内核</button>' : '') + '</div>';
  }
  function groupOf(s, gid) { return (s.groups || []).find(g => g.id === gid) || { members: [], others: [], type: '' }; }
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
        toast(snap.state === 'ok' ? title + '完成' + hint + cdnHint + (gone.length ? '；路由器上的 ' + gone.join('、') + ' 已删除，请检查并生效' : '') +
          (kept.length ? '；' + kept.join('、') + ' 仍在落地池中，已保留' : '') : title + '未成功');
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
          if (!r.ok) { const e = $(px + 'Err'); e.style.display = ''; e.textContent = r.err; return; }
          const p = pat; pat = '';
          closeModal();
          go(r.options, p);
        });
      }, () => { pat = ''; });
  }
  /* typed fields (the closed set the router checks: name region port host dest path enum flag) */
  function fieldInput(f, idp) {
    const id = idp + f.key;
    if (f.type === 'region') return '<select class="select" id="' + id + '">' + REGION_CODES.map(r => '<option value="' + r + '"' + (r === 'US' ? ' selected' : '') + '>' + esc(REGION_ZH[r] || r) + '</option>').join('') + '</select>';
    if (f.type === 'enum') return '<select class="select" id="' + id + '">' + f.options.map(x => '<option value="' + esc(x) + '">' + esc(x) + '</option>').join('') + '</select>';
    if (f.type === 'flag') return '<label class="check-pill block"><input type="checkbox" id="' + id + '"><span>' + esc(T(f.label)) + '</span></label>';
    return '<input class="input' + (f.type === 'port' ? '' : ' mono') + '" id="' + id + '"' + (f.type === 'port' ? ' inputmode="numeric"' : '') + ' autocomplete="off">';
  }
  function fieldsHtml(fields, idp) {
    return fields.map(f => f.type === 'flag' ? '<div class="field">' + fieldInput(f, idp) + '</div>'
      : '<div class="field"><label class="field-label" for="' + idp + f.key + '">' + esc(T(f.label)) + (f.required ? '' : '（可选）') + '</label>' + fieldInput(f, idp) + '</div>').join('');
  }
  const FIELD_RE = { name: /^[a-z0-9_]{1,24}$/, port: /^(443|[1-9][0-9]{3,4})$/, host: /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/,
    dest: /^[A-Za-z0-9.-]{3,128}:[1-9][0-9]{0,4}$/, path: /^\/[A-Za-z0-9._/-]{0,63}$/ };
  function readFields(fields, idp) {
    const o = {};
    for (const f of fields) {
      const el = $(idp + f.key);
      if (!el) continue;
      const v = f.type === 'flag' ? (el.checked ? 'yes' : '') : String(el.value || '').trim();
      if (!v) { if (f.required) return { ok: false, err: '请填写' + T(f.label) }; continue; }
      if (FIELD_RE[f.type] && !FIELD_RE[f.type].test(v)) return { ok: false, err: T(f.label) + '格式不正确' };
      o[f.key] = v;
    }
    return { ok: true, options: o };
  }
  function openNodeAdd(vpsId) {
    const v = (S.nezha.vps || []).find(x => x.id === vpsId);
    const s = v && nodeView(v);
    const methods = s && s.forms ? s.forms.methods : [];
    if (!methods.length) { toast('请先「立即拉取状态」以获取 VPS 支持的协议'); return; }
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
    patModal('新建节点 · VPS #' + vpsId, '', '<div id="mnBody">' + body() + '</div>', () => {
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
    const title = ACT_ZH[act] + ' ' + name;
    if (act === 'edit') {
      const fields = (s.forms && s.forms.edit && s.forms.edit[n.protocol]) || [];
      const intro = n.source === 'third' ? groupWarning(s, n, '编辑前会先把它接管进 Docker（沿用原端口、原凭据）再修改。')
        : (n.source === 'host' ? '这是宿主机方式部署的节点，编辑前会先接管进 Docker（沿用原端口、原凭据），之后可随时还原。' : '');
      patModal(title, intro, fieldsHtml(fields, 'mnE_'), () => {
        const r = readFields(fields, 'mnE_');
        if (!r.ok) return r;
        if (!Object.keys(r.options).length) return { ok: false, err: '没有要修改的内容' };
        return { ok: true, options: Object.assign({ name: name }, r.options) };
      }, (o, pat) => runNodes(vpsId, '编辑节点', 'edit', o, pat), { warn: n.source !== 'docker' });
      return;
    }
    const intro = {
      remove: n.source === 'third' ? groupWarning(s, n, '删除会停用运行它的程序（不删除任何文件）。')
        : (n.source === 'host' ? '停止并删除这个宿主机服务及其配置；路由器上导入的同名节点一并删除。' : '删除 VPS 上的容器与配置，并关闭只为它放行的端口；路由器上导入的同名节点一并删除（仍在落地池中的会保留并提示）。'),
      takeover: n.source === 'third' ? groupWarning(s, n, '接管会用原端口、原凭据在 Docker 里重建，新容器可用后才停用原程序。')
        : '用原端口、原凭据在 Docker 里重建，新容器可用后才停用原服务；可随时还原。',
      restore: '删除托管容器（如有），重新启用并启动原来的服务、容器或进程。'
    }[act];
    patModal(title, intro, '', null, (o, pat) => runNodes(vpsId, title, act, { name: name }, pat), { warn: act !== 'restore' && n.source !== 'docker' });
  }
  function openNodeUpgrade(vpsId) {
    patModal('升级内核 · VPS #' + vpsId, '逐个以本版本固定的镜像重建容器并检查端口；失败的节点回到原镜像。', '', null,
      (o, pat) => runNodes(vpsId, '升级内核', 'upgrade', {}, pat));
  }
  async function importNode(vpsId, name, from) {
    try {
      await H.api.mutate('nezha_import', from === 'discovered' ? { vps_id: vpsId, nodes: [name], source: 'discovered' } : { vps_id: vpsId, nodes: [name] });
      toast('已导入 ' + name + '；请在「线路与分流」放入落地池后检查并生效');
      await refreshAfterTask();
    } catch (e) { showError(e); }
  }
  function bindNodes() {
    document.querySelectorAll('.btn-mn-add').forEach(b => b.addEventListener('click', () => openNodeAdd(Number(b.dataset.id))));
    document.querySelectorAll('.btn-mn-act').forEach(b => b.addEventListener('click', () => openNodeAct(Number(b.dataset.id), b.dataset.name, b.dataset.act)));
    document.querySelectorAll('.btn-mn-up').forEach(b => b.addEventListener('click', () => openNodeUpgrade(Number(b.dataset.id))));
    document.querySelectorAll('.btn-mn-imp').forEach(b => b.addEventListener('click', () => importNode(Number(b.dataset.id), b.dataset.name, b.dataset.from)));
  }

  function openDiscoverImport(vpsId) {
    const v = (S.nezha.vps || []).find(x => x.id === vpsId);
    const nodes = v && v.discovered ? v.discovered.nodes : [];
    openModal('导入已识别的节点',
      '<div class="card-sub" style="margin-bottom:10px;">勾选要导入的节点；导入后作为自建节点出现在「线路与分流」，需要再「检查并生效」。已导入的同名节点会被覆盖。</div>' +
      '<div class="field">' + nodes.map((n, i) => '<label class="check-pill block"><input type="checkbox" id="diN' + i + '"' + (n.imported ? '' : ' checked') + '><span>' +
        esc((NODE_PROTO_ZH[n.protocol] || n.protocol) + ' · 端口 ' + n.port + ' · ' + discSource(n.name) + ' · ' + (REGION_ZH[n.region] || n.region)) + (n.imported ? '（已导入）' : '') + '</span></label>').join('') + '</div>' +
      '<div class="field-err" id="diE" style="display:none;"></div>',
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="diGo">导入</button>',
      () => {
        $('diGo').addEventListener('click', async () => {
          const names = nodes.filter((n, i) => $('diN' + i).checked).map(n => n.name);
          if (!names.length) { const e = $('diE'); e.style.display = ''; e.textContent = '请至少选择一个节点'; return; }
          $('diGo').disabled = true;
          try {
            await H.api.mutate('nezha_import', { vps_id: vpsId, nodes: names, source: 'discovered' });
            closeModal(); toast('已导入 ' + names.length + ' 个节点；请在「线路与分流」放入落地池后检查并生效');
            await refreshAfterTask();
          } catch (e) { $('diGo').disabled = false; showError(e); }
        });
      });
  }

  function openDeploy(vpsId, preset) {
    preset = preset || {};
    const protos = capList('vps_protocols').length ? capList('vps_protocols') : ['hy2', 'vless-reality'];
    const vpsList = (S.nezha && S.nezha.vps) || [];
    const f = {
      vps_id: vpsId || (vpsList[0] && vpsList[0].id),
      protocol: preset.protocol && protos.indexOf(preset.protocol) >= 0 ? preset.protocol : protos[0],
      sni_mode: preset.sni ? 'custom' : 'auto', sni: preset.sni || '', dest: '',
      cdn_host: preset.cdn_host || '', path: preset.path || '',
      port: 443, node_name: '', region: 'HK', pat: ''
    };
    const touched = { sni: !!preset.sni, cdn_host: !!preset.cdn_host, path: !!preset.path };
    const isCdn = () => /-cdn$/.test(f.protocol);

    function errs() {
      const e = {};
      if (f.protocol === 'hy2' && f.sni_mode === 'custom') e.sni = validateHost(f.sni, { neutral: true });
      if (f.protocol === 'vless-reality') { e.sni = validateHost(f.sni); e.dest = /^[a-z0-9.-]+:\d{1,5}$/i.test(f.dest) ? [] : ['格式为 域名:端口']; }
      if (isCdn()) { e.cdn_host = validateHost(f.cdn_host, { neutral: true }); e.path = validatePath(f.path); }
      e.port = (f.port === 443 || (f.port >= 1024 && f.port <= 65535)) ? [] : ['端口须为 443 或 1024–65535'];
      e.node_name = /^[a-z0-9_]{1,24}$/.test(f.node_name) ? [] : ['1–24 位小写字母、数字或下划线'];
      return e;
    }
    function valid() { const e = errs(); return Object.keys(e).every(k => !e[k].length) && patOk(f.pat) && !!f.vps_id; }

    function draw() {
      const e = errs();
      const cdnProtos = protos.filter(p => /-cdn$/.test(p));
      $('modalBody').innerHTML =
        '<div class="grid-2">' +
          '<div class="field"><label class="field-label" for="dVps">目标 VPS</label><select class="select" id="dVps">' +
            vpsList.map(v => '<option value="' + esc(v.id) + '"' + (v.id === f.vps_id ? ' selected' : '') + '>#' + esc(v.id) + (v.name ? ' ' + esc(v.name) : '') + '</option>').join('') + '</select></div>' +
          '<div class="field"><label class="field-label" for="dProto">协议</label><select class="select" id="dProto">' +
            protos.filter(p => !/-cdn$/.test(p)).map(p => '<option value="' + p + '"' + (p === f.protocol ? ' selected' : '') + '>' + esc(PROTO_ZH[p] || p) + '</option>').join('') +
            (cdnProtos.length ? '<option value="' + (isCdn() ? f.protocol : cdnProtos[0]) + '"' + (isCdn() ? ' selected' : '') + '>VLESS + TLS 经 CDN</option>' : '') +
          '</select></div>' +
        '</div>' +
        '<div class="grid-3">' +
          '<div class="field"><label class="field-label" for="dPort">端口</label><input class="input mono" id="dPort" inputmode="numeric" value="' + esc(f.port) + '" autocomplete="off">' + errList(e.port) + '</div>' +
          '<div class="field"><label class="field-label" for="dName">节点名</label><input class="input mono" id="dName" value="' + esc(f.node_name) + '" placeholder="例如 hk2" autocomplete="off">' + (f.node_name ? errList(e.node_name) : '') + '</div>' +
          '<div class="field"><label class="field-label" for="dRegion">地区</label><select class="select" id="dRegion">' +
            REGION_CODES.map(r => '<option value="' + r + '"' + (r === f.region ? ' selected' : '') + '>' + esc(REGION_ZH[r] || r) + '</option>').join('') + '</select></div>' +
        '</div>' +
        (f.protocol === 'hy2'
          ? '<div class="field"><span class="field-label">hy2 伪装 SNI</span><div class="check-grid">' +
              '<label class="check-pill"><input type="radio" name="sniMode" value="auto"' + (f.sni_mode === 'auto' ? ' checked' : '') + '> 自动（推荐）</label>' +
              '<label class="check-pill"><input type="radio" name="sniMode" value="custom"' + (f.sni_mode === 'custom' ? ' checked' : '') + '> 自定义</label></div>' +
              (f.sni_mode === 'custom'
                ? '<input class="input' + (touched.sni ? (e.sni.length ? ' is-err' : ' is-ok') : '') + '" id="dSni" style="margin-top:8px;" placeholder="例如 static.example.com" value="' + esc(f.sni) + '" autocomplete="off">' +
                  (touched.sni ? errList(e.sni) : '') +
                  '<div class="field-hint">规则与部署脚本一致：全小写 · 至少两级 · 每级 1–63 · 总长 ≤ 253 · 不能是 IP · 不含 proxy / vpn 等非中性词</div>'
                : '') + '</div>'
          : '') +
        (f.protocol === 'vless-reality'
          ? '<div class="grid-2">' +
              '<div class="field"><label class="field-label" for="dSni">伪装 SNI</label><input class="input" id="dSni" value="' + esc(f.sni) + '" placeholder="www.example.com" autocomplete="off">' + (touched.sni ? errList(e.sni) : '') + '</div>' +
              '<div class="field"><label class="field-label" for="dDest">伪装目标（域名:端口）</label><input class="input mono" id="dDest" value="' + esc(f.dest) + '" placeholder="www.example.com:443" autocomplete="off"></div>' +
            '</div>'
          : '') +
        (isCdn()
          ? '<div class="notice" style="margin-bottom:14px;"><span>流量路径：客户端 → CDN（TLS）→ VPS 源站（TLS）。CDN 侧需开启代理并启用回源 TLS 校验；VPS 防火墙由你自行管理。</span></div>' +
            '<div class="field"><span class="field-label">传输方式</span><div class="check-grid">' +
              cdnProtos.map(p => '<label class="check-pill"><input type="radio" name="dTr" value="' + p + '"' + (p === f.protocol ? ' checked' : '') + '> ' + (p.indexOf('xhttp') >= 0 ? 'XHTTP' : 'WebSocket') + '</label>').join('') +
            '</div></div>' +
            '<div class="grid-2">' +
              '<div class="field"><label class="field-label" for="dCdn">CDN 接入域名（自有域名）</label>' +
                '<input class="input' + (touched.cdn_host ? (e.cdn_host.length ? ' is-err' : ' is-ok') : '') + '" id="dCdn" placeholder="edge.example.com" value="' + esc(f.cdn_host) + '" autocomplete="off">' +
                (touched.cdn_host ? errList(e.cdn_host) : '') + '</div>' +
              '<div class="field"><label class="field-label" for="dPath">路径</label>' +
                '<input class="input mono' + (touched.path ? (e.path.length ? ' is-err' : ' is-ok') : '') + '" id="dPath" placeholder="/assets/v2" value="' + esc(f.path) + '" autocomplete="off">' +
                (touched.path ? errList(e.path) : '') + '</div>' +
            '</div>' +
            (hasCap('acme')
              ? '<div class="field-hint" style="margin-bottom:14px;">源站证书由 VPS 上的 ACME 签发，续期定时器在 VPS 上运行；也可在「自有域名证书」卡片中手动续期。</div>'
              : '')
          : '') +
        patField('dPat', f.pat) +
        '<div class="notice"><span>部署完成只会生成候选节点，不会自动应用；请到「线路与分流」加入落地池后再「检查并生效」。</span></div>';
      bind();
      syncBtn();
    }
    function syncBtn() { const b = $('dGo'); if (b) b.disabled = !valid(); }
    function bind() {
      $('dVps').addEventListener('change', (e) => { f.vps_id = Number(e.target.value); });
      $('dProto').addEventListener('change', (e) => { f.protocol = e.target.value; draw(); });
      $('dRegion').addEventListener('change', (e) => { f.region = e.target.value; });
      document.querySelectorAll('input[name="sniMode"]').forEach(r => r.addEventListener('change', () => { f.sni_mode = r.value; draw(); }));
      document.querySelectorAll('input[name="dTr"]').forEach(r => r.addEventListener('change', () => { f.protocol = r.value; draw(); }));
      [['dSni', 'sni'], ['dCdn', 'cdn_host'], ['dPath', 'path'], ['dDest', 'dest'], ['dName', 'node_name'], ['dPort', 'port']].forEach(([id, k]) => {
        const el = $(id); if (!el) return;
        el.addEventListener('input', () => { f[k] = k === 'port' ? Number(el.value) : el.value; syncBtn(); });
        el.addEventListener('change', () => { touched[k] = true; draw(); const n = $(id); if (n) n.focus(); });
      });
      $('dPat').addEventListener('input', (e) => { f.pat = e.target.value; syncBtn(); });
    }

    openModal('一键部署自建节点', '',
      '<button type="button" class="btn" id="dCancel">取消</button><button type="button" class="btn primary" id="dGo" disabled>开始部署</button>',
      () => {
        draw();
        $('dCancel').addEventListener('click', closeModal);
        $('dGo').addEventListener('click', () => {
          const p = { vps_id: f.vps_id, protocol: f.protocol, port: f.port, node_name: f.node_name, region: f.region, pat: f.pat };
          if (f.protocol === 'hy2') p.sni = f.sni_mode === 'custom' ? f.sni : '';
          if (f.protocol === 'vless-reality') { p.sni = f.sni; p.dest = f.dest; }
          if (isCdn()) { p.cdn_host = f.cdn_host; p.path = f.path; }
          f.pat = '';
          closeModal();
          runTask('部署 #' + p.vps_id + ' ' + (PROTO_ZH[p.protocol] || p.protocol), 'task_start_vps_deploy', p).catch(showError);
        });
      }, () => { f.pat = ''; });
  }

  /* ---------------------------------------------------------------- 15. VPS cleanup (capabilities.vps_cleanup) */
  const CLEAN_PROTO = { hysteria2: 'hysteria2', 'vless-reality': 'vless-reality', 'vless-ws-tls': 'vless-ws-tls' };
  function openCleanup(vpsId) {
    const v = S.nezha.vps.find(x => x.id === vpsId) || S.nezha.vps[0];
    const managed = v.managed.filter(p => CLEAN_PROTO[p]);
    let mode = 'remove', proto = managed[0] || 'hysteria2', pat = '';
    function draw() {
      $('modalBody').innerHTML =
        '<div class="field"><span class="field-label">清理目标</span><div class="mono" style="font-size:13px;">#' + esc(v.id) +
          ' · 受管服务：' + esc(managed.length ? managed.map(p => PROTO_ZH[p] || p).join('、') : '无') + '</div></div>' +
        '<div class="field"><span class="field-label">清理方式</span>' +
          '<label class="check-pill block' + (mode === 'remove' ? ' sel' : '') + '" style="margin-bottom:8px;"><input type="radio" name="cm" value="remove"' + (mode === 'remove' ? ' checked' : '') + '>' +
            '<span><strong class="mono">--remove</strong> 停止单个协议服务并删除 HomeNet 写入的配置<span class="opt-desc">保留已安装的二进制，之后可快速重新部署</span></span></label>' +
          '<label class="check-pill block danger-sel' + (mode === 'uninstall' ? ' sel' : '') + '"><input type="radio" name="cm" value="uninstall"' + (mode === 'uninstall' ? ' checked' : '') + '>' +
            '<span><strong class="mono">--uninstall</strong> 额外卸载二进制、服务单元与证书续期定时器<span class="opt-desc">VPS 恢复到部署前状态</span></span></label></div>' +
        (mode === 'remove'
          ? '<div class="field"><label class="field-label" for="cmProto">要移除的协议</label><select class="select" id="cmProto">' +
              Object.keys(CLEAN_PROTO).map(p => '<option value="' + p + '"' + (p === proto ? ' selected' : '') + '>' + esc(PROTO_ZH[p] || p) + '</option>').join('') + '</select></div>'
          : '') +
        '<div class="notice amber"><span><strong>请注意：</strong><ul>' +
          '<li>清理<strong>不会自动应用</strong>路由器策略；</li>' +
          '<li>路由器上引用该 VPS 的节点<strong>不会被删除</strong>，请在「线路与分流」手动移除后再「检查并生效」；</li>' +
          '<li>不会修改 VPS 或路由器的<strong>防火墙</strong>规则，已放行的端口需自行关闭。</li></ul></span></div>' +
        patField('cmPat', pat) +
        '<div class="field" style="margin-top:14px;"><label class="field-label" for="cmId">输入 VPS ID <span class="mono">' + esc(v.id) + '</span> 以确认</label>' +
          '<input class="input" id="cmId" inputmode="numeric" autocomplete="off" placeholder="' + esc(v.id) + '"></div>';
      document.querySelectorAll('input[name="cm"]').forEach(r => r.addEventListener('change', () => { mode = r.value; const t = $('cmId').value; draw(); $('cmId').value = t; sync(); }));
      const ps = $('cmProto'); if (ps) ps.addEventListener('change', () => { proto = ps.value; });
      $('cmPat').addEventListener('input', (e) => { pat = e.target.value; sync(); });
      $('cmId').addEventListener('input', sync);
      sync();
    }
    function sync() {
      const b = $('cmGo'); if (!b) return;
      const ok = $('cmId').value.trim() === String(v.id) && patOk(pat);
      b.disabled = !ok;
      b.textContent = mode === 'uninstall' ? '卸载 #' + v.id : '移除 #' + v.id;
    }
    openModal('清理 VPS 部署', '',
      '<button type="button" class="btn" id="cmCancel">取消</button><button type="button" class="btn danger" id="cmGo" disabled>移除</button>',
      () => {
        draw();
        $('cmCancel').addEventListener('click', closeModal);
        $('cmGo').addEventListener('click', () => {
          const p = { vps_id: v.id, mode: mode, protocol: proto, confirm: $('cmId').value.trim(), pat: pat };
          pat = '';
          closeModal();
          runTask('清理 #' + v.id + '（--' + mode + '）', 'task_start_vps_cleanup', p, {
            onDone: (snap) => { if (snap.state === 'ok') toast('清理完成 · 请手动删除路由器上引用该 VPS 的节点'); }
          }).catch(showError);
        });
      }, () => { pat = ''; });
  }

  /* ---------------------------------------------------------------- 16. CA fingerprint (write-only, per node) */
  /* Per-node credential form (secret_set type node replaces the whole
     credential). The optional ca_sha256 pin is offered only for protocols
     listed in capabilities.ca_fingerprint_protocols (anytls / vless-ws-tls;
     never hysteria2, whose fingerprint already is the pin, nor reality).
     Every value is write-only: inputs are password fields cleared on close. */
  const NODE_FORM = {
    'vless-reality': [['uuid', 'UUID', 1, 1], ['public_key', 'Reality 公钥', 1, 1], ['short_id', 'Short ID（可选）', 0, 1], ['sni', 'SNI', 0, 0]],
    anytls: [['password', '密码', 1, 1], ['sni', 'SNI（可选）', 0, 0]],
    hysteria2: [['password', '密码', 1, 1], ['fingerprint', '证书指纹（必填，64 位十六进制）', 1, 1], ['sni', 'SNI（可选）', 0, 0]],
    'vless-ws-tls': [['uuid', 'UUID', 1, 1], ['host', 'Host 域名', 1, 0], ['path', '路径', 1, 0], ['sni', 'SNI（可选）', 0, 0]]
  };
  /* NODE_PROTO_ZH (defined with the discovery list above) names self-node protocols everywhere on this page */
  function openCaReplace() {
    const nodes = S.secrets.filter(s => s.type === 'node');
    const pinProtos = capList('ca_fingerprint_protocols');
    let proto = 'anytls';
    const val = (id) => { const el = $(id); return el ? el.value.trim() : ''; };
    function fieldsHtml() {
      return [['server', '服务器地址', 1, 0], ['port', '端口', 1, 0]].concat(NODE_FORM[proto]).map(f =>
        '<div class="field"><label class="field-label" for="nf_' + f[0] + '">' + esc(f[1]) + '</label>' +
          '<input class="input' + (f[3] ? ' mono' : '') + '" id="nf_' + f[0] + '" type="' + (f[3] ? 'password' : 'text') + '" autocomplete="off"></div>').join('') +
        (proto === 'vless-reality' ? '<div class="field"><label class="field-label" for="nf_mlkem">后量子密钥交换（ML-KEM）</label><select class="select" id="nf_mlkem"><option value="on">开启（Xray 25 及以上服务端，推荐）</option><option value="off">关闭（仅很老的 Xray 1.8 服务端）</option></select>' +
          '<div class="field-hint">Xray 26.9.8 起服务端要求开启；开启需要代理内核 1.19.9 及以上。</div></div>' : '') +
        (proto === 'vless-ws-tls' ? '<div class="field"><label class="field-label" for="nf_transport">传输</label><select class="select" id="nf_transport"><option value="ws">WebSocket</option><option value="xhttp">XHTTP</option></select></div>' : '') +
        (pinProtos.indexOf(proto) >= 0
          ? '<div class="field" id="caField"><label class="field-label" for="caInp">CA 指纹 ca_sha256（可选）</label>' +
              '<input class="input mono" id="caInp" type="password" autocomplete="off" placeholder="64 位十六进制，可含冒号">' +
              '<div class="field-hint">只写：保存后界面只显示「已配置」，不会回显任何字符。</div><div class="field-err" id="caErr" style="display:none;"></div></div>'
          : '<div class="field-hint" id="caNa">' + esc(NODE_PROTO_ZH[proto]) + ' 不使用 CA 指纹（' + (proto === 'hysteria2' ? '证书指纹即固定项' : '无证书链') + '）。</div>');
    }
    function caOk() {
      const raw = val('caInp').replace(/:/g, '').toLowerCase();
      return { raw: raw, ok: !raw || /^[0-9a-f]{64}$/.test(raw) };
    }
    function draw() {
      $('nfFields').innerHTML = fieldsHtml();
      const inp = $('caInp');
      if (inp) inp.addEventListener('input', () => {
        const c = caOk(), e = $('caErr');
        e.style.display = c.ok ? 'none' : 'block';
        e.textContent = '格式应为 64 位十六进制（当前 ' + c.raw.length + ' 位）';
        inp.classList.toggle('is-err', !c.ok);
      });
    }
    openModal('录入节点凭据',
      '<div class="notice" style="margin-bottom:12px;"><span>重新录入整条节点凭据（经 <span class="mono">secret_set</span> 写入路由器，覆盖原值）。所有字段只写不回显；可选的 <span class="mono">ca_sha256</span> 用于固定自签或私有 CA。</span></div>' +
      '<div class="field"><label class="field-label" for="caRef">节点凭据</label><select class="select" id="caRef">' +
        nodes.map(s => '<option value="' + esc(s.ref) + '">' + esc(s.ref) + '</option>').join('') + '</select></div>' +
      '<div class="field"><label class="field-label" for="nfProto">协议</label><select class="select" id="nfProto">' +
        Object.keys(NODE_FORM).map(k => '<option value="' + k + '"' + (k === proto ? ' selected' : '') + '>' + esc(NODE_PROTO_ZH[k]) + '</option>').join('') + '</select></div>' +
      '<div id="nfFields"></div><div id="nfErr"></div>',
      '<button type="button" class="btn" id="caCancel">取消</button><button type="button" class="btn primary" id="nfSave">保存凭据</button>',
      () => {
        draw();
        $('nfProto').addEventListener('change', (e) => { proto = e.target.value; draw(); });
        $('caCancel').addEventListener('click', closeModal);
        $('nfSave').addEventListener('click', async () => {
          const c = caOk();
          const f = { protocol: proto };
          ['server', 'port'].concat(NODE_FORM[proto].map(x => x[0]), proto === 'vless-ws-tls' ? ['transport'] : []).forEach(k => { const v = val('nf_' + k); if (v) f[k] = v; });
          if (proto === 'vless-reality' && val('nf_mlkem') === 'off') f.mlkem = 'off'; /* v2.2.0: absent = on */
          const miss = [['server', 1], ['port', 1]].concat(NODE_FORM[proto].map(x => [x[0], x[2]])).filter(x => x[1] && !f[x[0]]);
          if (miss.length || !c.ok) { $('nfErr').innerHTML = '<div class="field-err">' + (miss.length ? '请填写必填字段' : 'CA 指纹格式不正确') + '</div>'; return; }
          if (c.raw && pinProtos.indexOf(proto) >= 0) f.ca_sha256 = c.raw;
          try {
            await H.api.mutate('secret_set', { ref: $('caRef').value, type: 'node', fields: f });
            closeModal();
            toast('节点凭据已保存（只写，不回显）');
            try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
            render();
          } catch (e) { $('nfErr').innerHTML = errNotice(e); }
        });
      }, () => { document.querySelectorAll('#modalBody input').forEach(i => { i.value = ''; }); });
  }

  /* ---------------------------------------------------------------- 17. PAGE maintenance */
  /* ACME status: derived from capabilities.acme, the intent's own-domain
     configuration (CDN host names of the node export) and the latest
     task_start_acme_renew result read through task_status. There is no
     status.acme call. */
  function acmeView() {
    if (!hasCap('acme')) return null;
    const hosts = [];
    ((S.nezha && S.nezha.vps) || []).forEach(v => (v.hosts || []).forEach(h => hosts.push({ vps_id: v.id, host: h })));
    const r = S.lastRenew;
    let state = '未检查', cls = '';
    if (r) {
      if (r.state === 'ok') { state = '上次续期成功'; cls = 'green'; }
      else { state = '上次续期失败' + (r.reason ? ' · ' + reasonText(r.reason) : ''); cls = 'amber'; }
    }
    return { hosts: hosts, state: state, cls: cls, last: r };
  }

  /* v1.5.0: console entry (dedicated web instance on its own port; the LuCI
     web server is never touched). Shown with capability web_config. */
  function webUrl(port) {
    const h = location.hostname;
    const host = /:/.test(h) && !/^\[/.test(h) ? '[' + h + ']' : h;
    return 'http://' + host + ':' + port + '/';
  }
  /* v2.0.0: weekly GeoIP / GeoSite (+ LightGBM) refresh through the core controller */
  const REFRESH_ZH = { ok: '已更新', failed: '失败', skipped: '跳过' };
  const REFRESH_REASON_ZH = { core_not_running: '代理内核未运行', controller_unreachable: '控制器不可达', download_failed: '下载失败（可能没有可用的出口）', busy: '有其他事务正在运行', unmanaged: '未接管' };
  function refreshCard() {
    const d = S.status && S.status.data_refresh;
    if (!hasCap('data_refresh') || !d) return '';
    const l = d.last, bad = l && l.reason && l.reason !== 'unmanaged';
    return '<section class="card" id="cardRefresh"><div class="card-head"><div><div class="card-title-row"><h2 class="card-title">地理数据与模型更新</h2>' +
        '<span class="pill ' + (bad ? 'amber' : l ? 'green' : '') + '" id="refreshState">' + (bad ? '上次失败' : l ? '正常' : '尚未运行') + '</span></div>' +
        '<div class="card-sub">经代理内核控制器更新 GeoIP / GeoSite（Smart 内核且开启 LightGBM 时含模型），内核不重启、网络不中断；失败时保留现有文件，不会反复重试</div>' +
        '<div class="card-sub" id="refreshLast">' + (l ? '上次 ' + esc(fmtAt(l.at)) + ' · GeoIP/GeoSite ' + esc(REFRESH_ZH[l.geo] || l.geo) + ' · LightGBM ' + esc(REFRESH_ZH[l.lgbm] || l.lgbm) +
          (bad ? ' · ' + esc(REFRESH_REASON_ZH[l.reason] || l.reason) : '') : '尚无记录') + ' · 每周自动更新：' + (d.scheduled ? '已开启' : '未开启') + '</div></div>' +
        '<div class="item-actions"><button type="button" class="btn sm" id="btnRefreshNow">立即更新</button></div></div></section>';
  }

  function webCard() {
    const w = S.web;
    if (!w) return '';
    const on = w.present && w.enabled;
    return '<section class="card" id="cardWeb"><div class="card-head"><div><div class="card-title-row"><h2 class="card-title">控制台入口</h2>' +
        '<span class="pill ' + (on ? (w.running ? 'green' : 'amber') : '') + '" id="webState">' + (!w.present ? '未安装' : on ? (w.running ? '已启用' : '已启用 · 未运行') : '已关闭') + '</span></div>' +
        '<div class="card-sub">独立控制台在局域网地址的单独端口上提供与本页相同的界面；关闭后仍可在路由器管理界面中使用' +
          (on ? ' · 地址 <span class="mono">' + esc(webUrl(w.port)) + '</span>' : '') + '</div></div>' +
        (w.present ? '<div class="item-actions"><button type="button" class="btn sm" id="btnWebCfg">设置</button></div>' : '') + '</div></section>';
  }
  function openWebCfg() {
    const w = S.web;
    const used = (w.reserved_ports || []).filter(p => p !== w.port);
    openModal('控制台入口',
      '<div class="notice" style="margin-bottom:14px;"><span>只修改独立控制台自己的服务，不影响路由器管理界面、网络与代理。保存后该服务会重启；若你正通过它访问本页，连接会中断，请改用新地址。</span></div>' +
      fieldHtml('webEn', { label: '启用独立控制台', t: 'bool' }, w.enabled) +
      fieldHtml('webPort', { label: '端口', t: 'int', min: 1024, max: 65535, hint: '1024–65535；不能与 80、443、代理内核控制器或已用端口相同' }, w.port),
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="webSave">保存</button>',
      () => {
        $('webSave').addEventListener('click', async () => {
          const en = fieldRead('webEn', { t: 'bool' }).v, pr = fieldRead('webPort', { t: 'int', min: 1024, max: 65535 });
          const errEl = $('webPortE');
          const bad = pr.err || (used.indexOf(pr.v) >= 0 ? '该端口已被占用或保留' : '');
          errEl.style.display = bad ? '' : 'none'; errEl.textContent = bad;
          if (bad) return;
          $('webSave').disabled = true;
          try {
            await H.api.mutate('web_config_set', { enabled: en, port: pr.v });
            S.web = Object.assign({}, w, { enabled: en, port: pr.v, running: en });
            closeModal(); render();
            toast(en ? '已保存，控制台地址：' + webUrl(pr.v) : '已关闭独立控制台');
          } catch (e) {
            $('webSave').disabled = false;
            if (e.code === 'E_VALIDATION') { errEl.style.display = ''; errEl.textContent = '该端口不可用（超出范围或与已用端口冲突）'; } else showError(e);
          }
        });
      });
  }

  /* v1.6.0 PR G: adoption of the router's own proxy plugin configuration
     (adopt_preview -> per-item sign-off -> task_start_adopt). The preview
     carries no URL / domain / IP: sources are hash prefixes. */
  const ADOPT_ST = { carry: ['green', '迁移'], approx: ['amber', '近似迁移'], builtin: ['', '已内置'], unused: ['', '未使用'], injected: ['', '插件注入'], drop: ['red', '不迁移'], ok: ['green', '满足'], bad: ['red', '不满足'] };
  const ADOPT_CODE_ZH = {
    self_hosted_nodes: '自建节点由订阅文件提供（经前置拨号），v4 自建节点需在凭据库中录入',
    unsupported_url: '订阅地址不是 https',
    unsupported_provider: '规则集类型或格式不受支持',
    rule_set_dropped: '引用的规则集未迁移',
    unmapped_target: '去向策略组无法对应到 v4',
    unsupported_type: '规则类型不受支持',
    malformed: '规则格式无法识别',
    recreate_after_cutover: '接管后在「外部回连」中重新创建',
    self_hosted_groups: '只包含自建节点的策略组',
    router_self_proxy_kept: '路由器自身流量走代理的设置保持不变（接管不修改 router_self_proxy）',
    inline_proxies_no_subscription: '配置中的节点是展开后的内联节点，且代理插件中没有同名的订阅：请先在代理插件中添加该订阅，或改用「新建配置」',
    subscription_entry: '来自代理插件的订阅设置',
    no_upstream: '没有可迁移的上游订阅（可改用「新建配置」）',
    too_many_rules: '自定义规则超过上限',
    sensitive_not_isolated: 'AI / 高质量 IP 分流不再固定到自建落地，改为跟随代理组',
    custom_overwrite_disabled: '自定义覆写脚本将停用（已备份）',
    custom_dns_disabled: '自定义 DNS 服务器将停用（已备份）'
  };
  function adoptCode(c) { return ADOPT_CODE_ZH[c] || c; }
  function adoptPill(st) { const p = ADOPT_ST[st] || ['', st]; return '<span class="pill' + (p[0] ? ' ' + p[0] : '') + '">' + esc(p[1]) + '</span>'; }

  function adoptTable(head, rows) {
    return '<div class="table-wrap" style="margin-bottom:12px;"><table class="clean-table"><thead><tr>' + head.map(h => '<th>' + esc(h) + '</th>').join('') +
      '</tr></thead><tbody>' + rows.join('') + '</tbody></table></div>';
  }

  async function openAdopt() {
    let rep;
    try { rep = (await H.api.query('adopt_preview', {})).report; } catch (e) { showError(e); return; }
    const signs = (rep.signoff || []).map(c => ({ key: 's:' + c, text: adoptCode(c) }))
      .concat((rep.drops || []).filter(d => d.severity === 'signoff').map(d => ({ key: 'd:' + d.id, text: d.id + ' · ' + adoptCode(d.code) + (d.count > 1 ? '（' + d.count + '）' : '') })));
    const blockers = (rep.drops || []).filter(d => d.severity === 'blocker');
    const checked = {};
    const inv = rep.invariants || {};
    const body =
      (blockers.length
        ? '<div class="notice red" id="adoptBlockers" style="margin-bottom:12px;"><span><strong>阻断项：</strong>' + blockers.map(b => esc(b.id) + ' · ' + esc(adoptCode(b.code))).join('；') + '。解决后重新预览。</span></div>'
        : '<div class="notice green" style="margin-bottom:12px;"><span>没有阻断项 · 确认码 <span class="mono">' + esc(rep.confirm) + '</span></span></div>') +
      '<div class="card-sub" style="margin-bottom:6px;">关键开关</div>' +
      adoptTable(['开关', '当前值', '要求'], [
        '<tr><td class="mono">router_self_proxy</td><td class="mono">' + esc(inv.router_self_proxy || '—') + '</td><td>保持不变</td></tr>',
        '<tr><td class="mono">enable_redirect_dns</td><td class="mono">' + esc(inv.enable_redirect_dns || '—') + '</td><td class="nowrap">' + (inv.enable_redirect_dns_ok ? adoptPill('ok') : '接管后设为') + ' 2</td></tr>',
        '<tr><td>IPv6</td><td>' + (inv.ipv6 ? '开启' : '关闭') + '</td><td>保持不变</td></tr>']) +
      '<div class="card-sub" style="margin-bottom:6px;">上游订阅（' + (rep.subscriptions || []).length + '）</div>' +
      adoptTable(['名称', '来源', '处理'], (rep.subscriptions || []).map(s => '<tr><td class="nowrap">' + esc(s.name) + '</td><td class="mono">' + esc(s.src) + '</td><td>' + adoptPill(s.status) +
        (s.role ? ' ' + esc(ROLE_ZH[s.role] || s.role) : '') + (s.reason ? ' · ' + esc(adoptCode(s.reason)) : '') + '</td></tr>')) +
      '<div class="card-sub" style="margin-bottom:6px;">规则集（' + (rep.rule_sets || []).length + '）</div>' +
      adoptTable(['名称', '类型', '来源', '处理'], (rep.rule_sets || []).map(s => '<tr><td>' + esc(s.name) + '</td><td>' + esc(s.behavior || '—') + '</td><td class="mono">' + esc(s.src || '—') +
        '</td><td>' + adoptPill(s.status) + '</td></tr>')) +
      '<details class="adopt-more" style="margin-bottom:12px;"><summary><span>规则（' + (rep.rules || []).length + '）</span> · <span>策略组（' + (rep.groups || []).length + '）</span></summary>' +
        adoptTable(['#', '类型', '匹配', '去向', '处理'], (rep.rules || []).map(r => '<tr><td>' + esc(r.pos) + '</td><td>' + esc(r.type) + '</td><td class="mono">' + esc(r.match || '') +
          '</td><td>' + esc(r.target) + (r.v4 ? ' → ' + esc(r.v4) : '') + '</td><td>' + adoptPill(r.status) + (r.reason ? ' · ' + esc(adoptCode(r.reason)) : '') + '</td></tr>')) +
        adoptTable(['策略组', '类型', '对应', '处理'], (rep.groups || []).map(g => '<tr><td>' + esc(g.name) + '</td><td>' + esc(g.type) + '</td><td>' + esc(g.v4 === 'region' ? '地区组' : (g.v4 || '—')) +
          '</td><td>' + adoptPill(g.status) + '</td></tr>')) +
        adoptTable(['受管开关', '当前', '接管后'], (rep.uci_diff || []).map(u => '<tr><td class="mono">' + esc(u.key) + '</td><td class="mono">' + esc(u.from || '—') + '</td><td class="mono">' + esc(u.to) + '</td></tr>')) +
      '</details>' +
      (signs.length ? '<div class="card-sub" style="margin-bottom:6px;">逐项确认（' + signs.length + '）</div>' + signs.map((s, i) =>
        '<label class="check-pill block adopt-sign" style="margin-bottom:6px;"><input type="checkbox" data-k="' + esc(s.key) + '" id="adoptSign' + i + '"><span>' + esc(s.text) + '</span></label>').join('') : '') +
      '<label class="check-pill block danger-sel" id="adoptWinWrap" style="margin:10px 0 0;"><input type="checkbox" id="adoptWin"><span>我确认现在是维护窗口：接管会重启代理插件，全屋 DNS 与网络会中断约 10–40 秒；失败会自动恢复原配置</span></label>';
    openModal('接管现有配置 · 预览', body,
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="adoptGo" disabled>确认接管</button>',
      () => {
        const go = $('adoptGo');
        const upd = () => {
          const all = signs.every(s => checked[s.key]);
          go.disabled = !!blockers.length || !all || !$('adoptWin').checked;
        };
        document.querySelectorAll('.adopt-sign input').forEach(el => el.addEventListener('change', () => {
          checked[el.dataset.k] = el.checked; el.closest('label').classList.toggle('sel', el.checked); upd();
        }));
        $('adoptWin').addEventListener('change', (ev) => { $('adoptWinWrap').classList.toggle('sel', ev.target.checked); upd(); });
        go.addEventListener('click', () => {
          go.disabled = true;
          closeModal();
          runTask('接管现有配置（task_start_adopt）', 'task_start_adopt', { confirm: rep.confirm }, {
            onDone: (snap) => { if (snap.state === 'ok') toast('已接管：现在由本工具管理'); else toast('接管未完成，已恢复原配置：' + (snap.reason ? reasonText(snap.reason) : (snap.result_code || snap.state))); }
          }).catch(showError);
        });
      });
  }

  function renderMaintenance() {
    const nz = S.nezha || { vps: [], lkg_at: '—', configured: false };
    const c = caps();
    const ac = acmeView();
    const cleanupOn = hasCap('vps_cleanup');
    const pinCount = S.secrets.filter(s => s.type === 'node').length;

    $('viewHost').innerHTML =
      '<div class="stack">' +
        (!c
          ? '<div class="notice" id="noCapsNotice"><span>路由器上的 homenet 软件包版本过旧（需要接口版本 3）：请先升级 homenet，部署、清理、证书续期、CA 指纹与网络预设入口已隐藏。</span></div>'
          : '') +

        nezhaCard() +
        '<section class="card"><div class="card-head"><div><h2 class="card-title">VPS 节点同步与一键部署</h2>' +
            '<div class="card-sub">日常拉取仅用只读 PAT；部署使用一次性 PAT 内存直传 · 最近拉取 ' + esc(nz.lkg_at) + '</div></div>' +
            '<div class="item-actions"><button type="button" class="btn sm" id="btnPull">立即拉取状态</button>' +
            '<button type="button" class="btn primary sm" id="btnDeploy"' + (nz.vps.length ? '' : ' disabled') + '>+ 一键部署</button></div></div>' +
          (nz.vps.length ? '' : '<div class="card-sub">' + (nz.configured ? '白名单内暂无服务器。' : '尚未配置节点面板，或尚未拉取。') + '</div>') +
          '<div class="row-list">' + nz.vps.map(v =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span class="dot ' + (v.status === 'online' ? 'green' : 'red') + '"></span>' +
              '<span>#' + esc(v.id) + (v.name ? ' ' + esc(v.name) : '') + '</span><span class="pill ' + (v.status === 'online' ? 'green' : 'amber') + '">' + (v.status === 'online' ? '在线' : '离线') + '</span></div>' +
              '<div class="item-meta">' + esc(v.load) + ' · 受管服务：' + esc(v.managed.length ? v.managed.map(p => PROTO_ZH[p] || p).join('、') : '无') + '</div>' +
              (hasCap('vps_nodes') ? nodesBlock(v) : discoveredBlock(v)) + '</div>' +
              '<div class="item-actions">' + (hasCap('vps_discover') ? '<button type="button" class="btn ghost sm btn-disc" data-id="' + esc(v.id) + '">识别已有节点</button>' : '') +
                (hasCap('vps_nodes') ? '' : '<button type="button" class="btn sm btn-dep" data-id="' + esc(v.id) + '">部署</button>' +
                  (cleanupOn ? '<button type="button" class="btn ghost danger-text sm btn-cln" data-id="' + esc(v.id) + '">清理</button>' : '')) +
              '</div></div>').join('') + '</div>' +
        '</section>' +

        (ac
          ? '<section class="card" id="cardAcme"><div class="card-head"><div><div class="card-title-row"><h2 class="card-title">自有域名证书（ACME）</h2>' +
                '<span class="pill' + (ac.cls ? ' ' + ac.cls : '') + '" id="acmeState">' + esc(ac.state) + '</span></div>' +
                '<div class="card-sub">CDN 源站证书由 VPS 上的定时器自动续期；此处可手动触发一次续期</div>' +
                '<div class="card-sub" id="acmeScope">状态为本次会话内最近一次续期结果；刷新页面后清空</div></div></div>' +
              (ac.hosts.length
                ? '<div class="row-list">' + ac.hosts.map((h, i) =>
                    '<div class="item-row"><div class="item-main"><div class="item-title"><span class="mono">' + esc(h.host) + '</span></div>' +
                      '<div class="item-meta">VPS #' + esc(h.vps_id) + (ac.last && ac.last.at ? ' · 本次会话内最近一次续期结果：' + esc(ac.last.result_code || ac.last.state) + '（' + esc(ac.last.at) + '）' : '') + '</div></div>' +
                      '<div class="item-actions"><button type="button" class="btn sm btn-renew" data-idx="' + i + '">立即续期</button></div></div>').join('') + '</div>'
                : '<div class="card-sub">尚无使用自有域名的 CDN 节点；部署「VLESS + TLS 经 CDN」后会出现在这里。</div>') +
            '</section>'
          : '') +

        (hasCap('ca_fingerprint')
          ? '<section class="card" id="cardCa"><div class="card-head"><div><h2 class="card-title">节点 CA 指纹（可选）</h2>' +
                '<div class="card-sub">节点使用自签或私有 CA 时，在节点凭据中写入 ca_sha256 以固定 TLS 证书；只写不回显</div></div>' +
                '<div class="item-actions"><button type="button" class="btn sm" id="btnCaReplace"' + (pinCount ? '' : ' disabled') + '>录入节点凭据</button></div></div>' +
              '<div class="card-sub">支持的协议：' + esc(capList('ca_fingerprint_protocols').map(p => NODE_PROTO_ZH[p] || p).join('、') || '—') + '</div>' +
            '</section>'
          : '') +

        '<section class="card"><div class="card-head"><div><h2 class="card-title">快照与回滚</h2><div class="card-sub">回滚会重启代理内核，断网约 13–19 秒</div></div></div>' +
          (S.snapshots.length ? '' : '<div class="card-sub">暂无快照。</div>') +
          '<div class="row-list">' + S.snapshots.map(s =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span class="mono">' + esc(s.id) + '</span></div>' +
              '<div class="item-meta">' + esc(s.at) + '</div></div>' +
              '<div class="item-actions"><button type="button" class="btn sm btn-rb" data-id="' + esc(s.id) + '">回滚到此</button></div></div>').join('') + '</div>' +
        '</section>' +
        refreshCard() +
        webCard() +
        secretsCard() +
        techDetails() +
      '</div>';

    $('btnPull').addEventListener('click', () => runTask('拉取节点状态', 'task_start_nezha_pull', {}).catch(showError));
    /* v2.3.0: new nodes are Docker-managed; the host install stays only for routers without vps_nodes */
    $('btnDeploy').addEventListener('click', () => hasCap('vps_nodes') && nz.vps.length ? openNodeAdd(nz.vps[0].id) : openDeploy());
    document.querySelectorAll('.btn-dep').forEach(b => b.addEventListener('click', () => hasCap('vps_nodes') ? openNodeAdd(Number(b.dataset.id)) : openDeploy(Number(b.dataset.id))));
    document.querySelectorAll('.btn-cln').forEach(b => b.addEventListener('click', () => openCleanup(Number(b.dataset.id))));
    document.querySelectorAll('.btn-disc').forEach(b => b.addEventListener('click', () => openDiscover(Number(b.dataset.id))));
    document.querySelectorAll('.btn-disc-imp').forEach(b => b.addEventListener('click', () => openDiscoverImport(Number(b.dataset.id))));
    bindNodes(); /* v2.3.0 */
    document.querySelectorAll('.btn-renew').forEach(b => b.addEventListener('click', () => openRenew(ac.hosts[Number(b.dataset.idx)])));
    const cr = $('btnCaReplace'); if (cr) cr.addEventListener('click', openCaReplace);
    document.querySelectorAll('.btn-rb').forEach(b => b.addEventListener('click', () => openRollback(b.dataset.id)));
    $('btnNezhaCfg').addEventListener('click', openNezhaCfg);
    const wc = $('btnWebCfg'); if (wc) wc.addEventListener('click', openWebCfg);
    const rn = $('btnRefreshNow'); if (rn) rn.addEventListener('click', () => runTask('更新地理数据与模型', 'task_start_data_refresh', {}, {
      onDone: (snap) => toast(snap.state === 'succeeded' || snap.result_code === 'DATA_REFRESH_OK' ? '地理数据已更新' : '更新未完成，现有文件保持不变' + (snap.reason ? '：' + (REFRESH_REASON_ZH[snap.reason] || snap.reason) : ''))
    }).catch(showError));
    document.querySelectorAll('.btn-sdel').forEach(b => b.addEventListener('click', () => openSecretDelete(b.dataset.ref)));
  }

  /* v1.4 B3: Nezha panel settings (0 B Go). Source of truth = intent_get
     (nezha section) + secret_list metadata. The panel URL and the read-only
     token are write-only: an empty field keeps the stored value and sends
     nothing. tools is shown, never edited. */
  function nezhaCard() {
    const n = S.draft.nezha || { enabled: false, vps_whitelist: [] };
    const url = n.panel_ref ? secretOf(n.panel_ref) : null, tok = n.pat_ref ? secretOf(n.pat_ref) : null;
    const st = (s) => !s ? '未设置' : (s.configured ? '已保存' + (s.host_masked ? ' · ' + esc(s.host_masked) : '') + (s.fp ? ' · #' + esc(s.fp) : '') : '<span style="color:var(--red);">引用的凭据不存在</span>');
    return '<section class="card" id="cardNezha"><div class="card-head" style="margin-bottom:0;"><div><div class="card-title-row"><h2 class="card-title">节点面板设置</h2>' +
        '<span class="pill ' + (n.enabled ? 'green' : '') + '">' + (n.enabled ? '已启用' : '未启用') + '</span></div>' +
        '<div class="card-sub">面板地址：' + st(url) + ' · 只读令牌：' + st(tok) + ' · 服务器白名单：' + esc(n.vps_whitelist.length ? n.vps_whitelist.join('、') : '—') + '</div></div>' +
        '<div class="item-actions"><button type="button" class="btn sm" id="btnNezhaCfg">编辑</button></div></div></section>';
  }

  function openNezhaCfg() {
    const n = S.draft.nezha;
    const tools = (n.tools || (S.enums && S.enums.nezha_tools) || []);
    const spec = [
      { k: 'enabled', label: '启用节点面板同步', t: 'bool', hint: '启用后需同时配置面板地址与只读令牌' },
      { k: 'vps_whitelist', label: '服务器 ID 白名单（每行一个正整数，最多 16 个）', t: 'lines' }
    ];
    const has = (ref) => !!ref && secretOf(ref).configured;
    openModal('节点面板设置',
      '<div class="notice" style="margin-bottom:14px;"><span>面板地址与只读令牌只写不回显：留空表示沿用已保存的值，不会发送。修改写入草稿，需「检查并生效」。</span></div>' +
      fieldHtml('nz0', spec[0], n.enabled) +
      '<div class="field"><label class="field-label" for="nzUrl">面板地址（https://…）' + (has(n.panel_ref) ? '；已保存，留空沿用' : '') + '</label>' +
        '<input class="input mono" id="nzUrl" spellcheck="false" autocomplete="off" placeholder="' + (has(n.panel_ref) ? '已保存（不显示）' : '以 https:// 开头的面板地址') + '">' +
        '<div class="field-err" id="nzUrlE" style="display:none;"></div></div>' +
      '<div class="field"><label class="field-label" for="nzTok">只读令牌（PAT）' + (has(n.pat_ref) ? '；已保存，留空沿用' : '') + '</label>' +
        '<input class="input mono" id="nzTok" type="password" spellcheck="false" autocomplete="off" placeholder="' + (has(n.pat_ref) ? '已保存（不显示）' : '') + '">' +
        '<div class="field-err" id="nzTokE" style="display:none;"></div></div>' +
      fieldHtml('nz1', spec[1], n.vps_whitelist.map(String)) +
      '<div class="field"><span class="field-label">允许调用的只读工具（只读显示）</span><div>' + (tools.length ? tools.map(x => '<span class="pill mono">' + esc(x) + '</span>').join(' ') : '—') + '</div></div>',
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="nzSave">保存到草稿</button>',
      () => $('nzSave').addEventListener('click', () => saveNezhaCfg(spec).catch((e) => { $('nzSave').disabled = false; showError(e); })),
      () => { ['nzUrl', 'nzTok'].forEach(id => { const el = $(id); if (el) el.value = ''; }); });
  }

  async function saveNezhaCfg(spec) {
    const n = S.draft.nezha;
    const v = formRead('nz', spec);
    if (!v) return;
    const errAt = (id, msg) => { const el = $(id); el.style.display = msg ? '' : 'none'; el.textContent = msg || ''; return !msg; };
    const wl = v.vps_whitelist;
    const ids = wl.map(s => /^[1-9][0-9]{0,9}$/.test(s) ? Number(s) : NaN);
    if (!errAt('nz1E', ids.some(x => !(x >= 1 && x <= 2147483647)) ? '每行一个正整数' : (new Set(ids).size !== ids.length ? '有重复的 ID' : (ids.length > 16 ? '最多 16 个' : '')))) return;
    const url = $('nzUrl').value.trim(), tok = $('nzTok').value.trim();
    if (!errAt('nzUrlE', url && !/^https?:\/\/[^\s/?#]+/i.test(url) ? '请输入 http(s):// 开头的面板地址' : '')) return;
    const hasUrl = !!url || (!!n.panel_ref && secretOf(n.panel_ref).configured), hasTok = !!tok || (!!n.pat_ref && secretOf(n.pat_ref).configured);
    if (!errAt('nzTokE', v.enabled && (!hasUrl || !hasTok) ? '启用前需要面板地址与只读令牌' : '')) return;
    $('nzSave').disabled = true;
    const urlRef = n.panel_ref || freeRef('nz_panel'), tokRef = n.pat_ref || freeRef('nz_pat');
    if (url) await H.api.mutate('secret_set', { ref: urlRef, type: 'url', value: url });
    if (tok) await H.api.mutate('secret_set', { ref: tokRef, type: 'token', value: tok });
    $('nzUrl').value = ''; $('nzTok').value = '';
    if (url) n.panel_ref = urlRef;
    if (tok) n.pat_ref = tokRef;
    n.enabled = v.enabled;
    n.vps_whitelist = ids;
    try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* metadata refreshes on next load */ }
    closeModal(); render();
    toast('已更新节点面板设置（草稿）');
  }

  /* v1.4 B3: credential store overview; only references the saved intent
     does not use can be deleted (the backend refuses E_IN_USE otherwise). */
  const SECRET_TYPE_ZH = { url: '链接', token: '令牌', node: '节点', domain_list: '域名列表', pem_pair: '证书与私钥', endpoint: '公网端点', inbound_cred: '入站凭据' };
  function secretsCard() {
    const rows = S.secrets.slice().sort((a, b) => a.ref < b.ref ? -1 : 1);
    return '<section class="card" id="cardSecrets"><div class="card-head"><div><h2 class="card-title">凭据（' + rows.length + '）</h2>' +
        '<div class="card-sub">只显示引用名、类型与指纹前缀</div><div class="card-sub" id="sdelHint">标为「使用中」的凭据仍被已保存的配置引用，需先在配置中移除才能删除</div></div></div>' +
      (rows.length ? '<div class="row-list">' + rows.map((s) => {
        const used = (s.in_use_by || []).length > 0;
        return '<div class="item-row"><div class="item-main"><div class="item-title"><span class="mono">' + esc(s.ref) + '</span>' +
          '<span class="pill">' + esc(SECRET_TYPE_ZH[s.type] || s.type) + '</span>' + (used ? '<span class="pill green">使用中</span>' : '<span class="pill amber">未使用</span>') + '</div>' +
          '<div class="item-meta">' + (s.host_masked ? esc(s.host_masked) + ' · ' : '') + (s.fp ? '#' + esc(s.fp) : '—') + '</div></div>' +
          '<div class="item-actions">' + (used
            ? '<span class="field-hint sdel-locked" aria-describedby="sdelHint">使用中，不可删除</span>'
            : '<button type="button" class="btn ghost danger-text sm btn-sdel" data-ref="' + esc(s.ref) + '">删除</button>') + '</div></div>';
      }).join('') + '</div>' : '<div class="card-sub">暂无凭据。</div>') +
    '</section>';
  }
  function openSecretDelete(ref) {
    openModal('删除凭据：' + ref,
      '<div class="notice red" style="margin-bottom:12px;"><span>删除后不可恢复；该凭据当前未被已保存的配置引用。</span></div>' +
      '<div class="field"><label class="field-label" for="sdIn">输入引用名 <span class="mono">' + esc(ref) + '</span> 以确认</label><input class="input mono" id="sdIn" autocomplete="off"></div>',
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn danger" id="sdGo" disabled>删除</button>',
      () => {
        $('sdIn').addEventListener('input', (e) => { $('sdGo').disabled = e.target.value !== ref; });
        $('sdGo').addEventListener('click', () => {
          $('sdGo').disabled = true;
          H.api.mutate('secret_delete', { ref: ref }).then(async () => {
            try { S.secrets = (await H.api.query('secret_list')).items || []; } catch (_) { S.secrets = S.secrets.filter(s => s.ref !== ref); }
            closeModal(); render(); toast('已删除凭据 ' + ref);
          }).catch((e) => { closeModal(); showError(e); });
        });
      });
  }

  function openRenew(h) {
    patModal('续期证书：' + h.host, '续期在 VPS 上执行；新证书完整后才替换旧证书，失败时 VPS 保留原证书。', '', null,
      (o, pat) => runTask('证书续期 · ' + h.host, 'task_start_acme_renew', { vps_id: h.vps_id, host: h.host, pat: pat }).catch(showError),
      { id: 'rn', label: '立即续期' });
  }
  function openRollback(id) {
    openModal('回滚到 ' + id,
      '<div class="notice red"><span><strong>断网提醒：</strong>回滚将重启代理内核，全屋网络中断约 <strong>13–19 秒</strong>。未生效的草稿会保留。</span></div>',
      '<button type="button" class="btn" id="rbC">取消</button><button type="button" class="btn danger" id="rbGo">确认回滚</button>',
      () => {
        $('rbC').addEventListener('click', closeModal);
        $('rbGo').addEventListener('click', () => { closeModal(); runTask('回滚到 ' + id, 'task_start_rollback', { snapshot: id }).catch(showError); });
      });
  }

  /* ---------------------------------------------------------------- 17b. onboarding (v2.0.0)
     A router without an intent (audit mode "unmanaged") shows two ways in:
     adopt the proxy plugin configuration it already runs (adopt_preview ->
     task_start_adopt), or create a fresh configuration from a subscription
     link (secret_set -> intent_set rev 0 -> the normal check-and-apply flow).
     Never a dead end: both stay available until one of them succeeds. */
  function unmanaged() { return !!(S.audit && S.audit.mode === 'unmanaged'); }

  function renderOnboarding() {
    const adoptOn = hasCap('adopt');
    $('viewHost').innerHTML =
      '<div class="stack" id="onboarding">' +
        '<section class="card"><div class="card-head"><div><h2 class="card-title">欢迎使用 HomeNet</h2>' +
          '<div class="card-sub">本路由器尚未由 HomeNet 管理。选择一种方式开始；在你确认生效之前，路由器上的代理设置不会被修改。</div></div></div>' +
          '<div class="grid-2">' +
            '<div class="onboard-opt" id="optAdopt"><h3 class="card-title">接管现有配置</h3>' +
              '<div class="card-sub">已经在用代理插件（订阅或手写配置）？先只读预览每一项如何迁移，确认后一键接管；失败自动恢复原配置，也可随时还原。</div>' +
              '<div class="btn-row"><button type="button" class="btn primary" id="btnOnbAdopt"' + (adoptOn ? '' : ' disabled') + '>预览接管</button></div></div>' +
            '<div class="onboard-opt" id="optFresh"><h3 class="card-title">新建配置</h3>' +
              '<div class="card-sub">还没有可用的配置？填入订阅链接即可开始，自建节点、分流规则和外部回连之后都可以在控制台中添加。</div>' +
              '<div class="btn-row"><button type="button" class="btn" id="btnOnbFresh">新建配置</button></div></div>' +
          '</div>' +
        '</section>' +
        webCard() +
        techDetails() +
      '</div>';
    const a = $('btnOnbAdopt'); if (a) a.addEventListener('click', openAdopt);
    $('btnOnbFresh').addEventListener('click', openFreshSetup);
    const wc = $('btnWebCfg'); if (wc) wc.addEventListener('click', openWebCfg);
  }

  function openFreshSetup() {
    openModal('新建配置',
      '<div class="field"><label class="field-label" for="inpFreshLabel">订阅显示名称</label><input class="input" id="inpFreshLabel" placeholder="例如：家用订阅" maxlength="32"></div>' +
      '<div class="field"><label class="field-label" for="inpFreshUrl">订阅链接（只写，保存后不回显）</label><input class="input" id="inpFreshUrl" type="password" placeholder="https://…" autocomplete="off">' +
        '<div class="field-hint">链接只保存在路由器的凭据库中；界面只显示主机名掩码与指纹前缀。</div><div class="field-err" id="freshErr" style="display:none;"></div></div>' +
      '<div class="field-hint">保存后进入「检查并生效」：先在沙箱中预检，确认后才会应用到路由器（首次应用会重启代理插件，全屋网络中断约 10–40 秒）。</div>',
      '<button type="button" class="btn ghost" data-close>取消</button><button type="button" class="btn primary" id="freshSave">保存并检查</button>',
      () => {
        $('freshSave').addEventListener('click', async () => {
          const url = $('inpFreshUrl').value.trim();
          const err = $('freshErr');
          if (!/^https:\/\/[a-z0-9.-]+/i.test(url)) { err.style.display = 'block'; err.textContent = '请输入以 https 开头的订阅链接'; return; }
          const btn = $('freshSave'); btn.disabled = true;
          try {
            await H.api.mutate('secret_set', { ref: 'sub_a_url', type: 'url', value: url });
            $('inpFreshUrl').value = '';
            await H.api.createIntent({ id: 'sub_a', ref: 'sub_a_url', label: $('inpFreshLabel').value.trim() || 'Home' });
            closeModal();
            S.draft = null;
            await refreshAfterTask();
            S.route = 'overview';
            toast('已保存新配置，请检查并生效');
            if (!unmanaged()) openApplyModal();
          } catch (e) { btn.disabled = false; err.style.display = 'block'; err.textContent = errText(e); }
        });
      });
  }


  Object.assign(H, { NON_NEUTRAL, validateHost, validatePath, errList, REGION_CODES, patField, patOk, openDeploy, CLEAN_PROTO, openCleanup, NODE_FORM, NODE_PROTO_ZH, openCaReplace, acmeView, webUrl, REFRESH_ZH, REFRESH_REASON_ZH, refreshCard, webCard, openWebCfg, ADOPT_ST, ADOPT_CODE_ZH, adoptCode, adoptPill, adoptTable, openAdopt, renderMaintenance, nezhaCard, openNezhaCfg, saveNezhaCfg, SECRET_TYPE_ZH, secretsCard, openSecretDelete, openRenew, openRollback, unmanaged, renderOnboarding, openFreshSetup });
})();
