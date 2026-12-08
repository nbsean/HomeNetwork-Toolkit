/* SPDX-License-Identifier: GPL-3.0-or-later */
/* HomeNet web console · page-maintenance.js: the maintenance and onboarding page (v2.1.2 split of app.js;
   v2.3.0: the VPS nodes live in page-vps.js, loaded before this file).
   Shared helpers and state come from window.HomeNetUI (app.js, loaded first); this file
   registers its own entry points there. Behaviour is unchanged from the single file. */
(function () {
  'use strict';
  const H = window.HomeNetUI;
  const { $, PROTO_ZH, ROLE_ZH, S, capList, caps, closeModal, errNotice, errText, esc, fieldHtml, fieldRead, fmtAt, formRead, freeRef, hasCap, openApplyModal, openModal, reasonText, refreshAfterTask, render, runTask, secretOf, showError, techDetails, toast } = H;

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
  /* NODE_PROTO_ZH (page-vps.js) names self-node protocols everywhere on this page */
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
          : '<div class="field-hint" id="caNa">' + esc(H.NODE_PROTO_ZH[proto]) + ' 不使用 CA 指纹（' + (proto === 'hysteria2' ? '证书指纹即固定项' : '无证书链') + '）。</div>');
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
      '<div class="notice" style="margin-bottom:12px;"><span>重新录入整条节点凭据（直接覆盖路由器凭据库中的原值）。所有字段只写不回显；可选的 <span class="mono">ca_sha256</span> 用于固定自签或私有 CA。</span></div>' +
      '<div class="field"><label class="field-label" for="caRef">节点凭据</label><select class="select" id="caRef">' +
        nodes.map(s => '<option value="' + esc(s.ref) + '">' + esc(s.ref) + '</option>').join('') + '</select></div>' +
      '<div class="field"><label class="field-label" for="nfProto">协议</label><select class="select" id="nfProto">' +
        Object.keys(NODE_FORM).map(k => '<option value="' + k + '"' + (k === proto ? ' selected' : '') + '>' + esc(H.NODE_PROTO_ZH[k]) + '</option>').join('') + '</select></div>' +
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
          runTask('接管现有配置', 'task_start_adopt', { confirm: rep.confirm }, {
            onDone: (snap) => { if (snap.state === 'ok') toast('已接管：现在由本工具管理'); else toast('接管未完成，已恢复原配置：' + (snap.reason ? reasonText(snap.reason) : (snap.result_code || snap.state))); }
          }).catch(showError);
        });
      });
  }

  function renderMaintenance() {
    const nz = S.nezha || { vps: [], lkg_at: '', configured: false };
    const c = caps();
    const ac = acmeView();
    const pinCount = S.secrets.filter(s => s.type === 'node').length;

    const acmeCard = ac
      ? '<section class="card" id="cardAcme"><div class="card-head"><div><div class="card-title-row"><h2 class="card-title">自有域名证书（ACME）</h2>' +
            '<span class="pill' + (ac.cls ? ' ' + ac.cls : '') + '" id="acmeState">' + esc(ac.state) + '</span></div>' +
            '<div class="card-sub">CDN 源站证书由服务器上的定时器自动续期；此处可手动触发一次续期</div>' +
            '<div class="card-sub" id="acmeScope">仅展示本次打开页面后的续期记录，刷新后清空</div></div></div>' +
          (ac.hosts.length
            ? '<div class="row-list">' + ac.hosts.map((h, i) =>
                '<div class="item-row"><div class="item-main"><div class="item-title"><span class="mono">' + esc(h.host) + '</span></div>' +
                  '<div class="item-meta">服务器 ' + '#' + esc(h.vps_id) + (ac.last && ac.last.at ? ' · 本次会话内最近一次续期结果：' + esc(ac.last.result_code || ac.last.state) + '（' + esc(ac.last.at) + '）' : '') + '</div></div>' +
                  '<div class="item-actions"><button type="button" class="btn sm btn-renew" data-idx="' + i + '">立即续期</button></div></div>').join('') + '</div>'
            : '<div class="card-sub">尚无使用自有域名的 CDN 节点；部署 VLESS + TLS 自有域名节点后会出现在这里。</div>') +
        '</section>'
      : '';
    const acmeTop = !!(ac && ac.hosts.length);
    /* v2.4.x: "set up" is the saved configuration (the router's own test: enabled with both
       references), so a failed status read does not look like a missing panel */
    const sn = (S.saved && S.saved.nezha) || {};
    const nezhaTop = !(sn.enabled && sn.panel_ref && sn.pat_ref);
    const moreItems = [].concat(nezhaTop ? [] : ['节点面板设置'], ac && !acmeTop ? ['自有域名证书'] : [], ['CA 指纹', '地理数据', '控制台入口', '凭据']);

    $('viewHost').innerHTML =
      '<div class="stack">' +
        (!c
          ? '<div class="notice" id="noCapsNotice"><span>路由器上的 homenet 软件包版本过旧（需要接口版本 3）：请先升级 homenet，部署、清理、证书续期、CA 指纹与网络预设入口已隐藏。</span></div>'
          : '') +

        (nezhaTop ? nezhaCard() : '') +
        '<section class="card" id="cardNodes"><div class="card-head"><div><h2 class="card-title">节点管理与同步</h2>' +
            '<div class="card-sub">日常拉取仅用只读 PAT；部署使用一次性 PAT 内存直传 · 最近拉取 ' + esc(nz.lkg_at ? fmtAt(nz.lkg_at) : '—') + '</div></div>' +
            '<div class="item-actions">' + (nezhaTop ? '' : '<button type="button" class="btn ghost sm" id="btnNezhaTop">面板设置</button>') +
              '<button type="button" class="btn sm" id="btnPull"' + (nezhaTop ? ' disabled title="尚未配置节点面板"' : '') + '>立即拉取状态</button>' +
            '</div></div>' +
          (nz.vps.length ? '' : '<div class="card-sub" id="nodesEmpty">' + (nezhaTop ? '尚未配置节点面板。' : nz.read_failed ? '读取节点状态失败，可点「立即拉取状态」重试。' : '白名单内暂无服务器。') + '</div>') +
          '<div class="row-list">' + nz.vps.map(v =>
            '<div class="item-row vps-row"><div class="item-main"><div class="item-title"><span class="dot ' + ({ online: 'green', offline: 'red' }[v.status] || 'amber') + '"></span>' +
              '<span>#' + esc(v.id) + (v.name ? ' ' + esc(v.name) : '') + '</span><span class="pill ' + ({ online: 'green', offline: 'red' }[v.status] || 'amber') + '"' + (v.status === 'unknown' && v.reason ? ' title="' + esc(reasonText(v.reason)) + '"' : '') + '>' + ({ online: '在线', offline: '离线' }[v.status] || '状态未知') + '</span>' +
                (v.status === 'unknown' && v.reason ? '<span class="item-meta">' + esc(reasonText(v.reason)) + '</span>' : '') +
                  /* v2.4.x: the discover action at the end of the title line, so the node rows take the full width */
                  (hasCap('vps_discover') ? '<button type="button" class="btn ghost sm btn-disc vps-disc" data-id="' + esc(v.id) + '">识别已有节点</button>' : '') + '</div>' +
              '<div class="item-meta">' + esc(v.load ? '最近成功 ' + fmtAt(v.load) : '—') + ' · 受管服务：' + esc(v.managed.length ? v.managed.map(p => PROTO_ZH[p] || p).join('、') : '无') + '</div>' +
              H.nodesBlock(v) + '</div>' +
              '</div>').join('') + '</div>' +
        '</section>' +

        (acmeTop ? acmeCard : '') +

        '<section class="card"><div class="card-head"><div><h2 class="card-title">快照与回滚</h2><div class="card-sub">回滚会重启代理内核，断网约 13–19 秒</div></div></div>' +
          (S.snapshots.length ? '' : '<div class="card-sub">暂无快照。</div>') +
          '<div class="row-list">' + S.snapshots.map(s =>
            '<div class="item-row"><div class="item-main"><div class="item-title"><span class="mono">' + esc(s.id) + '</span></div>' +
              '<div class="item-meta">' + esc(s.at) + '</div></div>' +
              '<div class="item-actions"><button type="button" class="btn sm btn-rb" data-id="' + esc(s.id) + '">回滚到此</button></div></div>').join('') + '</div>' +
        '</section>' +
        /* v2.4.x: low-frequency cards in one collapsed group (state only in S, never stored) */
        '<details class="maint-more" id="maintMore"' + (S.maintMore ? ' open' : '') + '><summary class="maint-more-sum">更多维护项（' + moreItems.join(' · ') + '）</summary><div class="maint-more-body">' +
        (nezhaTop ? '' : nezhaCard()) +
        (!acmeTop ? acmeCard : '') +
        (hasCap('ca_fingerprint')
          ? '<section class="card" id="cardCa"><div class="card-head"><div><h2 class="card-title">节点 CA 指纹（可选）</h2>' +
                '<div class="card-sub">节点使用自签或私有 CA 时，可在凭据中写入证书指纹（ca_sha256）以固定信任；只写不回显</div></div>' +
                '<div class="item-actions"><button type="button" class="btn sm" id="btnCaReplace"' + (pinCount ? '' : ' disabled') + '>录入节点凭据</button></div></div>' +
              '<div class="card-sub">支持的协议：' + esc(capList('ca_fingerprint_protocols').map(p => H.NODE_PROTO_ZH[p] || p).join('、') || '—') + '</div>' +
            '</section>'
          : '') +

        refreshCard() +
        webCard() +
        secretsCard() +
        '</div></details>' +
        techDetails() +
      '</div>';

    $('btnPull').addEventListener('click', () => runTask('拉取节点状态', 'task_start_nezha_pull', {}).catch(showError));
    /* v2.4.0: new nodes are created per VPS (its "+ 新建节点"); the top button that always opened the first VPS is gone */
    document.querySelectorAll('.btn-disc').forEach(b => b.addEventListener('click', () => H.openDiscover(Number(b.dataset.id))));
    H.bindNodes(); /* v2.3.0: page-vps.js */
    document.querySelectorAll('.btn-renew').forEach(b => b.addEventListener('click', () => openRenew(ac.hosts[Number(b.dataset.idx)])));
    const cr = $('btnCaReplace'); if (cr) cr.addEventListener('click', openCaReplace);
    document.querySelectorAll('.btn-rb').forEach(b => b.addEventListener('click', () => openRollback(b.dataset.id)));
    const nt = $('btnNezhaTop'); if (nt) nt.addEventListener('click', openNezhaCfg);
    $('btnNezhaCfg').addEventListener('click', openNezhaCfg);
    $('maintMore').addEventListener('toggle', (e) => { S.maintMore = e.target.open; });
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
    H.patModal('续期证书：' + h.host, '续期在服务器上执行；新证书完整后才替换旧证书，失败时服务器保留原证书。', '', null,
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


  Object.assign(H, { NODE_FORM, openCaReplace, acmeView, webUrl, REFRESH_ZH, REFRESH_REASON_ZH, refreshCard, webCard, openWebCfg, ADOPT_ST, ADOPT_CODE_ZH, adoptCode, adoptPill, adoptTable, openAdopt, renderMaintenance, nezhaCard, openNezhaCfg, saveNezhaCfg, SECRET_TYPE_ZH, secretsCard, openSecretDelete, openRenew, openRollback, unmanaged, renderOnboarding, openFreshSetup });
})();
