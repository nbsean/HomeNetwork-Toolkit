/* SPDX-License-Identifier: GPL-3.0-or-later */
/* HomeNet web console · page-inbound.js: the inbound page (v2.1.2 split of app.js).
   Shared helpers and state come from window.HomeNetUI (app.js, loaded first); this file
   registers its own entry points there. Behaviour is unchanged from the single file. */
(function () {
  'use strict';
  const H = window.HomeNetUI;
  const { $, Api, PROTO_ZH, S, clone, closeModal, copyText, errNotice, esc, fieldHtml, fieldRead, formRead, freeRef, openModal, render, showError, toast } = H;

  /* ---------------------------------------------------------------- 12. PAGE inbound */
  function renderInbound() {
    const ib = S.draft.inbound;
    $('viewHost').innerHTML =
      '<div class="stack">' +
        '<div class="notice amber"><span><strong>防火墙安全边界：</strong>默认不更改防火墙，专用接口接管仅维护授权规则；公网直连入口请手动在「网络 → 防火墙」放行对应端口。</span></div>' +
        '<section class="card"><div class="item-row" style="padding:0;border:none;"><div class="item-main">' +
          '<div class="item-title">' + H.mark('entry') + '<span>启用外部回连</span><span class="pill ' + (ib.enabled ? 'green' : '') + '">' + (ib.enabled ? '已启用' : '已停用') + '</span></div>' +
          '<div class="item-meta">允许回连访问内网段：<span class="mono">' + esc(ib.lan_allow.join(', ') || '—') + '</span> · 路由器管理口与回环地址全端口封禁</div></div>' +
          '<div class="item-actions"><button type="button" class="btn sm" id="btnLanAllow">编辑网段</button>' +
            (H.hasCap('wg_native') ? '<button class="btn sm" id="btnWG">原生 WireGuard</button>' : '') +
            (H.hasCap('inbound_quick') ? '<button class="btn primary sm" id="btnQuick"' + (ib.listeners.length >= 4 ? ' disabled' : '') + '>快速配置</button>' : '') +
            '<button type="button" class="btn sm" id="btnAddLn"' + (ib.listeners.length >= 4 ? ' disabled' : '') + '>+ 添加入口</button>' +
            '<label class="switch"><input type="checkbox" id="chkInbound" aria-label="启用外部回连"' + (ib.enabled ? ' checked' : '') + '><span class="switch-track"></span></label></div></div>' +
        '</section>' +
        (ib.listeners.length
          ? '<section class="listener-grid' + (ib.enabled ? '' : ' dimmed') + '">' +
              ib.listeners.map((ln, i) => {
                const wan = ln.mode === 'local' ? '<span class="pill">WAN：无需暴露</span>'
                  : '<span class="pill amber">需在防火墙手动放行</span>';
                return '<div class="listener-card"><div>' +
                  '<div class="card-title-row" style="justify-content:space-between;margin-bottom:10px;"><div class="card-title-row"><h3 class="card-title">' + esc(ln.label) + '</h3>' +
                    '<span class="pill ' + (ln.mode === 'public' ? 'amber' : 'accent') + '">' + (ln.mode === 'public' ? '公网直连' : '本地 / VPN') + '</span></div>' + wan + '</div>' +
                  '<div class="listener-meta-grid">' +
                    '<div><span class="listener-meta-label">监听地址与端口</span><span class="mono">' + esc(ln.bind) + ':' + esc(ln.port) + '</span></div>' +
                    '<div><span class="listener-meta-label">传输协议</span>' + esc(PROTO_ZH[ln.protocol] || ln.protocol) + '</div>' +
                    '<div><span class="listener-meta-label">分流模式</span>' + (ln.routing === 'split_isolated' ? '完整分流并隔离管理口' : '仅回家直连') + '</div>' +
                    '<div><span class="listener-meta-label">外部访问入口</span>' + (ln.endpoint_masked ? '<span class="mono">' + esc(ln.endpoint_masked) + '</span>' : '<span>导出时临时填写</span>') + '</div>' +
                  '</div></div>' +
                  '<div>' + (ln.has_cred ? '' : '<div class="field-hint" id="rotHint' + i + '" style="text-align:right;margin:0 0 6px;">该入站未保存凭据引用，无法轮换</div>') +
                  '<div class="item-actions" style="justify-content:flex-end;">' +
                    '<button type="button" class="btn ghost danger-text sm btn-del-ln" data-idx="' + i + '">删除</button>' +
                    '<button type="button" class="btn sm btn-edit-ln" data-idx="' + i + '">编辑</button>' +
                    '<button type="button" class="btn primary sm btn-exp" data-idx="' + i + '">导出 / 扫码</button>' +
                    (H.hasCap('inbound_quick') && ln.has_cred && ib.enabled && !H.diffCount(ib, S.saved.inbound) ?
                      '<button class="btn sm verify-entry" data-idx="' + i + '">验证连接</button>' : '') +
                    '<button type="button" class="btn sm btn-rot" data-idx="' + i + '"' + (ln.has_cred ? '' : ' disabled aria-describedby="rotHint' + i + '"') + '>轮换密钥</button>' +
                  '</div></div></div>';
              }).join('') +
            '</section>'
          : '<section class="card empty-card" id="inboundEmpty">' +
              '<div class="empty-title">尚无外部回连入口</div>' +
              '<div class="card-sub">点击下方或右上角「+ 添加入口」创建入站协议并「检查并生效」后，每个入口卡片上都会显示「导出 / 扫码」与「轮换密钥」按钮。</div>' +
              '<div class="btn-row" style="justify-content:center;margin-top:12px;"><button type="button" class="btn primary sm" id="btnAddLnEmpty">+ 添加第一个入口</button></div>' +
            '</section>') +
      '</div>';
    $('chkInbound').addEventListener('change', (e) => { ib.enabled = e.target.checked; render(); });
    if ($('btnWG')) H.onClick('btnWG', openWG);
    if ($('btnQuick')) H.onClick('btnQuick', quickEntry);
    H.all('.verify-entry').forEach(btn => btn.onclick = () => verifyEntry(ib.listeners[Number(btn.dataset.idx)]));
    H.onClick('btnLanAllow', openLanAllow);
    H.onClick('btnAddLn', () => openListener(-1));
    const addEmpty = $('btnAddLnEmpty'); if (addEmpty) addEmpty.addEventListener('click', () => openListener(-1));
    H.all('.btn-edit-ln').forEach(b => b.addEventListener('click', () => openListener(Number(b.dataset.idx))));
    H.all('.btn-del-ln').forEach(b => b.addEventListener('click', () => {
      const ln = ib.listeners[Number(b.dataset.idx)];
      openModal('删除入口：' + ln.id,
        '<div class="notice amber"><span>从草稿中删除该入口；生效后对应客户端将无法连接。已保存的凭据不会被删除，可在「维护与同步 → 凭据」中清理。</span></div>',
        '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn danger" id="lnDelGo">删除</button>',
        () => H.onClick('lnDelGo', () => { ib.listeners.splice(Number(b.dataset.idx), 1); closeModal(); render(); }));
    }));
    H.all('.btn-exp').forEach(b => b.addEventListener('click', () => openExport(ib.listeners[Number(b.dataset.idx)])));
    H.all('.btn-rot').forEach(b => b.addEventListener('click', () => openRotate(ib.listeners[Number(b.dataset.idx)])));
  }

  /* v1.4 B2: lan_allow + listener CRUD (0 B Go). The backend validator is
     authoritative; the checks below only give early hints. Credentials are
     write-only: typed into the form, sent once with secret_set /
     inbound_rotate, never kept in state or shown again. */
  const CIDR_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(?:3[0-2]|[12]?\d)|[0-9a-fA-F:]*:[0-9a-fA-F:.]*\/(?:12[0-8]|1[01]\d|[1-9]?\d))$/;
  const LN_PUBLIC = ['ss2022', 'anytls', 'trojan', 'vless-reality'];
  const LN_CERT = ['anytls', 'trojan'];
  const LN_RESERVED = [22, 53, 80, 443, 9090];
  const LN_PROTO_ZH = window.HomeNetMessages.LN_PROTO_ZH;
  const ROUTE_ZH = window.HomeNetMessages.ROUTE_ZH;

  function openLanAllow() {
    const ib = S.draft.inbound, f = { k: 'lan_allow', label: '允许回连访问的内网段（每行一个 CIDR，最多 16 个）', t: 'lines' };
    openModal('允许访问的内网段', fieldHtml('lan0', f, ib.lan_allow),
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="lanSave">保存到草稿</button>',
      () => H.onClick('lanSave', () => {
        const v = fieldRead('lan0', f).v, bad = v.filter(c => !CIDR_RE.test(c)), e = $('lan0E');
        const err = bad.length ? '格式不正确：' + bad.join('、') : (v.length > 16 ? '最多 16 个' : '');
        e.style.display = err ? '' : 'none'; e.textContent = err;
        if (err) return;
        ib.lan_allow = v; closeModal(); render();
      }));
  }


  // All changes stay in the existing draft flow. No outbound lookup, port
  // forwarding, tunnel software or firewall change is initiated here.
  async function quickEntry() {
    const draft = S.draft, ib = draft.inbound;
    const cancel = '<button class="btn" data-close>取消</button>';
    openModal('快速配置', '<div id="netWait">正在读取本机接口…</div>', cancel);
    const pending = $('netWait');
    let net;
    try {
      net = await H.api.query('inbound_network', {}, { silent: true });
    } catch (_) {
      if (pending.isConnected) pending.textContent = '读取失败，请检查管理权限或使用手动添加。';
      return;
    }
    if (!pending.isConnected || S.draft !== draft) return;
    const hosts = net.addresses || [], vpn = net.vpn || [], domains = net.ddns || {};
    const methods = [];
    for (const v6 of [true, false]) {
      const addresses = hosts.filter(a => a.includes(':') === v6);
      if (!addresses.length) continue;
      const name = v6 ? 'IPv6' : 'IPv4';
      methods.push({ name, bind: v6 ? '::' : '0.0.0.0', addresses,
        ddns: Object.keys(domains).filter(k => domains[k] === v6) });
    }
    if (vpn.length) methods.push({ name: 'VPN', addresses: vpn, local: true, ddns: [] });
    const port = (net.ports || []).find(n => !LN_RESERVED.includes(n) && !ib.listeners.some(l => l.port === n));
    const note = '<div class="field-hint">只读取路由器本地信息，不会自动放行端口。检测到地址不代表外网可达。</div>';
    if (!methods.length || !port) {
      const msg = !net.available ? '未能读取接口地址' : !methods.length ? '未发现可用的公网或 VPN 地址' : '未找到建议端口';
      openModal('快速配置', '<strong>' + msg + '</strong>' + note +
        '<p>没有公网时，请先接入已有 VPN，确认路由器已获得隧道地址后再检测。</p>',
        cancel + '<button class="btn" id="qManual">手动添加</button><button class="btn primary" id="qRetry">重新检测</button>',
        () => { H.onClick('qManual', () => openListener(-1)); H.onClick('qRetry', quickEntry); });
      return;
    }
    const stats = ['IPv4', 'IPv6', 'VPN'].map(k => '<span class="pill' +
      (methods.some(m => m.name === k) ? ' green' : '') + '">' + k + ' · ' +
      (methods.some(m => m.name === k) ? '已检测到' : '未检测到') + '</span>').join('');
    openModal('快速配置',
      '<div class="btn-row">' + stats + '</div>' + note +
      '<div class="field"><label class="field-label" for="qMode">回连方式</label><select class="select" id="qMode">' +
      methods.map((m, i) => '<option value="' + i + '">' + (m.local ? '已有 VPN' : m.name + ' 直连') + '</option>').join('') + '</select></div>' +
      H.fieldLabel('qHost', '客户端访问地址') + '<select id="qHost" class="select mono" translate="no"></select><div class="field-hint" id="qNote"></div></div>' +
      '<label class="check-pill block" id="qRegister"><input type="checkbox" id="qConsent"><span>同时登记此 VPN 地址的单机直连规则，不扩大内网白名单</span></label>' +
      H.fieldLabel('qRoute', '回连用途') + '<select class="select" id="qRoute"><option value="split_isolated">完整分流并隔离管理口</option><option value="home_direct">仅回家直连</option></select></div>' +
      '<div class="notice"><span>Shadowsocks 2022 · ' + esc(port) + '<br>自动生成凭据。检查并生效后，在入口卡片导出配置或扫码。</span></div>' +
      (ib.enabled ? '' : '<label class="check-pill block"><input type="checkbox" id="qEnable"' + (ib.listeners.length ? '' : ' checked') + '><span>同时启用外部回连（包括其他已有入口）</span></label>') +
      '<div class="field-hint" role="status" id="qError"></div>',
      cancel + '<button class="btn" id="qRetry">重新检测</button><button class="btn primary" id="qSave">保存到草稿</button>', () => {
        const mode = () => methods[Number($('qMode').value)];
        function review() {
          const m = mode(), host = $('qHost').value;
          const register = m.local && !net.registered?.[host];
          $('qRegister').style.display = register ? '' : 'none';
          $('qConsent').checked = false;
          $('qSave').disabled = !!register;
          $('qNote').textContent = m.local ? '只绑定选中的 VPN 地址。请确认外部设备已加入同一网络。' :
            (m.name === 'IPv6' ? '外部设备需要 IPv6。监听 ::，请核对两种地址族的防火墙策略。' : '监听所有 IPv4 接口，请核对公网放行范围。') +
            (m.ddns.includes(host) ? '请确认 DDNS 解析到本机。' : '地址变化后需修改入口地址并重新导出。');
        }
        function options() {
          const m = mode(), select = $('qHost');
          select.replaceChildren();
          for (const host of m.addresses.concat(m.ddns)) select.add(new Option((m.ddns.includes(host) ? 'DDNS · ' : '') + host, host));
          review();
        }
        $('qMode').onchange = options;
        $('qHost').onchange = review;
        $('qConsent').onchange = () => { $('qSave').disabled = !$('qConsent').checked; };
        H.onClick('qRetry', quickEntry);
        options();
        H.onClick('qSave', async () => {
          const m = mode(), host = $('qHost').value;
          const register = m.local && !net.registered?.[host];
          if (!host || (register && !$('qConsent').checked) || draft !== S.draft || ib.listeners.length >= 4) return;
          let n = 1;
          const prefix = m.local ? 'vpn' : m.name.toLowerCase();
          while (ib.listeners.some(l => l.id === prefix + n)) n++;
          const id = prefix + n;
          const rule = { id, protocol: 'ss2022', mode: m.local ? 'local' : 'public', listen: m.local ? host : m.bind, port, route_mode: $('qRoute').value };
          const enable = $('qEnable')?.checked;
          const cidr = host + (host.includes(':') ? '/128' : '/32');
          const add = register && !ib.listeners.some(l => l.quickCIDR === cidr);
          if (add && draft.tunnelIDs.length + ib.listeners.filter(l => l.quickCIDR).length >= 16) {
            $('qError').textContent = '隧道数量已达上限'; return;
          }
          await H.withSave('qSave', async current => {
            const view = await createEntry(rule, host);
            if (!current()) return;
            if (register) view.quickCIDR = cidr;
            ib.listeners.push(view);
            if (enable) ib.enabled = true;
            closeModal(); render(); toast('已添加入口（草稿），检查并生效后启用');
          });
        });
      });
  }

  async function createEntry(rule, host) {
    const ref = freeRef('ep_' + rule.id);
    rule.endpoint_ref = ref;
    rule.cred_ref = freeRef('in_' + rule.id);
    await H.api.saveSecrets([{ ref, type: 'endpoint', fields: { host } }], { ref: rule.cred_ref, protocol: rule.protocol });
    try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* metadata only */ }
    return Api.listenerView(rule, r => S.secrets.find(s => s.ref === r)?.host_masked || '');
  }

  function verifyEntry(ln) {
    const tip = ln.mode === 'public' ? '请用外部网络连接此入口并持续访问网站，再检查是否有外网数据返回。' : '请用另一台已接入 VPN 的设备连接此入口并保持传输。';
    openModal('验证连接', '<p>' + tip + '</p><div id="verifyResult" role="status"></div>',
      '<button class="btn" data-close>关闭</button><button class="btn primary" id="verifyNow">检查当前连接</button>', () => {
        const output = $('verifyResult'), btn = $('verifyNow');
        btn.onclick = async () => {
          btn.disabled = true;
          try {
            const r = await H.api.query('inbound_network', { listener_id: ln.id }, { silent: true });
            output.textContent = !r.available ? '无法读取连接状态' : r.observed ? '已观察到此入口的有效回传流量' : '暂未观察到匹配连接，请保持传输后重试。';
          } catch (_) { output.textContent = '请先确认入口已启用并生效。'; }
          finally { btn.disabled = false; }
        };
      });
  }

  function openListener(idx) {
    const ib = S.draft.inbound, isNew = idx < 0;
    const raw = isNew ? { mode: 'local', protocol: 'mixed', listen: '127.0.0.1', port: 7892 } : clone(ib.listeners[idx].raw);
    const e = S.enums || {};
    const spec = [
      { k: 'id', label: '入口 ID（小写字母开头，最多 16 位）', t: 'text' },
      { k: 'mode', label: '模式', t: 'enum', opts: e.listener_modes || ['local', 'public'], text: (o) => o === 'public' ? '公网直连' : '本地 / VPN' },
      { k: 'protocol', label: '传输协议', t: 'enum', opts: e.listener_protocols || Object.keys(LN_PROTO_ZH), text: (o) => LN_PROTO_ZH[o] || o },
      { k: 'listen', label: '监听地址（公网直连用 0.0.0.0 或 ::）', t: 'text' },
      { k: 'port', label: '端口', t: 'int', min: 1024, max: 65535 },
      { k: 'route_mode', label: '分流模式', t: 'enum', opts: e.route_modes || ['split_isolated', 'home_direct'], text: (o) => ROUTE_ZH[o] || o },
      { k: 'reality_dest', label: 'Reality 伪装目标（host:port，可留空用默认）', t: 'text' },
      { k: 'reality_server_names', label: 'Reality SNI（每行一个，可留空）', t: 'lines' }
    ];
    const val = (k) => k === 'route_mode' ? (raw.route_mode || 'split_isolated') : (raw[k] == null ? (k === 'reality_server_names' ? [] : '') : raw[k]);
    const credNote = isNew ? '保存时自动生成该入口的凭据（只写，不回显）；客户端配置请在保存后用「导出 / 扫码」获取。'
      : '更换协议时会生成新的凭据；其它修改沿用现有凭据。';
    openModal(isNew ? '添加入口' : '编辑入口：' + raw.id,
      '<div class="notice" style="margin-bottom:14px;"><span>' + credNote + '</span></div>' +
      spec.map((f, i) => '<div id="lnw' + i + '">' + fieldHtml('ln' + i, f, val(f.k)) + '</div>').join('') +
      '<div id="lnCertBox"><div class="field"><label class="field-label" for="lnCert">TLS 证书（PEM，只写' + (raw.cert_ref ? '；留空沿用已保存的证书' : '') + '）</label>' +
        '<textarea class="input mono" id="lnCert" rows="3" spellcheck="false" autocomplete="off"></textarea></div>' +
      H.fieldLabel('lnKey', 'TLS 私钥（PEM，只写，不回显）') +
        '<textarea class="input mono" id="lnKey" rows="3" spellcheck="false" autocomplete="off"></textarea>' +
        H.errorSlot('lnCertE') + '</div></div>' +
      '<div class="field"><label class="field-label" for="lnEpHost">公网访问主机名（可选，只写' + (raw.endpoint_ref ? '；留空沿用已保存的' : '') + '）</label>' +
        '<input class="input mono" id="lnEpHost" spellcheck="false" autocomplete="off"></div>' +
      H.fieldLabel('lnEpPort', '公网端口（可选，端口转发时填写）') +
        '<input class="input" id="lnEpPort" type="number" inputmode="numeric" min="1" max="65535">' + H.errorSlot('lnEpE') + '</div>',
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="lnSave">保存到草稿</button>',
      () => {
        if (!isNew) $('ln0').disabled = true;
        const sync = () => {
          const p = $('ln2').value;
          $('lnCertBox').style.display = LN_CERT.indexOf(p) >= 0 ? '' : 'none';
          $('lnw6').style.display = $('lnw7').style.display = p === 'vless-reality' ? '' : 'none';
        };
        $('ln2').addEventListener('change', sync); sync();
        H.onClick('lnSave', () => saveListener(idx, raw, spec));
      },
      () => { ['lnCert', 'lnKey', 'lnEpHost', 'lnEpPort'].forEach(id => { const el = $(id); if (el) el.value = ''; }); });
  }

  async function saveListener(idx, raw, spec) {
    const ib = S.draft.inbound, isNew = idx < 0;
    const v = formRead('ln', spec);
    if (!v) return;
    const errAt = (i, msg) => { const el = $('ln' + i + 'E'); el.style.display = ''; el.textContent = msg; return null; };
    if (!/^[a-z][a-z0-9_]{0,15}$/.test(v.id)) return errAt(0, '小写字母开头，只含小写字母、数字、下划线，最多 16 位');
    if (ib.listeners.some((l, i) => i !== idx && l.id === v.id)) return errAt(0, '入口 ID 已存在');
    if (v.mode === 'public' && LN_PUBLIC.indexOf(v.protocol) < 0) return errAt(2, '公网直连只支持 ' + LN_PUBLIC.map(p => LN_PROTO_ZH[p]).join(' / '));
    if (v.mode === 'public' && v.listen !== '0.0.0.0' && v.listen !== '::') return errAt(3, '公网直连须监听 0.0.0.0 或 ::');
    if (LN_RESERVED.indexOf(v.port) >= 0) return errAt(4, '保留端口，不可使用');
    if (ib.listeners.some((l, i) => i !== idx && l.port === v.port)) return errAt(4, '端口已被其它入口使用');
    const reality = v.protocol === 'vless-reality', needCert = LN_CERT.indexOf(v.protocol) >= 0;
    const cert = $('lnCert').value.trim(), key = $('lnKey').value.trim();
    const certE = $('lnCertE');
    certE.style.display = 'none';
    if (needCert && (!!cert !== !!key || (!cert && !raw.cert_ref))) { certE.style.display = ''; certE.textContent = '该协议需要证书与私钥（两项都填）'; return null; }
    const epHost = $('lnEpHost').value.trim(), epPort = $('lnEpPort').value.trim(), epE = $('lnEpE');
    epE.style.display = 'none';
    if ((epHost && !H.validHost(epHost)) || $('lnEpPort').validity.badInput || (epPort && (!epHost || !H.validPort(epPort)))) { epE.style.display = ''; epE.textContent = '请先填写主机名；端口为 1–65535'; return null; }

    const out = clone(raw);
    const put = (k, val, dflt) => { if (val === dflt && !(k in raw)) delete out[k]; else out[k] = val; };
    out.id = v.id; out.mode = v.mode; out.protocol = v.protocol; out.listen = v.listen; out.port = v.port;
    put('route_mode', v.route_mode, 'split_isolated');
    await H.withSave('lnSave', async current => {
      const items = [];
      let rotate;
      if (needCert && cert) {
        const ref = raw.cert_ref || freeRef('cert_' + v.id);
        items.push({ ref: ref, type: 'pem_pair', fields: { cert: cert, key: key } });
        out.cert_ref = ref;
      }
      if (!needCert) delete out.cert_ref;
      if (epHost) {
        const ref = raw.endpoint_ref || freeRef('ep_' + v.id), fields = { host: epHost };
        if (epPort) fields.external_port = epPort;
        items.push({ ref: ref, type: 'endpoint', fields: fields });
        out.endpoint_ref = ref;
      }
      if (reality && v.reality_dest) out.reality_dest = v.reality_dest; else delete out.reality_dest;
      if (reality && v.reality_server_names.length) out.reality_server_names = v.reality_server_names; else delete out.reality_server_names;
      if (isNew || v.protocol !== raw.protocol || !raw.cred_ref) {
        const ref = freeRef('in_' + v.id);
        rotate = { ref, protocol: v.protocol };
        out.cred_ref = ref;
      }
      await H.api.saveSecrets(items, rotate);
      if (!current()) return;
      ['lnCert', 'lnKey', 'lnEpHost', 'lnEpPort'].forEach(id => { $(id).value = ''; });
      try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* masked hosts refresh on next load */ }
      if (!current()) return;
      const hostOf = (r) => (S.secrets.find(s => s.ref === r) || {}).host_masked || '';
      const view = Api.listenerView(out, hostOf);
      if (!isNew && ib.listeners[idx].quickCIDR && out.listen === raw.listen) view.quickCIDR = ib.listeners[idx].quickCIDR;
      if (isNew) ib.listeners.push(view); else ib.listeners[idx] = view;
      closeModal(); render();
      toast(isNew ? '已添加入口（草稿），检查并生效后启用' : '已修改入口（草稿）');
    });
  }

  function clientOptions(b, state) {
    const nets = b.lan || (b.uri || b.guarded ? S.saved.inbound.lan_allow : []);
    const box = $('clientOptions');
    box.innerHTML =
      H.fieldLabel('clientMode', '客户端分流') + '<select class="select" id="clientMode">' +
      '<option value="smart">智能回家</option><option value="all">全局回家</option><option value="pick">按需回家</option></select>' +
      '<div class="field-hint" id="clientHint"></div></div>' +
      H.fieldLabel('clientFail', '回连断开时') + '<select class="select" id="clientFail"><option value="reject">拒绝回家流量</option>' +
      '<option value="direct">回落到本机直连</option></select><div class="field-hint" id="failHint"></div></div>' +
      '<div id="clientPick">' + (nets.length ? '<label class="check-pill block"><input id="clientLan" type="checkbox">家庭内网（仅已允许的网段，断联不回落）</label>' : '') +
      '<div id="clientServices"></div></div>';
    const mode = $('clientMode'), fail = $('clientFail'), lan = $('clientLan');
    mode.value = state.mode;
    fail.value = state.fail;
    if (lan) lan.checked = state.lan;
    const update = () => {
      state.mode = mode.value;
      state.fail = fail.value;
      state.lan = !!lan?.checked;
      const pick = state.mode === 'pick', direct = state.fail === 'direct';
      $('clientPick').hidden = !pick;
      $('clientHint').textContent = pick ? '仅勾选的服务回家，其余本机直连。需要客户端加载 GeoSite 数据。' :
        state.mode === 'smart' ? '国内域名和国内 IP 本机直连，其余回家。' : '客户端接管的全部流量回家。';
      $('failHint').textContent = direct ? '每 30 秒探测一次百度，探测失败可能暴露本机 IP。' : '回家入口不可用时不会自动改走本机。';
      state.yaml = window.portableProfile(b, state.mode, direct, state.ids, !pick || state.lan ? nets : []);
      $('clientText').textContent = (b.uri ? state.yaml : state.yaml.split('\nproxies:')[0]) || '请至少选择一项';
      $('btnCopyYaml').disabled = $('btnDlYaml').disabled = !state.yaml;
    };
    mode.onchange = fail.onchange = () => {
      if (mode.value === 'pick' && !$('clientServices').childElementCount)
        H.mountServices('home', { root: $('clientServices'), ids: state.ids, update });
      update();
    };
    if (lan) lan.onchange = update;
    mode.onchange();
  }

  const manage = (action, device, args = {}) =>
    H.api.query('access_manage', {request: {action, device, ...args}}, {silent:true});

  const accessHints={__proto__:null,
    dedicated:'请为此接口单独设置入站和转发均拒绝的防火墙区域。',
    exceptions:'请核对专用区域的额外放行、转发和端口映射。',
    inactive:'防火墙区域尚未生效，请检查接口绑定和已加载的规则。',
    identity:'无法确认接口身份，请检查 WireGuard 配置。',
    no_peers:'请先配置 WireGuard 对端。',
    overlap:'隧道地址与内网网段重叠，请检查地址分配。'};
  function openSetup(info) {
    const managed = info.managed || {}, all = [...(info.available || []), ...Object.keys(managed)];
    if (!all.length) return;
    openModal('接口接管',
      '<div class="field"><label class="field-label" for="wgDev">专用 WireGuard 接口</label>' +
      '<select class="select" id="wgDev">' + all.map(d => '<option>' + esc(d) + '</option>').join('') + '</select></div>' +
      '<div id="wgPlan" role="status"></div><div id="staleBox"></div>' +
      '<div id="wgConsent" hidden><label class="check-pill"><input type="checkbox" id="wgSure">已确认范围，并有独立管理通道</label></div>',
      '<button class="btn" id="wgReturn">返回</button><button class="btn primary" id="wgDo" disabled>确认接管</button>');
    const dev = $('wgDev'), plan = $('wgPlan'), go = $('wgDo'), ack = $('wgSure'), back = $('wgReturn');
    let version = 0, revision;
    back.onclick = openWG;
    ack.onchange = () => { go.disabled = !revision || !ack.checked; };
    dev.onchange = async () => {
      const ticket = ++version, device = dev.value;
      $('staleBox').replaceChildren();
      revision = ''; go.disabled = true; ack.checked = false; $('wgConsent').hidden = true;
      const removing = Object.hasOwn(managed, device);
      go.textContent = removing ? '撤销接管' : '确认接管';
      go.className = 'btn ' + (removing ? 'danger' : 'primary');
      plan.textContent = '正在检查环境…';
      if (removing) {
        revision = managed[device];
        const rows=[], box=$('staleBox');
        const load=(rev,count)=>manage('stale',device,{revision:rev,offset:rows.length}).then(r=>{
          if(!plan.isConnected||ticket!==version||dev.disabled)return;
          // Old helpers ignore offset. Never offer bulk removal for a
          // repeated first page or for a list that changed between reads.
          if(!r.count&&!rev)return;
          if(!r.revision||!r.peers?.length||rev&&(r.revision!==rev||r.offset!==rows.length||r.count!==count))throw Error();
          for(const x of r.peers)rows.push(esc([x.label,x.peer,x.reason==='replaced'?'设备身份已更换':'对端已移除'].filter(Boolean).join(' · ')));
          box.innerHTML='<div class="field-hint">'+rows.join('<br>')+'</div>';
          if(rows.length<r.count){
            box.insertAdjacentHTML('beforeend','<button class="btn sm" id="morePeers">查看更多（'+rows.length+' / '+Number(r.count)+'）</button>');
            $('morePeers').onclick=e=>{e.currentTarget.disabled=true;load(r.revision,r.count);};
            return;
          }
          if(rows.length!==r.count)throw Error();
          box.insertAdjacentHTML('beforeend','<button class="btn sm" id="prunePeers">清理失效对端（'+rows.length+'）</button>');
          $('prunePeers').onclick=async()=>{
            const b=$('prunePeers');
            if(!b.dataset.sure){b.dataset.sure='1';b.textContent='确认删除失效授权';return;}
            dev.disabled=b.disabled=go.disabled=ack.disabled=back.disabled=true;
            try{
              const result=await H.api.mutate('access_manage',{request:{device,action:'prune',revision:r.revision,confirm:true}});
              if(result.removed!==r.count)throw Error();
              if(b.isConnected)openWG();
            }catch(_){
              if(!b.isConnected)return;
              back.disabled=dev.disabled=false;
              $('wgConsent').hidden=true;
              revision='';
              $('staleBox').textContent='清理未确认，请返回后重新核对设备。';
            }
          };
        }).catch(()=>{if(plan.isConnected&&ticket===version)$('staleBox').textContent='失效授权读取失败，请返回重试。';});
        load();
        plan.innerHTML = '<p class="notice amber">将移除此接口的授权、设备名称和接管规则。原有隧道及密钥保留，访问权限交回基础防火墙。</p>';
      } else {
        try {
          const p = await manage('preview', device);
          if (!plan.isConnected || version !== ticket) return;
          if (!p.ready) {
            plan.textContent = accessHints[p.detail] || ({zone:'请先配置独立且默认拒绝入站和转发的防火墙区域，并确认没有额外放行。',
              lan:'请检查 LAN 接口和地址。', peers:'仅支持独立的 IPv4 对端，每台设备使用唯一的 /32 地址。',
              route:'请检查 TUN、Fake-IP 和路由是否就绪。',tools:'请检查防火墙工具和接管服务。'})[p.reason] || '未通过预检';
            return;
          }
          revision = p.revision;
          plan.innerHTML = '<p class="item-title"><span class="pill green">预检通过</span> ' + (p.fw4 ? 'fw4' : 'fw3') + ' · ' + esc(p.zone) + ' → ' + esc(p.lan) + '</p>' +
            '<p>对端数量 ' + esc(p.peers) + ' · 接管规则总数 ' + esc(p.rules) + '</p>' +
            '<p class="notice amber">将启用分流、DNS 接管、管理口隔离及自动恢复。默认仅上网，不开放公网端口。</p>';
        } catch (_) { if (ticket === version) plan.textContent = '未通过预检'; return; }
      }
      $('wgConsent').hidden = false;
    };
    go.onclick = async () => {
      if (!ack.checked || !revision) return;
      const device = dev.value, action = Object.hasOwn(managed, device) ? 'withdraw' : 'activate';
      go.disabled = dev.disabled = ack.disabled = back.disabled = true;
      $('staleBox').replaceChildren();
      try {
        const r = await H.api.mutate('access_manage',{request:{action,device,revision,confirm:true}});
        if (!r.applied) throw Error();
        if (go.isConnected) { toast('接管状态已更新'); openWG(); }
      } catch (_) {
        plan.textContent = '未能确认生效，请返回后重新检查接口与防火墙区域。';
        back.disabled = false;
      }
    };
    dev.onchange();
  }

  async function diagnose(p, target) {
    target.textContent = '正在检查环境…';
    try {
      const v = await manage('diagnose', p.device, {peer:p.peer});
      const kind = ({__proto__:null,direct:'直连',proxy:'策略节点',mixed:'直连和策略节点',idle:'暂无活跃回包'})[v.exit] || '未知';
      const offload=({__proto__:null,hardware:'硬件卸载',software:'软件卸载',off:'已关闭'})[v.offload];
      const traffic=({__proto__:null,bidirectional:'同一连接有收发',sent:'仅观察到发送',return:'观察到回包',idle:'暂无活动记录'})[v.traffic];
      const counts=Number.isInteger(v.grants)&&Number.isInteger(v.paused);
      const auth=v.authorization==='replaced'?'设备身份已变更':!counts?'未知':
        !v.grants&&!v.paused?'仅上网':'已核验 '+v.grants+' · 已暂停 '+v.paused;
      const risk=v.offload==='hardware'||v.offload==='software';
      const hint=!v.isolated?accessHints[v.detail]||'请检查专用防火墙区域。':!v.verified?'接管规则待复核，请检查接口及分流服务。':
        !v.dns?'请检查 DNS 的 TCP 和 UDP 监听。':v.handshake<0?'客户端尚未握手，请检查隧道连接。':'';
      target.innerHTML = (hint?'<p class="notice amber">'+hint+'</p>':'')+'<div class="item-meta">最近握手 · ' + (v.handshake >= 0 ? Math.round(v.handshake) + ' s' : '暂无记录') +
        '<br>DNS 双协议监听 · ' + (v.dns ? '已核验' : '待检查') + '<br>DNS 接管与管理口隔离 · ' + (v.verified ? '规则已核验' : '待检查') +
        '<br>基础隔离区域 · ' + (v.isolated ? '已核验' : '待检查') +
        '<br>当前回包出口 · ' + kind+
        '<br>连接收发 · '+(traffic||'未知')+
        '<br>内网授权 · '+auth+
        '<br>转发配置 · '+(offload||'未知')+'</div><div class="field-hint">'+
        (risk?'已配置转发卸载，撤权后请复核已有连接。':'')+
        '仅显示当前活动连接。规则核验不代表端到端连通。</div>';
    } catch (_) { target.textContent = '读取失败，请刷新重试'; }
  }

  async function pickHosts(p, root, box) {
    root.busy=true;
    root.textContent='正在读取固定设备…';
    try {
      const r=await manage('hosts',p.device);
      if (!root.isConnected) return;
      root.pins=r.pins||{};
      const list=Object.entries(r.hosts||{}).sort(([a],[b])=>a.localeCompare(b,'en',{numeric:true}));
      if (!list.length) { root.textContent='暂无可选静态绑定，可手动填写网段。'; return; }
      root.innerHTML=(list.length>6?'<input type="search" class="input" id="wgFind" placeholder="搜索名称或地址" aria-label="搜索名称或地址">':'')+
        '<div style="display:flex;gap:5px;flex-wrap:wrap;max-height:9rem;overflow:auto;margin-top:6px">'+list.map(([ip,name])=>'<label class="check-pill"><input type="checkbox" value="'+
          esc(ip)+'/32">'+(name?esc(name)+' · ':'')+esc(ip)+'</label>').join(' ')+'</div>'+
        '<div class="field-hint">'+(r.omitted?'仅显示前 64 台固定设备。':'')+'按固定地址授权。取消勾选不会移除包含它的手动网段。</div>';
      const find=root.querySelector('#wgFind');
      if(find)find.oninput=()=>{
        const q=find.value.trim().toLowerCase();
        for(const l of root.querySelectorAll('label'))l.style.display=l.textContent.toLowerCase().includes(q)?'':'none';
      };
      for (const c of root.querySelectorAll('[type=checkbox]')) {
        c.onchange=()=>{
          const next=new Set(box.value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean));
          if(c.checked)next.add(c.value);else next.delete(c.value);
          c.explicit=c.checked;
          box.value=[...next].join('\n');box.oninput();
        };
      }
    } catch (_) {
      if(!root.isConnected)return;
      root.innerHTML='固定设备读取失败 <button class="btn sm" type="button">重试</button>';
      root.querySelector('button').onclick=()=>{pickHosts(p,root,box);box.oninput();};
    } finally {
      root.busy=false;
      if(root.isConnected)box.oninput();
    }
  }

  // Mirror the component's IPv4 checks for feedback. The server still
  // verifies every grant, the current peer and each selected binding.
  function homeRange(s){
    if(!CIDR_RE.test(s)||s.includes(':'))return;
    const [ip,bits]=s.split('/'),oct=ip.split('.').map(Number),[a,b]=oct;
    const min=a===10?8:a===172&&b>=16&&b<32?12:a===192&&b===168?16:a===100&&b>=64&&b<128?10:33;
    const start=oct.reduce((v,n)=>v*256+n,0),size=2**(32-Number(bits));
    if(oct.join('.')===ip&&+bits>=min&&!(start%size))return [start,start+size];
  }

  function openAccess(links) {
    const peers=links.flatMap(l=>Object.keys(l.clients).map(peer=>({...l,peer})));
    const paused=p=>p.suspended?.[p.peer]||[];
    const summary=p=>(p.clients[p.peer].length?'内网授权 '+p.clients[p.peer].length:'仅上网')+
      (paused(p).length?' · 已暂停 '+paused(p).length:'');
    openModal('设备授权',
      '<div class="field"><label class="field-label" for="wgPeer">已接管设备</label><select class="select" id="wgPeer">'+
      peers.map((p,i)=>'<option value="'+i+'">'+esc([p.labels?.[p.peer],p.device,p.peer,summary(p)].filter(Boolean).join(' · '))+'</option>').join('')+
      '</select></div>'+
      '<div class="field"><label class="field-label" for="wgName">设备名称</label><input class="input" id="wgName" maxlength="24" placeholder="iPhone"></div>'+
      '<div class="field"><button type="button" class="btn sm" id="wgProbe">连接诊断</button> <button type="button" class="btn sm" id="wgClear">清空授权</button><div class="field-hint" id="wgHealth" role="status"></div></div>'+
      '<div class="field"><div class="field-label">固定内网设备</div><div id="wgAlert"></div><div id="wgHosts"></div></div>'+
      '<label class="field-label" for="wgNets">允许访问的家庭网段</label>'+
      '<textarea class="input mono" rows="2" id="wgNets" placeholder="192.168.50.10/32"></textarea>'+
      '<div class="field-hint">每行一个 IPv4 私网 CIDR，最多 16 条。留空仅允许上网。</div>'+
      '<div id="wgChange" class="field-hint" role="status"></div><p class="notice amber">仅对当前设备生效，管理口保持隔离。</p>'+
      '<div role="status" id="grantMsg"></div>',
      '<button class="btn" id="wgBack">返回</button><button class="btn primary" id="wgSave" disabled>应用授权</button>');
    const sel=$('wgPeer'), box=$('wgNets'), save=$('wgSave'), back=$('wgBack'), msg=$('grantMsg');
    const current=()=>peers[Number(sel.value)],name=$('wgName'),alert=$('wgAlert'),wrap=$('wgHosts');
    const nets=()=>box.value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
    const picked=()=>[...wrap.querySelectorAll('[type=checkbox]')];
    const forgotten=()=>[...alert.querySelectorAll('input:checked')].map(c=>c.value);
    back.onclick=openWG;
    $('wgProbe').onclick=()=>{
      $('wgHealth').replaceChildren(document.createElement('div'));
      diagnose(current(),$('wgHealth').firstChild);
    };
    const clear=$('wgClear');
    clear.onclick=()=>{
      box.value='';
      for(const c of alert.querySelectorAll('input'))c.checked=true;
      box.oninput();
    };
    name.oninput=()=>box.oninput();
    box.oninput=()=>{
      const p=current(),rows=nets(),saved=p.clients[p.peer];
      for(const c of picked()){
        c.checked=rows.includes(c.value);
        if(!c.checked)c.explicit=false;
      }
      for(const c of alert.querySelectorAll('input')){
        c.disabled=rows.includes(c.value);
        if(c.disabled)c.checked=false;
      }
      const drops=forgotten(),added=rows.filter(n=>!saved.includes(n)), removed=saved.filter(n=>!rows.includes(n));
      const reselect=picked().some(c=>c.explicit&&c.checked&&saved.includes(c.value)&&wrap.firstChild.pins?.[c.value]);
      const changed=name.value.trim()!==(p.labels?.[p.peer]||'');
      const diff=[reselect?'更新固定绑定':'',changed?'更新名称':'',added.length?'新增 '+added.join('、'):'',removed.length?'撤销 '+removed.join('、'):'',
        drops.length?'删除暂停记录 '+drops.join('、'):'',paused(p).some(n=>rows.includes(n))?'将授权给当前绑定的设备':''].filter(Boolean);
      $('wgChange').textContent=diff.join(' · ');
      save.disabled=wrap.firstChild.busy||!diff.length;
      const remaining=paused(p).filter(n=>!drops.includes(n)&&!rows.includes(n)).length;
      clear.disabled=!rows.length&&!remaining;
      save.textContent=!rows.length&&!remaining&&(saved.length||drops.length)?'撤销内网权限':'应用授权';
      msg.textContent='';
    };
    alert.onchange=()=>box.oninput();
    sel.onchange=()=>{
      const p=current();
      name.value=p.labels?.[p.peer]||'';
      alert.innerHTML=paused(p).length?'<div class="notice amber">固定地址绑定变化，相关授权已暂停。原绑定恢复后授权会恢复。重新勾选可授权给当前设备。</div>'+
        paused(p).map(n=>'<label class="check-pill"><input type="checkbox" value="'+esc(n)+'">删除暂停记录 · '+esc(n)+'</label>').join(' '):'';
      $('wgHealth').replaceChildren();
      wrap.replaceChildren(document.createElement('div'));
      box.value=p.clients[p.peer].join('\n');
      pickHosts(p,wrap.firstChild,box);
      box.oninput();
    };
    sel.onchange();
    save.onclick=async()=>{
      if(save.disabled)return;
      const p=current(),{device,peer,revision}=p,lan=nets(),hosts=wrap.firstChild,pins=hosts.pins||{};
      const keep=paused(p).filter(n=>!lan.includes(n)&&!forgotten().includes(n));
      const fail=s=>{msg.textContent=s;};
      if(lan.length+keep.length>16)return fail('含暂停记录最多 16 条，请先移除不需要的授权。');
      if(!/^[\p{L}\p{N} _().-]{0,24}$/u.test(name.value.trim()))return fail('名称仅支持文字、数字、空格和 _().-');
      const chosen={};
      for(const n of lan){
        if(!homeRange(n))return fail('请检查网段格式和数量。请使用私网地址，单台设备填 /32。');
        if(lan.indexOf(n)!==lan.lastIndexOf(n))return fail('重复网段，请删除重复项。');
        const explicit=picked().some(c=>c.value===n&&c.explicit);
        if(paused(p).includes(n)&&(!explicit||!pins[n]))return fail('请在固定设备中重新勾选以确认当前绑定。');
        if(pins[n]&&(explicit||!p.clients[peer].includes(n)))chosen[n]=pins[n];
      }
      for(const n of keep)chosen[n]='keep';
      for(const n of [...lan.filter(n=>pins[n]),...keep]){
        const ip=homeRange(n)?.[0];
        if(lan.some(m=>{const [a,b]=homeRange(m);return n!==m&&a<=ip&&ip<b;}))
          return fail('固定设备已被手动网段覆盖，请只保留一种授权。');
      }
      save.disabled=sel.disabled=box.disabled=name.disabled=back.disabled=clear.disabled=true;
      hosts.inert=alert.inert=true;
      try{
        const update={device,peer,revision,lan:[...lan,...keep]};
        if(Object.keys(chosen).length)update.pins=chosen;
        if(name.value.trim()!==(p.labels?.[peer]||''))update.label=name.value.trim();
        await H.api.mutate('access_grant',update);
        if(save.isConnected){toast('授权已更新，请重新导出客户端配置');openWG();}
      } catch(e){
        if(!save.isConnected)return;
        back.disabled=false;
        if(e.code==='E_CONFLICT'){
          msg.textContent='设备或权限已变化，请返回后重新选择';
        }else{
          hosts.inert=alert.inert=false;
          name.disabled=sel.disabled=box.disabled=save.disabled=false;box.oninput();
          msg.textContent='未能确认授权，请返回核对状态和网段';
        }
      }
    };
  }

  async function openWG() {
    openModal('原生 WireGuard', '<p id="wgStatus">正在读取本机接口…</p>',
      '<button class="btn" data-close>取消</button>');
    const status = $('wgStatus');
    try {
      const info = await H.api.query('inbound_network', {}, { silent: true });
      if (!status.isConnected) return;
      manage('list').then(data => {
        if (!status.isConnected || (!data.available?.length && !Object.keys(data.managed||{}).length)) return;
        $('modalFoot').insertAdjacentHTML('afterbegin','<button class="btn sm" id="wgSetup">接口接管</button>');
        $('wgSetup').onclick = () => openSetup(data);
        if (data.waiting) status.textContent='接管依赖未就绪，正在等待路由或分流服务恢复。';
        else if (!info.wg?.length && Object.keys(data.managed||{}).length) status.textContent='接管尚未就绪，请检查接口和分流服务。';
      }).catch(()=>{});
      if (!info.wg?.length) {
        status.textContent = '未检测到已启用的 WireGuard。请先在路由器启用服务端并为此设备添加客户端。';
        return;
      }
      status.textContent = '请选择本机服务端导出的单设备客户端配置。私钥仅在浏览器内处理。';
      status.insertAdjacentHTML('afterend',
        '<p class="notice amber">原生隧道不经过回连监听器。请在路由器核对防火墙、管理口隔离和分流策略。</p>' +
        '<input class="input" id="wgFile" type="file" accept=".conf" aria-label="客户端配置文件">' +
        '<div class="field-hint" role="status" id="wgError"></div>');
      const links = Object.values(info.managed || {}).filter(s => s.startsWith('{')).map(s=>JSON.parse(s)).filter(p=>p.revision && p.device && Object.keys(p.clients).length);
      if (links.length) {
        $('modalFoot').insertAdjacentHTML('beforeend','<button class="btn primary" id="wgAccess">设备授权</button>');
        $('wgAccess').onclick = () => openAccess(links);
      }
      const input = $('wgFile');
      input.onchange = async () => {
        const file = input.files[0];
        input.value = '';
        if (!file) return;
        input.disabled = true;
        try {
          if (file.size > 16384) throw Error();
          const node = window.wgClient(await file.text(), info.wg, info.managed);
          if (input.isConnected) openExport({ id: 'wg', label: 'WireGuard' },
            { guarded: !!info.managed?.[node['public-key']], lan: node.lan, node: 'proxies: ' + JSON.stringify([node]) + '\n', name: node.name, probe: 'https://' + info.probeHost + '/' });
        } catch (_) {
          input.disabled = false;
          if (input.isConnected) $('wgError').textContent = '请检查服务端公钥、客户端地址、端口与默认路由。仅支持标准单对端配置。';
        }
      };
    } catch (_) { if (status.isConnected) status.textContent = '读取失败，请检查管理权限或使用手动添加。'; }
  }

  function openExport(ln, wg) {
    const state = { mode: 'smart', fail: 'reject', ids: new Set() };
    let bundle = wg, tab = wg ? 'yaml' : 'qr';
    function draw() {
      const body = $('modalBody'); if (!body || !bundle) return;
      const custom = bundle.node && bundle.name && bundle.probe;
      body.innerHTML = (wg?.guarded ? '<p class="pill green">已接管 · DNS 跟随 · 管理口隔离</p>' : '') +
        (wg ? '<p class="field-hint">已匹配本机公钥。导出文件含私钥，请妥善保管。</p>' :
        '<div class="tab-strip"><button type="button" class="' + (tab === 'qr' ? 'active' : '') + '" data-t="qr">手机扫码（本地离线）</button>' +
          '<button type="button" class="' + (tab === 'yaml' ? 'active' : '') + '" data-t="yaml">客户端 YAML</button></div>') +
        (tab === 'qr'
          ? '<div class="qr-stage"><div class="qr-white-frame">' + window.OfflineQR.renderSVG(bundle.uri) + '</div>' +
              '<div class="field-hint">二维码由浏览器本地生成，白底 + 4 模块静区，零外链请求。扫码仅导入节点，分流请使用客户端 YAML</div>' +
              '<div class="uri-box">' + esc(bundle.uri) + '</div>' +
              '<button type="button" class="btn primary sm" id="btnCopyUri">复制分享链接</button></div>'
          : '<div id="clientOptions"></div><div class="btn-row yaml-tools"><button type="button" class="btn primary sm" id="btnCopyYaml">复制 YAML</button>' +
              '<button type="button" class="btn sm" id="btnDlYaml">下载 .yaml</button></div>' +
            '<pre class="code-block" id="clientText">' + (custom ? '' : esc(bundle.client_yaml)) + '</pre>') +
        (!custom && bundle.notice ? '<div class="field-hint" style="margin-top:12px;">' + esc(bundle.notice) + '</div>' : '');
      if (tab === 'yaml' && custom) clientOptions(bundle, state);
      body.querySelectorAll('[data-t]').forEach(b => b.addEventListener('click', () => { tab = b.dataset.t; draw(); }));
      const c = $('btnCopyUri'); if (c) c.addEventListener('click', () => copyText(bundle.uri, '已复制分享链接'));
      /* v2.4.x: copy works on plain-HTTP LAN addresses (copyText uses execCommand); the download is built locally */
      const cy = $('btnCopyYaml'); if (cy) cy.addEventListener('click', () => copyText(state.yaml || bundle.client_yaml, '已复制 YAML'));
      const dy = $('btnDlYaml');
      if (dy) dy.addEventListener('click', () => {
        const url = URL.createObjectURL(new Blob([state.yaml || bundle.client_yaml], { type: 'text/yaml' }));
        const a = document.createElement('a');
        a.href = url; a.download = 'homenet-' + ln.id + '.yaml';
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);   /* Safari reads the URL after click() returns */
      });
    }
    openModal('导出客户端配置：' + ln.label, '<div class="card-sub">正在生成…</div>',
      '<button type="button" class="btn primary" id="btnCloseExp">关闭并清除屏幕凭据</button>',
      () => {
        H.onClick('btnCloseExp', closeModal);
        if (wg) return draw();
        const body = $('modalBody');
        H.api.mutate('inbound_export', { listener: ln.id }).then(b => {
          if (body.isConnected) { bundle = b; draw(); }
        }).catch(e => { if (body.isConnected) body.innerHTML = errNotice(e); });
      }, () => { wg = bundle = null; state.yaml = ''; state.ids.clear(); });
  }

  function openRotate(ln) {
    openModal('轮换密钥：' + ln.label,
      '<div class="notice amber" style="margin-bottom:12px;"><span>轮换后旧客户端立即失效，需要重新扫码导入；新密钥在下一次「检查并生效」后才在路由器上启用。</span></div>' +
      '<div class="field"><label class="field-label" for="inpRot">输入入口 ID <span class="mono">' + esc(ln.id) + '</span> 以确认</label><input class="input" id="inpRot" autocomplete="off"></div>',
      '<button type="button" class="btn" id="rotCancel">取消</button><button type="button" class="btn danger" id="rotGo" disabled>轮换</button>',
      () => {
        H.onClick('rotCancel', closeModal);
        $('inpRot').addEventListener('input', (e) => { $('rotGo').disabled = e.target.value !== ln.id; });
        H.onClick('rotGo', () => {
          H.api.mutate('inbound_rotate', { listener: ln.id, confirm: $('inpRot').value })
            .then(() => { closeModal(); toast('已轮换，应用后生效'); }).catch(showError);
        });
      });
  }


  Object.assign(H, { renderInbound });
})();
