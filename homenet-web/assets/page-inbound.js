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
        (H.hasCap('tailscale_exit') ? '<section class="card"><div class="item-row" style="padding:0;border:none"><div class="item-main"><div class="item-title">Tailscale</div>' +
          '<div class="item-meta">远程访问或将本机设为可选上网出口，无需公网端口。</div></div><button type="button" class="btn primary sm" id="btnTS">连接与出口</button></div></section>' : '') +
        '<section class="card"><div class="item-row" style="padding:0;border:none;"><div class="item-main">' +
          '<div class="item-title">' + H.mark('entry') + '<span>启用协议入口</span><span class="pill ' + (ib.enabled ? 'green' : '') + '">' + (ib.enabled ? '已启用' : '已停用') + '</span></div>' +
          '<div class="item-meta">允许回连访问内网段：<span class="mono">' + esc(ib.lan_allow.join(', ') || '—') + '</span> · 协议入口禁止访问管理口和回环地址</div></div>' +
          '<div class="item-actions"><button type="button" class="btn sm" id="btnLanAllow">编辑网段</button>' +
            (H.hasCap('inbound_quick') ? '<button class="btn primary sm" id="btnQuick"' + (ib.listeners.length >= 4 ? ' disabled' : '') + '>快速配置</button>' : '') +
            '<button type="button" class="btn sm" id="btnAddLn"' + (ib.listeners.length >= 4 ? ' disabled' : '') + '>+ 添加入口</button>' +
            '<label class="switch"><input type="checkbox" id="chkInbound" aria-label="启用协议入口"' + (ib.enabled ? ' checked' : '') + '><span class="switch-track"></span></label></div></div>' +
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
              '<div class="empty-title">尚无协议入口</div>' +
              '<div class="card-sub">点击下方或右上角「+ 添加入口」创建入站协议并「检查并生效」后，每个入口卡片上都会显示「导出 / 扫码」与「轮换密钥」按钮。</div>' +
              '<div class="btn-row" style="justify-content:center;margin-top:12px;"><button type="button" class="btn primary sm" id="btnAddLnEmpty">+ 添加第一个入口</button></div>' +
            '</section>') +
      '</div>';
    $('chkInbound').addEventListener('change', (e) => { ib.enabled = e.target.checked; render(); });
    if ($('btnTS')) H.onClick('btnTS', openTS);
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
      (ib.enabled ? '' : '<label class="check-pill block"><input type="checkbox" id="qEnable"' + (ib.listeners.length ? '' : ' checked') + '><span>同时启用协议入口（包括其他已有入口）</span></label>') +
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
          const id = Api.freeID(Api.intentIDs(draft, S.saved.tunnelIDs), m.local ? 'vpn' : m.name.toLowerCase());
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
    if ((isNew || raw.id !== v.id) && Api.intentIDs(S.draft, S.saved.tunnelIDs).has(v.id)) return errAt(0, '这个 ID 已被占用，请换一个');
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
    const nets = b.lan || S.saved.inbound.lan_allow;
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
      $('clientText').textContent = state.yaml || '请至少选择一项';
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

  const tsState = {
    waiting:'正在等待内核和 DNS 就绪，Tailscale 暂未启动。',
    missing:'请安装配套的 homenet-access 和 Tailscale，再从路由器后台登录。',
    stopped:'请在路由器上启动 Tailscale。',
    login:'请在路由器后台登录并完成设备授权。',
    offline:'设备离线，请检查路由器与 Tailscale 的连接。',
    unknown:'无法确认 Tailscale 状态，请检查服务和组件版本。'
  };
  const tsReason = {
    guard:'请检查 Tailscale 标准自启动和启动保护状态。',
    partial:'默认路由只发布了一部分，请先在 Tailscale 核对。',
    conflict:'路由器正在使用其他出口，请先取消选择。',
    forward:'请先启用 IPv4 和 IPv6 转发。',
    firewall:'请将隧道单独分区，并核对默认上网线路和防火墙转发。',
    config:'请核对网络和防火墙的待保存设置或同名冲突。'
  };
  const tsPaths = {direct:'直连',relay:'中继',peer:'设备中继',unknown:'未确认'};
  const tsFindings = {
    cold:'首包慢，检测期间新建了中继连接',
    stalled:'隧道和路径探测均超时，请核对设备和中继',
    resumed:'路径探测后隧道复测通过',
    ok:'本次检查正常', link:'回连延迟高或有超时', tunnel:'路径探测有响应，隧道未响应',
    relay_signal:'中继出现错误，回连也有异常', dns_signal:'检测期间出现 DNS 转发错误',
    core:'内核接管未就绪', dns:'DNS 检查未通过',
    handshake:'隧道有响应，多条网页连接仍在等待手机确认',overseas:'国内可达，海外请求未通过', local:'国内请求未通过，请核对路由器网络',
    changed:'检测期间路径发生变化', offline:'设备已离线或暂不可用', memory:'内存余量不足，已停止检查'
  };
  function qualityText(q) {
    const ms = n => n === -1 ? '超时' : n >= 0 ? n + ' ms' : '未确认';
    const state = s => ({ok:'正常',failed:'未通过',dns:'解析失败',http:'网站返回错误',connect:'连接失败',
      timeout:'超时',tls:'握手失败'})[s] || '未确认';
    const lines = [tsFindings[q.verdict] || '证据不足'];
    if (q.path) lines.push((tsPaths[q.path] || '未确认') +
      (q.after && q.path !== q.after ? ' → '+(tsPaths[q.after] || '未确认') : '') +
      (q.same_region === false ? ' · 两端中继地区不同' : '') +
      (q.relay_route === 'proxy' ? ' · 发现中继连接经代理' : ''));
    if (q.tunnel_ms) lines.push('隧道 · '+q.tunnel_ms.map(ms).join(' / '), '路径探测 · '+ms(q.discovery_ms)+(tsPaths[q.via]?' · '+tsPaths[q.via]:''));
    if (q.retry_ms != null) lines.push('隧道复测 · '+ms(q.retry_ms));
    if(q.data_path)lines.push('实际数据路径 · '+({direct:'已确认双向直连',relay:'中继仍可用'}[q.data_path]||'未确认'));
    if (q.new_relay && q.verdict !== 'cold') lines.push('检测期间新建了中继连接');
    if (q.relay_send_only) lines.push('前两次测量期间全机中继数据只发未收');
    if (q.core) lines.push('内核 · '+state(q.core)+'　DNS · '+state(q.dns));
    if (q.domestic) lines.push('百度 · '+state(q.domestic)+'　YouTube · '+state(q.overseas));
    if (q.dns_queries != null) lines.push('全机 DNS 查询 / 错误 · '+q.dns_queries+' / '+(q.dns_errors ?? '—'));
    if (q.web_retries != null) lines.push('该设备网页握手重传 · '+q.web_retries);
    if (q.tunnel_in != null || q.tunnel_out != null) lines.push('全机隧道收 / 发 · '+(q.tunnel_in ?? '—')+' / '+(q.tunnel_out ?? '—'));
    if(q.in_drops || q.out_drops)lines.push('全机丢弃无法归因于单台设备。');
    if (q.in_drops != null || q.out_drops != null) lines.push('全机新增丢弃（收 / 发） · '+(q.in_drops ?? '—')+' / '+(q.out_drops ?? '—'));
    if (q.relay_errors != null) lines.push('全机中继错误 · '+q.relay_errors);
    return lines.join('\n');
  }
  function showExits(out, sample, since) {
    if(!sample?.rows?.length) {
      out.textContent=sample?.partial?'采样提前结束，暂未看到双向连接。':({
        empty:'还没有该设备的双向连接。请打开目标网站后再查看。',
        memory:'内存余量不足，已停止检查', offline:'设备已离线或暂不可用',
        incomplete:'连接记录不完整，请稍后重试。'
      })[sample?.state] || '未能读取实际连接，请检查管理接口与内核。';
      return;
    }
    const modes={domain:'域名',fake:'域名分流',address:'仅 IP',sniff:'IP 连接已识别域名'};
    const lines=['实际出口 · 最近的双向连接'];
    const rows=sample.rows.map(x=>{
      const age=since && x.opened ? (x.opened>since?'新连接':'已有连接') : '';
      const node=x.node==='DIRECT'?'直连':x.node||'节点名已隐藏';
      const past=sample.samples && x.seen && !(x.seen & (1<<(sample.samples-1)));
      return [age,x.group,node,modes[x.mode],past?'末次未见':''].filter(Boolean).join(' · ');
    });
    lines.push(...rows.slice(0,6));
    if(sample.truncated) lines.push('记录较多，仅保留最近 24 项。');
    if(sample.partial) lines.push('采样提前结束，仅显示已确认记录。');
    if(new Set(sample.rows.map(x=>x.node).filter(Boolean)).size>1)lines.push('不同规则或 Smart 选点可能使用不同出口。');
    if(sample.rows.some(x=>x.mode==='address'||x.mode==='sniff')) lines.push('IP 连接可能来自旧解析或直接访问 IP。先选出口，再重新打开网站并复核。');
    if(since && !sample.rows.some(x=>x.opened>since)) lines.push('暂未看到新连接，已有连接可能沿用原出口。');
    out.textContent=lines.join('\n');
    if(rows.length>6){
      const more=document.createElement('details'), title=document.createElement('summary');
      title.textContent='其余记录'+' · '+(rows.length-6);
      more.append(title,document.createTextNode(rows.slice(6).join('\n')));
      out.append(more);
    }
  }
  function bindQuality(box, refresh, {clients, recovery, incident, roam, exit_capture}) {
    const slot=box.querySelector('#tsQuality');
    if (!slot) return;
    const outcomes={handshake:'隧道有响应，网页握手回包仍需核对',answered:'隧道有响应',resumed:'路径探测后隧道复测通过',reconnected:'重建中继后隧道复测通过',unconfirmed:'未能确认隧道恢复'};
    const last=outcomes[recovery];
    if(last)slot.innerHTML='<p class="field-hint">上次自动检查 · '+esc(last)+'</p>';
    if(incident || roam){
      const record=(title,e,move)=>{
        if(!e)return '';
        const result=move?({direct:'已确认双向直连',relay:'中继仍可用'})[e.result]:outcomes[e.result];
        const action=({discover:'路径探测',check:'隧道复测',observe:'观察实际流量',rebuild:'重建中继'})[e.action];
        const lines=[title+' · '+new Date(e.at*1000).toLocaleString(),
          (tsPaths[e.before]||'未确认')+' → '+(tsPaths[e.after]||'未确认')+' · '+(action||'未确认')+' · '+(e.elapsed_ms/1000).toFixed(1)+' s',
          result||'复测结果未确认'];
        return '<p class="field-hint">'+lines.map(esc).join('<br>')+'</p>';
      };
      slot.insertAdjacentHTML('beforeend','<details id="tsRecent"><summary>最近记录</summary>'+
        record('连接持续重传',incident,false)+record('手机网络变化',roam,true)+'</details>');
    }
    if (!clients || !clients.length) return;
    slot.insertAdjacentHTML('beforeend','<details><summary>连接质量</summary><p class="field-hint">仅本次检查所选设备和路由器出口。路径探测可能唤醒直连。</p>'+
      '<div class="btn-row"><select aria-label="回连设备" id="tsPeer"></select><button class="btn sm" id="tsTest">检查连接</button><button class="btn sm" id="tsExit">查看实际出口</button></div>'+
      '<div class="field-hint" style="white-space:pre-line;overflow-wrap:anywhere" role="status"></div></details>');
    const pick=$('tsPeer'), test=$('tsTest'), out=slot.querySelector('[role=status]');
    clients.forEach((p,i)=>{
      const name=({ios:'iOS',android:'Android',macos:'macOS',windows:'Windows',linux:'Linux'})[p.kind] || '设备';
      pick.add(new Option(name+' '+(i+1)+' · '+(p.active?tsPaths[p.path]||'未确认':'空闲'),String(i)));
    });
    const first=clients.findIndex(p=>p.active);
    if(first>=0)pick.selectedIndex=first;
    const exit=$('tsExit');
    if(!exit_capture) {
      exit.insertAdjacentHTML('afterend','<small>同步升级管理接口后可查看实际出口。</small>');
      exit.remove();
    }
    let since=0;
    pick.onchange=()=>{since=0;exit.textContent='查看实际出口';out.textContent='';};
    if(exit_capture)exit.onclick=()=>run(true);
    test.onclick=()=>run(false);
    async function run(passive) {
      const sure=$('tsSure'), apply=$('tsApply');
      if(test.disabled || refresh.disabled)return;
      test.disabled=exit.disabled=refresh.disabled=pick.disabled=true;
      if(sure){sure.disabled=true;apply.disabled=true;}
      out.textContent=passive?'正在短时采样，请在手机打开目标网站…':'正在检查回连、DNS 和出口…';
      try {
        const r=await H.api.mutate('access_manage',{request:{action:passive?'exits':'diagnose',revision:clients[pick.selectedIndex].token,confirm:true}});
        if(passive){
          showExits(out,r.exits,since);
          if(r.exits?.at){since=r.exits.at;exit.textContent='复核新连接';}
        }else out.textContent=qualityText(r.quality||{});
      } catch (_) {out.textContent='检查未完成，请刷新设备状态。';}
      finally {
        test.disabled=exit.disabled=pick.disabled=refresh.disabled=false;
        if(sure){sure.disabled=false;apply.disabled=!sure.checked;}
      }
    };
  }
  function openTS() {
    openModal('Tailscale', '<div id="tsBody" role="status"></div>',
      '<button class="btn" data-close>关闭</button><button class="btn" id="tsRefresh">刷新状态</button>',
      () => {
        const box = $('tsBody'), refresh = $('tsRefresh');
        let watching=false;
        const read = (inspect=false) => {
          refresh.disabled = true;
          if (!box.isConnected) return;
          if (!watching) box.textContent = '正在读取本机状态…';
          H.api.query('access_manage', {request:{action:inspect===true?'inspect':'status'}}, {silent:true})
            .then(draw).catch(failed);
        };
        function failed() {
          if (!box.isConnected) return;
          refresh.disabled = false;
          box.innerHTML = '<div class="notice amber">操作未确认，请刷新状态后再试。</div>';
        }
        function missing(v) {
          const errors = {
            tailscale:'请先在路由器上安装系统 Tailscale。',
            unsupported:'请使用匹配的正式版，或手动安装同版组件。',
            version:'管理接口版本不匹配，请使用安装脚本加 --with-access 同步升级。',
            existing:'存在旧组件或未完成的出口操作，请先检查安装状态。',
            memory:'可用内存不足，请稍后重试。', space:'存储空间不足，请清理后重试。',
            download:'无法下载安装包，请检查网络或稍后重试。',
            interrupted:'上次安装中断，请核对后重试。', busy:'设备忙，请稍后刷新。', conflict:'版本有变化，请刷新后重试。',
            checksum:'安装包校验失败，已停止安装。',
            preflight:'安装预检未通过，请检查依赖和软件包管理器。',
            package:'安装失败，请检查软件包状态。', verify:'安装结果未确认，请刷新状态。'
          };
          if (!v.install_version || !v.revision) {
            box.textContent = v.install_error ? 'homenet-access · '+(errors[v.install_error]||tsState.unknown) : tsState.missing;
            return;
          }
          box.innerHTML='<strong>未安装管理接口</strong><p>homenet-access '+esc(v.install_version)+' · '+esc(v.install_arch)+'</p>'+
            '<p class="field-hint">从 GitHub 下载并校验同版组件。仅远程管理无需安装。不会发布出口或更改防火墙。</p>'+
            (v.install_error?'<p class="notice amber">'+esc(errors[v.install_error]||tsState.unknown)+'</p>':'')+
            '<button class="btn primary sm" id="tsInstall">一键安装管理接口</button>';
          const install=$('tsInstall');
          install.onclick=async()=>{
            if(install.disabled || refresh.disabled) return;
            install.disabled=refresh.disabled=true;
            install.textContent='正在校验并安装…';
            try {
              const r=await H.api.mutate('access_manage',{request:{action:'install',confirm:true,revision:v.revision}});
              if(!box.isConnected)return;
              if(r.state==='installed'){
                toast('管理接口已安装');
                read();
              }else draw(r);
            } catch (_) {failed();}
          };
        }
        function draw(v) {
          if (!box.isConnected) return;
          if(v.state==='installing'){
            watching=refresh.disabled=true;
            const stage={direct:'正在下载',proxy:'正在通过本机代理 下载',check:'正在校验',install:'正在安装',verify:'正在核对安装结果'};
            box.textContent=(stage[v.stage]||'正在准备安装')+'… 关闭窗口后仍会继续。';
            setTimeout(read,2000);
            return;
          }
          if(watching && ['running','waiting','stopped','login','offline'].includes(v.state))toast('管理接口已安装');
          watching=refresh.disabled=false;
          if (v.state === 'missing') return missing(v);
          if (v.state !== 'running') {
            box.textContent = v.state === 'unknown' ? '管理接口已响应。' + tsState.unknown : (tsState[v.state] || tsState.unknown);
            return;
          }
          const on = v.advertised, warn = v.result === 'restored' ? '操作失败，已恢复原设置。' :
            v.result === 'check' ? '恢复未确认，请核对路由器后台。' : '';
          const pending=v.pending==='cancel'||v.pending==='withdraw';
          const ready = v.revision && (pending || !v.pending && (on || !v.reason));
          const labels={service:'系统服务',login:'设备登录',startup:'启动保护',forward:'系统转发',zone:'隧道分区',approved:'出口批准',routing_ready:'内核',dns_local:'本机 DNS',exit_path:'接管路径',metrics:'诊断计数',memory:'内存余量'};
          const checks=v.checks||{};
          const first=Object.keys(labels).find(k=>checks[k]==='check');
          const rows=Object.keys(labels).filter(k=>checks[k]).map(k=>'<div class="item-row"><span>'+labels[k]+'</span><strong>'+
            (checks[k]==='ok'?'正常':checks[k]==='later'?'发布后确认':'需检查')+'</strong></div>').join('');
          const protection=({waiting:'等待启动或操作完成',routing:'分流尚未就绪',dns:'本机 DNS 尚未就绪',error:'转发保护未能完整生效'})[v.protection];
          box.innerHTML =
            (warn ? '<div class="notice amber">' + warn + '</div>' : '') +
            '<div class="item-row"><strong>本机在线</strong><span class="pill">OpenWrt</span></div>' +
            '<div class="item-row"><span>其他设备在线</span><strong>' + esc(v.online) + '</strong></div>' +
            '<div class="item-row"><span>活跃直连 / 中继</span><strong>' + esc(v.direct) + ' / ' + esc(v.relay) + '</strong></div>' +
            (protection?'<div class="notice amber">'+protection+' · '+(v.protection==='error'?'请检查策略路由':'已暂停出口转发，等待自动恢复')+'</div>':'')+
            '<details id="tsPrep"'+(v.checks?' open':'')+'><summary>接入准备检查'+(first?' · '+labels[first]:'')+'</summary>'+rows+
            '<p class="field-hint">仅核对本机状态，实际连通性请用连接质量检查。</p></details>'+
            '<div id="tsQuality"></div>' +
            '<div class="item-row"><strong>本机作为出口</strong><span class="pill' + (on && v.approved && !v.reason && !v.external && !v.pending && !v.protection && !first ? ' green' : '') + '">' +
            (!on ? '未发布' : v.approved ? '已获批准' : '已发布，待批准') + '</span></div>' +
            (v.split?'<div class="item-row"><span>上网分区</span><strong>IPv4 / IPv6 分开转发</strong></div>':'')+
            (on&&v.guard==='armed'&&!v.pending&&!v.protection&&!v.reason&&!first?'<div class="field-hint">'+(checks.exit_path==='ok'?'接管路径已核对，业务访问待确认。':'保护已启用，可展开接入准备检查核对路径。')+'</div>':'')+
            (v.external&&!v.pending?'<div class="notice amber">系统已发布出口，HomeNet 未接管。请先在手机取消使用出口，再撤销发布并从这里重新启用。</div>':'')+
            (v.pending?'<div class="notice amber">'+(pending?'上次操作未完成。继续将撤销出口并还原自启动。':'无法核对上次操作，请检查设备和防火墙设置。')+'</div>':
            v.reason ? '<div class="notice amber">' + (tsReason[v.reason] || tsState.unknown) + '</div>' : '') +
            '<p class="field-hint">' + (!on ? '只远程访问时无需发布出口。发布不会自动切换手机网络。' :
              v.external||v.pending||v.protection||v.reason||first ? '请先完成接入准备检查。' : v.approved ? '在手机的 Tailscale 出口节点中选择这台路由器。选择无即可恢复本机上网。' :
              '在 Tailscale 管理后台打开设备的路由设置，允许用作出口节点，再刷新状态。') + '</p>' +
            '<p class="field-hint">设备权限由 Tailscale 和路由器防火墙管理，不沿用下方协议入口的网段限制。</p>' +
            (v.guard === 'armed' || (!on && ready) ? '<p class="field-hint">发布后，重启时要等内核和 DNS 就绪才启动 Tailscale，远程管理也需等待。</p>' : '') +
            (pending?'':v.change === 'add' && ready ? '<p class="notice amber">'+(v.edits===2?'将新增两条从隧道专用区到上网区的转发并重载防火墙。':'将新增一条从隧道专用区到上网区的转发并重载防火墙。')+'</p>' :
              v.change === 'remove' ? '<p class="notice amber">同时移除本组件添加的转发并重载防火墙。</p>' : '') +
            (ready ? '<label class="check-pill block"><input type="checkbox" id="tsSure">' +
              (v.external&&!pending?'确认先撤销系统发布，不会自动重新发布':on||pending ? '确认停用，正在使用此出口的设备可能断网' : '允许获授权的设备经本机上网，确认立即生效') +
              '</label><div class="btn-row"><button class="btn primary sm" id="tsApply" disabled>' + (pending?'继续恢复':v.external?'撤销系统发布':on ? '停止发布' : '发布为出口') + '</button></div>' : '');
          const prep=box.querySelector('#tsPrep');
          if(!v.checks)prep.ontoggle=()=>{if(prep.open&&prep.isConnected&&!refresh.disabled)read(true);};
          bindQuality(box,refresh,v);
          if (!ready) return;
          const sure = $('tsSure'), apply = $('tsApply');
          sure.onchange = () => { apply.disabled = !sure.checked; };
          apply.onclick = async () => {
            if (!sure.checked || apply.disabled) return;
            refresh.disabled = sure.disabled = apply.disabled = true;
            try {
              const r = await H.api.mutate('access_manage', {request:{action:pending?'finish_exit':on?'disable_exit':'enable_exit',confirm:true,revision:v.revision}});
              draw(r);
            } catch (_) { failed(); }
          };
        }
        refresh.onclick = read;
        read();
      });
  }

  function openExport(ln) {
    const state = { mode: 'smart', fail: 'reject', ids: new Set() };
    let bundle, tab = 'qr';
    function draw() {
      const body = $('modalBody'); if (!body || !bundle) return;
      const custom = bundle.node && bundle.name && bundle.probe;
      body.innerHTML =
        '<div class="tab-strip"><button type="button" class="' + (tab === 'qr' ? 'active' : '') + '" data-t="qr">手机扫码（本地离线）</button>' +
          '<button type="button" class="' + (tab === 'yaml' ? 'active' : '') + '" data-t="yaml">客户端 YAML</button></div>' +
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
        const body = $('modalBody');
        H.api.mutate('inbound_export', { listener: ln.id }).then(b => {
          if (body.isConnected) { bundle = b; draw(); }
        }).catch(e => { if (body.isConnected) body.innerHTML = errNotice(e); });
      }, () => { bundle = null; state.yaml = ''; state.ids.clear(); });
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
