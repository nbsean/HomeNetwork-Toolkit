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
        '<div class="notice amber"><span><strong>防火墙安全边界：</strong>HomeNet 不修改路由器防火墙配置；公网直连入口请手动在「网络 → 防火墙」放行对应端口。</span></div>' +
        '<section class="card"><div class="item-row" style="padding:0;border:none;"><div class="item-main">' +
          '<div class="item-title"><span>启用外部回连</span><span class="pill ' + (ib.enabled ? 'green' : '') + '">' + (ib.enabled ? '已启用' : '已停用') + '</span></div>' +
          '<div class="item-meta">允许回连访问内网段：<span class="mono">' + esc(ib.lan_allow.join(', ') || '—') + '</span> · 路由器管理口与回环地址全端口封禁</div></div>' +
          '<div class="item-actions"><button type="button" class="btn sm" id="btnLanAllow">编辑网段</button>' +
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
    $('btnLanAllow').addEventListener('click', openLanAllow);
    $('btnAddLn').addEventListener('click', () => openListener(-1));
    const addEmpty = $('btnAddLnEmpty'); if (addEmpty) addEmpty.addEventListener('click', () => openListener(-1));
    document.querySelectorAll('.btn-edit-ln').forEach(b => b.addEventListener('click', () => openListener(Number(b.dataset.idx))));
    document.querySelectorAll('.btn-del-ln').forEach(b => b.addEventListener('click', () => {
      const ln = ib.listeners[Number(b.dataset.idx)];
      openModal('删除入口：' + ln.id,
        '<div class="notice amber"><span>从草稿中删除该入口；生效后对应客户端将无法连接。已保存的凭据不会被删除，可在「维护与同步 → 凭据」中清理。</span></div>',
        '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn danger" id="lnDelGo">删除</button>',
        () => $('lnDelGo').addEventListener('click', () => { ib.listeners.splice(Number(b.dataset.idx), 1); closeModal(); render(); }));
    }));
    document.querySelectorAll('.btn-exp').forEach(b => b.addEventListener('click', () => openExport(ib.listeners[Number(b.dataset.idx)])));
    document.querySelectorAll('.btn-rot').forEach(b => b.addEventListener('click', () => openRotate(ib.listeners[Number(b.dataset.idx)])));
  }

  /* v1.4 B2: lan_allow + listener CRUD (0 B Go). The backend validator is
     authoritative; the checks below only give early hints. Credentials are
     write-only: typed into the form, sent once with secret_set /
     inbound_rotate, never kept in state or shown again. */
  const CIDR_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(?:3[0-2]|[12]?\d)|[0-9a-fA-F:]*:[0-9a-fA-F:.]*\/(?:12[0-8]|1[01]\d|[1-9]?\d))$/;
  const LN_PUBLIC = ['ss2022', 'anytls', 'trojan', 'vless-reality'];
  const LN_CERT = ['anytls', 'trojan'];
  const LN_RESERVED = [22, 53, 80, 443, 9090];
  const LN_PROTO_ZH = { ss2022: 'Shadowsocks 2022', anytls: 'AnyTLS', trojan: 'Trojan', 'vless-reality': 'VLESS-Reality', socks: 'SOCKS5（带认证）', mixed: 'Mixed（带认证）' };
  const ROUTE_ZH = { split_isolated: '完整分流并隔离管理口', home_direct: '仅回家直连' };

  function openLanAllow() {
    const ib = S.draft.inbound, f = { k: 'lan_allow', label: '允许回连访问的内网段（每行一个 CIDR，最多 16 个）', t: 'lines' };
    openModal('允许访问的内网段', fieldHtml('lan0', f, ib.lan_allow),
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="lanSave">保存到草稿</button>',
      () => $('lanSave').addEventListener('click', () => {
        const v = fieldRead('lan0', f).v, bad = v.filter(c => !CIDR_RE.test(c)), e = $('lan0E');
        const err = bad.length ? '格式不正确：' + bad.join('、') : (v.length > 16 ? '最多 16 个' : '');
        e.style.display = err ? '' : 'none'; e.textContent = err;
        if (err) return;
        ib.lan_allow = v; closeModal(); render();
      }));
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
      '<div class="field"><label class="field-label" for="lnKey">TLS 私钥（PEM，只写，不回显）</label>' +
        '<textarea class="input mono" id="lnKey" rows="3" spellcheck="false" autocomplete="off"></textarea>' +
        '<div class="field-err" id="lnCertE" style="display:none;"></div></div></div>' +
      '<div class="field"><label class="field-label" for="lnEpHost">公网访问主机名（可选，只写' + (raw.endpoint_ref ? '；留空沿用已保存的' : '') + '）</label>' +
        '<input class="input mono" id="lnEpHost" spellcheck="false" autocomplete="off"></div>' +
      '<div class="field"><label class="field-label" for="lnEpPort">公网端口（可选，端口转发时填写）</label>' +
        '<input class="input" id="lnEpPort" type="number" inputmode="numeric" min="1" max="65535"><div class="field-err" id="lnEpE" style="display:none;"></div></div>',
      '<button type="button" class="btn" data-close>取消</button><button type="button" class="btn primary" id="lnSave">保存到草稿</button>',
      () => {
        if (!isNew) $('ln0').disabled = true;
        const sync = () => {
          const p = $('ln2').value;
          $('lnCertBox').style.display = LN_CERT.indexOf(p) >= 0 ? '' : 'none';
          $('lnw6').style.display = $('lnw7').style.display = p === 'vless-reality' ? '' : 'none';
        };
        $('ln2').addEventListener('change', sync); sync();
        $('lnSave').addEventListener('click', () => saveListener(idx, raw, spec).catch((err) => { $('lnSave').disabled = false; showError(err); }));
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
    if ((epPort && !epHost && !raw.endpoint_ref) || (epPort && !/^[0-9]{1,5}$/.test(epPort))) { epE.style.display = ''; epE.textContent = '请先填写主机名；端口为 1–65535'; return null; }

    $('lnSave').disabled = true;
    const out = clone(raw);
    const put = (k, val, dflt) => { if (val === dflt && !(k in raw)) delete out[k]; else out[k] = val; };
    out.id = v.id; out.mode = v.mode; out.protocol = v.protocol; out.listen = v.listen; out.port = v.port;
    put('route_mode', v.route_mode, 'split_isolated');
    if (needCert && cert) {
      const ref = raw.cert_ref || freeRef('cert_' + v.id);
      await H.api.mutate('secret_set', { ref: ref, type: 'pem_pair', fields: { cert: cert, key: key } });
      out.cert_ref = ref;
    }
    if (!needCert) delete out.cert_ref;
    if (epHost) {
      const ref = raw.endpoint_ref || freeRef('ep_' + v.id), fields = { host: epHost };
      if (epPort) fields.external_port = epPort;
      await H.api.mutate('secret_set', { ref: ref, type: 'endpoint', fields: fields });
      out.endpoint_ref = ref;
    }
    if (reality && v.reality_dest) out.reality_dest = v.reality_dest; else delete out.reality_dest;
    if (reality && v.reality_server_names.length) out.reality_server_names = v.reality_server_names; else delete out.reality_server_names;
    if (isNew || v.protocol !== raw.protocol || !raw.cred_ref) {
      const ref = freeRef('in_' + v.id);
      await H.api.mutate('inbound_rotate', { ref: ref, protocol: v.protocol });
      out.cred_ref = ref;
    }
    ['lnCert', 'lnKey', 'lnEpHost', 'lnEpPort'].forEach(id => { $(id).value = ''; });
    try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* masked hosts refresh on next load */ }
    const hostOf = (r) => (S.secrets.find(s => s.ref === r) || {}).host_masked || '';
    const view = Api.listenerView(out, hostOf);
    if (isNew) ib.listeners.push(view); else ib.listeners[idx] = view;
    closeModal(); render();
    toast(isNew ? '已添加入口（草稿），检查并生效后启用' : '已修改入口（草稿）');
  }

  function openExport(ln) {
    let bundle = null, tab = 'qr';
    function draw() {
      const body = $('modalBody'); if (!body || !bundle) return;
      body.innerHTML =
        '<div class="tab-strip"><button type="button" class="' + (tab === 'qr' ? 'active' : '') + '" data-t="qr">手机扫码（本地离线）</button>' +
          '<button type="button" class="' + (tab === 'yaml' ? 'active' : '') + '" data-t="yaml">客户端 YAML</button></div>' +
        (tab === 'qr'
          ? '<div class="qr-stage"><div class="qr-white-frame">' + window.OfflineQR.renderSVG(bundle.uri) + '</div>' +
              '<div class="field-hint">二维码由浏览器本地生成，白底 + 4 模块静区，零外链请求</div>' +
              '<div class="uri-box">' + esc(bundle.uri) + '</div>' +
              '<button type="button" class="btn primary sm" id="btnCopyUri">复制分享链接</button></div>'
          : '<div class="btn-row yaml-tools"><button type="button" class="btn primary sm" id="btnCopyYaml">复制 YAML</button>' +
              '<button type="button" class="btn sm" id="btnDlYaml">下载 .yaml</button></div>' +
            '<pre class="code-block">' + esc(bundle.client_yaml) + '</pre>') +
        (bundle.notice ? '<div class="field-hint" style="margin-top:12px;">' + esc(bundle.notice) + '</div>' : '');
      body.querySelectorAll('[data-t]').forEach(b => b.addEventListener('click', () => { tab = b.dataset.t; draw(); }));
      const c = $('btnCopyUri'); if (c) c.addEventListener('click', () => copyText(bundle.uri, '已复制分享链接'));
      /* v2.4.x: copy works on plain-HTTP LAN addresses (copyText uses execCommand); the download is built locally */
      const cy = $('btnCopyYaml'); if (cy) cy.addEventListener('click', () => copyText(bundle.client_yaml, '已复制 YAML'));
      const dy = $('btnDlYaml');
      if (dy) dy.addEventListener('click', () => {
        const url = URL.createObjectURL(new Blob([bundle.client_yaml], { type: 'text/yaml' }));
        const a = document.createElement('a');
        a.href = url; a.download = 'homenet-' + ln.id + '.yaml';
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);   /* Safari reads the URL after click() returns */
      });
    }
    openModal('导出客户端配置：' + ln.label, '<div class="card-sub">正在生成…</div>',
      '<button type="button" class="btn primary" id="btnCloseExp">关闭并清除屏幕凭据</button>',
      () => {
        $('btnCloseExp').addEventListener('click', closeModal);
        H.api.mutate('inbound_export', { listener: ln.id }).then((b) => { bundle = b; draw(); }).catch((e) => { $('modalBody').innerHTML = errNotice(e); });
      }, () => { bundle = null; });
  }

  function openRotate(ln) {
    openModal('轮换密钥：' + ln.label,
      '<div class="notice amber" style="margin-bottom:12px;"><span>轮换后旧客户端立即失效，需要重新扫码导入；新密钥在下一次「检查并生效」后才在路由器上启用。</span></div>' +
      '<div class="field"><label class="field-label" for="inpRot">输入入口 ID <span class="mono">' + esc(ln.id) + '</span> 以确认</label><input class="input" id="inpRot" autocomplete="off"></div>',
      '<button type="button" class="btn" id="rotCancel">取消</button><button type="button" class="btn danger" id="rotGo" disabled>轮换</button>',
      () => {
        $('rotCancel').addEventListener('click', closeModal);
        $('inpRot').addEventListener('input', (e) => { $('rotGo').disabled = e.target.value !== ln.id; });
        $('rotGo').addEventListener('click', () => {
          H.api.mutate('inbound_rotate', { listener: ln.id, confirm: $('inpRot').value })
            .then(() => { closeModal(); toast('已轮换，应用后生效'); }).catch(showError);
        });
      });
  }


  Object.assign(H, { renderInbound, CIDR_RE, LN_PUBLIC, LN_CERT, LN_RESERVED, LN_PROTO_ZH, ROUTE_ZH, openLanAllow, openListener, saveListener, openExport, openRotate });
})();
