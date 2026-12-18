/* SPDX-License-Identifier: GPL-3.0-or-later */
  /* ---------------------------------------------------------------- v1.5.0 F: custom rules (ordered; first match wins) */
  const RULE_TYPE_ZH = window.HomeNetMessages.RULE_TYPE_ZH;
  const RULE_IP = { 'IP-CIDR': 1, 'IP-CIDR6': 1, GEOIP: 1 };
  const TARGET_ZH = window.HomeNetMessages.TARGET_ZH;
  function ruleTargetText(d, t) {
    if(t.startsWith('exit:'))return '出口组 '+groupName(d.exit_groups,t.slice(5));
    if (t.indexOf('pool:') === 0) { const p = d.self_pools.find(x => x.id === t.slice(5)); return '落地池 ' + (p ? p.label : t.slice(5)); }
    return media[t] || TARGET_ZH[t] || t;
  }
  function ruleTargets(d) {
    const g = ((S.enums && S.enums.rule_targets) || ['DIRECT', 'REJECT', 'PROXY', 'LOW_COST']).filter(t => t !== 'pool:<id>');
    return g.concat(d.self_pools.map(p => 'pool:' + p.id),(d.exit_groups||[]).map(g=>'exit:'+g.id));
  }
  /* client-side check mirrors the backend closed rules; intent_set / sync stay authoritative */
  function ruleValueErr(type, v) {
    const dom = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;
    const cidr4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(3[0-2]|[12]?\d)$/;
    switch (type) {
      case 'DOMAIN': case 'DOMAIN-SUFFIX': return dom.test(v) ? '' : '域名格式不正确';
      case 'DOMAIN-KEYWORD': return v && !/[\s,]/.test(v) && v.length <= 128 ? '' : '关键词不能含空格或逗号';
      case 'PROCESS-NAME': return v && !/[,\/\\]/.test(v) && v.length <= 128 ? '' : '进程名不能含逗号或斜杠';
      case 'IP-CIDR': return cidr4.test(v) ? '' : '请输入 IPv4 网段，如 192.0.2.0/24';
      case 'IP-CIDR6': return /^[0-9a-f:]+\/(12[0-8]|1[01]\d|\d?\d)$/i.test(v) && v.indexOf(':') >= 0 && v.indexOf('.') < 0 ? '' : '请输入 IPv6 网段，如 2001:db8::/32';
      case 'GEOSITE': case 'GEOIP': return /^!?[a-z0-9@!_-]{1,64}$/i.test(v) ? '' : '分类名称不正确';
      case 'DST-PORT': {
        const m = v.match(/^(\d{1,5})(?:-(\d{1,5}))?$/); if (!m) return '请输入端口或端口范围，如 443 或 5000-5100';
        const a = +m[1], b = m[2] ? +m[2] : a; return a >= 1 && b <= 65535 && a <= b ? '' : '端口范围 1–65535';
      }
    }
    return '类型不受支持';
  }
  /* ---------------------------------------------------------------- v2.1.0: custom rule sets
     A rule set is a remote list (one provider). Using it = a RULE-SET custom rule (target + position in the
     single rule list). Public links stay in the intent; links that look private (token / key / subscription
     path) go to the vault automatically, or when the user ticks 私密链接. */
  const RS_BEH = { domain: '域名列表', ipcidr: 'IP 网段列表', classical: '混合规则' };
  function rsPrivate(u) { return /[?&;](token|key|auth|sig|secret|pass|uuid|sub|flag|clash|target)\w*=|\/(link|sub|subscribe|H.api\/v1\/client)\/|\/[\w-]{32,}/i.test(u.replace(/^https:\/\/[^\/]+/, '')); }
  function rsGuess(u) {
    const p = u.toLowerCase().replace(/[?#].*$/, '');
    const fmt = /\.mrs$/.test(p) ? 'mrs' : /\.ya?ml$/.test(p) ? 'yaml' : 'text';
    const beh = /non_ip/.test(p) ? 'classical' : /(\/|_)(ip|ipcidr|cidr)(\/|\.)|geoip/.test(p) ? 'ipcidr' : /domainset|geosite|_domain\.|\/domain\//.test(p) ? 'domain' : 'classical';
    return { format: fmt, behavior: beh };
  }
  function rsTarget(d, id) { const r = (d.custom_rules || []).find(x => x.type === 'RULE-SET' && x.value === id); return r ? r.target : ''; }
  function ruleSetsCard(d) {
    const ss = d.rule_sets || [];
    return '<section class="card" id="cardRuleSets"><div class="card-head"><div><h2 class="card-title">自定义规则集（' + ss.length + '/64）</h2>' +
        '<div class="card-sub">远程规则列表，按去向加入下方规则顺序；含令牌的私密链接保存在凭据库</div></div>' +
        '<div class="item-actions"><button type="button" class="btn sm" id="btnRsBatch">批量导入</button><button type="button" class="btn sm" id="btnRsAdd"' + (ss.length >= 64 ? ' disabled' : '') + '>+ 添加规则集</button></div></div>' +
      (ss.length ? '' : '<div class="card-sub">尚无自定义规则集。</div>') +
      '<div class="row-list">' + ss.map((s, i) => { const t = rsTarget(d, s.id), r = (d.custom_rules || []).find(x => x.type === 'RULE-SET' && x.value === s.id);
        return '<div class="item-row' + (r && r.disabled ? ' muted' : '') + '"><div class="item-main"><div class="item-title"><span>' + esc(s.label || s.id) + '</span>' +
            '<span class="pill">' + esc(RS_BEH[s.behavior] || s.behavior) + '</span>' + (s.url_ref ? '<span class="pill amber">私密链接</span>' : '') +
            (r && r.disabled ? '<span class="pill">已停用</span>' : '') + '</div>' +
          '<div class="item-meta">' + esc(s.host || '—') + ' · ' + esc(s.format) + ' ⟶ ' + esc(t ? ruleTargetText(d, t) : '未使用') + '</div></div>' +
          '<div class="item-actions"><button type="button" class="btn ghost sm btn-rs-edit" data-idx="' + i + '">编辑</button>' +
            '<button type="button" class="btn ghost danger-text sm btn-rs-del" data-idx="' + i + '">删除</button></div></div>'; }).join('') + '</div></section>';
  }
  function wireRuleSets(d) {
    H.onClick('btnRsAdd', () => openRuleSet(-1));
    H.onClick('btnRsBatch', openRuleSetBatch);
    H.all('.btn-rs-edit').forEach(b => b.addEventListener('click', () => openRuleSet(Number(b.dataset.idx))));
    H.all('.btn-rs-del').forEach(b => b.addEventListener('click', () => {
      const s = d.rule_sets[Number(b.dataset.idx)];
      d.rule_sets.splice(Number(b.dataset.idx), 1);
      d.custom_rules = (d.custom_rules || []).filter(r => !(r.type === 'RULE-SET' && r.value === s.id));
      render();
    }));
  }
  /* saves one set: a public URL inline, a private one via secret_set (ref rs_<id>) */
  function putRuleSet(items, d, i, id, url, beh, fmt, target, label, priv, late) {
    const cur = i >= 0 ? d.rule_sets[i] : null;
    const s = { id: id, label: label, behavior: beh, format: fmt, url: '', url_ref: '', interval_s: cur ? cur.interval_s : 0, host: '' };
    if (url) {
      if (priv) { items.push({ ref: 'rs_' + id, type: 'url', value: url }); s.url_ref = 'rs_' + id; }
      else s.url = url;
      s.host = (/^https:\/\/([^\/?#:]+)/.exec(url) || [])[1] || '';
    } else if (cur) { s.url = cur.url; s.url_ref = cur.url_ref; s.host = cur.host; }
    if (cur) d.rule_sets[i] = s; else d.rule_sets.push(s);
    d.custom_rules = d.custom_rules || [];
    const r = d.custom_rules.find(x => x.type === 'RULE-SET' && x.value === id);
    const n=r||{type:'RULE-SET',value:id};
    n.target=target;
    delete n.priority;delete n.late;
    if(d.general.layered_rules)n.priority=typeof late==='string'?late:late?'extra':'normal';
    else if(late)n.late=true;
    if(!r){if(beh==='ipcidr')n.no_resolve=true;d.custom_rules.push(n);}
  }
  function stagedSets(d) {
    return { general: d.general, rule_sets: d.rule_sets.slice(), custom_rules: (d.custom_rules || []).map(r => ({ ...r })) };
  }
  function commitSets(d, next) {
    d.rule_sets = next.rule_sets;
    d.custom_rules = next.custom_rules;
    closeModal(); render();
  }
  function openRuleSet(i) {
    const d = S.draft;
    d.rule_sets = d.rule_sets || [];
    const cur = i >= 0 ? d.rule_sets[i] : null;
    const r = cur ? (d.custom_rules || []).find(x => x.type === 'RULE-SET' && x.value === cur.id) : null;
    const opt = (id, list, v, text) => '<select class="select" id="' + id + '">' + list.map(x => '<option value="' + esc(x) + '"' + (x === v ? ' selected' : '') + '>' + esc(text(x)) + '</option>').join('') + '</select>';
    openModal(cur ? '编辑规则集' : '添加规则集',
      '<div class="field"><label class="field-label" for="rsUrl">链接' + (cur ? '（留空则保持现有链接）' : '') + '</label><input class="input mono" id="rsUrl" placeholder="https://…" spellcheck="false" autocomplete="off">' +
        H.errorSlot('rsUrlE') + '</div>' +
      '<label class="check-pill block"><input type="checkbox" id="rsPriv"' + (cur && cur.url_ref ? ' checked' : '') + '><span>私密链接（保存在凭据库，界面不回显）</span></label>' +
      H.fieldLabel('rsId', '标识') + '<input class="input mono" id="rsId" value="' + esc(cur ? cur.id : '') + '"' + (cur ? ' disabled' : '') + ' spellcheck="false">' +
        '<div class="field-hint">小写字母开头，可含数字和下划线</div>' + H.errorSlot('rsIdE') + '</div>' +
      H.fieldLabel('rsLabel', '显示名称（可选）') + '<input class="input" id="rsLabel" value="' + esc(cur ? cur.label : '') + '" maxlength="32"></div>' +
      H.fieldLabel('rsBeh', '内容类型') + opt('rsBeh', (S.enums && S.enums.rule_set_behaviors) || ['domain', 'ipcidr', 'classical'], cur ? cur.behavior : 'classical', x => (RS_BEH[x] || x) + ' · ' + x) + '</div>' +
      H.fieldLabel('rsFmt', '文件格式') + opt('rsFmt', (S.enums && S.enums.rule_set_formats) || ['text', 'yaml', 'mrs'], cur ? cur.format : 'text', x => x) + '</div>' +
      H.fieldLabel('rsTarget', '去向') + opt('rsTarget', ruleTargets(d), r ? r.target : 'PROXY', x => ruleTargetText(d, x)) + '</div>' +
      (d.general.layered_rules?priorityField('rsPriority',r):'<label class="check-pill block"><input type="checkbox" id="rsLate"' + (tier(r)==='extra' ? ' checked' : '') + '><span>排在国内直连之后（广告拦截等大列表建议勾选）</span></label>'),
      H.saveButtons('rsSave', '保存到草稿'),
      () => {
        $('rsUrl').addEventListener('input', () => { const u = $('rsUrl').value.trim(); if (!u) return; const g = rsGuess(u);
          $('rsBeh').value = g.behavior; $('rsFmt').value = g.format; $('rsPriv').checked = rsPrivate(u);
          if (!cur && !$('rsId').value) $('rsId').value = (u.replace(/[?#].*$/, '').split('/').pop() || '').toLowerCase().replace(/\.[a-z]+$/, '').replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+/, '').slice(0, 32); });
        H.onClick('rsSave', async () => {
          const u = $('rsUrl').value.trim(), id = cur ? cur.id : $('rsId').value.trim();
          let ok = fieldErr('rsUrl', !u && !cur ? '请输入链接' : (u && !H.validSecretURL(u) ? '请输入以 https 开头的链接' : ''));
          ok = fieldErr('rsId', !/^[a-z][a-z0-9_]{0,31}$/.test(id) ? '格式不正确' : (!cur && d.rule_sets.some(s => s.id === id) ? '该标识已存在' : '')) && ok;
          if (!ok) return;
          const priv = $('rsPriv').checked || (u && rsPrivate(u));
          await H.withSave('rsSave', async current => {
            const next = stagedSets(d), items = [];
            putRuleSet(items, next, i, id, u, $('rsBeh').value, $('rsFmt').value, $('rsTarget').value, $('rsLabel').value.trim(), priv, $('rsPriority')?.value || $('rsLate')?.checked);
            await H.api.saveSecrets(items);
            if (current()) commitSets(d, next);
          });
        });
      });
  }
  /* batch: one per line, "链接,去向[,标识]" or "标识,链接,去向" (the target may be its Chinese name); type / format guessed */
  function openRuleSetBatch() {
    const d = S.draft;
    d.rule_sets = d.rule_sets || [];
    openModal('批量导入规则集',
      H.fieldLabel('rsBatch', '每行一个规则集') + '<textarea class="input mono" id="rsBatch" rows="8" spellcheck="false" placeholder="https://…/reject.list,REJECT&#10;https://…/ai.list,AI,ai_list"></textarea>' +
        '<div class="field-hint">格式：链接,去向[,标识]；去向可写英文代号或中文名称，内容类型按链接自动判断</div>' +
        H.errorSlot('rsBatchE') + '</div>' +
      (d.general.layered_rules?priorityField('rsBatchPriority'): '<label class="check-pill block"><input type="checkbox" id="rsBatchLate"><span>拒绝类规则集排在国内直连之后</span></label>'),
      H.saveButtons('rsBatchSave', '导入到草稿'),
      () => {
        H.onClick('rsBatchSave', async () => {
          const tgs = ruleTargets(d), byText = {}; tgs.forEach(t => { byText[t.toLowerCase()] = t; byText[ruleTargetText(d, t).toLowerCase()] = t; });
          const rows = [], errs = [];
          $('rsBatch').value.split(/\r?\n/).forEach((ln, k) => {
            ln = ln.trim(); if (!ln || ln[0] === '#') return;
            const f = ln.split(',').map(x => x.trim());
            const ui = f.findIndex(x => x.toLowerCase().indexOf('https:') === 0);
            if (ui < 0) { errs.push((k + 1) + ': 缺少 https 链接'); return; }
            const u = f[ui], rest = f.filter((x, j) => j !== ui);
            if (!H.validSecretURL(u)) { errs.push((k + 1) + ': 请输入以 https 开头的链接'); return; }
            const tg = rest.map(x => byText[x.toLowerCase()]).find(Boolean);
            if (!tg) { errs.push((k + 1) + ': 去向不正确'); return; }
            let id = rest.find(x => /^[a-z][a-z0-9_]{0,31}$/.test(x) && !byText[x.toLowerCase()]) || (u.replace(/[?#].*$/, '').split('/').pop() || 'set').toLowerCase().replace(/\.[a-z]+$/, '').replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+/, '').slice(0, 32) || 'set';
            let n = 2; const base = id; while (d.rule_sets.some(s => s.id === id) || rows.some(r => r.id === id)) id = (base.slice(0, 29) + '_' + n++);
            rows.push({ id: id, url: u, target: tg });
          });
          if (!fieldErr('rsBatch', errs.length ? errs.slice(0, 4).join('；') : (!rows.length ? '没有可导入的行' : (d.rule_sets.length + rows.length > 64 ? '超过 64 个规则集上限' : '')))) return;
          const priority = $('rsBatchPriority')?.value, late = $('rsBatchLate')?.checked;
          await H.withSave('rsBatchSave', async current => {
            const next = stagedSets(d), items = [];
            for (const r of rows) {
              const g = rsGuess(r.url);
              putRuleSet(items, next, -1, r.id, r.url, g.behavior, g.format, r.target, '', rsPrivate(r.url), priority || (late && r.target === 'REJECT'));
            }
            await H.api.saveSecrets(items);
            if (!current()) return;
            commitSets(d, next);
            toast('已导入 ' + rows.length + ' 个规则集到草稿');
          });
        });
      });
  }
