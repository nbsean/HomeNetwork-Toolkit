/* SPDX-License-Identifier: GPL-3.0-or-later */
  function openEditSub(i) {
    const d = S.draft;
    const ap = d.subs[i];
    if (!ap) return;
    const match = secretOf(ap.subscription_ref).fp || '';
    const roles = (S.enums && S.enums.roles) || Object.keys(ROLE_ZH);
    const refs=[...(d.front_groups||[]),...(d.exit_groups||[]),...Object.values(d.general.media_exits||{})];
    const areas=new Set(refs.flatMap(g=>g.members||[]).filter(m=>m.startsWith('sub:'+ap.id+':')).map(m=>m.split(':')[2]));
    for(const n of d.self_nodes)if(n.via?.region&&usesSource(n.via,ap))areas.add(n.via.region);
    for(const [key,t] of Object.entries(d.service_routes))if(media[t]&&!off(d,key))areas.add(t.slice(6));
    const fixed=d.self_nodes.filter(n=>n.via?.upstream===ap.id).map(n=>n.label);
    const areaNote='<div id="replacementAreas" class="field-hint" hidden>新链接保存后写入凭据库，放弃草稿不会撤销。请核对固定选择和地区'+
      (areas.size?'<br>更换前请确认新订阅包含以下地区 · '+esc([...areas].join(' / ')):'')+
      (fixed.length?'<br>固定 · '+esc(fixed.join('、')):'')+'</div>';
    openModal('编辑上游订阅',impact(d,'sub',ap.id)+areaNote+
      H.fieldLabel('apLabel', '显示名称') + '<input class="input" id="apLabel" value="' + esc(ap.label !== ap.id ? ap.label : '') + '" maxlength="32"></div>' +
      H.fieldLabel('apRole', '角色') + '<select class="select" id="apRole">' + roles.map(r =>
        '<option value="' + esc(r) + '"' + (ap.role === r ? ' selected' : '') + '>' + esc(ROLE_ZH[r] || r) + '</option>').join('') + '</select></div>' +
      H.fieldLabel('apUrl', '更换订阅链接（可选，只写不回显）') + '<input class="input" id="apUrl" type="password" autocomplete="off" placeholder="留空则保持现有链接">' +
        H.errorSlot('apUrlE') + '</div>',
      H.saveButtons('apEditSave', '保存到草稿'),
      () => {
        $('apUrl').oninput=()=>{
          const hint=$('modalBody').querySelector('details');
          if(hint&&$('apUrl').value)hint.open=true;
          $('replacementAreas').hidden=!$('apUrl').value.trim();
        };
        H.onClick('apEditSave', async () => {
          const url = $('apUrl').value.trim(), label = $('apLabel').value.trim() || ap.id, role = $('apRole').value;
          if (!fieldErr('apUrl', url && !H.validSecretURL(url) ? '请输入有效的订阅链接' : '')) return;
          if (role !== ap.role && frontInUse(d, ap)) return toast('请先更换本池前置或地区流媒体出口');
          await H.withSave('apEditSave', async current => {
            if (url) {
              await H.api.mutate('secret_set', { ref: ap.subscription_ref, type: 'url', value: url, fields: {replace: ap.id, match} });
              if (!current()) return;
              S.changedLinks = new Set(S.changedLinks).add(ap.subscription_ref);
              $('apUrl').value = '';
              if(S.subNotes)delete S.subNotes[ap.id];
              try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
            }
            if (!current()) return;
            Object.assign(ap, { label, role });
            closeModal(); render();
          });
        });
      }, () => { const u = $('apUrl'); if (u) u.value = ''; });
  }

  function openAddSub() {
    const d = S.draft;
    const n = d.subs.length;
    const all = [...d.subs, ...S.saved.subs];
    let id, ref, k = n;
    do {
      id = 'sub_' + (k < 26 ? String.fromCharCode(97 + k) : k);
      ref = id + '_url';
      k++;
    } while (all.some(a => a.id === id || a.subscription_ref === ref) || S.secrets.some(s => s.ref === ref));
    openModal('添加上游订阅',
      H.fieldLabel('inpApLabel', '显示名称') + '<input class="input" id="inpApLabel" placeholder="例如：备用订阅" maxlength="32"></div>' +
      H.fieldLabel('inpApUrl', '订阅链接（只写，保存后不回显）') + '<input class="input" id="inpApUrl" type="password" placeholder="以 https 开头的订阅链接（sub.example.invalid）" autocomplete="off">' +
        '<div class="field-hint">保存后仅写入路由器凭据库；界面只显示主机名掩码与指纹前缀。</div>' + H.errorSlot('apErr') + '</div>',
      '<button type="button" class="btn" id="apCancel">取消</button><button type="button" class="btn primary" id="apSave">保存到草稿</button>',
      () => {
        H.onClick('apCancel', closeModal);
        H.onClick('apSave', async () => {
          const v = $('inpApUrl').value.trim();
          if (!H.validSecretURL(v)) { const e = $('apErr'); e.style.display = 'block'; e.textContent = '请输入有效的订阅链接'; return; }
          const label = $('inpApLabel').value.trim() || id;
          await H.withSave('apSave', async current => {
            await H.api.mutate('secret_set', { ref, type: 'url', value: v, fields: {add: id} });
            if (!current()) return;
            $('inpApUrl').value = '';
            d.subs.push({ id: id, label, priority: n + 1, role: 'standard', regions: [], subscription_ref: ref });
            if (!d.sub_primary) d.sub_primary = id;
            closeModal();
            try { S.secrets = (await H.api.query('secret_list')).items || S.secrets; } catch (_) { /* keep */ }
            render();
          });
        });
      });
  }
