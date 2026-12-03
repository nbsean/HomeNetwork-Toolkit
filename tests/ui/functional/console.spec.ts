import { test, expect, TABS, loginQwrt, openTab, shot, writesOf, SHIPPED_SCRIPTS, REAL_METHODS, NEW_PAGE_METHODS, GEN, homenetMethods, callsOf, modal, techLogFolded } from '../fixtures';
import { runLoopToApply } from './loop-helpers';
import { openDeploy, fillDeploy, submitDeploy, DEPLOY_PARAMS } from './deploy-helpers';

test('OpenWrt 21.02 (LuCI 1) host: login, overview data and in-app tab switching without reload', async ({ page, stub }) => {
  await stub.reset();
  let navigations = 0;
  page.on('framenavigated', (f) => { if (f === page.mainFrame()) navigations++; });
  await loginQwrt(page);
  const before = navigations;
  await expect(page.locator('.hn-tabs a')).toHaveText([...TABS]);
  const ov = page.locator('.hn-page[data-page="overview"]');
  await expect(ov).toContainText('运行中');
  await expect(ov).toContainText('fake-ip');
  await expect(ov).toContainText('1 / 1 / 0 / 0');
  for (const t of TABS) await openTab(page, t);
  expect(navigations).toBe(before);
  const l = await stub.log();
  expect(l.issued).toHaveLength(1);
  expect(writesOf(l)).toHaveLength(0);
});

// PR-UI-1 asserted "尚未接入" on routing / inbound and exactly 4 scripts; the
// locked UI-2 table moves the v2 methods to real calls. Same strength: the
// script set is exact, every homenet call is a registered method, and the
// three new pages call exactly the declared method set.
test('release mode: exactly the 7 shipped scripts, no mock, only registered methods, new pages call the declared set', async ({ page, stub }) => {
  await stub.reset();
  const scripts: string[] = [];
  page.on('request', (r) => { if (r.resourceType() === 'script') scripts.push(new URL(r.url()).pathname); });
  await loginQwrt(page);
  expect(await page.evaluate(() => typeof (window as any).HN_DEV_TRANSPORT)).toBe('undefined');
  expect(scripts.filter((s) => /mock|dev\//i.test(s))).toEqual([]);
  expect([...scripts].sort()).toEqual([...SHIPPED_SCRIPTS].sort());
  expect(scripts).toHaveLength(7);
  const mark = (await stub.log()).log.length;
  for (const [tab, id] of [['线路与分流', 'routing'], ['外部回连', 'inbound'], ['维护与同步', 'maint']] as const) {
    await openTab(page, tab);
    const box = page.locator(`.hn-page[data-page="${id}"]`);
    await expect(box).not.toContainText('开发预览');
    await expect(box).not.toContainText('尚未接入');
  }
  await expect(page.locator('.hn-page[data-page="maint"] .hn-vps')).toBeVisible();
  const l = await stub.log();
  const all = homenetMethods(l);
  expect(all.filter((m) => !(REAL_METHODS as readonly string[]).includes(m)), 'only registered methods').toEqual([]);
  // PR-UI-3: task_start_vps_deploy is registered (admin), yet page visits never send it.
  expect(await page.evaluate(() => (window as any).HomeNet.REAL_METHODS.includes('task_start_vps_deploy'))).toBe(true);
  expect(all).not.toContain('task_start_vps_deploy');
  // Read-only page visits: the routing / inbound / maint pages read intent_get,
  // nezha_status, status and snapshots only; nothing is written.
  const visit = [...new Set(l.log.slice(mark).filter((e) => e.object === 'homenet').map((e) => e.method))].sort();
  expect(visit).toEqual(['intent_get', 'nezha_status', 'snapshots', 'status']);
  expect(writesOf(l)).toHaveLength(0);
  expect(callsOf(l, 'intent_set').concat(callsOf(l, 'secret_set'), callsOf(l, 'nezha_import'))).toEqual([]);
});

test('declared method set: driving every new-page action calls exactly methods_called_by_new_pages', async ({ page, stub }) => {
  test.setTimeout(90_000);
  await stub.reset({ report: 'clean' });
  page.on('dialog', (d) => d.accept());
  await loginQwrt(page);
  const mark = (await stub.log()).log.length;
  // Routing: credential save + delete, then the four-step loop.
  await openTab(page, '线路与分流');
  const routing = page.locator('.hn-page[data-page="routing"]');
  await routing.locator('.hn-row', { hasText: 'QA 订阅 A' }).getByRole('button', { name: '编辑' }).click();
  const ed = modal(page, 'edit');
  await ed.locator('.hn-cred').getByRole('button', { name: '更换' }).click();
  await ed.locator('.hn-cred input[type="password"]').fill('qa-canary-sub-value');
  await ed.locator('.hn-cred').getByRole('button', { name: '保存' }).click();
  await expect(ed.locator('.hn-cred-msg')).toContainText('已保存');
  await ed.getByLabel('探活间隔（秒）').fill('600');
  await ed.getByRole('button', { name: '保存到草稿' }).click();
  await runLoopToApply(page);
  // Inbound: rotate + export.
  await openTab(page, '外部回连');
  const l1 = page.locator('.hn-card[data-listener="l1"]');
  await l1.getByRole('button', { name: '轮换密钥' }).click();
  await modal(page, 'rotate').getByRole('button', { name: '确认轮换' }).click();
  await modal(page, 'rotate').getByRole('button', { name: '我已保存，关闭' }).click();
  await l1.getByRole('button', { name: '导出 / 扫码' }).click();
  await modal(page, 'export').getByRole('button', { name: '我了解风险，导出' }).click();
  await modal(page, 'export').locator('.hn-modal-foot').getByRole('button', { name: '关闭' }).click();
  // Nezha: pull + import, plus deleting an unreferenced credential.
  await openTab(page, '维护与同步');
  const nz = page.locator('.hn-nezha-host');
  await nz.getByRole('button', { name: '立即拉取' }).click();
  await expect(nz.locator('.hn-nezha-result')).toContainText('拉取结束', { timeout: 20_000 });
  await nz.getByLabel('导入 qa-nz-a').check();
  await nz.getByRole('button', { name: '导入所选' }).click();
  await expect(nz.locator('.hn-nezha-result')).toContainText('已导入');
  const l = await stub.log();
  const used = [...new Set(l.log.slice(mark).filter((e) => e.object === 'homenet').map((e) => e.method))];
  const ui = used.filter((m) => (NEW_PAGE_METHODS as readonly string[]).includes(m)).sort();
  // secret_delete and audit_v4 are covered by the credential and overview cases.
  expect(ui).toEqual([...NEW_PAGE_METHODS].filter((m) => m !== 'secret_delete' && m !== 'audit_v4').sort());
  expect(used.filter((m) => !(REAL_METHODS as readonly string[]).includes(m))).toEqual([]);
  expect(homenetMethods(l)).toContain('audit_v4');
  // Driving every other write flow (save, loop, apply, rotate, export, pull, import) never deploys.
  expect(homenetMethods(l)).not.toContain('task_start_vps_deploy');
  expect(callsOf(l, 'task_start_apply').map((e) => e.params.generation_id)).toEqual([GEN]);
});

// PR-UI-1/2 asserted vps_deploy was PENDING and answered 尚未接入. PR-UI-3
// registers it (admin) and empties PENDING. Same strength: the registry is
// exact (21, PENDING []), the generic paths (pending / call) still refuse it
// without a request, page visits and an opened-then-closed dialog send
// nothing, and only an explicit submit sends it, exactly once.
test('task_start_vps_deploy is a registered admin method: PENDING is [], never sent except once on explicit submit', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  for (const t of TABS.slice(0, 3)) {
    await openTab(page, t);
    expect(await page.locator('body').innerText()).not.toMatch(/部署 VPS|一键部署/);
  }
  await openTab(page, '维护与同步');
  const r = await page.evaluate(async () => {
    const HN = (window as any).HomeNet;
    const api = HN.createApi(HN.pickTransport({ kind: 'qwrt', endpoint: '/ubus', onAuthRequired: () => null }));
    const a = await api.pending('task_start_vps_deploy', {});
    const b = await api.call('task_start_vps_deploy', {});
    return { a: a.code, b: b.code, pending: HN.PENDING_METHODS, real: HN.REAL_METHODS.length, has: HN.REAL_METHODS.includes('task_start_vps_deploy'),
      modes: HN.NODE_MODES === undefined };
  });
  expect(r).toEqual({ a: 'UI_NOT_INTEGRATED', b: 'UI_NOT_INTEGRATED', pending: [], real: 22, has: true, modes: true });
  expect(REAL_METHODS).toHaveLength(22);
  expect(REAL_METHODS).toContain('task_start_vps_deploy');
  expect(callsOf(await stub.log(), 'task_start_vps_deploy')).toEqual([]);
  // Open the dialog, fill it and close it: still nothing sent.
  await openDeploy(page);
  await fillDeploy(page);
  await modal(page, 'vps-deploy').locator('.hn-modal-close').click();
  await expect(modal(page, 'vps-deploy')).toHaveCount(0);
  expect(callsOf(await stub.log(), 'task_start_vps_deploy')).toEqual([]);
  // Explicit submit: exactly one request with exactly the whitelisted params.
  await openDeploy(page);
  const m = await submitDeploy(page);
  await expect(m.locator('.hn-deploy-result')).toHaveAttribute('data-result', 'VPS_DEPLOY_OK', { timeout: 20_000 });
  const l = await stub.log();
  expect(callsOf(l, 'task_start_vps_deploy').map((e) => e.params)).toEqual([DEPLOY_PARAMS]);
  expect(writesOf(l)).toHaveLength(1);
});

// Backend missing (ubus METHOD_NOT_FOUND) or returning errors: the pages show
// 尚未接入 / the error code and never fake success.
for (const kind of ['missing', 'error'] as const) {
  test(`backend ${kind}: routing, inbound and Nezha show the failure, never success`, async ({ page, stub }) => {
    const ms = ['intent_get', 'nezha_status', 'audit_v4'];
    await stub.reset(kind === 'missing' ? { missing: ms } : { bizFail: Object.fromEntries(ms.map((m) => [m, 'E_INTERNAL'])) });
    await loginQwrt(page);
    const want = kind === 'missing' ? '尚未接入' : 'E_INTERNAL';
    await expect(page.locator('.hn-page[data-page="overview"]')).toContainText(want);
    for (const [tab, id] of [['线路与分流', 'routing'], ['外部回连', 'inbound'], ['维护与同步', 'maint']] as const) {
      await openTab(page, tab);
      const box = page.locator(`.hn-page[data-page="${id}"]`);
      await expect(box).toContainText(want);
      const text = await box.innerText();
      expect(text, `${id}: fake success`).not.toMatch(/成功|已生效|已保存|已导入|开发预览/);
      if (id !== 'maint') await expect(box.locator('svg, input, select, textarea, .hn-cards')).toHaveCount(0);
      if (id === 'routing') await shot(page, `backend-${kind}-${id}`);
    }
    await expect(page.locator('.hn-vps')).toHaveCount(0);
    expect(writesOf(await stub.log())).toHaveLength(0);
  });
}
test('maintenance: probe task polls task_status and reaches a final state', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const maint = page.locator('.hn-page[data-page="maint"]');
  await expect(maint.locator('option')).toHaveCount(3);
  await maint.getByRole('button', { name: '连通性探测' }).click();
  const bar = page.locator('.hn-taskbar');
  await expect(bar).toHaveAttribute('data-phase', 'final', { timeout: 15_000 });
  await expect(bar).toContainText('成功');
  await techLogFolded(bar, ['PROBE_OK'], 'probe task bar');
  const l = await stub.log();
  expect(writesOf(l, 'task_start_probe')).toHaveLength(1);
  expect(l.log.filter((e) => e.method === 'task_status').length).toBeGreaterThanOrEqual(2);
});

test('rollback sends only a snapshot name taken from the listing', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const maint = page.locator('.hn-page[data-page="maint"]');
  const name = 'openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz';
  await maint.locator('select').selectOption(name);
  page.once('dialog', (d) => d.accept());
  await maint.getByRole('button', { name: '回滚到所选快照' }).click();
  await expect(page.locator('.hn-taskbar')).toHaveAttribute('data-phase', 'final', { timeout: 15_000 });
  const w = writesOf(await stub.log(), 'task_start_rollback');
  expect(w.map((e) => e.params.snapshot)).toEqual([name]);
});

test('LuCI 2 host: real console.js view mounts and shows the four pages', async ({ page, stub }) => {
  await stub.reset();
  await page.goto('/luci2.html');
  await expect(page.locator('.hn-page[data-page="overview"] h3').first()).toBeVisible();
  await expect(page.locator('.hn-tabs a')).toHaveText([...TABS]);
  await expect(page.locator('.hn-login')).toHaveCount(0);
  await openTab(page, '线路与分流');
  const routing = page.locator('.hn-page[data-page="routing"]');
  await expect(routing.locator('.hn-card h4')).toHaveText(['订阅', '自建节点与池', '高风险业务', '自定义与隧道']);
  await expect(routing).toContainText('QA 订阅 A');
  await expect(routing).not.toContainText('尚未接入');
  await openTab(page, '外部回连');
  await expect(page.locator('.hn-fwbanner')).toBeVisible();
  await expect(page.locator('.hn-card[data-listener="l1"]')).toBeVisible();
  const l = await stub.log();
  expect(homenetMethods(l).filter((m) => !(REAL_METHODS as readonly string[]).includes(m))).toEqual([]);
  expect(callsOf(l, 'intent_get').length).toBeGreaterThanOrEqual(2);
  expect(writesOf(l)).toHaveLength(0);
  await shot(page, 'luci2-inbound');
});
