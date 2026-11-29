import { test, expect, TABS, loginQwrt, openTab, shot, writesOf } from '../fixtures';

test('QWRT host: login, overview data and in-app tab switching without reload', async ({ page, stub }) => {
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

test('backend missing: routing and inbound show "尚未接入" in release mode, no simulated data', async ({ page, stub }) => {
  await stub.reset();
  const scripts: string[] = [];
  page.on('request', (r) => { if (r.resourceType() === 'script') scripts.push(new URL(r.url()).pathname); });
  await loginQwrt(page);
  expect(await page.evaluate(() => typeof (window as any).HN_DEV_TRANSPORT)).toBe('undefined');
  for (const [tab, id] of [['线路与分流', 'routing'], ['外部回连', 'inbound']] as const) {
    await openTab(page, tab);
    const box = page.locator(`.hn-page[data-page="${id}"]`);
    await expect(box).toContainText('尚未接入');
    await expect(box).not.toContainText('开发预览');
    await expect(box).not.toContainText('已保存');
    await expect(box.locator('svg, input, button')).toHaveCount(0);
    await shot(page, `not-integrated-${id}`);
  }
  const l = await stub.log();
  const pendingCalls = l.log.filter((e) => e.object === 'homenet' && !['status', 'audit', 'snapshots', 'task_status', 'task_start_probe', 'task_start_sync', 'task_start_apply', 'task_start_rollback'].includes(e.method));
  expect(pendingCalls).toEqual([]);
  expect(scripts.filter((s) => /mock|dev\//i.test(s))).toEqual([]);
  expect(scripts.sort()).toEqual(['/luci-static/resources/homenet/hn-app.js', '/luci-static/resources/homenet/hn-common.js', '/luci-static/resources/homenet/hn-core.js', '/luci-static/resources/homenet/hn-qr.js']);
});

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
  await expect(bar).toContainText('PROBE_OK');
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
  await expect(page.locator('.hn-page[data-page="routing"]')).toContainText('尚未接入');
  await shot(page, 'luci2-routing-not-integrated');
});
