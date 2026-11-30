import { test, expect, loginQwrt, openTab, shot, writesOf } from '../fixtures';

const maint = (page: import('@playwright/test').Page) => page.locator('.hn-page[data-page="maint"]');

test('tx.pending_present=true: pinned blocking banner, only rollback enabled', async ({ page, stub }) => {
  await stub.reset({ pending: true });
  await loginQwrt(page);
  const bar = page.locator('.hn-txbar');
  await expect(bar).toBeVisible();
  await expect(bar).toContainText('存在未完成的事务');
  await openTab(page, '维护与同步');
  await expect(bar).toBeVisible();
  for (const name of ['连通性探测', '同步（生成新配置）', '应用到现网'])
    await expect(maint(page).getByRole('button', { name })).toBeDisabled();
  await expect(maint(page).getByRole('button', { name: '回滚到所选快照' })).toBeEnabled();
  // Pinned: stays at the top of the viewport while scrolling.
  expect(await bar.evaluate((n) => getComputedStyle(n).position)).toBe('sticky');
  await page.setViewportSize({ width: 390, height: 500 });
  await page.mouse.wheel(0, 2000);
  await page.waitForTimeout(300);
  const box = await bar.boundingBox();
  expect(box).not.toBeNull();
  expect(box!.y).toBeGreaterThanOrEqual(-1);
  expect(box!.y).toBeLessThan(500);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.evaluate(() => window.scrollTo(0, 0));
  await shot(page, 'tx-pending-banner');
  expect(writesOf(await stub.log())).toHaveLength(0);
});

test('task_status.stale=true: shown as "状态未知", never as success or failure', async ({ page, stub }) => {
  await stub.reset({ stale: true });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await maint(page).getByRole('button', { name: '连通性探测' }).click();
  const tb = page.locator('.hn-taskbar');
  await expect(tb).toHaveAttribute('data-phase', 'stale');
  const state = tb.locator('.hn-task-state');
  await expect(state).toHaveText('状态未知');
  await expect(tb).not.toContainText('成功');
  await expect(tb).not.toContainText('失败');
  await shot(page, 'task-stale');
  // No further polling once stale; a single write.
  const n = (await stub.log()).log.filter((e) => e.method === 'task_status').length;
  await page.waitForTimeout(4500);
  const l = await stub.log();
  expect(l.log.filter((e) => e.method === 'task_status').length).toBe(n);
  expect(writesOf(l)).toHaveLength(1);
});

test('repeated clicks on a write button send exactly one write request', async ({ page, stub }) => {
  await stub.reset({ faults: { task_start_sync: { kind: 'delay', ms: 1500 } } });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const b = maint(page).getByRole('button', { name: '同步（生成新配置）' });
  await b.click();
  await b.click({ force: true }).catch(() => undefined);
  await b.dblclick({ force: true }).catch(() => undefined);
  await expect(page.locator('.hn-taskbar')).toHaveAttribute('data-phase', 'final', { timeout: 15_000 });
  expect(writesOf(await stub.log(), 'task_start_sync')).toHaveLength(1);
});

test('backend ubus timeout (status 7): explicit error feedback, single write', async ({ page, stub }) => {
  await stub.reset({ faults: { task_start_probe: { kind: 'ubus', status: 7, ms: 300 } } });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const b = maint(page).getByRole('button', { name: '连通性探测' });
  await b.click();
  const tb = page.locator('.hn-taskbar');
  await expect(tb).toBeVisible();
  await expect(tb).toContainText('UI_UBUS_TIMEOUT');
  await expect(tb).not.toContainText('成功');
  await expect(b).toBeEnabled();
  expect(writesOf(await stub.log(), 'task_start_probe')).toHaveLength(1);
});

test('request without any answer (hung connection): explicit error feedback within 30 s, single write', async ({ page, stub }) => {
  test.setTimeout(60_000);
  await stub.reset({ faults: { task_start_probe: { kind: 'hang' } } });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const b = maint(page).getByRole('button', { name: '连通性探测' });
  await b.click();
  await b.click({ force: true }).catch(() => undefined);
  const tb = page.locator('.hn-taskbar');
  await expect(tb, 'a hung request must end in a visible error').toContainText(/超时|无法连接|失败|UI_/, { timeout: 30_000 });
  expect(writesOf(await stub.log(), 'task_start_probe')).toHaveLength(1);
});

test.describe('connection dropped', () => {
  // Chromium reports the dropped fetch itself as a console resource error.
  test.use({ allowConsole: [/Failed to load resource|net::ERR_(EMPTY_RESPONSE|CONNECTION_RESET|CONTENT_LENGTH_MISMATCH)/] });
  test('explicit "无法连接后端" feedback, button re-enabled, single write', async ({ page, stub }) => {
    await stub.reset();
    await loginQwrt(page);
    await openTab(page, '维护与同步');
    await stub.set({ faults: { task_start_probe: { kind: 'drop' } } });
    const b = maint(page).getByRole('button', { name: '连通性探测' });
    await b.click();
    const tb = page.locator('.hn-taskbar');
    await expect(tb).toContainText('无法连接后端');
    await expect(tb).toContainText('UI_TRANSPORT');
    await expect(b).toBeEnabled();
    expect(writesOf(await stub.log(), 'task_start_probe')).toHaveLength(1);
    await shot(page, 'transport-error');
  });
});

// UI-F4 (record of current behaviour): what the maintenance page does when
// status cannot be read while a transaction is in fact pending. The backend
// remains the boundary (E_PENDING_TX); the UI should at least tell the user
// that the transaction state is unknown.
test('status unreadable on the maintenance page: transaction state is reported as unknown', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await stub.set({ pending: true, faults: { status: { kind: 'ubus', status: 7 } } });
  await openTab(page, '维护与同步');
  const m = maint(page);
  const probe = m.getByRole('button', { name: '连通性探测' });
  const observed = {
    banner: await page.locator('.hn-txbar').isVisible(),
    probeEnabled: await probe.isEnabled(),
    syncEnabled: await m.getByRole('button', { name: '同步（生成新配置）' }).isEnabled(),
    applyEnabled: await m.getByRole('button', { name: '应用到现网' }).isEnabled(),
    statusWarning: /状态|事务/.test((await m.locator('.alert-message').allTextContents()).join(' '))
  };
  test.info().annotations.push({ type: 'UI-F4 observed', description: JSON.stringify(observed) });
  // Backend boundary holds: a write is refused with E_PENDING_TX and shown.
  if (observed.probeEnabled) {
    await probe.click();
    await expect(page.locator('.hn-taskbar')).toContainText('E_PENDING_TX');
  }
  // Expected: the page must not present an unknown transaction state as
  // "no transaction": either a visible warning or the writes held back.
  expect(observed.statusWarning || !(observed.probeEnabled || observed.syncEnabled || observed.applyEnabled),
    'status unreadable: no warning shown and non-rollback writes stay enabled').toBe(true);
});

// UI-F9: screenshots of "事务状态未知" and "请求超时" (hard assertions).
test('UI-F9: status unreadable shows the "事务状态未知" banner and holds writes back', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await stub.set({ faults: { status: { kind: 'ubus', status: 7 } } });
  await openTab(page, '维护与同步');
  const bar = page.locator('.hn-txbar');
  await expect(bar).toHaveAttribute('data-mode', 'unknown');
  await expect(bar).toContainText('事务状态未知');
  await expect(maint(page).getByRole('button', { name: '同步（生成新配置）' })).toBeDisabled();
  await expect(maint(page).getByRole('button', { name: '回滚到所选快照' })).toBeEnabled();
  await expect(bar).not.toContainText('成功');
  await shot(page, 'tx-state-unknown');
  expect(writesOf(await stub.log())).toHaveLength(0);
});

test('UI-F9: client timeout shows "请求超时" and does not re-send', async ({ page, stub }) => {
  test.setTimeout(60_000);
  await stub.reset({ faults: { task_start_probe: { kind: 'hang' } } });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await maint(page).getByRole('button', { name: '连通性探测' }).click();
  const tb = page.locator('.hn-taskbar');
  await expect(tb).toContainText('请求超时', { timeout: 30_000 });
  await expect(tb).toContainText('UI_TIMEOUT');
  await expect(tb).toContainText('未自动重发');
  await shot(page, 'request-timeout');
  await page.waitForTimeout(2500);
  expect(writesOf(await stub.log(), 'task_start_probe')).toHaveLength(1);
});