import { test, expect, loginQwrt, openTab, callsOf, shot, writesOf, techLogFolded } from '../fixtures';
import type { Page } from '@playwright/test';

const nz = (page: Page) => page.locator('.hn-nezha-host');

test('VPS table: online / offline / unknown shown distinctly, unknown is never offline or failed; warnings prominent', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const t = nz(page).locator('table.hn-vps');
  await expect(t).toBeVisible();
  const st = (id: number) => t.locator(`tr[data-vps="${id}"] .hn-vps-status`);
  await expect(st(1)).toHaveText('在线');
  await expect(st(1)).toHaveAttribute('data-status', 'online');
  await expect(st(2)).toHaveText('离线');
  await expect(st(2)).toHaveAttribute('data-status', 'offline');
  await expect(st(3)).toHaveText('未知');
  await expect(st(3)).toHaveAttribute('data-status', 'unknown');
  const unknownRow = await t.locator('tr[data-vps="3"]').innerText();
  expect(unknownRow).not.toMatch(/离线|失败|在线/);
  const colours = await Promise.all([1, 2, 3].map((i) => st(i).evaluate((n) => getComputedStyle(n).color)));
  expect(new Set(colours).size).toBe(3);
  const w = nz(page).locator('.hn-nezha-warn[role="alert"]').first();
  await expect(w).toBeVisible();
  await expect(w.locator('li code')).toHaveText(['pat_scope_excessive', 'pat_scope_unbounded', 'vps_not_visible']);
  await expect(w.locator('li[data-code="vps_not_visible"]')).toContainText('服务器 3');
  expect(await w.evaluate((n) => getComputedStyle(n).borderTopWidth)).toBe('2px');
  await nz(page).locator('table.hn-vps').scrollIntoViewIfNeeded();
  await shot(page, 'nezha-status-table');
  expect(writesOf(await stub.log())).toHaveLength(0);
});

test('pull result E_TIMEOUT: shown as status unknown, not as failure', async ({ page, stub }) => {
  test.setTimeout(60_000);
  await stub.reset({ nezhaPull: 'timeout' });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await nz(page).getByRole('button', { name: '立即拉取' }).click();
  const res = nz(page).locator('.hn-nezha-result');
  await expect(res).toContainText('状态未知', { timeout: 20_000 });
  await techLogFolded(res, ['E_TIMEOUT'], 'nezha pull E_TIMEOUT');
  await expect(res).not.toContainText(/失败|成功|全部/);
  const tb = page.locator('.hn-taskbar');
  await expect(tb).toHaveAttribute('data-phase', 'timeout');
  await expect(tb.locator('.hn-task-state')).toHaveText('状态未知');
  await expect(tb).not.toContainText('失败');
  await shot(page, 'nezha-pull-timeout');
  expect(callsOf(await stub.log(), 'task_start_nezha_pull').map((e) => e.params)).toEqual([{}]);
});

test('pull ok: task warnings from the result reason are shown', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await nz(page).getByRole('button', { name: '立即拉取' }).click();
  await expect(nz(page).locator('.hn-nezha-result')).toContainText('拉取结束：全部成功', { timeout: 20_000 });
  await expect(nz(page).locator('.hn-nezha-taskwarn li[data-code="pat_scope_unbounded"]')).toBeVisible();
});

test('import sends only the checked candidate nodes', async ({ page, stub }) => {
  await stub.reset();
  const dialogs: string[] = [];
  page.on('dialog', (d) => { dialogs.push(d.message()); d.accept(); });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const row = nz(page).locator('tr[data-vps="1"]');
  await expect(row.locator('input[type="checkbox"]')).toHaveCount(3);
  await expect(nz(page).locator('tr[data-vps="2"] input, tr[data-vps="3"] input')).toHaveCount(0);
  // Nothing checked: nothing is sent.
  await row.getByRole('button', { name: '导入所选' }).click();
  await expect(nz(page).locator('.hn-nezha-result')).toContainText('请先勾选');
  expect(callsOf(await stub.log(), 'nezha_import')).toHaveLength(0);
  await row.getByLabel('导入 qa-nz-a').check();
  await row.getByLabel('导入 qa-nz-c').check();
  await row.getByRole('button', { name: '导入所选' }).click();
  await expect(nz(page).locator('.hn-nezha-result')).toContainText('已导入');
  expect(dialogs).toHaveLength(1);
  expect(callsOf(await stub.log(), 'nezha_import').map((e) => e.params)).toEqual([{ vps_id: 1, nodes: ['qa-nz-a', 'qa-nz-c'] }]);
});
