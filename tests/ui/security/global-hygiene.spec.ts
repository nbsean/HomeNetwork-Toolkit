import { test, expect, TABS, loginQwrt, openTab, modal, storageIsEmpty, wordingClean, shot } from '../fixtures';
import type { Page } from '@playwright/test';

// Whole console, all four tabs and every dialog: zero forbidden wording in
// the visible text, no storage / cookie, and (via the shared guard) zero
// external requests, console errors and page errors.

async function check(page: Page, label: string) {
  await wordingClean(page, label);
  await storageIsEmpty(page);
}

async function eachEdit(page: Page, id: string, label: string) {
  const box = page.locator(`.hn-page[data-page="${id}"]`);
  // The page heading renders before intent_get answers; wait for the cards.
  await expect(box.getByRole('button', { name: '编辑' }).first()).toBeVisible();
  const n = await box.getByRole('button', { name: '编辑' }).count();
  expect(n).toBeGreaterThan(0);
  for (let i = 0; i < n; i++) {
    await box.getByRole('button', { name: '编辑' }).nth(i).click();
    const m = modal(page, 'edit');
    await expect(m).toBeVisible();
    const sets = m.locator('.hn-cred').getByRole('button', { name: /^(设置|更换)$/ });
    for (let k = 0; k < await sets.count(); k++) await sets.nth(k).click();
    await check(page, `${label} edit #${i}`);
    await m.locator('.hn-modal-close').click();
    await expect(m).toHaveCount(0);
  }
}

test('visible text of all tabs and dialogs: no forbidden wording; storage stays empty', async ({ page, stub }) => {
  test.setTimeout(120_000);
  await stub.reset({ report: 'warn' });
  page.on('dialog', (d) => d.dismiss());
  await loginQwrt(page);
  for (const t of TABS) {
    await openTab(page, t);
    await page.locator('details').evaluateAll((ds) => ds.forEach((d) => ((d as HTMLDetailsElement).open = true)));
    await check(page, t);
  }
  await openTab(page, '线路与分流');
  await eachEdit(page, 'routing', 'routing');
  for (const add of ['+ 订阅', '+ 节点', '+ 池', '+ 规则', '+ 隧道']) {
    await page.getByRole('button', { name: add }).click();
    await check(page, add);
    await modal(page, 'edit').locator('.hn-modal-close').click();
  }
  // Four-step loop dialog with the three report tabs and the confirm dialog.
  await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: '基础落地与全局' }).getByRole('button', { name: '编辑' }).click();
  await modal(page, 'edit').getByLabel('探活间隔（秒）').fill('900');
  await modal(page, 'edit').getByRole('button', { name: '保存到草稿' }).click();
  await page.locator('.hn-draftbar').getByRole('button', { name: '检查并生效' }).click();
  const loop = modal(page, 'apply-loop');
  await expect(loop.locator('button[data-action="apply"]')).toBeVisible({ timeout: 20_000 });
  for (const id of ['groups', 'counts', 'findings']) {
    await loop.locator(`.hn-subtabs [data-tab="${id}"]`).click();
    await check(page, `report ${id}`);
  }
  await loop.locator('.hn-ack input').check();
  await loop.locator('button[data-action="apply"]').click();
  await expect(modal(page, 'apply-confirm')).toBeVisible();
  await check(page, 'apply confirm');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Escape');
  await expect(page.locator('.hn-overlay')).toHaveCount(0);
  // Inbound dialogs.
  await openTab(page, '外部回连');
  await eachEdit(page, 'inbound', 'inbound');
  for (const id of ['l1', 'l2']) {
    const c = page.locator(`.hn-card[data-listener="${id}"]`);
    await c.getByRole('button', { name: '轮换密钥' }).click();
    await check(page, `rotate ${id}`);
    await modal(page, 'rotate').getByRole('button', { name: '确认轮换' }).click();
    await expect(modal(page, 'rotate').locator('.hn-secret-view')).toBeVisible();
    await check(page, `rotate once ${id}`);
    await page.keyboard.press('Escape');
    await c.getByRole('button', { name: '导出 / 扫码' }).click();
    await check(page, `export ${id}`);
    await modal(page, 'export').getByRole('button', { name: '我了解风险，导出' }).click();
    for (const tab of ['qr', 'portable', 'node']) {
      await modal(page, 'export').locator(`.hn-subtabs [data-tab="${tab}"]`).click();
      await check(page, `export ${id} ${tab}`);
    }
    await page.keyboard.press('Escape');
  }
  // Nezha settings dialogs.
  await openTab(page, '维护与同步');
  await page.locator('.hn-nezha-host details').evaluate((d) => ((d as HTMLDetailsElement).open = true));
  for (const b of ['编辑哪吒设置', '编辑全局选项']) {
    await page.getByRole('button', { name: b }).click();
    const sets = modal(page, 'edit').locator('.hn-cred').getByRole('button', { name: /^(设置|更换)$/ });
    for (let k = 0; k < await sets.count(); k++) await sets.nth(k).click();
    await check(page, b);
    await modal(page, 'edit').locator('.hn-modal-close').click();
  }
  await shot(page, 'maint-nezha-settings');
});
