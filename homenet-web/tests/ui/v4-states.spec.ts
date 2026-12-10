// SPDX-License-Identifier: GPL-3.0-or-later
// v4.0.0: stopped third-party nodes, recoverable archives and config-only
// candidates render through the existing list components, with the labels
// supplied by the VPS status document (zh + en).
import { test, expect, Page } from '@playwright/test';

async function login(page: Page) {
  await page.goto('/#/maintenance');
  await page.fill('#inpPass', 'qa-fixture-pw');
  await page.click('#btnLogin');
  await expect(page.locator('#viewHost .stack')).toBeVisible();
  await page.selectOption('#selTheme', 'light');
  await page.waitForTimeout(150);
}

test.beforeEach(async ({ page }) => {
  await page.request.post('/__ctl/reset', { data: { caps: true, applied: true, newStates: true } });
});

test('v4: stopped node, archive and candidate states use the existing components', async ({ page }) => {
  await page.clock.install({ time: new Date('2026-01-01T08:00:00Z') });
  await login(page);
  const row = page.locator('.mn-row[data-name="ex_hy_38443"]');
  await expect(row).toContainText('已停止');
  await expect(row).toContainText('第三方');
  await expect(row.locator('.btn-mn-act[data-act="takeover"]')).toBeVisible();
  await expect(row.locator('.btn-mn-act[data-act="ignore"]')).toBeVisible();
  const archive = row.locator('.btn-mn-act[data-act="archive"]');
  await expect(archive).toBeVisible();
  await archive.click();
  const dialog = page.locator('.modal-card');
  await expect(dialog).toContainText('停止它，把独占的配置与 unit 文件移入可恢复归档');
  await expect(dialog).toContainText('/srv/x-ui/config.json');
  await expect(dialog).toContainText('/etc/systemd/system/x-ui.service');
  await dialog.locator('.modal-close').click();
  const archives = page.locator('.btn-mn-unarchive').first();
  await expect(page.locator('.mn-head').filter({ hasText: '可恢复归档' })).toBeVisible();
  await archives.click();
  await expect(page.locator('.modal-card')).toContainText('删除托管容器（如有），重新启用并启动原来的服务');
  await page.locator('.modal-card .modal-close').click();
  const candidates = page.locator('.mn-row').filter({ hasText: 'v2ray-config.json' });
  await expect(candidates).toContainText('候选');
  await expect(candidates).toContainText('无运行证据');
  await expect(page.locator('.mn-row').filter({ hasText: 'other-xray' })).toContainText('容器已停止');
});