import { test, expect, VIEWPORTS, THEMES, TABS, loginQwrt, openTab, noHorizontalOverflow, shot, elShot, modal } from '../fixtures';
import { openDeploy, fillDeploy } from '../functional/deploy-helpers';

// Matrix: 3 viewports x light / dark. Every page of the console must fit the
// viewport width (no horizontal scrolling), with zero console errors and zero
// uncaught exceptions (checked by the shared guard fixture).
for (const vp of VIEWPORTS) {
  for (const theme of THEMES) {
    test(`no horizontal overflow ${vp.w}x${vp.h} ${theme}`, async ({ page, stub }) => {
      await stub.reset();
      await page.setViewportSize({ width: vp.w, height: vp.h });
      await loginQwrt(page, theme);
      if (theme === 'dark') {
        expect(await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches)).toBe(true);
        await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
      }
      await noHorizontalOverflow(page, `${vp.w} ${theme} overview`);
      await shot(page, `home-${vp.w}x${vp.h}-${theme}`);
      // PR-UI-4: metric strip and snapshot cards.
      const sz = `${vp.w}x${vp.h}-${theme}`;
      await expect(page.locator('.hn-metrics > .hn-metric')).toHaveCount(4);
      await elShot(page.locator('.hn-metrics'), `dash-metrics-${sz}`);
      await openTab(page, '维护与同步');
      const snaps = page.locator('ul.hn-snaps');
      await expect(snaps.locator('> li.hn-snap')).toHaveCount(2);
      await noHorizontalOverflow(page, `${vp.w} ${theme} snapshot cards`);
      await elShot(snaps, `snap-cards-${sz}`);
      for (const t of TABS) {
        await openTab(page, t);
        await noHorizontalOverflow(page, `${vp.w} ${theme} ${t}`);
      }
      // New dialogs, each in its open state.
      const tag = `${vp.w} ${theme}`;
      await openTab(page, '线路与分流');
      await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: '基础落地与全局' }).getByRole('button', { name: '编辑' }).click();
      await expect(modal(page, 'edit')).toBeVisible();
      await noHorizontalOverflow(page, `${tag} edit dialog`);
      await modal(page, 'edit').getByLabel('探活间隔（秒）').fill('900');
      await modal(page, 'edit').getByRole('button', { name: '保存到草稿' }).click();
      await page.locator('.hn-draftbar').getByRole('button', { name: '检查并生效' }).click();
      await expect(modal(page, 'apply-loop').locator('button[data-action="apply"]')).toBeVisible({ timeout: 20_000 });
      await noHorizontalOverflow(page, `${tag} apply loop`);
      await modal(page, 'apply-loop').locator('.hn-subtabs [data-tab="counts"]').click();
      await noHorizontalOverflow(page, `${tag} apply loop counts`);
      await page.keyboard.press('Escape');
      await openTab(page, '外部回连');
      const l1 = page.locator('.hn-card[data-listener="l1"]');
      await l1.getByRole('button', { name: '轮换密钥' }).click();
      await modal(page, 'rotate').getByRole('button', { name: '确认轮换' }).click();
      await expect(modal(page, 'rotate').locator('.hn-secret-view')).toBeVisible();
      await noHorizontalOverflow(page, `${tag} rotate once`);
      await page.keyboard.press('Escape');
      await l1.getByRole('button', { name: '导出 / 扫码' }).click();
      await modal(page, 'export').getByRole('button', { name: '我了解风险，导出' }).click();
      for (const id of ['qr', 'portable', 'node']) {
        await modal(page, 'export').locator(`.hn-subtabs [data-tab="${id}"]`).click();
        await noHorizontalOverflow(page, `${tag} export ${id}`);
      }
      if (vp.w === 390) await shot(page, `export-390-${theme}`);
      await page.keyboard.press('Escape');
      await openTab(page, '维护与同步');
      await expect(page.locator('table.hn-vps')).toBeVisible();
      await noHorizontalOverflow(page, `${tag} nezha table`);
      // PR-UI-3 one-click deploy dialog: form, then the result state.
      const size = `${vp.w}x${vp.h}-${theme}`;
      const dep = await openDeploy(page);
      await fillDeploy(page);
      await noHorizontalOverflow(page, `${tag} deploy dialog`);
      await shot(page, `deploy-dialog-${size}`);
      await dep.locator('button[data-action="deploy"]').click();
      await expect(dep.locator('.hn-deploy-result')).toHaveAttribute('data-result', 'VPS_DEPLOY_OK', { timeout: 20_000 });
      await noHorizontalOverflow(page, `${tag} deploy result`);
      await shot(page, `deploy-result-${size}`);
      await page.keyboard.press('Escape');
      await expect(dep).toHaveCount(0);
      // Older backend without enums.node_modes: the disabled mode select and its hint.
      await stub.set({ noNodeModes: true });
      await openTab(page, '线路与分流');
      await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: 'QA 节点 1' }).getByRole('button', { name: '编辑' }).click();
      await expect(modal(page, 'edit').getByLabel('模式', { exact: true })).toBeDisabled();
      await expect(modal(page, 'edit').locator('.hn-field-off')).toBeVisible();
      await noHorizontalOverflow(page, `${tag} node modes missing`);
      await shot(page, `node-modes-missing-${size}`);
      await page.keyboard.press('Escape');
      // PR-UI-4 Nezha states: not configured (pull held off) and NEZHA_UNKNOWN pull_budget.
      const nzh = page.locator('.hn-nezha-host');
      await stub.set({ noNodeModes: false, nezhaConfigured: false });
      await openTab(page, '维护与同步');
      await expect(nzh.locator('.hn-nezha-pullstate .hn-badge')).toHaveText('未配置（跳过）');
      await expect(nzh.getByRole('button', { name: '立即拉取' })).toBeDisabled();
      await noHorizontalOverflow(page, `${tag} nezha not configured`);
      await elShot(nzh, `nezha-unconfigured-${size}`);
      await stub.set({ nezhaConfigured: true, nezhaPull: 'unknown' });
      await openTab(page, '维护与同步');
      await nzh.getByRole('button', { name: '立即拉取' }).click();
      await expect(page.locator('.hn-taskbar')).toHaveAttribute('data-outcome', 'warn', { timeout: 20_000 });
      await expect(nzh.locator('.hn-nezha-pullstate .hn-badge')).toHaveText('状态未知');
      await noHorizontalOverflow(page, `${tag} nezha unknown`);
      await shot(page, `nezha-unknown-${size}`);
      // Task bar technical log: collapsed by default, then opened.
      const tbar = page.locator('.hn-taskbar');
      await expect(tbar.locator('details.hn-tech')).not.toHaveAttribute('open');
      expect(await tbar.innerText()).not.toContain('NEZHA_UNKNOWN');
      await elShot(tbar, `task-techlog-collapsed-${size}`);
      await tbar.locator('details.hn-tech summary').click();
      await expect(tbar.locator('details.hn-tech pre.hn-task-log')).toBeVisible();
      await expect(tbar.locator('details.hn-tech code')).toHaveText('NEZHA_UNKNOWN');
      await noHorizontalOverflow(page, `${tag} techlog open`);
      await elShot(tbar, `task-techlog-open-${size}`);
    });
  }
}
