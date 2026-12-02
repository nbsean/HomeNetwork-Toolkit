import { test, expect, HOSTS, loginQwrt, openTab, noHorizontalOverflow, contrasts, markText, setHostBg, expectHostSync, callsOf } from '../fixtures';
import type { Page } from '@playwright/test';

// PR-ENV-CHECK E6 (minimal executor version; QA extends it): the runtime
// environment card on the overview renders status.env from the stub in the
// four states, stays folded, keeps contrast >= 4.5 on light and dark hosts
// and fits 390 px. Synthetic stub data only; the card never starts a task.

const card = (page: Page) => page.locator('.hn-page[data-page="overview"] .cbi-section', { has: page.locator('h3', { hasText: '运行环境' }) });

const STATES = [
  { env: 'ok', tone: 'ok', text: '正常' },
  { env: 'warn', tone: 'warn', text: '有警告' },
  { env: 'bad', tone: 'bad', text: '有严重问题' },
  { env: 'not_checked', tone: 'muted', text: '未检测' }
] as const;

for (const s of STATES) {
  test(`E6 ${s.env}: badge, counts, folded details, 390 px`, async ({ page, stub }) => {
    await stub.reset({ env: s.env });
    await page.setViewportSize({ width: 390, height: 844 });
    await loginQwrt(page, 'light');
    await openTab(page, '概览');
    const c = card(page);
    await expect(c).toHaveCount(1);
    const heads = await page.locator('.hn-page[data-page="overview"] .cbi-section > h3').allTextContents();
    expect(heads.indexOf('运行环境'), heads.join(',')).toBe(heads.indexOf('配置与运行') + 1);
    const badge = c.locator('.hn-env-head .hn-badge').first();
    await expect(badge).toHaveAttribute('data-tone', s.tone);
    await expect(badge).toHaveText(s.text);
    await expect(c.locator('details.hn-fold')).not.toHaveAttribute('open', /.*/);
    if (s.env === 'not_checked') await expect(c).toContainText('尚未检测');
    else await expect(c).toContainText('v1.19.34 / meta');
    await noHorizontalOverflow(page, `390 E6 ${s.env}`);
    const box = await c.boundingBox();
    expect(box && box.x + box.width).toBeLessThanOrEqual(390);
    const l = await stub.log();
    expect(callsOf(l, 'task_start_sync').length + callsOf(l, 'task_start_probe').length).toBe(0);
  });
}

for (const host of HOSTS) {
  test(`E6 contrast >= 4.5 on ${host.id}`, async ({ page, stub }) => {
    await stub.reset({ env: 'bad' });
    await loginQwrt(page, host.dark ? 'dark' : 'light');
    await setHostBg(page, host.bg, host.fg);
    await expectHostSync(page, host.dark, host.id);
    await openTab(page, '概览');
    await card(page).locator('details.hn-fold > summary').click();
    const n = await markText(page, '.hn-page[data-page="overview"] .cbi-section:has(h3:text-is("运行环境"))');
    expect(n).toBeGreaterThan(5);
    for (const r of await contrasts(page.locator('[data-qa-c]')))
      expect(r.ratio, `${host.id} "${r.text}" fg ${r.fg} bg ${r.bg}`).toBeGreaterThanOrEqual(4.5);
  });
}
