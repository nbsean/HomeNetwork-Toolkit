// SPDX-License-Identifier: GPL-3.0-or-later
// Playwright QA for the LuCI 2 view of luci-app-homenet (v1.5.0 PR L:
// view/homenet/console.js) against tests/ui/stub/server.js: the full
// homenet-web console framed inside a LuCI-like host page, using the host's
// session and ubus path (no login, no port), identical look in every host
// theme (no style crosses the frame), install hint without homenet-web, no
// storage / no external requests, at 1440 / 800 / 390 px.
import { test, expect, Page, FrameLocator } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';

const SHOTS = path.join(__dirname, 'test-results', 'screens');
const VIEWPORTS = [{ w: 1440, h: 900 }, { w: 800, h: 900 }, { w: 390, h: 844 }] as const;
const THEMES = ['light', 'dark', 'bootstrap'] as const;

type Scenario = { web?: string; session?: string; frameDenyHtml?: boolean };

async function reset(page: Page, s: Scenario = {}) {
  const r = await page.request.post('/__ctl/reset', { data: s });
  expect(r.ok()).toBeTruthy();
}

async function open(page: Page, s: Scenario = {}, theme: string = 'light'): Promise<FrameLocator> {
  await reset(page, s);
  await page.goto(`/luci2.html?theme=${theme}`);
  await expect(page.locator('#view[data-ready="1"]')).toBeVisible();
  return page.frameLocator('#hn-console');
}

async function consoleFrame(page: Page) {
  const h = await page.locator('#hn-console').elementHandle();
  return (await h!.contentFrame())!;
}

async function log(page: Page) {
  return (await (await page.request.get('/__ctl/log')).json()) as { log: Array<{ path: string; object: string; method: string; sidOk: boolean }>; sid: string };
}

test.describe('embedded console', () => {
  test('frames the homenet-web console with the host session; no login, no logout', async ({ page }) => {
    const f = await open(page);
    await expect(f.locator('#viewHost .stack')).toBeVisible();
    await expect(f.locator('body')).toHaveAttribute('data-embed', 'luci');
    await expect(f.locator('#authHost')).toBeEmpty();
    await expect(f.locator('#inpPass')).toHaveCount(0);
    await expect(f.locator('#btnLogout')).toHaveCount(0);
    await expect(f.locator('#brandPill')).toContainText(/运行中|Running/);
    const l = await log(page);
    expect(l.log.length).toBeGreaterThan(0);
    expect(l.log.every((e) => e.path === '/ubus/' && e.sidOk)).toBeTruthy();
    expect(l.log.some((e) => e.object === 'session' && e.method === 'login')).toBeFalsy();
    expect(await page.locator('#hn-console').getAttribute('src')).toBeNull(); // srcdoc: framed without a .html response
    // the host page holds its own session (L.env); the framed console never writes it into its DOM
    expect(await (await consoleFrame(page)).content()).not.toContain(l.sid);
  });

  test('every console page opens inside the frame (no navigation of the host)', async ({ page }) => {
    const f = await open(page);
    for (const tab of ['routes', 'inbound', 'maintenance', 'overview']) {
      await f.locator(`a.nav-tab[data-tab="${tab}"]`).click();
      await expect(f.locator(`a.nav-tab[data-tab="${tab}"]`)).toHaveClass(/active/);
    }
    await expect(f.locator('#cardWeb')).toHaveCount(0); // overview tab now; the card lives in maintenance
    expect(page.url()).toMatch(/\/luci2\.html\?theme=light$/);
  });

  test('expired host session: reload prompt, never a second login form', async ({ page }) => {
    const f = await open(page);
    await expect(f.locator('#viewHost .stack')).toBeVisible();
    await reset(page, { session: 'expired' });
    await f.locator('a.nav-tab[data-tab="maintenance"]').click();
    await f.locator('#btnPull').click();
    await expect(f.locator('#btnHostReload')).toBeVisible({ timeout: 15000 });
    await expect(f.locator('#inpPass')).toHaveCount(0);
  });

  test('install hint without homenet-web (dangling link -> 404)', async ({ page }) => {
    await open(page, { web: 'absent' });
    await expect(page.locator('#hn-console')).toHaveCount(0);
    await expect(page.locator('#hn-console-missing')).toContainText('安装 homenet-web');
    await expect(page.locator('#hn-console-missing code')).toHaveText('opkg install ./homenet-web_*_all.ipk');
  });

  test('no storage, no external requests', async ({ page }) => {
    const external: string[] = [];
    page.on('request', (r) => { if (!/^http:\/\/(127\.0\.0\.1|localhost):/.test(r.url())) external.push(r.url()); });
    const f = await open(page);
    await expect(f.locator('#viewHost .stack')).toBeVisible();
    expect(external).toEqual([]);
    const frame = (await consoleFrame(page));
    expect(await frame.evaluate(() => [localStorage.length, sessionStorage.length, document.cookie])).toEqual([0, 0, '']);
  });
});

test.describe('identical look in every host theme', () => {
  for (const vp of VIEWPORTS) {
    test(`${vp.w}px: console styles independent of the host theme, no overflow`, async ({ page }) => {
      await page.setViewportSize({ width: vp.w, height: vp.h });
      await page.emulateMedia({ reducedMotion: 'reduce' }); // the console disables transitions: no mid-animation colours
      const styles: string[] = [];
      for (const theme of THEMES) {
        const f = await open(page, {}, theme);
        await expect(f.locator('#viewHost .stack')).toBeVisible();
        const frame = (await consoleFrame(page));
        styles.push(await frame.evaluate(() => {
          const pick = (sel: string) => { const el = document.querySelector(sel); if (!el) return 'missing'; const c = getComputedStyle(el); return [c.fontFamily, c.fontSize, c.color, c.backgroundColor].join('|'); };
          return [pick('body'), pick('.topbar'), pick('.nav-tab'), pick('.card'), pick('#selTheme')].join(';');
        }));
        const overflow = await frame.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        expect(overflow).toBeLessThanOrEqual(0);
        const hostOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        expect(hostOverflow).toBeLessThanOrEqual(0);
        fs.mkdirSync(SHOTS, { recursive: true });
        await page.screenshot({ path: path.join(SHOTS, `luci2-console-${theme}-${vp.w}.png`), fullPage: false });
      }
      expect(new Set(styles).size, styles.join('\n')).toBe(1);
    });
  }
});

test('web server sending X-Frame-Options: DENY for .html (GL nginx): console still embedded', async ({ page }) => {
  const f = await open(page, { frameDenyHtml: true });
  await expect(f.locator('#viewHost .stack')).toBeVisible();
  await expect(f.locator('body')).toHaveAttribute('data-embed', 'luci');
  for (const tab of ['routes', 'maintenance', 'overview', 'maintenance']) {
    await f.locator(`a.nav-tab[data-tab="${tab}"]`).click();
    await expect(f.locator(`a.nav-tab[data-tab="${tab}"]`)).toHaveClass(/active/);
    await expect(f.locator('a.nav-tab.active')).toHaveCount(1);
  }
  await expect(f.locator('#cardNodes')).toBeVisible();   // content matches the highlighted tab (#cardNezha / #cardWeb are inside collapsed #maintMore)
  const l = await log(page);
  expect(l.log.every((e) => e.path === '/ubus/' && e.sidOk)).toBeTruthy();
});
test('the frame fits between the LuCI header and footer and its last card can be scrolled into view', async ({ page }) => {
  for (const vp of [{ w: 1440, h: 900 }, { w: 390, h: 844 }]) {
    await page.setViewportSize({ width: vp.w, height: vp.h });
    const f = await open(page);
    await f.locator('a.nav-tab[data-tab="maintenance"]').click();
    const box = await page.locator('#hn-console').boundingBox();
    expect(box!.y + box!.height).toBeLessThanOrEqual(vp.h);          // no page scroll needed to reach the frame bottom
    const fr = await consoleFrame(page);
    const last = fr.locator('#viewHost .stack > *').last();
    await last.scrollIntoViewIfNeeded();
    const lb = await last.boundingBox();
    expect(lb!.y + lb!.height).toBeLessThanOrEqual(box!.y + box!.height + 1);
  }
});