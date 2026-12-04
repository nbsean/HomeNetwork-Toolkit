// SPDX-License-Identifier: GPL-3.0-or-later
// Playwright QA for the slim luci-app-homenet status card (LuCI 2 view
// overview.js) against tests/ui/stub/server.js: status fields, launcher href
// (UCI port + the page's hostname), the install hint without homenet-web,
// escaping, no storage / no external requests, and Light / Dark / Bootstrap-like
// host at 1440 / 800 / 390.
import { test, expect, Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';

const SHOTS = path.join(__dirname, 'test-results', 'screens');
const VIEWPORTS = [{ w: 1440, h: 900 }, { w: 800, h: 900 }, { w: 390, h: 844 }] as const;
// T-C v1.3 S2-D: + 800 px and a Bootstrap-like host theme
const THEMES = ['light', 'dark', 'bootstrap'] as const;

type Scenario = { web?: string; audit?: string; status?: string; hostile?: boolean };

async function reset(page: Page, s: Scenario = {}) {
  const r = await page.request.post('/__ctl/reset', { data: s });
  expect(r.ok()).toBeTruthy();
}

async function open(page: Page, s: Scenario = {}, theme: string = 'light', host = '127.0.0.1') {
  await reset(page, s);
  const port = process.env.QA_PORT || '18790';
  await page.goto(`http://${host}:${port}/luci2.html?theme=${theme}`);
  await expect(page.locator('#view[data-ready="1"]')).toBeVisible();
}

test.describe('status card', () => {
  test('status fields render from status / audit_v4', async ({ page }) => {
    await open(page);
    await expect(page.locator('#hn-runtime')).toHaveText('运行中');
    await expect(page.locator('#hn-generation')).toHaveText('gen-20260101-000000');
    await expect(page.locator('#hn-mode')).toHaveText(/^v4/);
    await expect(page.locator('#hn-audit-fail')).toHaveText('1');
    await expect(page.locator('#hn-audit-warn')).toHaveText('2');
    await expect(page.locator('#hn-audit')).toHaveText('存在失败项');
  });

  test('launcher href uses the UCI port and the current hostname', async ({ page }) => {
    await open(page, { web: 'ready' });
    const a = page.locator('#hn-launch');
    await expect(a).toBeVisible();
    await expect(a).toHaveText('打开 HomeNet 控制台');
    await expect(a).toHaveAttribute('href', 'http://127.0.0.1:8091/');
    await expect(a).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(page.locator('#hn-web-hint')).toHaveCount(0);
    // another address for the same router: the link follows the page host
    await open(page, { web: 'default' }, 'light', 'localhost');
    await expect(page.locator('#hn-launch')).toHaveAttribute('href', 'http://localhost:8090/');
  });

  // T-C v1.4 P1: the stub answers uci.get with a real ubus status reply:
  // 'absent' = [4] NOT_FOUND (install hint), 'denied' = [6] PERMISSION_DENIED
  // and 'denied-jsonrpc' = JSON-RPC -32002 (no-permission hint).
  test('install hint when homenet-web is absent (ubus 4)', async ({ page }) => {
    await open(page, { web: 'absent' });
    await expect(page.locator('#hn-launch')).toHaveCount(0);
    await expect(page.locator('#hn-web-hint')).toContainText('安装 homenet-web 以使用完整控制台');
    await expect(page.locator('#hn-web-hint code')).toHaveText('opkg install ./homenet-web_*_all.ipk');
    await expect(page.locator('#hn-web-hint')).not.toContainText('无权读取');
    await expect(page.locator('#hn-runtime')).toHaveText('运行中');
  });

  for (const web of ['denied', 'denied-jsonrpc']) {
    test(`no-permission hint when the homenet_web read is ${web}`, async ({ page }) => {
      await open(page, { web });
      await expect(page.locator('#hn-launch')).toHaveCount(0);
      await expect(page.locator('#hn-web-hint')).toHaveText('当前账号无权读取 homenet_web 配置（需要 luci-app-homenet 读权限），无法显示控制台入口。');
      await expect(page.locator('#hn-web-hint')).not.toContainText('安装 homenet-web');
      await expect(page.locator('#hn-web-hint code')).toHaveCount(0);
      await expect(page.locator('#hn-runtime')).toHaveText('运行中');
      await expect(page.locator('#hn-audit-fail')).toHaveText('1');
    });
  }
  test('disabled / invalid homenet-web: no launcher', async ({ page }) => {
    await open(page, { web: 'disabled' });
    await expect(page.locator('#hn-launch')).toHaveCount(0);
    await expect(page.locator('#hn-web-hint')).toContainText('未启用');
    await open(page, { web: 'invalid' });
    await expect(page.locator('#hn-launch')).toHaveCount(0);
    await expect(page.locator('#hn-web-hint')).toContainText('端口配置无效');
  });

  test('audit errors fail closed and status errors keep the card', async ({ page }) => {
    await open(page, { audit: 'error', status: 'error' });
    await expect(page.locator('#hn-audit')).toHaveText('审计不可用');
    await expect(page.locator('#hn-mode')).toHaveText('未知');
    await expect(page.locator('#hn-runtime')).toHaveText('状态不可用');
    await expect(page.locator('#hn-launch')).toBeVisible();
  });

  test('backend strings are rendered as text, never markup', async ({ page }) => {
    await open(page, { hostile: true });
    await expect(page.locator('#hn-runtime')).toContainText('<img');
    await expect(page.locator('#hn-generation')).toContainText('<img');
    await expect(page.locator('#view img')).toHaveCount(0);
    expect(await page.evaluate(() => (window as unknown as { __hnXss?: number }).__hnXss)).toBeUndefined();
  });

  test('read-only calls, no storage, no external requests', async ({ page }) => {
    const external: string[] = [];
    page.on('request', (r) => { if (!/^http:\/\/(127\.0\.0\.1|localhost):/.test(r.url())) external.push(r.url()); });
    await open(page);
    const log = await (await page.request.get('/__ctl/log')).json();
    const calls = log.log.map((e: { object: string; method: string }) => e.object + '.' + e.method).sort();
    expect(calls).toEqual(['homenet.audit_v4', 'homenet.status', 'session.login', 'uci.get']);
    expect(external).toEqual([]);
    const storage = await page.evaluate(() => [localStorage.length, sessionStorage.length, document.cookie]);
    expect(storage).toEqual([0, 0, '']);
  });
});

test.describe('themes and viewports', () => {
  for (const theme of THEMES) {
    for (const vp of VIEWPORTS) {
      test(`${theme} ${vp.w}px: no overflow, launcher reachable`, async ({ page }) => {
        await page.setViewportSize({ width: vp.w, height: vp.h });
        await open(page, {}, theme);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        expect(overflow).toBeLessThanOrEqual(0);
        const a = page.locator('#hn-launch');
        await expect(a).toBeVisible();
        const box = await a.boundingBox();
        expect(box && box.x >= 0 && box.x + box.width <= vp.w).toBeTruthy();
        // launcher text keeps readable contrast against its own background
        const ratio = await a.evaluate((el) => {
          const rgb = (s: string) => (s.match(/\d+(\.\d+)?/g) || []).slice(0, 3).map(Number);
          const lum = (c: number[]) => {
            const [r, g, b] = c.map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); });
            return 0.2126 * r + 0.7152 * g + 0.0722 * b;
          };
          const cs = getComputedStyle(el);
          const l1 = lum(rgb(cs.color)), l2 = lum(rgb(cs.backgroundColor));
          return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        });
        expect(ratio).toBeGreaterThanOrEqual(4.5);
        fs.mkdirSync(SHOTS, { recursive: true });
        await page.screenshot({ path: path.join(SHOTS, `status-card-${theme}-${vp.w}.png`), fullPage: true });
      });
    }
  }
});

// T-C v1.3 S2-D: the "homenet-web not installed" hint stays readable in every
// host theme at 390 px (every visible text node >= 4.5:1, no overflow).
for (const theme of THEMES) {
  test(`install hint readable: ${theme} 390px`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await open(page, { web: 'absent' }, theme);
    await expect(page.locator('#hn-web-hint')).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
    const bad = await page.evaluate(() => {
      const rgb = (s: string) => { const m = (s.match(/[\d.]+/g) || []).map(Number); return m.length >= 3 ? [m[0], m[1], m[2], m.length > 3 ? m[3] : 1] : null; };
      const lum = (c: number[]) => {
        const f = (v: number) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
        return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]);
      };
      const bgOf = (el: Element | null) => {
        for (; el; el = el.parentElement) { const c = rgb(getComputedStyle(el).backgroundColor); if (c && c[3] >= 1) return c; }
        return [255, 255, 255, 1];
      };
      const out: string[] = [];
      for (const el of Array.from(document.querySelectorAll('#hn-card *')) as HTMLElement[]) {
        if (!Array.from(el.childNodes).some((n) => n.nodeType === 3 && (n.textContent || '').trim())) continue;
        const fg = rgb(getComputedStyle(el).color); const bg = bgOf(el);
        if (!fg) continue;
        const l1 = lum(fg), l2 = lum(bg);
        const r = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        if (r < 4.5) out.push(`${el.tagName}#${el.id} ${r.toFixed(2)}`);
      }
      return out;
    });
    expect(bad).toEqual([]);
    fs.mkdirSync(SHOTS, { recursive: true });
    await page.screenshot({ path: path.join(SHOTS, `status-card-hint-${theme}-390.png`), fullPage: true });
  });
}