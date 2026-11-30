import { test, expect, loginQwrt, openTab, modal, callsOf, domCount, shot, applyTheme, recordObjectUrls, CANARY_OTC, CANARY_EXPORT, writesOf } from '../fixtures';
import jsQR from 'jsqr';
import type { Page } from '@playwright/test';

const card = (page: Page, id: string) => page.locator(`.hn-card[data-listener="${id}"]`);
const live = (page: Page) => page.evaluate(() => (window as any).HomeNet.inboundLive());

test('firewall banner: always shown, no close button, Escape and clicks do not remove it', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '外部回连');
  const b = page.locator('.hn-fwbanner');
  await expect(b).toBeVisible();
  await expect(b).toHaveText('本工具绝不修改防火墙，WAN 端口须手动放行。');
  await expect(b.locator('button, a, [role="button"], .close')).toHaveCount(0);
  await b.click();
  await page.keyboard.press('Escape');
  await page.keyboard.press('Escape');
  await expect(b).toBeVisible();
  // It stays while dialogs open and close.
  await card(page, 'l1').getByRole('button', { name: '轮换密钥' }).click();
  await page.keyboard.press('Escape');
  await expect(modal(page, 'rotate')).toHaveCount(0);
  await expect(b).toBeVisible();
  // WAN cell (UI-F19 wording, PR-UI-3): the exact full read-only text, no
  // firewall write control anywhere on the page.
  await expect(card(page, 'l1').locator('.hn-wan[data-state="readonly"]')).toHaveText('仅只读检查、绝不修改防火墙放行；同步 (sync) 任务日志会提示未见放行规则的端口');
  await expect(page.locator('.hn-page[data-page="inbound"] .hn-wan')).toHaveCount(1);
  await expect(page.locator('.hn-page[data-page="inbound"] button')).not.toContainText([/防火墙|放行|开放端口/]);
  await shot(page, 'inbound-banner');
});

for (const how of ['button', 'overlay', 'escape', 'tab'] as const) {
  test(`rotate: one-time client shown once, closing by ${how} leaves 0 canaries in the DOM`, async ({ page, stub }) => {
    await stub.reset();
    await loginQwrt(page);
    await openTab(page, '外部回连');
    await card(page, 'l1').getByRole('button', { name: '轮换密钥' }).click();
    const m = modal(page, 'rotate');
    await expect(m).toContainText('旧密钥立即失效');
    await m.getByRole('button', { name: '确认轮换' }).click();
    await expect(m.locator('.hn-secret-view')).toContainText(CANARY_OTC);
    await expect(m.locator('.hn-redbox')).toContainText('仅本次显示');
    await expect(m.locator('.hn-redbox')).toContainText('/etc/homenet/export/inbound-in_l1.client.json');
    await expect(m.getByRole('button', { name: '复制' })).toBeVisible();
    expect(await live(page)).toBe(1);
    if (how === 'button') await shot(page, 'rotate-once');
    if (how === 'button') await m.getByRole('button', { name: '我已保存，关闭' }).click();
    if (how === 'overlay') await m.click({ position: { x: 3, y: 3 } });
    if (how === 'escape') await page.keyboard.press('Escape');
    // The overlay covers the tab strip; the page switch is triggered on the tab link itself.
    if (how === 'tab') await page.locator('.hn-tabs a', { hasText: '概览' }).dispatchEvent('click');
    await expect(m).toHaveCount(0);
    expect(await domCount(page, CANARY_OTC)).toBe(0);
    expect(await live(page)).toBe(0);
    const r = callsOf(await stub.log(), 'inbound_rotate');
    expect(r.map((e) => e.params)).toEqual([{ ref: 'in_l1', protocol: 'ss2022' }]);
  });
}

test('export: three tabs, dark-mode QR white/black with 4-module quiet zone and decodes, downloads revoke their URL', async ({ page, stub }) => {
  await recordObjectUrls(page);
  await stub.reset();
  await loginQwrt(page, 'dark');
  expect(await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches)).toBe(true);
  await openTab(page, '外部回连');
  await card(page, 'l1').getByRole('button', { name: '导出 / 扫码' }).click();
  const m = modal(page, 'export');
  await expect(m).toContainText('导出内容包含可直接连接');
  // l2 is not bound to an endpoint -> temporary host/port; l1 has no endpoint_ref in the fixture either.
  await m.getByRole('button', { name: '我了解风险，导出' }).click();
  const tabs = m.locator('.hn-subtabs [role="tab"]');
  await expect(tabs).toHaveText(['手机扫码', '便携完整 YAML', '单节点 YAML / JSON']);
  // Tab 1: QR + URI.
  const svg = m.locator('.hn-qr-box svg');
  await expect(svg).toBeVisible();
  const css = await svg.evaluate((s) => {
    const rect = s.querySelector('rect')!, path = s.querySelector('path')!;
    return {
      box: getComputedStyle(s.parentElement!).backgroundColor, rect: getComputedStyle(rect).fill, fg: getComputedStyle(path).fill,
      vb: s.getAttribute('viewBox')!.split(' ').map(Number), d: path.getAttribute('d')!,
      surface: getComputedStyle(document.querySelector('.hn-modal')!).backgroundColor
    };
  });
  expect(css.surface).not.toBe('rgb(255, 255, 255)');
  expect([css.box, css.rect, css.fg]).toEqual(['rgb(255, 255, 255)', 'rgb(255, 255, 255)', 'rgb(0, 0, 0)']);
  const n = css.vb[2] - 8;
  const mods = [...css.d.matchAll(/M(\d+) (\d+)h1v1h-1z/g)].map((x) => [Number(x[1]), Number(x[2])]);
  expect(Math.min(...mods.map((x) => x[0]))).toBe(4);
  expect(Math.max(...mods.map((x) => x[0]))).toBe(n + 3);
  expect(Math.min(...mods.map((x) => x[1]))).toBe(4);
  expect(Math.max(...mods.map((x) => x[1]))).toBe(n + 3);
  const r = await svg.evaluate(async (s) => {
    const size = Number(s.getAttribute('viewBox')!.split(' ')[2]), w = size * 6;
    const c0 = s.cloneNode(true) as SVGSVGElement;
    c0.setAttribute('xmlns', 'http://www.w3.org/2000/svg'); c0.setAttribute('width', String(w)); c0.setAttribute('height', String(w));
    const img = new Image();
    await new Promise((ok, no) => { img.onload = ok; img.onerror = no; img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(c0)); });
    const cv = document.createElement('canvas'); cv.width = w; cv.height = w;
    const g = cv.getContext('2d')!; g.drawImage(img, 0, 0);
    return { w, data: Array.from(g.getImageData(0, 0, w, w).data) };
  });
  const code = jsQR(Uint8ClampedArray.from(r.data), r.w, r.w, { inversionAttempts: 'dontInvert' });
  expect(code?.data).toBe('hnqa://export/l1?k=' + CANARY_EXPORT);
  let band = 0;
  for (let y = 0; y < r.w; y++) for (let x = 0; x < r.w; x++) {
    if (x >= 24 && x < r.w - 24 && y >= 24 && y < r.w - 24) continue;
    const i = (y * r.w + x) * 4;
    if (r.data[i] !== 255 || r.data[i + 1] !== 255 || r.data[i + 2] !== 255) band++;
  }
  expect(band).toBe(0);
  await shot(page, 'export-tab-qr-dark');
  // Tab 2: portable YAML with the backend notice, download revokes at once.
  await m.locator('.hn-subtabs [data-tab="portable"]').click();
  await expect(m.locator('.hn-subpanel')).toContainText('国内直连为精简规则');
  await expect(m.locator('.hn-subpanel pre')).toContainText('proxies:');
  await m.locator('.hn-subpanel').getByRole('button', { name: '下载' }).click();
  await shot(page, 'export-tab-portable');
  // Tab 3: single node YAML + JSON, two downloads.
  await m.locator('.hn-subtabs [data-tab="node"]').click();
  await expect(m.locator('.hn-subpanel h4')).toHaveText(['YAML', 'JSON']);
  await expect(m.locator('.hn-subpanel pre')).toHaveCount(2);
  for (const b of await m.locator('.hn-subpanel').getByRole('button', { name: '下载' }).all()) await b.click();
  await shot(page, 'export-tab-node');
  const urls = await page.evaluate(() => (window as any).__qaUrls);
  expect(urls.created).toHaveLength(3);
  expect(urls.revoked).toEqual(urls.created);
  // Close: canaries gone, bundle reference dropped.
  expect(await live(page)).toBe(1);
  await page.keyboard.press('Escape');
  await expect(m).toHaveCount(0);
  expect(await domCount(page, CANARY_EXPORT)).toBe(0);
  expect(await live(page)).toBe(0);
  expect(callsOf(await stub.log(), 'inbound_export').map((e) => e.params)).toEqual([{ listener_id: 'l1' }]);
  expect(writesOf(await stub.log())).toHaveLength(0);
});

test('export: temporary host/port go only into the request and the inputs are wiped', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '外部回连');
  await card(page, 'l2').getByRole('button', { name: '导出 / 扫码' }).click();
  const m = modal(page, 'export');
  const host = m.getByLabel('临时主机'), port = m.getByLabel('临时端口');
  const hh = await host.elementHandle(), ph = await port.elementHandle();
  await host.fill('qa-host.invalid');
  await port.fill('20443');
  await m.getByRole('button', { name: '我了解风险，导出' }).click();
  await expect(m.locator('.hn-subtabs')).toBeVisible();
  expect(await hh!.evaluate((x: HTMLInputElement) => x.value)).toBe('');
  expect(await ph!.evaluate((x: HTMLInputElement) => x.value)).toBe('');
  expect(callsOf(await stub.log(), 'inbound_export').map((e) => e.params)).toEqual([{ listener_id: 'l2', endpoint_override: { host: 'qa-host.invalid', port: 20443 } }]);
  await m.click({ position: { x: 3, y: 3 } });
  await expect(m).toHaveCount(0);
  expect(await domCount(page, CANARY_EXPORT)).toBe(0);
});
