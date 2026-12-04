// SPDX-License-Identifier: GPL-3.0-or-later
// homenet-web console QA against the local /ubus stub (stub/server.js).
import { test, expect, Page, Request } from '@playwright/test';

const PASS = 'qa-fixture-pw';

async function reset(page: Page, over: Record<string, unknown> = {}) {
  await page.request.post('/__ctl/reset', { data: over });
}
async function state(page: Page) {
  return (await (await page.request.get('/__ctl/state')).json()) as { counts: Record<string, number>; sessions: number };
}
async function login(page: Page, opts: { theme?: string; hash?: string } = {}) {
  await page.goto('/' + (opts.hash || '#/overview'));
  await expect(page.locator('#inpUser')).toHaveValue('root');
  await page.fill('#inpPass', PASS);
  await page.click('#btnLogin');
  await expect(page.locator('#authHost')).toBeEmpty();
  await expect(page.locator('#viewHost .stack')).toBeVisible();
  if (opts.theme) await page.selectOption('#selTheme', opts.theme);
}

/* WCAG contrast of every visible text node and every disabled button */
async function contrastFailures(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    function rgb(s: string): number[] | null {
      const m = s.match(/rgba?\(([^)]+)\)/);
      if (!m) return null;
      const p = m[1].split(',').map((x) => parseFloat(x));
      return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1];
    }
    function lum(c: number[]) {
      const f = (v: number) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
      return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]);
    }
    function bgOf(el: Element | null): number[] {
      const stack: number[][] = [];
      while (el) {
        const c = rgb(getComputedStyle(el).backgroundColor);
        if (c && c[3] > 0) { stack.push(c); if (c[3] >= 1) break; }
        el = el.parentElement;
      }
      let out = [255, 255, 255];
      for (let i = stack.length - 1; i >= 0; i--) {
        const c = stack[i];
        out = [0, 1, 2].map((k) => c[k] * c[3] + out[k] * (1 - c[3]));
      }
      return out;
    }
    const bad: string[] = [];
    const els = Array.from(document.querySelectorAll('body *')) as HTMLElement[];
    for (const el of els) {
      const own = Array.from(el.childNodes).some((n) => n.nodeType === 3 && (n.textContent || '').trim().length > 0);
      const isDisabledBtn = el.tagName === 'BUTTON' && (el as HTMLButtonElement).disabled;
      if (!own && !isDisabledBtn) continue;
      const r = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      if (!r.width || !r.height || cs.visibility === 'hidden' || cs.display === 'none') continue;
      if (el.closest('.sr-only, svg, option')) continue;
      let op = 1;
      for (let e: HTMLElement | null = el; e; e = e.parentElement) op *= parseFloat(getComputedStyle(e).opacity);
      const fg = rgb(cs.color);
      if (!fg) continue;
      const bg = bgOf(el);
      const a = fg[3] * op;
      const mix = [0, 1, 2].map((k) => fg[k] * a + bg[k] * (1 - a));
      const L1 = lum(mix), L2 = lum(bg);
      const ratio = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
      if (ratio < 4.5) bad.push(`${el.tagName}#${el.id}.${el.className} "${(el.textContent || '').trim().slice(0, 30)}" ${ratio.toFixed(2)}`);
    }
    return bad;
  });
}

async function noHorizontalOverflow(page: Page) {
  const o = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
  expect(o.sw, 'horizontal overflow').toBeLessThanOrEqual(o.cw + 1);
}

test.beforeEach(async ({ page }) => { await reset(page); });

test.describe('themes x viewports', () => {
  for (const theme of ['light', 'dark']) {
    for (const width of [1440, 800, 390]) {
      test(`${theme} @ ${width}px: every page readable, no overflow`, async ({ page }) => {
        await page.setViewportSize({ width, height: 900 });
        await login(page, { theme });
        await expect(page.locator('body')).toHaveAttribute('data-theme', theme === 'dark' ? 'argon-dark' : 'argon-light');
        for (const route of ['overview', 'routes', 'inbound', 'maintenance']) {
          await page.goto('/#/' + route);
          await expect(page.locator(`.nav-tab[data-tab="${route}"]`)).toHaveClass(/active/);
          await expect(page.locator('#viewHost .stack')).toBeVisible();
          if (width === 390) await noHorizontalOverflow(page);
          expect(await contrastFailures(page), `${theme} ${width} ${route}`).toEqual([]);
        }
        await page.goto('/#/maintenance');
        await page.locator('.btn-dep').first().click();
        await expect(page.locator('#dGo')).toBeDisabled();
        expect(await contrastFailures(page), 'deploy modal').toEqual([]);
        if (width === 390) await noHorizontalOverflow(page);
      });
    }
  }
});

test('login: username prefilled root and editable; wrong password rejected', async ({ page }) => {
  await page.goto('/');
  const user = page.locator('#inpUser');
  await expect(user).toHaveValue('root');
  await expect(user).toBeEditable();
  await user.fill('operator');
  await page.fill('#inpPass', PASS);
  await page.click('#btnLogin');
  await expect(page.locator('#loginErr')).toHaveText('用户名或密码错误');
  await user.fill('root');
  await page.click('#btnLogin');
  await expect(page.locator('#authHost')).toBeEmpty();
  await expect(page.locator('#brandPill')).toHaveText('运行中');
});

test('session id stays in memory: no storage, no cookie, logout destroys', async ({ page }) => {
  await login(page);
  const leaks = await page.evaluate(() => ({ ls: localStorage.length, ss: sessionStorage.length, ck: document.cookie, url: location.href }));
  expect(leaks.ls).toBe(0);
  expect(leaks.ss).toBe(0);
  expect(leaks.ck).toBe('');
  expect(leaks.url).not.toMatch(/[0-9a-f]{32}/);
  await page.click('#btnLogout');
  await expect(page.locator('#inpUser')).toBeVisible();
  expect((await state(page)).counts.destroy).toBe(1);
});

test('-32002 re-login modal, then exactly one retry of the failed call', async ({ page }) => {
  await login(page);
  const before = (await state(page)).counts.task_start_probe || 0;
  await page.request.post('/__ctl/expire');
  await page.click('#btnProbeNow');
  await expect(page.locator('#authHost .modal-title')).toHaveText('会话已过期，请重新登录');
  await expect(page.locator('#inpUser')).toHaveValue('root');
  await page.fill('#inpPass', PASS);
  await page.click('#btnLogin');
  await expect(page.locator('#authHost')).toBeEmpty();
  await expect(page.locator('.task-banner')).toBeVisible();
  const after = await state(page);
  expect(after.counts.task_start_probe - before).toBe(1);
  expect(after.counts.login).toBe(2);
});

test('capabilities gating: contract_max 2 hides every v1.3 control', async ({ page }) => {
  await reset(page, { contract_max: 2, caps: true });
  await login(page, { hash: '#/maintenance' });
  await expect(page.locator('#noCapsNotice')).toBeVisible();
  await expect(page.locator('#cardAcme')).toHaveCount(0);
  await expect(page.locator('#cardCa')).toHaveCount(0);
  await expect(page.locator('.btn-cln')).toHaveCount(0);
  await page.locator('.btn-dep').first().click();
  const opts = await page.locator('#dProto option').allTextContents();
  expect(opts.join('|')).not.toContain('CDN');
  await page.click('#dCancel');
  await page.goto('/#/routes');
  await expect(page.locator('input[name="preset"]')).toHaveCount(0);
  await page.goto('/#/overview');
  await expect(page.locator('#selProbeScope')).toHaveCount(0);
});

test('capabilities gating: no capabilities object hides v1.3 controls too', async ({ page }) => {
  await reset(page, { contract_max: 3, caps: false });
  await login(page, { hash: '#/maintenance' });
  await expect(page.locator('#noCapsNotice')).toBeVisible();
  await expect(page.locator('#cardAcme')).toHaveCount(0);
});

test('capabilities gating: contract_max 3 + capabilities shows v1.3 controls', async ({ page }) => {
  await login(page, { hash: '#/maintenance' });
  await expect(page.locator('#noCapsNotice')).toHaveCount(0);
  await expect(page.locator('#cardAcme')).toBeVisible();
  await expect(page.locator('#cardCa')).toBeVisible();
  await expect(page.locator('.btn-cln')).toHaveCount(2);
  await page.locator('.btn-dep').first().click();
  expect((await page.locator('#dProto option').allTextContents()).join('|')).toContain('CDN');
});

test('weak preset copy: interval floor + url-test tolerance, v4 defaults shown separately', async ({ page }) => {
  await login(page, { hash: '#/routes' });
  const weak = page.locator('label.check-pill', { has: page.locator('input[value="weak"]') });
  await expect(weak).toContainText('探测间隔下限 600 秒');
  await expect(weak).toContainText('url-test 容差 100');
  for (const gone of ['超时 8 s', '失败 3 次', 'TCP']) await expect(weak).not.toContainText(gone);
  const defs = page.locator('#presetDefaults');
  for (const s of ['lazy: true', 'timeout 5000 ms', 'max-failed-times 5', '错峰']) await expect(defs).toContainText(s);
  await weak.click();
  await expect(page.locator('#brandPill')).toHaveText('有待应用');
});

test('topbar shows runtime status; protocol metadata only in technical details', async ({ page }) => {
  await login(page);
  await expect(page.locator('.topbar')).not.toContainText('contract');
  const det = page.locator('#techDetails');
  await expect(det).not.toHaveAttribute('open', '');
  await det.locator('summary').click();
  await expect(det).toContainText('contract_max');
  await expect(det).toContainText('vps_protocols');
});

test('ACME status comes from capabilities + node export + renew task result', async ({ page }) => {
  const calls: string[] = [];
  page.on('request', (r: Request) => { if (r.url().endsWith('/ubus')) calls.push(JSON.parse(r.postData() || '{}').params?.[2]); });
  await login(page, { hash: '#/maintenance' });
  await expect(page.locator('#acmeState')).toHaveText('未检查');
  await expect(page.locator('#cardAcme')).toContainText('edge.example.invalid');
  await page.locator('.btn-renew').first().click();
  await page.fill('#rnPat', 'nzp_qa-canary-renew-0123456789');
  await page.click('#rnGo');
  await expect(page.locator('.task-banner')).toContainText('该 VPS 有其他操作正在进行，请稍后再试');
  await expect(page.locator('#acmeState')).toContainText('该 VPS 有其他操作正在进行，请稍后再试');
  expect(calls).not.toContain('acme');
  expect(calls.filter((m) => /acme/.test(m || ''))).toEqual(['task_start_acme_renew']);
});

test('no external request, no prototype chrome, theme switch is memory only', async ({ page }) => {
  const external: string[] = [];
  page.on('request', (r: Request) => { if (!r.url().startsWith('http://127.0.0.1')) external.push(r.url()); });
  await login(page, { theme: 'dark' });
  await expect(page.locator('.proto-bar, #pbTheme, #pbCaps, #pbFault')).toHaveCount(0);
  await expect(page.locator('body')).toHaveAttribute('data-theme', 'argon-dark');
  await page.reload();
  await expect(page.locator('body')).toHaveAttribute('data-theme', /argon-(light|dark)/);
  await expect(page.locator('#selTheme')).toHaveValue('auto');
  expect(external).toEqual([]);
});

test('apply flow: intent_set -> sync -> render_report -> apply with generation_id', async ({ page }) => {
  const sent: Array<{ m: string; p: Record<string, unknown> }> = [];
  page.on('request', (r: Request) => {
    if (!r.url().endsWith('/ubus')) return;
    const b = JSON.parse(r.postData() || '{}');
    if (b.params?.[1] === 'homenet') sent.push({ m: b.params[2], p: b.params[3] });
  });
  await login(page, { hash: '#/routes' });
  await page.locator('label.check-pill', { has: page.locator('input[value="weak"]') }).click();
  await page.click('#btnValidateApply');
  await expect(page.locator('#vaApplyNow')).toBeVisible();
  // the fixture routes every relay pool through one subscription: ack required
  await expect(page.locator('#vaApplyNow')).toBeDisabled();
  await page.check('#chkSpofAck');
  await expect(page.locator('#vaApplyNow')).toBeEnabled();
  await page.click('#vaApplyNow');
  await expect(page.locator('.task-banner.ok')).toBeVisible();
  const set = sent.find((x) => x.m === 'intent_set')!;
  expect((set.p.intent as any).general.network_preset).toBe('weak');
  expect((set.p.intent as any).airports.map((a: any) => a.id)).toEqual(['s1', 's2']);
  expect(sent.find((x) => x.m === 'render_report')!.p.task_id).toMatch(/^t-/);
  expect(sent.find((x) => x.m === 'task_start_apply')!.p).toEqual({ generation_id: 'g4-20260101T000000Z-0000000a' });
});
