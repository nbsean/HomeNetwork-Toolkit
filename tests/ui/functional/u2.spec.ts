// U2 (v1.2.0, luci-app-homenet 1.0.0-18, zero Go change): QA and visual polish
// regressions. Disabled buttons and badges keep text contrast >= 4.5:1 on every
// host background (light/dark), YAML / log blocks scroll instead of clipping,
// 390 px dialogs and the draft bar stay inside the viewport with a bottom
// inset, the cleanup button follows the typed confirmation across write-guard
// updates, no client-invented probe countdown, no APPLY_FAILED_RESTORED panel
// on a v1 backend, keyboard-only focus ring in dialogs. Synthetic stub data only.
import { test, expect, loginQwrt, openTab, modal, contrasts, HOSTS, setHostBg, expectHostSync, noHorizontalOverflow, VIEWPORTS, shot } from '../fixtures';
import { startLoop } from './loop-helpers';
import { openDeploy } from './deploy-helpers';
import type { Locator, Page } from '@playwright/test';

const MIN = 4.5;

async function minRatio(loc: Locator, label: string) {
  const r = await contrasts(loc);
  expect(r.length, `${label}: matched`).toBeGreaterThan(0);
  for (const x of r) expect(x.ratio, `${label}: "${x.text}" ${x.fg} on ${x.bg}`).toBeGreaterThanOrEqual(MIN);
}

/** Disabled and enabled state differ visibly: the border style or the background changes. */
async function distinct(off: Locator, on: Locator, label: string) {
  const s = async (l: Locator) => l.evaluate((e) => { const c = getComputedStyle(e); return [c.borderTopStyle, c.backgroundColor, c.cursor].join('|'); });
  expect(await s(off), `${label}: disabled looks like enabled`).not.toBe(await s(on));
}

async function weak(page: Page) {
  await openTab(page, '线路与分流');
  await page.locator('.hn-preset').getByRole('radio', { name: /弱网/ }).check();
}

for (const host of HOSTS) {
  test(`U2 contrast ${host.id}: disabled probe / apply / cleanup buttons and v2 badges >= 4.5:1`, async ({ page, stub }) => {
    await stub.reset({ contract: 2, probeCooldown: 39, report: 'spof' });
    await page.setViewportSize({ width: 1440, height: 900 });
    await loginQwrt(page, host.dark ? 'dark' : 'light');
    await setHostBg(page, host.bg, host.fg);
    await expectHostSync(page, host.dark, host.id);
    const probe = page.locator('.hn-probe').getByRole('button', { name: '探测当前出口' });
    await probe.click();
    await expect(page.locator('.hn-probe .hn-cool')).toContainText('39 秒后');
    await expect(probe).toBeDisabled();
    await minRatio(probe, `${host.id} probe cooldown`);
    await minRatio(page.locator('.hn-probe .hn-cool'), `${host.id} cooldown text`);
    await minRatio(page.locator('.hn-page .hn-badge'), `${host.id} overview badges`);
    await weak(page);
    await minRatio(page.locator('.hn-preset .hn-hint, .hn-pure .hn-hint'), `${host.id} preset hints`);
    const m = await startLoop(page);
    await expect(m.locator('.hn-spof')).toBeVisible({ timeout: 20_000 });
    const apply = m.locator('button[data-action="apply"]');
    await expect(apply).toBeDisabled();
    await minRatio(apply, `${host.id} apply (unacked)`);
    await distinct(apply, m.locator('.hn-modal-close'), `${host.id} apply`);
    await minRatio(m.locator('.hn-spof td'), `${host.id} spof table (保持 fail-closed)`);
    await m.locator('.hn-modal-close').click();
    await openTab(page, '维护与同步');
    await page.locator('.hn-cleanup-entry').getByRole('button', { name: 'VPS 清理…' }).click();
    const c = modal(page, 'vps-cleanup');
    const go = c.locator('button[data-action="cleanup"]');
    await expect(go).toBeDisabled();
    await minRatio(go, `${host.id} cleanup (no confirm)`);
    await distinct(go, c.locator('.hn-modal-close'), `${host.id} cleanup`);
    await minRatio(c.locator('.hn-hint'), `${host.id} cleanup hints`);
  });
}

for (const host of [HOSTS[0], HOSTS[2]]) {
  test(`U2 contrast ${host.id}: APPLY_FAILED_RESTORED badges (0 个节点 · HTTP 403) >= 4.5:1`, async ({ page, stub }) => {
    await stub.reset({ contract: 2, applyRestored: true });
    await loginQwrt(page, host.dark ? 'dark' : 'light');
    await setHostBg(page, host.bg, host.fg);
    await expectHostSync(page, host.dark, host.id);
    await weak(page);
    const m = await startLoop(page);
    const apply = m.locator('button[data-action="apply"]');
    await expect(apply).toBeEnabled({ timeout: 20_000 });
    await apply.click();
    await modal(page, 'apply-confirm').getByRole('button', { name: '确认应用' }).click();
    const p = m.locator('.hn-restored');
    await expect(p).toBeVisible({ timeout: 20_000 });
    await minRatio(p.locator('.hn-badge'), `${host.id} restored badges`);
    await minRatio(p.locator('td, .hn-hint, strong'), `${host.id} restored text`);
  });
}

test('U2 P2-3: a v1 backend shows no APPLY_FAILED_RESTORED panel', async ({ page, stub }) => {
  await stub.reset({ contract: 1, applyRestored: true });
  await loginQwrt(page);
  await openTab(page, '线路与分流');
  await page.locator('li[data-path="general"]').getByRole('button', { name: '编辑' }).click();
  const ed = modal(page, 'edit');
  await ed.getByLabel('IPv6', { exact: true }).click();
  await ed.getByRole('button', { name: '保存到草稿' }).click();
  const m = await startLoop(page);
  const apply = m.locator('button[data-action="apply"]');
  await expect(apply).toBeEnabled({ timeout: 20_000 });
  await apply.click();
  await modal(page, 'apply-confirm').getByRole('button', { name: '确认应用' }).click();
  await expect(m.locator('.hn-step').last()).toContainText('应用结束', { timeout: 20_000 });
  await expect(m.locator('.hn-restored')).toHaveCount(0);
});

test('U2 P2-1: a successful probe starts no countdown', async ({ page, stub }) => {
  await stub.reset({ contract: 2 });
  await loginQwrt(page);
  const b = page.locator('.hn-probe').getByRole('button', { name: '探测当前出口' });
  await b.click();
  await expect(page.locator('.hn-taskbar .hn-task-state').first()).toBeVisible({ timeout: 20_000 });
  await expect(b).toBeEnabled({ timeout: 20_000 });
  await expect(page.locator('.hn-probe .hn-cool')).toHaveText('');
  await page.waitForTimeout(1_500);
  await expect(page.locator('.hn-probe .hn-cool')).toHaveText('');
  await expect(b).toBeEnabled();
});

test('U2 P2-2: cleanup stays disabled until the confirm matches, also after a pending-transaction guard update', async ({ page, stub }) => {
  await stub.reset({ contract: 2 });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await page.locator('.hn-cleanup-entry').getByRole('button', { name: 'VPS 清理…' }).click();
  const m = modal(page, 'vps-cleanup');
  const go = m.locator('button[data-action="cleanup"]');
  await expect(go).toBeDisabled();
  // A task that ends on this page refreshes status: the write guard re-applies every
  // registered button (busy off, setBlocked(false)). Started behind the open dialog.
  await page.evaluate(() => (Array.from(document.querySelectorAll('.hn-page button')).find((b) => b.textContent === '立即拉取') as HTMLButtonElement).click());
  await expect(page.locator('.hn-taskbar[data-phase="final"]').first()).toBeAttached({ timeout: 20_000 });
  await expect.poll(async () => (await stub.log()).log.filter((e) => e.method === 'status').length, { timeout: 10_000 }).toBeGreaterThanOrEqual(2);
  await page.waitForTimeout(300);
  await expect(go).toBeDisabled();
  await m.getByLabel('确认编号').fill('qa');
  await expect(go).toBeDisabled();
  await expect(go).toHaveAttribute('aria-disabled', 'true');
  await m.getByLabel('确认编号').fill('1');
  await expect(go).toBeEnabled();
  await m.getByLabel('确认编号').fill('12');
  await expect(go).toBeDisabled();
});

test('U2 YAML preview: long exports scroll inside the block (no mid-line clip), wrapped lines', async ({ page, stub }) => {
  await stub.reset({ contract: 2 });
  await page.setViewportSize({ width: 390, height: 844 });
  await loginQwrt(page);
  await openTab(page, '外部回连');
  await page.getByRole('button', { name: '导出 / 扫码' }).first().click();
  const ex = modal(page, 'export');
  await ex.getByRole('button', { name: '我了解风险，导出' }).click();
  await ex.getByRole('tab', { name: /便携完整 YAML/ }).click();
  const pre = ex.locator('pre.hn-secret-view').first();
  await expect(pre).toBeVisible();
  // Grow the block well past its cap: it must scroll vertically and never horizontally.
  await pre.evaluate((e) => { e.textContent = Array.from({ length: 60 }, (_, i) => `  - name: qa-${i}-` + 'x'.repeat(80)).join('\n'); });
  const g = await pre.evaluate((e) => { const s = getComputedStyle(e); return { sh: e.scrollHeight, ch: e.clientHeight, sw: e.scrollWidth, cw: e.clientWidth, oy: s.overflowY, ws: s.whiteSpace }; });
  expect(g.sh).toBeGreaterThan(g.ch);
  expect(['auto', 'scroll']).toContain(g.oy);
  expect(g.ws).toBe('pre-wrap');
  expect(g.sw).toBeLessThanOrEqual(g.cw + 1);
  await noHorizontalOverflow(page, 'export yaml 390');
  // The technical log fold scrolls the same way.
  const css = await page.evaluate(() => {
    const d = document.createElement('details'); d.className = 'hn-tech'; d.open = true;
    const p = document.createElement('pre'); p.textContent = Array.from({ length: 80 }, (_, i) => 'line ' + i).join('\n'); d.appendChild(p);
    document.querySelector('.hn-root')!.appendChild(d);
    const s = getComputedStyle(p), r = { oy: s.overflowY, clipped: p.scrollHeight > p.clientHeight }; d.remove(); return r;
  });
  expect(['auto', 'scroll']).toContain(css.oy);
  expect(css.clipped).toBe(true);
});

for (const vp of VIEWPORTS) {
  for (const theme of ['light', 'dark'] as const) {
    test(`U2 containment ${vp.w}px ${theme}: dialogs and the draft bar inside the viewport with a bottom inset`, async ({ page, stub }) => {
      await stub.reset({ contract: 2 });
      await page.setViewportSize({ width: vp.w, height: vp.h });
      await loginQwrt(page, theme);
      const inside = async (l: Locator, label: string, inset = 0) => {
        const b = (await l.boundingBox())!;
        expect(b.x, `${label} left`).toBeGreaterThanOrEqual(0);
        expect(b.y, `${label} top`).toBeGreaterThanOrEqual(0);
        expect(b.x + b.width, `${label} right`).toBeLessThanOrEqual(vp.w + 0.5);
        expect(b.y + b.height, `${label} bottom`).toBeLessThanOrEqual(vp.h - inset + 0.5);
      };
      const footInset = async (m: Locator, label: string) => {
        const foot = m.locator('.hn-modal-foot');
        const f = (await foot.boundingBox())!;
        const last = (await foot.locator('.btn').last().boundingBox())!;
        await inside(foot, `${label} foot`);
        // Space under the buttons inside the sticky footer (>= 8 px).
        expect(f.y + f.height - (last.y + last.height), `${label} foot bottom padding`).toBeGreaterThanOrEqual(8);
      };
      const d = await openDeploy(page);
      await inside(d.locator('.hn-modal'), 'deploy');
      await footInset(d, 'deploy');
      await noHorizontalOverflow(page, `deploy ${vp.w}`);
      await d.locator('.hn-modal-close').click();
      await page.locator('.hn-cleanup-entry').getByRole('button', { name: 'VPS 清理…' }).click();
      const c = modal(page, 'vps-cleanup');
      await c.locator('.hn-modal').evaluate((e) => e.scrollTo(0, e.scrollHeight));
      await inside(c.locator('.hn-modal'), 'cleanup');
      await footInset(c, 'cleanup');
      await inside(c.locator('button[data-action="cleanup"]'), 'cleanup button');
      await c.locator('.hn-modal-close').click();
      await weak(page);
      const bar = page.locator('.hn-draftbar:visible');
      await expect(bar).toBeVisible();
      // The sticky bar floats above the viewport bottom (inset) wherever the page is scrolled.
      await page.evaluate(() => window.scrollTo(0, 0));
      if (vp.w === 390) await inside(bar, 'draft bar (top)', 4);
      await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
      await inside(bar, 'draft bar (bottom)', 4);
      const m = await startLoop(page);
      await expect(m.locator('button[data-action="apply"]')).toBeEnabled({ timeout: 20_000 });
      await m.locator('button[data-action="apply"]').click();
      const cm = modal(page, 'apply-confirm');
      await inside(cm.locator('.hn-modal'), 'apply confirm');
      await footInset(cm, 'apply confirm');
      if (vp.w === 390) await shot(page, `u2-apply-confirm-390-${theme}`);
    });
  }
}

test('U2 layout: form rows stack label over control; card buttons and draft bar buttons are spaced', async ({ page, stub }) => {
  await stub.reset({ contract: 2 });
  await page.setViewportSize({ width: 1440, height: 900 });
  await loginQwrt(page);
  await openTab(page, '线路与分流');
  await page.locator('li[data-path="general"]').getByRole('button', { name: '编辑' }).click();
  const ed = modal(page, 'edit');
  const row = ed.locator('.cbi-value', { has: page.getByLabel('低成本落地池', { exact: true }) });
  const lb = (await row.locator('.cbi-value-title').boundingBox())!;
  const sel = (await ed.getByLabel('低成本落地池', { exact: true }).boundingBox())!;
  expect(sel.y - (lb.y + lb.height), 'low_cost_pool label-to-select gap').toBeGreaterThanOrEqual(2);
  const next = (await ed.locator('.cbi-value').nth(2).boundingBox())!;
  expect(next.y - (sel.y + sel.height), 'row gap').toBeGreaterThanOrEqual(6);
  await ed.locator('.hn-modal-close').click();
  // Adjacent card buttons (编辑 / 移除) are not glued together.
  const pair = page.locator('.hn-card li').filter({ has: page.getByRole('button', { name: '移除' }) }).first();
  const e1 = (await pair.getByRole('button', { name: '编辑' }).boundingBox())!;
  const e2 = (await pair.getByRole('button', { name: '移除' }).boundingBox())!;
  // B1 (U2 P2): no vacuous branch. The pair may sit on one row or stack
  // (CI 1440 px: stacked, 24 px apart). Same row: >= 4 px horizontal gap
  // (.btn+.btn margin). Stacked: the buttons must not overlap; a vertical
  // gap rule is the .btn+.btn specificity P2, deferred to the homenet-web
  // track (no LuCI CSS change in v1.3 Stage 1).
  const sameRow = Math.abs(e1.y - e2.y) < 2;
  if (!sameRow) test.info().annotations.push({ type: 'deferred', description: '.btn+.btn vertical gap when stacked: homenet-web track' });
  const gap = sameRow ? e2.x - (e1.x + e1.width) : Math.max(e1.y, e2.y) - (Math.min(e1.y, e2.y) + (e1.y < e2.y ? e1.height : e2.height));
  expect(gap, `编辑/移除 gap (${sameRow ? 'same row' : 'stacked'})`).toBeGreaterThanOrEqual(sameRow ? 4 : 0);
  await weak(page);
  const bar = page.locator('.hn-draftbar:visible');
  const t = (await bar.locator('span').first().boundingBox())!;
  const b1 = (await bar.getByRole('button', { name: '检查并生效' }).boundingBox())!;
  const b2 = (await bar.getByRole('button', { name: '放弃修改' }).boundingBox())!;
  expect(b1.x - (t.x + t.width), 'draft text to button').toBeGreaterThanOrEqual(6);
  expect(b2.x - (b1.x + b1.width), 'draft buttons gap').toBeGreaterThanOrEqual(4);
  // Cleanup and deploy dialogs: the label column and the control column line up row to row.
  await openTab(page, '维护与同步');
  await page.locator('.hn-cleanup-entry').getByRole('button', { name: 'VPS 清理…' }).click();
  const c = modal(page, 'vps-cleanup');
  const xs = await c.locator('.hn-deploy-form > .cbi-value:visible > .cbi-value-field').evaluateAll((ns) => ns.map((n) => Math.round(n.getBoundingClientRect().left)));
  expect(new Set(xs).size, `cleanup field column x ${xs.join(',')}`).toBe(1);
});

test('U2 a11y: dialog buttons show a focus ring for keyboard focus only', async ({ page, stub }) => {
  await stub.reset({ contract: 2 });
  await loginQwrt(page);
  const m = await openDeploy(page);
  const close = m.locator('.hn-modal-close');
  await close.focus();
  await page.keyboard.press('Shift+Tab');
  await page.keyboard.press('Tab');
  await expect(close).toBeFocused();
  const kb = await close.evaluate((e) => { const s = getComputedStyle(e); return { m: e.matches(':focus-visible'), w: s.outlineWidth, st: s.outlineStyle }; });
  expect(kb.m).toBe(true);
  expect(kb.st).toBe('solid');
  expect(parseFloat(kb.w)).toBeGreaterThanOrEqual(2);
  // Pointer focus: no ring (the dialog stays open for a disabled-looking-free check).
  const deploy = m.locator('button[data-action="deploy"]');
  await deploy.dispatchEvent('mousedown');
  await deploy.evaluate((e) => (e as HTMLElement).focus({ focusVisible: false } as FocusOptions));
  const mouse = await deploy.evaluate((e) => ({ m: e.matches(':focus-visible'), st: getComputedStyle(e).outlineStyle }));
  // B1 (U2 P2): assert the precondition (programmatic focus after a pointer
  // event is not :focus-visible in Chromium) instead of a vacuous branch.
  expect(mouse.m, 'pointer focus must not match :focus-visible').toBe(false);
  expect(mouse.st).toBe('none');
});
