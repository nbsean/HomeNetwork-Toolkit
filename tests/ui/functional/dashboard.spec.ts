import { test, expect, THEMES, TABS, loginQwrt, openTab, noHorizontalOverflow, callsOf, writesOf, rootVarColor, modal, techLogFolded } from '../fixtures';
import type { Page } from '@playwright/test';

// PR-UI-4 (pr-ui4-alignment.md section 8, A1-A10): metric strip, snapshot
// cards in UTC, NEZHA_UNKNOWN outcome mapping (RQ-1 = A), Nezha empty state,
// tabular numbers. Synthetic stub data only.

const nz = (page: Page) => page.locator('.hn-nezha-host');
const snapSec = (page: Page) => page.locator('.hn-page[data-page="maint"] .cbi-section', { has: page.locator('h3', { hasText: '快照与回滚' }) });
const pullBtn = (page: Page) => nz(page).getByRole('button', { name: '立即拉取' });
const bar = (page: Page) => page.locator('.hn-taskbar');

/** Stub SNAPS (+0800 device times) folded into UTC, truncated to minutes. */
const SNAP_UTC = [
  { name: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', time: '2025-12-31 19:04', size: '20.0 KiB' },
  { name: 'openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz', time: '2026-01-02 00:30', size: '3.0 MiB' }
];

async function rightEdges(page: Page, sel: string) {
  return page.evaluate((s) => ({
    iw: window.innerWidth,
    rights: Array.from(document.querySelectorAll(s)).map((n) => Math.ceil(n.getBoundingClientRect().right))
  }), sel);
}

async function colorOf(page: Page, sel: string) {
  return page.locator(sel).first().evaluate((n) => getComputedStyle(n).color);
}

for (const theme of THEMES) {
  test(`A1 390x844 ${theme}: every tab, section, Nezha state and dialog fits the width`, async ({ page, stub }) => {
    test.setTimeout(90_000);
    await stub.reset();
    await page.setViewportSize({ width: 390, height: 844 });
    await loginQwrt(page, theme);
    for (const t of TABS) {
      await openTab(page, t);
      await noHorizontalOverflow(page, `390 ${theme} ${t}`);
      const e = await rightEdges(page, '.hn-page .cbi-section, .hn-metrics, .hn-tabs, .hn-taskcard');
      expect(e.rights.length, `${t}: sections found`).toBeGreaterThan(0);
      for (const r of e.rights) expect(r, `${t}: a section ends past the viewport`).toBeLessThanOrEqual(e.iw);
    }
    // Nezha not configured and NEZHA_UNKNOWN(pull_budget) states.
    await stub.set({ nezhaConfigured: false });
    await openTab(page, '维护与同步');
    await expect(nz(page).locator('.hn-empty')).toHaveCount(2);
    await noHorizontalOverflow(page, `390 ${theme} nezha not configured`);
    await stub.set({ nezhaConfigured: true, nezhaPull: 'unknown' });
    await openTab(page, '维护与同步');
    await pullBtn(page).click();
    await expect(bar(page)).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
    await expect(nz(page).locator('.hn-nezha-result')).toContainText('状态未知');
    await noHorizontalOverflow(page, `390 ${theme} nezha unknown`);
    // Dialogs: settings editor (routing) and the one-click deploy form.
    await openTab(page, '线路与分流');
    await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: '基础落地与全局' }).getByRole('button', { name: '编辑' }).click();
    await expect(modal(page, 'edit')).toBeVisible();
    await noHorizontalOverflow(page, `390 ${theme} edit dialog`);
    await page.keyboard.press('Escape');
    await openTab(page, '维护与同步');
    await nz(page).locator('.hn-deploy-entry button').first().click();
    await expect(modal(page, 'vps-deploy')).toBeVisible();
    await noHorizontalOverflow(page, `390 ${theme} deploy dialog`);
    await page.keyboard.press('Escape');
  });

  test(`A2+A3 390x844 ${theme}: snapshots are cards (no table), times in UTC minutes, size badges`, async ({ page, stub }) => {
    await stub.reset();
    await page.setViewportSize({ width: 390, height: 844 });
    await loginQwrt(page, theme);
    await openTab(page, '维护与同步');
    const sec = snapSec(page);
    await expect(sec).toHaveCount(1);
    // A2: no table, one li.hn-snap per snapshot (stub snapshots.total = 2), each inside the viewport.
    await expect(sec.locator('table')).toHaveCount(0);
    await expect(sec.locator('ul.hn-snaps > li.hn-snap')).toHaveCount(SNAP_UTC.length);
    await expect(sec.locator('.hn-hint').first()).toContainText(`共 ${SNAP_UTC.length} 个`);
    const e = await rightEdges(page, 'li.hn-snap');
    expect(e.rights).toHaveLength(SNAP_UTC.length);
    for (const r of e.rights) expect(r).toBeLessThanOrEqual(e.iw);
    // RQ-5 = A: the VPS table stays a table inside .hn-table-scroll.
    await expect(nz(page).locator('.hn-table-scroll > table.hn-vps')).toHaveCount(1);
    // A3: UTC conversion of the +0800 fixture (day rolls back; minutes truncated).
    const cards = sec.locator('li.hn-snap');
    for (let i = 0; i < SNAP_UTC.length; i++) {
      const c = cards.nth(i), want = SNAP_UTC[i];
      await expect(c).toHaveAttribute('data-snapshot', want.name);
      // Two-row card (polish): row 1 name + size badge, row 2 UTC time + rollback.
      const rows = c.locator('> .hn-snap-row');
      await expect(rows).toHaveCount(2);
      await expect(rows.nth(0).locator('> .hn-snap-name')).toHaveText(want.name);
      await expect(rows.nth(0).locator('> .hn-badge')).toHaveText(want.size);
      await expect(rows.nth(1).locator('> .hn-time')).toHaveText(want.time);
      await expect(rows.nth(1).getByRole('button', { name: `回滚到快照 ${want.name}` })).toHaveCount(1);
      await expect(c.locator('.hn-snap-name')).toHaveText(want.name);
      await expect(c.locator('.hn-time')).toHaveText(want.time);
      expect(await c.locator('.hn-time').innerText()).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/);
      await expect(c.locator('.hn-badge')).toHaveText(want.size);
      expect(want.size).toMatch(/(KiB|MiB|B)$/);
      // Deviation 1 (as implemented): 「（UTC）」 is in the aria-label and the section hint, not in the card text.
      await expect(c).toHaveAttribute('aria-label', `快照 ${want.name}，${want.time}（UTC），${want.size}`);
      const txt = await c.innerText();
      expect(txt).not.toMatch(/\.0{9}|\.9{9}|\+0000|\+0800|:05|:59/);
    }
    await expect(sec.locator('.hn-hint').first()).toContainText('修改时间（UTC）');
    expect(await sec.innerText()).not.toMatch(/\.000000000|\+0000|\+0800/);
  });
}

test('A4 metric strip: 4 tiles, 2x2 at 390 px and 1x4 at 1440 px; tabs keep .hn-tabs a', async ({ page, stub }) => {
  await stub.reset();
  for (const vp of [{ w: 390, h: 844, rows: 2 }, { w: 1440, h: 900, rows: 1 }]) {
    await page.setViewportSize({ width: vp.w, height: vp.h });
    await loginQwrt(page);
    const m = page.locator('.hn-page[data-page="overview"] .hn-metrics');
    await expect(m).toHaveCount(1);
    await expect(m.locator('> .hn-metric')).toHaveCount(4);
    await expect(m.locator('.hn-metric-label')).toHaveText(['服务', '可用内存', 'OOM 计数', '策略审计']);
    const box = await m.locator('> .hn-metric').evaluateAll((ns) => ns.map((n) => { const r = n.getBoundingClientRect(); return { x: Math.round(r.left), y: Math.round(r.top) }; }));
    if (vp.rows === 2) {
      expect(box[0].y).toBe(box[1].y);
      expect(box[2].y).toBe(box[3].y);
      expect(box[2].y).toBeGreaterThan(box[0].y);
      expect(box[2].x).toBe(box[0].x);
      expect(box[3].x).toBe(box[1].x);
      expect(box[1].x).toBeGreaterThan(box[0].x);
    } else {
      expect(new Set(box.map((b) => b.y)).size).toBe(1);
      for (let i = 1; i < 4; i++) expect(box[i].x).toBeGreaterThan(box[i - 1].x);
    }
    await noHorizontalOverflow(page, `${vp.w} metrics`);
    await expect(page.locator('ul.hn-tabs > li > a')).toHaveText([...TABS]);
    await expect(page.locator('.hn-tabs li.cbi-tab a')).toHaveAttribute('aria-selected', 'true');
    await page.reload();
  }
  // The strip makes no extra call (overview reads only status, audit, audit_v4 and the session check).
  const l = await stub.log();
  expect(writesOf(l)).toHaveLength(0);
});

test('A4b metric strip shows the values of the real status shape (string counters, 运行中)', async ({ page, stub }) => {
  // stub/server.js status mirrors internal/runtime/runtime.go:179-218:
  // available_kb / total_kb / oom.count are strings, runtime.state is 运行中.
  await stub.reset();
  await loginQwrt(page);
  const tiles = page.locator('.hn-metrics > .hn-metric');
  // UI-F23 fixed in 789e276: hard expects (stub 400000 / 1000000 kB, oom.count '0').
  await expect(tiles.nth(0).locator('b')).toHaveText('运行中');
  await expect(tiles.nth(1).locator('b')).toHaveText('40%');
  await expect(tiles.nth(2).locator('b')).toHaveText('0');
  await expect(tiles.nth(3).locator('b')).toHaveText('通过');
  // A running service is not a warning; zero OOM kills is not "unknown".
  await expect(tiles.nth(0)).toHaveAttribute('data-tone', 'ok');
  await expect(tiles.nth(2)).toHaveAttribute('data-tone', 'ok');
});

test('A5 Nezha not configured: pull disabled, amber 未配置（跳过）, no 成功, clicking sends nothing', async ({ page, stub }) => {
  await stub.reset({ nezhaConfigured: false });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const btn = pullBtn(page);
  await expect(btn).toBeDisabled();
  await expect(btn).toHaveAttribute('aria-disabled', 'true');
  const b = nz(page).locator('.hn-nezha-pullstate .hn-badge');
  await expect(b).toHaveCount(1);
  await expect(b).toHaveText('未配置（跳过）');
  await expect(b).toHaveAttribute('data-tone', 'warn');
  const amber = await rootVarColor(page, '--hn-amber'), ok = await rootVarColor(page, '--hn-ok');
  expect(amber).not.toBe(ok);
  expect(await b.evaluate((n) => getComputedStyle(n).color)).toBe(amber);
  expect(await page.locator('body').innerText()).not.toContain('成功');
  await btn.click({ force: true });
  await btn.dispatchEvent('click');
  await page.waitForTimeout(1500);
  expect(callsOf(await stub.log(), 'task_start_nezha_pull')).toHaveLength(0);
  expect(writesOf(await stub.log())).toHaveLength(0);
  await expect(bar(page)).toBeHidden();
});

test('A6 pull ends NEZHA_UNKNOWN not_configured (configured still true): warn outcome, amber, never 成功', async ({ page, stub }) => {
  await stub.reset({ nezhaPull: 'not_configured' });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await pullBtn(page).click();
  const tb = bar(page);
  await expect(tb).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
  await expect(tb).toHaveAttribute('data-outcome', 'warn');
  const state = tb.locator('.hn-task-state');
  await expect(state).toHaveText('未配置（跳过）');
  await expect(state).not.toHaveText(/成功/);
  const amber = await rootVarColor(page, '--hn-amber'), ok = await rootVarColor(page, '--hn-ok');
  expect(await colorOf(page, '.hn-taskbar .hn-task-state')).toBe(amber);
  expect(await colorOf(page, '.hn-taskbar .hn-task-state')).not.toBe(ok);
  // Raw code and reason only inside the closed technical log, never in the visible line.
  await techLogFolded(tb, ['NEZHA_UNKNOWN', 'not_configured'], 'A6 task bar');
  await expect(tb).not.toContainText('成功');
  const res = nz(page).locator('.hn-nezha-result');
  await expect(res).toHaveText('拉取跳过：哪吒未配置');
  await expect(nz(page).locator('.hn-nezha-pullstate .hn-badge[data-tone="warn"]')).toHaveText('未配置（跳过）');
  // nezha_status is re-read; configured is still true, so the button stays usable.
  await expect.poll(async () => callsOf(await stub.log(), 'nezha_status').length).toBeGreaterThanOrEqual(2);
  await expect(pullBtn(page)).toBeEnabled();
  expect(callsOf(await stub.log(), 'task_start_nezha_pull')).toHaveLength(1);
});

test('A7 pull ends NEZHA_UNKNOWN pull_budget: amber 状态未知, neither 成功 nor 失败, button usable', async ({ page, stub }) => {
  await stub.reset({ nezhaPull: 'unknown' });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await pullBtn(page).click();
  const tb = bar(page);
  await expect(tb).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
  await expect(tb).toHaveAttribute('data-outcome', 'warn');
  await expect(tb.locator('.hn-task-state')).toHaveText('状态未知');
  const amber = await rootVarColor(page, '--hn-amber');
  expect(await colorOf(page, '.hn-taskbar .hn-task-state')).toBe(amber);
  const badge = nz(page).locator('.hn-nezha-pullstate .hn-badge');
  await expect(badge).toHaveText('状态未知');
  await expect(badge).toHaveAttribute('data-tone', 'warn');
  expect(await badge.evaluate((n) => getComputedStyle(n).color)).toBe(amber);
  const res = nz(page).locator('.hn-nezha-result');
  await expect(res).toContainText('状态未知');
  await expect(res).toContainText('pull_budget');
  for (const t of [await tb.innerText(), await res.innerText(), await badge.innerText()]) expect(t).not.toMatch(/成功|失败/);
  await expect(pullBtn(page)).toBeEnabled();
  await expect(pullBtn(page)).not.toHaveAttribute('aria-disabled', 'true');
});

for (const theme of THEMES) {
  test(`A8 Nezha empty states (${theme}): hint size <= body text, not an alert box`, async ({ page, stub }) => {
    // configured=false with no VPS shows both empty states: not configured and empty list.
    await stub.reset({ nezhaConfigured: false });
    await loginQwrt(page, theme);
    await openTab(page, '维护与同步');
    const e = nz(page).locator('.hn-empty');
    await expect(e).toHaveText(['尚未完成配置：请在下方折叠区启用哪吒并绑定面板地址与只读令牌。', '白名单为空。']);
    const ms = await e.evaluateAll((ns) => ns.map((n) => ({
      fs: parseFloat(getComputedStyle(n).fontSize), body: parseFloat(getComputedStyle(document.body).fontSize),
      alert: n.classList.contains('alert-message'), border: getComputedStyle(n).borderTopWidth
    })));
    for (const m of ms) {
      expect(m.fs).toBeLessThanOrEqual(m.body);
      expect(m.alert).toBe(false);
      expect(m.border).toBe('0px');
    }
    await expect(nz(page).locator('.alert-message', { hasText: /尚未完成配置|白名单为空/ })).toHaveCount(0);
  });
}

test('A9 numbers use tabular-nums: metric values, snapshot times and size badges', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const fvn = (sel: string) => page.locator(sel).evaluateAll((ns) => ns.map((n) => getComputedStyle(n).fontVariantNumeric));
  const metric = await fvn('.hn-metrics .hn-metric b');
  expect(metric).toHaveLength(4);
  for (const v of metric) expect(v).toContain('tabular-nums');
  await openTab(page, '维护与同步');
  const snap = await fvn('li.hn-snap .hn-time, li.hn-snap .hn-badge');
  expect(snap).toHaveLength(2 * SNAP_UTC.length);
  for (const v of snap) expect(v).toContain('tabular-nums');
});

test('A10 regression: probe stays green 成功; NEZHA_OK stays 全部成功 (green)', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const ok = await rootVarColor(page, '--hn-ok');
  await page.locator('.hn-page[data-page="maint"]').getByRole('button', { name: '连通性探测' }).click();
  const tb = bar(page);
  await expect(tb).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
  await expect(tb).toHaveAttribute('data-outcome', 'ok');
  await expect(tb.locator('.hn-task-state')).toHaveText('成功');
  expect(await colorOf(page, '.hn-taskbar .hn-task-state')).toBe(ok);
  await pullBtn(page).click();
  await expect(tb.locator('details.hn-tech code')).toHaveText('NEZHA_OK', { timeout: 20_000 });
  await expect(tb).toHaveAttribute('data-phase', 'final');
  await techLogFolded(tb, ['NEZHA_OK'], 'A10 NEZHA_OK');
  await expect(tb).toHaveAttribute('data-outcome', 'ok');
  await expect(tb.locator('.hn-task-state')).toHaveText('全部成功');
  expect(await colorOf(page, '.hn-taskbar .hn-task-state')).toBe(ok);
  await expect(nz(page).locator('.hn-nezha-result')).toHaveText('拉取结束：全部成功');
  await expect(nz(page).locator('.hn-nezha-pullstate .hn-badge')).toHaveCount(0);
});
