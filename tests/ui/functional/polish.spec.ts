import { test, expect, loginQwrt, openTab, callsOf, writesOf, modal, techLogFolded, ADMIN_ONLY, StubLog } from '../fixtures';
import { startLoop } from './loop-helpers';
import { openDeploy, submitDeploy } from './deploy-helpers';
import type { Page } from '@playwright/test';

// PR-UI-4 polish round (B1-B7): collapsed technical log, task bar actions
// (去配置 / 重试), elapsed time, dark tokens scoped to .hn-root, two-row
// snapshot cards with per-card rollback, 13 px empty state, QR quiet zone.

const nz = (page: Page) => page.locator('.hn-nezha-host');
const maint = (page: Page) => page.locator('.hn-page[data-page="maint"]');
const bar = (page: Page) => page.locator('.hn-taskbar');
const pullBtn = (page: Page) => nz(page).getByRole('button', { name: '立即拉取' });
const cfgFold = (page: Page) => nz(page).locator('details.hn-fold', { has: page.locator('summary', { hasText: '哪吒面板、只读令牌' }) });
const SNAPS = ['openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', 'openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz'];
const WRITE_METHODS = new Set<string>([...ADMIN_ONLY, 'task_start_probe', 'task_start_nezha_pull']);
const homenetCalls = (l: StubLog) => l.log.filter((e) => e.object === 'homenet');

async function editGeneral(page: Page) {
  await openTab(page, '线路与分流');
  await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: '基础落地与全局' }).getByRole('button', { name: '编辑' }).click();
  await modal(page, 'edit').getByLabel('探活间隔（秒）').fill('600');
  await modal(page, 'edit').getByRole('button', { name: '保存到草稿' }).click();
  await expect(modal(page, 'edit')).toHaveCount(0);
}

test('B1 task bar: probe log tail and result code only in the closed 查看技术日志 fold', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await maint(page).getByRole('button', { name: '连通性探测' }).click();
  const tb = bar(page);
  await expect(tb).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
  await expect(tb.locator('.hn-task-state')).toHaveText('成功');
  await techLogFolded(tb, ['PROBE_OK', 'qa step 2'], 'probe task bar');
  const fold = tb.locator('details.hn-tech');
  await expect(fold).toHaveCount(1);
  await expect(fold.locator('pre.hn-task-log')).toHaveText('[homenet] qa step 2\n[WARN] qa-canary-log-line');
  await expect(fold.locator('pre.hn-task-log')).toBeHidden();
  await fold.locator('summary').click();
  await expect(fold.locator('pre.hn-task-log')).toBeVisible();
  await expect(fold.locator('code')).toBeVisible();
  expect(await tb.innerText()).toContain('[homenet] qa step 2');
});

test('B1 Nezha pull_budget: result line and task bar keep NEZHA_UNKNOWN / pull_budget in the fold', async ({ page, stub }) => {
  await stub.reset({ nezhaPull: 'unknown' });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await pullBtn(page).click();
  await expect(bar(page)).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
  const res = nz(page).locator('.hn-nezha-result');
  await expect(res).toContainText('拉取状态未知；已缓存的状态保持不变。');
  await techLogFolded(res, ['pull_budget'], 'nezha result');
  await techLogFolded(bar(page), ['NEZHA_UNKNOWN', 'pull_budget'], 'nezha task bar');
});

test('B1 deploy E_TIMEOUT and apply-loop E_STALE: codes folded, sentences visible', async ({ page, stub }) => {
  await stub.reset({ deploy: 'timeout' });
  await loginQwrt(page);
  const dep = await openDeploy(page);
  await submitDeploy(page);
  const out = dep.locator('.hn-deploy-result');
  await expect(out).toHaveAttribute('data-result', 'unknown', { timeout: 20_000 });
  await expect(out).toContainText('部署状态未知：已超出时限或无法继续观察');
  await techLogFolded(out, ['E_TIMEOUT'], 'deploy result');
  await techLogFolded(dep.locator('.hn-taskbar'), ['E_TIMEOUT'], 'deploy task bar');
  await page.keyboard.press('Escape');
  await stub.set({ report: 'stale' });
  await editGeneral(page);
  const m = await startLoop(page);
  const st = m.locator('.hn-step', { hasText: '预检结果已过期' });
  await expect(st).toHaveCount(1, { timeout: 20_000 });
  await expect(st).toContainText('预检结果已过期，请重新预检。');
  await techLogFolded(st, ['E_STALE'], 'apply loop step');
  expect(await m.innerText()).not.toContain('E_STALE');
});

test('B2 not_configured: 去配置 opens and reveals the settings fold, sends nothing', async ({ page, stub }) => {
  await stub.reset({ nezhaPull: 'not_configured' });
  await page.setViewportSize({ width: 390, height: 844 });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await pullBtn(page).click();
  const tb = bar(page);
  await expect(tb).toHaveAttribute('data-outcome', 'warn', { timeout: 20_000 });
  // The skip re-reads nezha_status; wait for it before taking the baseline.
  await expect.poll(async () => callsOf(await stub.log(), 'nezha_status').length).toBeGreaterThanOrEqual(2);
  const act = tb.locator('button.hn-task-act');
  await expect(act).toHaveCount(1);
  await expect(act).toHaveText('去配置');
  await expect(tb.getByRole('button', { name: '重试' })).toHaveCount(0);
  const fold = cfgFold(page);
  await expect(fold).toHaveCount(1);
  await expect(fold).not.toHaveAttribute('open');
  await page.evaluate(() => window.scrollTo(0, 0));
  await expect(fold.locator('summary')).not.toBeInViewport();
  const before = homenetCalls(await stub.log()).length;
  await act.click();
  await expect(fold).toHaveAttribute('open', '');
  await expect(fold.locator('summary')).toBeInViewport();
  await page.waitForTimeout(1500);
  const added = homenetCalls(await stub.log()).slice(before);
  expect(added.filter((e) => WRITE_METHODS.has(e.method) || /^task_start_/.test(e.method))).toEqual([]);
  expect(added.map((e) => e.method)).toEqual([]);
  expect(callsOf(await stub.log(), 'task_start_nezha_pull')).toHaveLength(1);
});

test('B2 pull_budget: 重试 re-runs the pull button path, at most one start per click', async ({ page, stub }) => {
  await stub.reset({ nezhaPull: 'unknown' });
  const dialogs: string[] = [];
  page.on('dialog', (d) => { dialogs.push(d.message()); d.accept(); });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await pullBtn(page).click();
  const tb = bar(page);
  await expect(tb).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
  const viaButton = dialogs.length;
  const act = tb.locator('button.hn-task-act');
  await expect(act).toHaveText('重试');
  await expect(tb.getByRole('button', { name: '去配置' })).toHaveCount(0);
  expect(callsOf(await stub.log(), 'task_start_nezha_pull')).toHaveLength(1);
  await act.click();
  // Same path as the pull button: the same (zero) confirmations, one start, all buttons busy meanwhile.
  await expect(pullBtn(page)).toBeDisabled();
  await expect.poll(async () => callsOf(await stub.log(), 'task_start_nezha_pull').length).toBe(2);
  await expect(tb).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
  await page.waitForTimeout(1000);
  expect(callsOf(await stub.log(), 'task_start_nezha_pull')).toHaveLength(2);
  expect(callsOf(await stub.log(), 'task_start_nezha_pull').map((e) => e.params)).toEqual([{}, {}]);
  expect(dialogs.length - viaButton).toBe(viaButton);
  expect(writesOf(await stub.log()).filter((e) => e.method !== 'task_start_nezha_pull')).toEqual([]);
  await expect(nz(page).locator('.hn-nezha-pullstate .hn-badge')).toHaveText('状态未知');
});

test('B2 apply loop: a 状态未知 task bar offers no 重试 (no safe re-run)', async ({ page, stub }) => {
  await stub.reset({ stale: true });
  await loginQwrt(page);
  await editGeneral(page);
  const m = await startLoop(page);
  await expect(bar(page)).toHaveAttribute('data-phase', 'stale', { timeout: 20_000 });
  await expect(bar(page).locator('.hn-task-state')).toHaveText('状态未知');
  await expect(m).toContainText('预检状态未知');
  await expect(bar(page).locator('button.hn-task-act')).toHaveCount(0);
  await expect(page.getByRole('button', { name: '重试', exact: true })).toHaveCount(0);
  expect(callsOf(await stub.log(), 'task_start_sync')).toHaveLength(1);
  expect(callsOf(await stub.log(), 'task_start_apply')).toHaveLength(0);
});

for (const times of ['both', 'no_start', 'no_finish'] as const) {
  test(`B3 elapsed time (${times}): 用时 only when started_at and finished_at both exist`, async ({ page, stub }) => {
    await stub.reset({ taskTimes: times });
    await loginQwrt(page);
    await openTab(page, '维护与同步');
    await maint(page).getByRole('button', { name: '连通性探测' }).click();
    const tb = bar(page);
    await expect(tb).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
    await expect(tb.locator('.hn-task-state')).toHaveText('成功');
    if (times === 'both') {
      await expect(tb.locator('.hn-time')).toHaveText(' · 用时 1 分 5 秒');
      expect(await tb.locator('.hn-time').evaluate((n) => getComputedStyle(n).fontVariantNumeric)).toContain('tabular-nums');
    } else {
      await expect(tb.locator('.hn-time')).toHaveCount(0);
      await expect(tb).not.toContainText('用时');
    }
  });
}

test('B4 dark tokens are scoped to .hn-root; light .hn-root stays transparent', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page, 'dark');
  const dark = await page.evaluate(() => {
    const cs = (s: string) => getComputedStyle(document.querySelector(s)!);
    const cards = Array.from(document.querySelectorAll('.hn-metric')).map((n) => getComputedStyle(n));
    return {
      root: cs('.hn-root').backgroundColor, body: cs('body').backgroundColor, html: cs('html').backgroundColor,
      cards: cards.map((c) => [c.backgroundColor, parseFloat(c.borderTopLeftRadius), c.borderTopColor])
    };
  });
  expect(dark.root).toBe('rgb(9, 9, 11)');
  expect(dark.body).not.toBe(dark.root);
  expect(dark.html).not.toBe(dark.root);
  expect(dark.cards).toHaveLength(4);
  for (const [bg, r, bd] of dark.cards) {
    expect(bg).toBe('rgb(17, 17, 20)');
    expect(r as number).toBeGreaterThanOrEqual(10);
    expect(r as number).toBeLessThanOrEqual(12);
    expect(bd).toBe('rgba(255, 255, 255, 0.08)');
  }
  await openTab(page, '维护与同步');
  for (const sel of ['li.hn-snap', '.hn-taskcard']) {
    const c = await page.locator(sel).first().evaluate((n) => [getComputedStyle(n).backgroundColor, parseFloat(getComputedStyle(n).borderTopLeftRadius)]);
    expect(c[0], sel).toBe('rgb(17, 17, 20)');
    expect(c[1] as number, sel).toBeGreaterThanOrEqual(10);
    expect(c[1] as number, sel).toBeLessThanOrEqual(12);
  }
  await loginQwrt(page, 'light');
  const light = await page.evaluate(() => getComputedStyle(document.querySelector('.hn-root')!).backgroundColor);
  expect(light).not.toBe('rgb(9, 9, 11)');
  expect(light).toBe('rgba(0, 0, 0, 0)');
});

test('B5 snapshot cards: two rows, ellipsis names, per-card rollback shares confirm, contract and select entry', async ({ page, stub }) => {
  await stub.reset({ taskPolls: 4 });
  await page.setViewportSize({ width: 390, height: 844 });
  const dialogs: string[] = [];
  let answer = false;
  page.on('dialog', (d) => { dialogs.push(d.message()); answer ? d.accept() : d.dismiss(); });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const cards = maint(page).locator('li.hn-snap');
  await expect(cards).toHaveCount(2);
  for (let i = 0; i < 2; i++) {
    const c = cards.nth(i);
    const rows = await c.locator('> .hn-snap-row').evaluateAll((ns) => ns.map((n) => Math.round(n.getBoundingClientRect().top)));
    expect(rows).toHaveLength(2);
    expect(rows[1]).toBeGreaterThan(rows[0]);
    const nm = await c.locator('.hn-snap-name').evaluate((n) => { const s = getComputedStyle(n); return [s.textOverflow, s.whiteSpace, s.overflow, n.scrollWidth > n.clientWidth]; });
    expect(nm.slice(0, 3)).toEqual(['ellipsis', 'nowrap', 'hidden']);
    expect(nm[3], 'the long name is actually truncated at 390 px').toBe(true);
    await expect(c.getByRole('button', { name: `回滚到快照 ${SNAPS[i]}`, exact: true })).toHaveText('回滚');
  }
  // Cancel on the card: 0 writes. The select entry asks the same question.
  await cards.nth(1).getByRole('button', { name: '回滚' }).click();
  await maint(page).locator('select').selectOption(SNAPS[1]);
  await maint(page).getByRole('button', { name: '回滚到所选快照' }).click();
  expect(dialogs).toEqual([`将回滚到 ${SNAPS[1]}，确定继续？`, `将回滚到 ${SNAPS[1]}，确定继续？`]);
  await page.waitForTimeout(800);
  expect(writesOf(await stub.log())).toHaveLength(0);
  // Accept on card 0: exactly one task_start_rollback {snapshot: card name}; both entries busy while it runs.
  answer = true;
  await cards.nth(0).getByRole('button', { name: '回滚' }).click();
  expect(dialogs[2]).toBe(`将回滚到 ${SNAPS[0]}，确定继续？`);
  await expect(maint(page).getByRole('button', { name: '回滚到所选快照' })).toBeDisabled();
  await expect(cards.nth(1).getByRole('button', { name: '回滚' })).toBeDisabled();
  await expect(bar(page)).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
  expect(writesOf(await stub.log()).map((e) => [e.method, e.params])).toEqual([['task_start_rollback', { snapshot: SNAPS[0] }]]);
  // The select entry still works: one more rollback with the selected name.
  await maint(page).locator('select').selectOption(SNAPS[1]);
  await maint(page).getByRole('button', { name: '回滚到所选快照' }).click();
  await expect.poll(async () => writesOf(await stub.log()).length).toBe(2);
  expect(writesOf(await stub.log())[1].params).toEqual({ snapshot: SNAPS[1] });
  expect(dialogs).toHaveLength(4);
});

test('B5 gating: pending transaction / unreadable status / no permission treat card and select entries alike', async ({ page, stub }) => {
  const dialogs: string[] = [];
  page.on('dialog', (d) => { dialogs.push(d.message()); d.accept(); });
  // Card buttons (accessible name 回滚到快照 NAME) and the select entry, in DOM order.
  const entries = (p: Page) => maint(p).getByRole('button', { name: /^回滚到(快照 openclash-backup-|所选快照$)/ });
  const states = async (p: Page) => entries(p).evaluateAll((ns) => ns.map((n) => (n as HTMLButtonElement).disabled));
  // E_PENDING_TX: rollback is the one allowed write; both entries stay enabled, sync is held back.
  await stub.reset({ pending: true });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await expect(entries(page)).toHaveCount(3);
  await expect(maint(page).getByRole('button', { name: '同步（生成新配置）' })).toBeDisabled();
  expect(await states(page)).toEqual([false, false, false]);
  await maint(page).locator('li.hn-snap').nth(1).getByRole('button', { name: '回滚' }).click();
  await expect(bar(page)).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
  expect(writesOf(await stub.log()).map((e) => e.params)).toEqual([{ snapshot: SNAPS[1] }]);
  // Unreadable status (UI-F9): same for both entries.
  await stub.set({ pending: false, faults: { status: { kind: 'ubus', status: 7 } } });
  await openTab(page, '概览');
  await openTab(page, '维护与同步');
  await expect(page.locator('.hn-txbar')).toHaveAttribute('data-mode', 'unknown');
  expect(await states(page)).toEqual([false, false, false]);
  // ACL denies task_start_rollback: both entries disabled.
  await stub.reset({ aclDeny: ['task_start_rollback'] });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await expect(entries(page)).toHaveCount(3);
  expect(await states(page)).toEqual([true, true, true]);
  expect(dialogs).toHaveLength(1);
});

test('B6 empty state is 13 px', async ({ page, stub }) => {
  await stub.reset({ nezhaConfigured: false });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const fs = await nz(page).locator('.hn-empty').evaluateAll((ns) => ns.map((n) => getComputedStyle(n).fontSize));
  expect(fs).toEqual(['13px', '13px']);
});

test('B7 dark mode: QR keeps its white quiet-zone wrapper inside the #09090b root', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page, 'dark');
  await openTab(page, '外部回连');
  await page.locator('.hn-card[data-listener="l1"]').getByRole('button', { name: '导出 / 扫码' }).click();
  const m = modal(page, 'export');
  await m.getByRole('button', { name: '我了解风险，导出' }).click();
  const box = m.locator('.hn-qr-box');
  await expect(box.locator('svg')).toBeVisible();
  const r = await box.evaluate((b) => {
    const s = getComputedStyle(b), svg = b.querySelector('svg')!, rect = svg.querySelector('rect')!;
    const d = svg.querySelector('path')!.getAttribute('d')!;
    const xs = [...d.matchAll(/M(\d+) (\d+)h1v1h-1z/g)].map((x) => Number(x[1]));
    return { bg: s.backgroundColor, pad: parseFloat(s.paddingTop), rect: getComputedStyle(rect).fill, minX: Math.min(...xs),
      root: getComputedStyle(document.querySelector('.hn-root')!).backgroundColor };
  });
  expect(r.root).toBe('rgb(9, 9, 11)');
  expect(r.bg).toBe('rgb(255, 255, 255)');
  expect(r.pad).toBeGreaterThanOrEqual(8);
  expect(r.rect).toBe('rgb(255, 255, 255)');
  expect(r.minX).toBe(4);
});
