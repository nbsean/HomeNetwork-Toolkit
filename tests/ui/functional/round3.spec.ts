import { test, expect, VIEWPORTS, HOSTS, loginQwrt, openTab, callsOf, writesOf, shot, modal, StubLog, contrasts, setHostBg, expectHostSync } from '../fixtures';
import { startLoop } from './loop-helpers';
import { openDeploy, submitDeploy } from './deploy-helpers';
import type { Page, Locator } from '@playwright/test';

// PR-UI-4 round 3 (F7): C1 text contrast; C2 重试 only for probe / nezha_pull
// unknown outcomes. F10: C1 follows the host background, not the system
// scheme or data-theme: both are set to the opposite of the host on purpose.

const maint = (page: Page) => page.locator('.hn-page[data-page="maint"]');
const bar = (page: Page) => page.locator('.hn-root > .hn-taskbar');
const starts = (l: StubLog) => writesOf(l).map((e) => e.method);

const TARGETS: [string, string, number][] = [
  ['metric value', '.hn-metrics .hn-metric b', 4],
  ['metric label', '.hn-metrics .hn-metric-label', 4],
  ['active pill tab', '.hn-tabs li.cbi-tab a', 1]
];
const MAINT_TARGETS: [string, string, number][] = [
  ['active pill tab', '.hn-tabs li.cbi-tab a', 1],
  ['snapshot name', 'li.hn-snap .hn-snap-name', 2],
  ['snapshot time', 'li.hn-snap .hn-time', 2],
  ['snapshot size badge', 'li.hn-snap .hn-badge', 2],
  ['task card summary (action)', '.hn-taskbar .hn-task-action', 1],
  ['task card summary (state)', '.hn-taskbar .hn-task-state', 1],
  ['task card summary (用时)', '.hn-taskbar > .hn-time', 1],
  ['Nezha warn badge', '.hn-nezha-pullstate .hn-badge', 1]
];

async function checkAll(page: Page, targets: [string, string, number][], tag: string) {
  for (const [name, sel, n] of targets) {
    const r = await contrasts(page.locator(sel));
    expect(r, `${tag} ${name}: element count`).toHaveLength(n);
    for (const x of r) expect(x.ratio, `${tag} ${name} "${x.text}" fg ${x.fg} on bg ${x.bg}`).toBeGreaterThanOrEqual(4.5);
    const low = r.reduce((a, b) => (b.ratio < a.ratio ? b : a));
    test.info().annotations.push({ type: 'contrast-min', description: `${tag} ${name}: ${low.ratio} (${low.fg} on ${low.bg})` });
  }
}

for (const host of HOSTS) {
  for (const vp of VIEWPORTS) {
    test(`C1 follows host ${host.id} (${host.dark ? 'dark' : 'light'}) against system scheme and data-theme, contrast >= 4.5 at ${vp.w}x${vp.h}`, async ({ page, stub }) => {
      await stub.reset({ nezhaPull: 'unknown' });
      await page.setViewportSize({ width: vp.w, height: vp.h });
      // The scheme and data-theme say the opposite of the host background.
      const other = host.dark ? 'light' as const : 'dark' as const;
      await loginQwrt(page, other);
      await page.emulateMedia({ colorScheme: other });
      await setHostBg(page, host.bg, host.fg);
      expect(await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches)).toBe(!host.dark);
      await expect(page.locator('html')).toHaveAttribute('data-theme', other);
      await expectHostSync(page, host.dark, host.id);
      const size = `${vp.w}x${vp.h}`, tag = `${host.id} ${size}`;
      await checkAll(page, TARGETS, `${tag} overview`);
      await shot(page, `theme-host-${host.id}-overview-${size}`);
      await openTab(page, '维护与同步');
      await page.locator('.hn-nezha-host').getByRole('button', { name: '立即拉取' }).click();
      await expect(bar(page)).toHaveAttribute('data-outcome', 'warn', { timeout: 20_000 });
      await expectHostSync(page, host.dark, `${host.id} maint`);
      await checkAll(page, MAINT_TARGETS, `${tag} maint`);
      await shot(page, `theme-host-${host.id}-maint-${size}`);
    });
  }
}

test('C1 host switches theme live: .hn-dark follows body class, data-theme and style at once', async ({ page, stub }) => {
  await stub.reset();
  await page.addInitScript(() => {
    const s = document.createElement('style');
    s.textContent = 'body.qa-night{background:#111111;color:#dddddd}html[data-darkmode="true"] body{background:rgb(0,0,0)}html[data-theme="dark"] body.qa-day{background:#ffffff;color:#222222}';
    document.addEventListener('DOMContentLoaded', () => document.head.appendChild(s));
  });
  await loginQwrt(page, 'light');
  await expectHostSync(page, false, 'start light');
  // body class
  await page.evaluate(() => document.body.classList.add('qa-night'));
  await expectHostSync(page, true, 'body.qa-night');
  // html data-theme flips the host while body keeps its own class: body.qa-day wins (light).
  await page.evaluate(() => { document.documentElement.setAttribute('data-theme', 'dark'); document.body.classList.replace('qa-night', 'qa-day'); });
  await expectHostSync(page, false, 'body.qa-day under data-theme=dark');
  // bootstrap-style html[data-darkmode] with a neutral body.
  await page.evaluate(() => { document.body.classList.remove('qa-day'); document.documentElement.setAttribute('data-darkmode', 'true'); });
  await expectHostSync(page, true, 'html[data-darkmode]');
  // body style attribute
  await setHostBg(page, 'rgb(241, 244, 245)', '#222222');
  await expectHostSync(page, false, 'body style light');
  await setHostBg(page, 'rgb(0, 0, 0)', '#dddddd');
  await expectHostSync(page, true, 'body style dark');
  await checkAll(page, TARGETS, 'live switch dark');
  await setHostBg(page, '#ffffff', '#222222');
  await expectHostSync(page, false, 'body style back to light');
  await checkAll(page, TARGETS, 'live switch light');
  await setHostBg(page, 'rgb(0, 0, 0)', '#dddddd');
  await expectHostSync(page, true, 'body style dark again');
  // The OS scheme alone changes nothing while the host background stays dark.
  await page.emulateMedia({ colorScheme: 'light' });
  await page.waitForTimeout(200);
  await expectHostSync(page, true, 'system light, host still dark');
});

test('C1 P2-6 dark host: danger, success, warning and notice alerts are distinguishable, text >= 4.5', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page, 'dark');
  await expectHostSync(page, true, 'dark host');
  // One alert of each kind inside .hn-root, built the way the console builds them (class only).
  await page.evaluate(() => {
    const host = document.querySelector('.hn-root .hn-body')!;
    for (const k of ['danger', 'success', 'warning', 'notice']) {
      const p = document.createElement('p');
      p.className = 'alert-message ' + k;
      p.setAttribute('data-qa-kind', k);
      p.textContent = 'qa alert ' + k;
      host.prepend(p);
    }
  });
  const style = await page.locator('[data-qa-kind]').evaluateAll((ns) => ns.map((n) => {
    const s = getComputedStyle(n);
    return { k: n.getAttribute('data-qa-kind')!, rule: s.borderLeftColor, w: parseFloat(s.borderLeftWidth), bg: s.backgroundColor };
  }));
  const by = Object.fromEntries(style.map((s) => [s.k, s]));
  for (const s of style) expect(s.w, `${s.k} left rule`).toBeGreaterThanOrEqual(3);
  expect(by.danger.rule, 'danger vs success rule').not.toBe(by.success.rule);
  expect(by.danger.bg, 'danger vs success tint').not.toBe(by.success.bg);
  expect(new Set(style.map((s) => s.rule)).size, 'four distinct left rules').toBe(4);
  const r = await contrasts(page.locator('[data-qa-kind]'));
  for (const x of r) expect(x.ratio, `"${x.text}" fg ${x.fg} on ${x.bg}`).toBeGreaterThanOrEqual(4.5);
  // The transaction bar keeps its own warning style (not re-coloured by the dark alert rule).
  const tx = await page.evaluate(() => { const n = document.querySelector('.hn-txbar')!; const s = getComputedStyle(n); return [s.borderLeftWidth, s.borderLeftColor]; });
  expect(tx[0]).toBe('1px');
});

/** The task bar ended unknown with no action button, and no second start of anything after a wait. */
async function noRetry(page: Page, tb: Locator, stub: { log(): Promise<StubLog> }, label: string) {
  await expect(tb, label).toHaveAttribute('data-outcome', 'unknown', { timeout: 20_000 });
  await expect(tb.locator('.hn-task-state')).toHaveText('状态未知');
  await expect(tb.locator('button.hn-task-act'), `${label}: action button`).toHaveCount(0);
  await expect(tb.getByRole('button', { name: '重试' })).toHaveCount(0);
  const n = starts(await stub.log()).length;
  await page.waitForTimeout(4500);
  expect(starts(await stub.log()), `${label}: a further task_start_*`).toHaveLength(n);
}

test('C2 maint page: sync, apply and rollback (card and select) end unknown without 重试', async ({ page, stub }) => {
  test.setTimeout(120_000);
  await stub.reset({ timeoutActions: ['sync', 'apply', 'rollback'] });
  page.on('dialog', (d) => d.accept());
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  const cases: [string, () => Promise<void>][] = [
    ['sync', () => maint(page).getByRole('button', { name: '同步（生成新配置）' }).click()],
    ['apply', () => maint(page).getByRole('button', { name: '应用到现网' }).click()],
    ['rollback card', () => maint(page).locator('li.hn-snap').first().getByRole('button', { name: '回滚' }).click()],
    ['rollback select', async () => {
      await maint(page).locator('select').selectOption({ index: 2 });
      await maint(page).getByRole('button', { name: '回滚到所选快照' }).click();
    }]
  ];
  for (const [label, go] of cases) {
    const before = starts(await stub.log()).length;
    await go();
    await expect.poll(async () => starts(await stub.log()).length).toBe(before + 1);
    await noRetry(page, bar(page), stub, label);
  }
  expect(starts(await stub.log())).toEqual(['task_start_sync', 'task_start_apply', 'task_start_rollback', 'task_start_rollback']);
});

test('C2 apply loop: precheck stale and apply timeout end without 重试', async ({ page, stub }) => {
  test.setTimeout(120_000);
  await stub.reset({ timeoutActions: ['apply'] });
  await loginQwrt(page);
  await openTab(page, '线路与分流');
  await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: '基础落地与全局' }).getByRole('button', { name: '编辑' }).click();
  await modal(page, 'edit').getByLabel('探活间隔（秒）').fill('600');
  await modal(page, 'edit').getByRole('button', { name: '保存到草稿' }).click();
  const m = await startLoop(page);
  const apply = m.locator('button[data-action="apply"]');
  await expect(apply).toBeEnabled({ timeout: 20_000 });
  await apply.click();
  await modal(page, 'apply-confirm').getByRole('button', { name: '确认应用' }).click();
  await expect(m.locator('.hn-step').last()).toContainText('应用状态未知', { timeout: 20_000 });
  await noRetry(page, bar(page), stub, 'apply loop timeout');
  expect(starts(await stub.log())).toEqual(['task_start_sync', 'task_start_apply']);
});

test('C2 vps_deploy timeout: dialog task bar has no 重试, one deploy', async ({ page, stub }) => {
  await stub.reset({ deploy: 'timeout' });
  await loginQwrt(page);
  const dep = await openDeploy(page);
  await submitDeploy(page);
  await expect(dep.locator('.hn-deploy-result')).toHaveAttribute('data-result', 'unknown', { timeout: 20_000 });
  await noRetry(page, dep.locator('.hn-taskbar'), stub, 'vps_deploy timeout');
  await expect(page.getByRole('button', { name: '重试', exact: true })).toHaveCount(0);
  expect(callsOf(await stub.log(), 'task_start_vps_deploy')).toHaveLength(1);
});

for (const kind of ['timeout', 'stale'] as const) {
  test(`C2 probe ${kind}: 重试 is offered and re-runs exactly one probe`, async ({ page, stub }) => {
    await stub.reset(kind === 'timeout' ? { timeoutActions: ['probe'] } : { stale: true });
    await loginQwrt(page);
    await openTab(page, '维护与同步');
    await maint(page).getByRole('button', { name: '连通性探测' }).click();
    const tb = bar(page);
    await expect(tb).toHaveAttribute('data-phase', kind, { timeout: 20_000 });
    await expect(tb).toHaveAttribute('data-outcome', 'unknown');
    await expect(tb.locator('button.hn-task-act')).toHaveText('重试');
    if (kind === 'stale') await stub.set({ stale: false });
    await tb.locator('button.hn-task-act').click();
    await expect.poll(async () => callsOf(await stub.log(), 'task_start_probe').length).toBe(2);
    await page.waitForTimeout(1500);
    expect(starts(await stub.log())).toEqual(['task_start_probe', 'task_start_probe']);
  });
}

test('C2 nezha_pull: E_TIMEOUT and NEZHA_UNKNOWN offer 重试; not_configured offers 去配置', async ({ page, stub }) => {
  for (const [pull, want, phase] of [['timeout', '重试', 'timeout'], ['unknown', '重试', 'final'], ['not_configured', '去配置', 'final']] as const) {
    await stub.reset({ nezhaPull: pull });
    await loginQwrt(page);
    await openTab(page, '维护与同步');
    await page.locator('.hn-nezha-host').getByRole('button', { name: '立即拉取' }).click();
    const tb = bar(page);
    await expect(tb, pull).toHaveAttribute('data-phase', phase, { timeout: 20_000 });
    await expect(tb.locator('button.hn-task-act'), pull).toHaveCount(1);
    await expect(tb.locator('button.hn-task-act'), pull).toHaveText(want);
    expect(starts(await stub.log())).toEqual(['task_start_nezha_pull']);
    await page.reload();
  }
});
