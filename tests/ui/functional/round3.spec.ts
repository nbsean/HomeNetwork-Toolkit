import { test, expect, VIEWPORTS, loginQwrt, openTab, callsOf, writesOf, shot, modal, StubLog } from '../fixtures';
import { startLoop } from './loop-helpers';
import { openDeploy, submitDeploy } from './deploy-helpers';
import type { Page, Locator } from '@playwright/test';

// PR-UI-4 round 3 (F7): C1 text contrast when the system scheme and the
// theme disagree; C2 重试 only for probe / nezha_pull unknown outcomes.

const maint = (page: Page) => page.locator('.hn-page[data-page="maint"]');
const bar = (page: Page) => page.locator('.hn-root > .hn-taskbar');
const starts = (l: StubLog) => writesOf(l).map((e) => e.method);

/** WCAG 2.x contrast of each matched element's text colour against its effective
 * background: the element's own and ancestors' backgrounds composited bottom-up
 * from the first opaque one (canvas white if none). Colours are normalised through
 * a 2D canvas so rgb(), rgba(), color(srgb ...) and color-mix results all parse. */
async function contrasts(loc: Locator) {
  return loc.evaluateAll((ns) => {
    const cv = document.createElement('canvas'); cv.width = cv.height = 1;
    const cx = cv.getContext('2d', { willReadFrequently: true })!;
    const rgba = (c: string): number[] => {
      cx.clearRect(0, 0, 1, 1); cx.fillStyle = '#000'; cx.fillStyle = c; cx.fillRect(0, 0, 1, 1);
      const d = cx.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255];
    };
    const over = (top: number[], bot: number[]) => [0, 1, 2].map((i) => top[i] * top[3] + bot[i] * (1 - top[3])).concat(1);
    const lum = (c: number[]) => {
      const f = (v: number) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
      return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]);
    };
    return ns.map((n) => {
      const layers: number[][] = [];
      for (let e: Element | null = n; e; e = e.parentElement) {
        const b = rgba(getComputedStyle(e).backgroundColor);
        if (b[3] > 0) layers.push(b);
        if (b[3] >= 1) break;
      }
      let bg = [255, 255, 255, 1];
      for (let i = layers.length - 1; i >= 0; i--) bg = over(layers[i], bg);
      const fg = over(rgba(getComputedStyle(n).color), bg);
      const a = lum(fg), b = lum(bg);
      return { text: (n.textContent || '').trim().slice(0, 24), fg: fg.slice(0, 3).map(Math.round).join(','), bg: bg.slice(0, 3).map(Math.round).join(','),
        ratio: Math.round(((Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)) * 100) / 100 };
    });
  });
}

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

const MISMATCH = [
  { id: 'sysdark-light', login: 'light' as const, system: 'dark' as const, attr: 'light' },
  { id: 'syslight-dark', login: 'dark' as const, system: 'light' as const, attr: 'dark' }
];

for (const mm of MISMATCH) {
  for (const vp of VIEWPORTS) {
    test(`C1 contrast >= 4.5 with system ${mm.system} and data-theme=${mm.attr} at ${vp.w}x${vp.h}`, async ({ page, stub }) => {
      await stub.reset({ nezhaPull: 'unknown' });
      await page.setViewportSize({ width: vp.w, height: vp.h });
      await loginQwrt(page, mm.login);
      await page.emulateMedia({ colorScheme: mm.system });
      await page.evaluate((t) => { document.documentElement.setAttribute('data-theme', t); document.body.classList.remove('dark'); }, mm.attr);
      expect(await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches)).toBe(mm.system === 'dark');
      await expect(page.locator('html')).toHaveAttribute('data-theme', mm.attr);
      expect(await page.evaluate(() => document.body.classList.contains('dark'))).toBe(false);
      const size = `${vp.w}x${vp.h}`, tag = `${mm.id} ${size}`;
      await checkAll(page, TARGETS, `${tag} overview`);
      await shot(page, `theme-mismatch-${mm.id}-overview-${size}`);
      await openTab(page, '维护与同步');
      await page.locator('.hn-nezha-host').getByRole('button', { name: '立即拉取' }).click();
      await expect(bar(page)).toHaveAttribute('data-outcome', 'warn', { timeout: 20_000 });
      await checkAll(page, MAINT_TARGETS, `${tag} maint`);
      await shot(page, `theme-mismatch-${mm.id}-maint-${size}`);
    });
  }
}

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
