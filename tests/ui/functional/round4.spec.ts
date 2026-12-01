import { test, expect, VIEWPORTS, HOSTS, loginQwrt, openTab, shot, contrasts, markText, setHostBg, expectHostSync } from '../fixtures';
import type { Page } from '@playwright/test';

// PR-UI-4 round 4 (P1-2): Argon-like light theme rules (white .cbi-section,
// tables and alerts, dark headings, !important .notice) injected into the
// host page. F10: .hn-root follows the host background (light #fff /
// rgb(241,244,245), dark rgb(0,0,0) / #111) while the system scheme and
// data-theme say the opposite; on a dark host the .hn-dark root must clear
// those white surfaces, and every text element needs >= 4.5 in every mode.

const ARGON_LIGHT = [
  '.cbi-section{background:#fff;color:#333}',
  'table,tr,td,th{background:#fff}',
  'h3{color:#333}',
  'code{background:#eee}',
  '.alert-message{background:#fff;color:#333}',
  '.notice{background:#e0f7fa !important}'
].join('\n');

/** Every text element of every target is measured; all violations are listed in one hard expect. */
async function check(page: Page, targets: [string, string][], tag: string, mins: Record<string, number>, floor: (name: string) => number, bad: string[]) {
  for (const [name, sel] of targets) {
    const n = await markText(page, sel);
    expect(n, `${tag} ${name}: no text found`).toBeGreaterThan(0);
    const r = await contrasts(page.locator('[data-qa-c]'));
    expect(r).toHaveLength(n);
    const need = floor(name);
    for (const x of r) if (!(x.ratio >= need)) bad.push(`${tag} ${name} "${x.text}" ${x.ratio} < ${need} (fg ${x.fg} on bg ${x.bg})`);
    const low = r.reduce((a, b) => (b.ratio < a.ratio ? b : a));
    mins[name] = Math.min(mins[name] ?? 99, low.ratio);
    test.info().annotations.push({ type: 'contrast-min', description: `${tag} ${name}: ${low.ratio} "${low.text}" (${low.fg} on ${low.bg})` });
  }
}

const OVERVIEW: [string, string][] = [
  ['config table td', '.hn-page[data-page="overview"] .cbi-section:has(> h3:text-is("配置与运行")) td'],
  ['audit tables th/td', '.hn-page[data-page="overview"] .cbi-section:has(> h3:is(:text-is("安全审计"), :text-is("策略审计（v4）"))) :is(th, td)'],
  ['section h3', '.hn-page[data-page="overview"] h3'],
  ['hn-hint', '.hn-page[data-page="overview"] .hn-hint'],
  ['summary', '.hn-page[data-page="overview"] summary'],
  ['code', '.hn-page[data-page="overview"] code'],
  ['notice / alert-message', '.hn-page[data-page="overview"] .alert-message']
];
const MAINT: [string, string][] = [
  ['section h3', '.hn-page[data-page="maint"] h3'],
  ['hn-hint', '.hn-page[data-page="maint"] .hn-hint'],
  ['summary', '.hn-page[data-page="maint"] summary, .hn-taskbar summary'],
  ['code', '.hn-page[data-page="maint"] code, .hn-taskbar code'],
  ['hn-tech pre', '.hn-taskbar .hn-tech pre'],
  ['VPS table th/td', '.hn-page[data-page="maint"] table.hn-vps :is(th, td)'],
  ['notice / alert-message', '.hn-page[data-page="maint"] .alert-message'],
  ['snapshot section text', '.hn-page[data-page="maint"] .cbi-section:has(> h3:text-is("快照与回滚"))']
];

// F12 UI-F26: a bootstrap-light host defines its own medium text colour (#808080 = 3.95 on #fff,
// 3.57 on rgb(241,244,245)); the light --hn-muted must not inherit it. Fails on the a64873e /
// f5065f2 hn.css (var(--text-color-medium, ...)).
const HOST_MUTED_VARS = ':root{--text-color-medium:#808080;--bs-secondary-color:#808080}';
const MUTED: [string, string][] = [
  ['hn-hint', '.hn-root .hn-hint'],
  ['metric label', '.hn-metrics .hn-metric-label'],
  ['snapshot time', 'li.hn-snap .hn-time'],
  ['snapshot size badge', 'li.hn-snap .hn-badge'],
  ['summary', '.hn-root summary'],
  ['hn-tech', '.hn-taskbar .hn-tech']
];
for (const mm of HOSTS.filter((x) => !x.dark)) {
  test(`C1-muted ${mm.id}: host --text-color-medium #808080 does not leak into light muted text (>= 4.5)`, async ({ page, stub }) => {
    const bad: string[] = [], mins: Record<string, number> = {};
    await stub.reset();
    await page.setViewportSize({ width: 1440, height: 900 });
    await loginQwrt(page, 'dark');
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.addStyleTag({ content: HOST_MUTED_VARS });
    await setHostBg(page, mm.bg, mm.fg);
    await expectHostSync(page, false, mm.id);
    expect(await page.evaluate(() => getComputedStyle(document.body).getPropertyValue('--text-color-medium').trim())).toBe('#808080');
    await page.locator('.hn-page[data-page="overview"] details.hn-fold').evaluateAll((ds) => ds.forEach((d) => ((d as HTMLDetailsElement).open = true)));
    await check(page, MUTED.slice(0, 2).concat([MUTED[4]]), `${mm.id} overview`, mins, () => 4.5, bad);
    await openTab(page, '维护与同步');
    await page.locator('.hn-page[data-page="maint"]').getByRole('button', { name: '连通性探测' }).click();
    await expect(page.locator('.hn-taskbar')).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
    await check(page, MUTED.slice(2), `${mm.id} maint`, mins, () => 4.5, bad);
    test.info().annotations.push({ type: 'contrast-summary', description: `${mm.id} muted ${JSON.stringify(mins)}` });
    expect(bad, `${mm.id}: muted text below 4.5`).toEqual([]);
  });
}

for (const mm of HOSTS) {
  for (const vp of VIEWPORTS) {
    test(`C1-argon ${mm.id} ${vp.w}x${vp.h}: follows the host, text on Argon-like surfaces keeps contrast >= 4.5`, async ({ page, stub }) => {
      const size = `${vp.w}x${vp.h}`, mins: Record<string, number> = {};
      const floor = () => 4.5, bad: string[] = [];
      const other = mm.dark ? 'light' as const : 'dark' as const;
      await stub.reset();
      await page.setViewportSize({ width: vp.w, height: vp.h });
      await loginQwrt(page, other);
      await page.emulateMedia({ colorScheme: other });
      await page.addStyleTag({ content: ARGON_LIGHT });
      await setHostBg(page, mm.bg, mm.fg);
      expect(await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches)).toBe(!mm.dark);
      await expect(page.locator('html')).toHaveAttribute('data-theme', other);
      await expectHostSync(page, mm.dark, mm.id);
      // The injected rules are live: a fresh .cbi-section outside .hn-root is white.
      expect(await page.evaluate(() => { const d = document.createElement('div'); d.className = 'cbi-section'; document.body.appendChild(d);
        const c = getComputedStyle(d).backgroundColor; d.remove(); return c; })).toBe('rgb(255, 255, 255)');
      // Overview, with a notice: audit_v4 refused -> 「无法读取策略审计」 notice (alert-message notice).
      await stub.set({ bizFail: { audit_v4: 'E_INTERNAL' } });
      await openTab(page, '概览');
      await expect(page.locator('.hn-page[data-page="overview"] .alert-message.notice')).toHaveCount(1);
      await page.locator('.hn-page[data-page="overview"] details.hn-fold').evaluateAll((ds) => ds.forEach((d) => ((d as HTMLDetailsElement).open = true)));
      await stub.set({ bizFail: {} });
      await check(page, OVERVIEW.filter(([n]) => n !== 'audit tables th/td' && n !== 'summary'), `${mm.id} ${size} overview(notice)`, mins, floor, bad);
      await openTab(page, '概览');
      await page.locator('.hn-page[data-page="overview"] details.hn-fold').evaluateAll((ds) => ds.forEach((d) => ((d as HTMLDetailsElement).open = true)));
      await check(page, OVERVIEW.filter(([n]) => n !== 'notice / alert-message'), `${mm.id} ${size} overview`, mins, floor, bad);
      await shot(page, `theme-host-argonlike-${mm.id}-overview-${size}`);
      // Maintenance: a finished probe with its technical log opened, Nezha warnings alert, VPS table.
      await openTab(page, '维护与同步');
      await page.locator('.hn-page[data-page="maint"]').getByRole('button', { name: '连通性探测' }).click();
      await expect(page.locator('.hn-taskbar')).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
      await page.locator('.hn-taskbar details.hn-tech summary').click();
      await expect(page.locator('.hn-taskbar .hn-tech pre')).toBeVisible();
      await check(page, MAINT, `${mm.id} ${size} maint`, mins, floor, bad);
      await shot(page, `theme-host-argonlike-${mm.id}-maint-${size}`);
      test.info().annotations.push({ type: 'contrast-summary', description: `${mm.id} ${size} ${JSON.stringify(mins)}` });
      expect(bad, `${mm.id} ${size}: text below the contrast floor`).toEqual([]);
    });
  }
}
